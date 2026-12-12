//! Módulo de envio de eventos normalizados para o core / pipeline.
//!
//! Envia eventos via gRPC (tonic) quando o cliente está disponível, ou via
//! log estruturado em modo dry-run/local.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use fcf_core::NormalizedEvent;
use fcf_core::core_decision_service_client::CoreDecisionServiceClient;
use fcf_core::{AgentSyncResponse, RegisterAgentRequest, AgentHeartbeatRequest};
use log::{info, warn};
use prost::Message;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tonic::transport::{Channel, ClientTlsConfig, Endpoint, Identity};
use tonic::Request;

pub struct EventSender {
    endpoint: String,
    client: Option<CoreDecisionServiceClient<Channel>>,
    /// Token Bearer (env `FCF_AUTH_TOKEN`); `None` = sem autenticação (dev).
    auth_token: Option<String>,
    /// Diretório do spool persistente (ring buffer em disco).
    spool_dir: PathBuf,
    /// Limite de bytes do spool (0 = ilimitado).
    spool_max_bytes: u64,
    /// Backoff exponencial + jitter para reconexão.
    backoff: Backoff,
}

/// Backoff exponencial com jitter (Prompt 6, Req. 3).
#[derive(Clone, Debug)]
pub struct Backoff {
    pub base_ms: u64,
    pub max_ms: u64,
    pub attempt: u32,
}

impl Backoff {
    pub fn new() -> Self { Self { base_ms: 250, max_ms: 30_000, attempt: 0 } }
    /// Próximo atraso (exponencial × jitter uniforme 0.5–1.5×).
    pub fn next_delay(&mut self) -> Duration {
        let exp = self.base_ms.saturating_mul(1u64.checked_shl(self.attempt.min(10)).unwrap_or(1024));
        let capped = exp.min(self.max_ms);
        // Jitter simples derivado de nanos do relógio (sem crate de rand).
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0);
        let jitter_pct = 50 + (nanos % 101); // 50..=150 %
        let delay = capped.saturating_mul(jitter_pct) / 100;
        self.attempt = (self.attempt + 1).min(20);
        Duration::from_millis(delay.max(1))
    }
    pub fn reset(&mut self) { self.attempt = 0; }
}

/// Spool persistente de eventos (ring buffer em disco): append-only JSONL
/// com limite configurável. Sobrevive a crash/reinício (fsync por append).
#[derive(Clone, Debug)]
pub struct EventSpool {
    dir: PathBuf,
    max_bytes: u64,
    current_bytes: u64,
}

impl EventSpool {
    pub fn new(dir: PathBuf, max_bytes: u64) -> anyhow::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        let file = dir.join("spool.jsonl");
        let current_bytes = std::fs::metadata(&file).map(|m| m.len()).unwrap_or(0);
        Ok(Self { dir, max_bytes, current_bytes })
    }

    fn file(&self) -> PathBuf { self.dir.join("spool.jsonl") }

    /// Anexa um evento ao spool (fsync). Se exceder o limite, rotaciona
    /// (descarta os mais antigos, mantendo os recentes).
    pub fn append(&mut self, event: &NormalizedEvent) -> anyhow::Result<()> {
        let mut line = B64.encode(event.encode_to_vec()).into_bytes();
        line.push(b'\n');
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(self.file())?;
        f.write_all(&line)?;
        f.sync_all()?;
        self.current_bytes += line.len() as u64;
        if self.max_bytes > 0 && self.current_bytes > self.max_bytes {
            self.rotate()?;
        }
        Ok(())
    }

    /// Rotação: mantém apenas os eventos mais recentes até `max_bytes`.
    fn rotate(&mut self) -> anyhow::Result<()> {
        let file = self.file();
        let reader = BufReader::new(std::fs::File::open(&file)?);
        let lines: std::collections::VecDeque<Vec<u8>> = reader.lines()
            .filter_map(|r| r.ok().map(|s| s.into_bytes()))
            .collect();
        // Reconstrói do mais recente para trás até caber.
        let mut kept: Vec<Vec<u8>> = Vec::new();
        let mut size = 0u64;
        for line in lines.iter().rev() {
            let l = line.len() as u64 + 1;
            if size + l > self.max_bytes { break; }
            kept.push(line.clone());
            size += l;
        }
        kept.reverse();
        let tmp = self.dir.join("spool.jsonl.tmp");
        {
            let mut w = std::fs::File::create(&tmp)?;
            for line in &kept { w.write_all(line)?; w.write_all(b"\n")?; }
            w.sync_all()?;
        }
        std::fs::rename(&tmp, &file)?;
        self.current_bytes = size;
        Ok(())
    }

    /// Quantos eventos estão no spool (contagem de linhas).
    pub fn pending_count(&self) -> u64 {
        match std::fs::File::open(self.file()) {
            Ok(f) => BufReader::new(f).lines().count() as u64,
            Err(_) => 0,
        }
    }

    /// Lê todos os eventos do spool (para replay ordenado).
    pub fn read_all(&self) -> Vec<NormalizedEvent> {
        let Ok(f) = std::fs::File::open(self.file()) else { return Vec::new() };
        BufReader::new(f).lines().filter_map(|r| {
            let line = r.ok()?;
            let raw = B64.decode(line.trim()).ok()?;
            NormalizedEvent::decode(&raw[..]).ok()
        }).collect()
    }

    /// Remove os primeiros `n` eventos (após replay com sucesso parcial).
    pub fn drain_front(&mut self, n: usize) -> anyhow::Result<()> {
        if n == 0 { return Ok(()); }
        let file = self.file();
        let lines: Vec<String> = match std::fs::File::open(&file) {
            Ok(f) => BufReader::new(f).lines().filter_map(|r| r.ok()).collect(),
            Err(_) => return Ok(()),
        };
        let remaining = if n >= lines.len() { Vec::new() } else { lines[n..].to_vec() };
        let tmp = self.dir.join("spool.jsonl.tmp");
        {
            let mut w = std::fs::File::create(&tmp)?;
            for line in &remaining { w.write_all(line.as_bytes())?; w.write_all(b"\n")?; }
            w.sync_all()?;
        }
        std::fs::rename(&tmp, &file)?;
        self.current_bytes = remaining.iter().map(|s| s.len() as u64 + 1).sum();
        Ok(())
    }

    pub fn is_empty(&self) -> bool { self.pending_count() == 0 }
}

fn env_non_empty(name: &str) -> Option<String> {
    match std::env::var(name) {
        Ok(v) if !v.trim().is_empty() => Some(v.trim().to_string()),
        _ => None,
    }
}

/// TLS do cliente a partir do ambiente (Tarefa 7.1):
/// `FCF_GRPC_TLS_CA` (CA do Core), `FCF_GRPC_TLS_CERT`/`FCF_GRPC_TLS_KEY` (mTLS).
/// Sem variáveis ⇒ `Ok(None)` (transporte claro, apenas dev/local).
/// Configuração parcial/ilegível é erro (fail-closed: nunca cair para claro).
fn client_tls_from_env() -> anyhow::Result<Option<ClientTlsConfig>> {
    let (cert, key) = (env_non_empty("FCF_GRPC_TLS_CERT"), env_non_empty("FCF_GRPC_TLS_KEY"));
    let ca = env_non_empty("FCF_GRPC_TLS_CA");
    if cert.is_none() && key.is_none() && ca.is_none() {
        return Ok(None);
    }
    if cert.is_some() != key.is_some() {
        anyhow::bail!("mTLS exige FCF_GRPC_TLS_CERT e FCF_GRPC_TLS_KEY em conjunto");
    }
    let mut tls = ClientTlsConfig::new();
    if let Some((c, k)) = cert.zip(key) {
        let cert_pem = std::fs::read_to_string(&c)
            .map_err(|e| anyhow::anyhow!("FCF_GRPC_TLS_CERT ilegível ({c}): {e}"))?;
        let key_pem = std::fs::read_to_string(&k)
            .map_err(|e| anyhow::anyhow!("FCF_GRPC_TLS_KEY ilegível ({k}): {e}"))?;
        tls = tls.identity(Identity::from_pem(cert_pem, key_pem));
    }
    if let Some(ca_path) = ca {
        let ca_pem = std::fs::read_to_string(&ca_path)
            .map_err(|e| anyhow::anyhow!("FCF_GRPC_TLS_CA ilegível ({ca_path}): {e}"))?;
        tls = tls.ca_certificate(tonic::transport::Certificate::from_pem(ca_pem));
    }
    Ok(Some(tls))
}

impl EventSender {
    /// Cria um novo sender. Se conseguir ligar ao core via gRPC, prepara o
    /// cliente tonic; caso contrário, opera em modo log-only (dry-run).
    pub async fn new(endpoint: String) -> anyhow::Result<Self> {
        Self::with_spool(endpoint, std::path::PathBuf::from(std::env::var("FCF_SPOOL_DIR").unwrap_or_else(|_| "/tmp/fcf-spool".into())),
            std::env::var("FCF_SPOOL_MAX_BYTES").ok().and_then(|v| v.parse().ok()).unwrap_or(10 * 1024 * 1024)).await
    }

    /// Cria sender com spool configurável (Prompt 6: config-driven).
    pub async fn with_spool(endpoint: String, spool_dir: std::path::PathBuf, spool_max_bytes: u64) -> anyhow::Result<Self> {
        let auth_token = env_non_empty("FCF_AUTH_TOKEN");
        if auth_token.is_none() {
            warn!("FCF_AUTH_TOKEN não definida: pedidos sem autenticação (apenas dev/local)");
        }
        // TLS mal configurado = erro fatal aqui (fail-closed): propagar.
        let tls = client_tls_from_env()?;
        let mut ep = Endpoint::from_shared(endpoint.clone())?;
        if let Some(tls_cfg) = tls {
            ep = ep.tls_config(tls_cfg)?;
        }
        let client = match ep.connect().await {
            Ok(channel) => {
                info!("ligado ao core via gRPC em {}", endpoint);
                Some(CoreDecisionServiceClient::new(channel))
            }
            Err(e) => {
                warn!(
                    "não foi possível ligar ao core via gRPC ({}), modo log-only",
                    e
                );
                None
            }
        };
                Ok(Self {
            endpoint,
            client,
            auth_token,
            spool_dir,
            spool_max_bytes,
            backoff: Backoff::new(),
        })
    }

    /// `true` se há ligação gRPC ativa ao Core (Prompt 3: sync de políticas).
    pub fn is_connected(&self) -> bool {
        self.client.is_some()
    }

    /// Prompt 3: registo inicial no Core (RegisterAgent). Devolve a política
    /// vigente do tenant + comandos pendentes assinados; `None` se offline.
    pub async fn register_agent(&mut self, agent: fcf_core::AgentInfo) -> Option<AgentSyncResponse> {
        let client = self.client.as_mut()?;
        let mut req = Request::new(RegisterAgentRequest { agent: Some(agent) });
        if let Some(token) = &self.auth_token {
            if let Ok(value) = format!("Bearer {token}").parse() {
                req.metadata_mut().insert("authorization", value);
            }
        }
        match client.register_agent(req).await {
            Ok(resp) => Some(resp.into_inner()),
            Err(e) => {
                warn!("erro no registo do agente junto do Core: {e}");
                None
            }
        }
    }

    /// Prompt 3: heartbeat periódico (AgentHeartbeat). Devolve política +
    /// comandos pendentes; `None` se offline/erro.
    pub async fn heartbeat(&mut self, agent: fcf_core::AgentInfo) -> Option<AgentSyncResponse> {
        let client = self.client.as_mut()?;
        let mut req = Request::new(AgentHeartbeatRequest { agent: Some(agent) });
        if let Some(token) = &self.auth_token {
            if let Ok(value) = format!("Bearer {token}").parse() {
                req.metadata_mut().insert("authorization", value);
            }
        }
        match client.agent_heartbeat(req).await {
            Ok(resp) => Some(resp.into_inner()),
            Err(e) => {
                warn!("erro no heartbeat junto do Core: {e}");
                None
            }
        }
    }

    /// Envia o evento normalizado para o core via gRPC (HandleNormalizedEvent).
    /// Sem conexão ativa, apenas regista localmente (dry-run).
    pub async fn send(&mut self, event: &NormalizedEvent) -> anyhow::Result<()> {
        info!(
            "ENVIANDO EVENTO [client={}, id={}, kind={}, severity={}] para {}",
            event.client_id, event.event_id, event.kind, event.severity, self.endpoint
        );

        let mut sent = false;
        if let Some(ref mut client) = self.client {
            let mut req = Request::new(event.clone());
            if let Some(token) = &self.auth_token {
                if let Ok(value) = format!("Bearer {token}").parse() {
                    req.metadata_mut().insert("authorization", value);
                }
            }
            match client.handle_normalized_event(req).await {
                Ok(response) => {
                    let decision = response.into_inner();
                    info!(
                        "decisão recebida do core: approved={}, confidence={:.2}",
                        decision.approved,
                        decision.confidence,
                    );
                    self.backoff.reset();
                    sent = true;
                }
                Err(e) => {
                    let delay = self.backoff.next_delay();
                    warn!("erro ao enviar evento via gRPC: {} (spool; retry em {:?})", e, delay);
                }
            }
        }
        if !sent {
            // Spool persistente: não perde telemetria se Core/rede indisponível.
            // Erro de escrita no spool é FATAL para a telemetria: propagar
            // (nunca engolir silenciosamente — perder eventos sem sinalizar
            // viola o invariante do spool do Prompt 6).
            let mut spool = EventSpool::new(self.spool_dir.clone(), self.spool_max_bytes)?;
            spool.append(event)?;
        }
        Ok(())
    }

    /// Replay ordenado do spool: tenta enviar eventos pendentes; remove os
    /// enviados com sucesso. Devolve quantos foram drenados.
    pub async fn flush_spool(&mut self) -> usize {
        let Ok(mut spool) = EventSpool::new(self.spool_dir.clone(), self.spool_max_bytes) else { return 0 };
        let events = spool.read_all();
        if events.is_empty() { return 0; }
        let mut sent = 0usize;
        for ev in &events {
            if self.client.is_none() { break; }
            let client = self.client.as_mut().unwrap();
            let mut req = Request::new(ev.clone());
            if let Some(token) = &self.auth_token {
                if let Ok(value) = format!("Bearer {token}").parse() {
                    req.metadata_mut().insert("authorization", value);
                }
            }
            match client.handle_normalized_event(req).await {
                Ok(_) => sent += 1,
                Err(_) => break,
            }
        }
        if sent > 0 {
            let _ = spool.drain_front(sent);
            info!("spool: {sent}/{} eventos drenados para o Core", events.len());
        }
        sent
    }

    /// Quantos eventos estão pendentes no spool.
    pub fn spool_pending(&self) -> u64 {
        EventSpool::new(self.spool_dir.clone(), self.spool_max_bytes)
            .map(|s| s.pending_count()).unwrap_or(0)
    }
}
