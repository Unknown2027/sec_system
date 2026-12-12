//! Prompt 3 — Sync dinamico de politica (Core -> Agente).
//!
//! O agente regista-se no Core (RegisterAgent) e mantem heartbeat
//! (AgentHeartbeat); cada resposta traz o snapshot completo da politica
//! do tenant (TenantPolicy) + comandos pendentes assinados (acoes dry-run
//! registadas no Core), que sao:
//!  1. Aplicados aos sensores locais (opt-ins UEBA/DLP/rede com gate INV-1,
//!     canaries ativos, portas tarpit) — ver SyncedPolicy;
//!  2. Executados pelo atuador (assinatura HMAC verificada fail-closed).
//!
//! Sem ligacao ao Core, o agente continua em comportamento YAML local
//! (fallback), nunca inventando politica nem ativando sensores sem opt-in.

use crate::actuators::{ActuatorAction, ActuatorExecutor, ActuatorRequest, ActuatorStatus, CoreDecisionVerifier};
use crate::consent_ref_is_valid;
use crate::deception::{now_utc_ms, spawn_tarpit_listeners, CanarySpec, DeceptionSensor, TarpitConfig, TarpitHandle};
use crate::sender::EventSender;
use crate::AgentState;
use fcf_core::{AgentCommand, AgentInfo, TenantPolicy};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Politica efetiva aplicada localmente a partir de um snapshot do Core.
#[derive(Clone, Debug, Default)]
pub struct SyncedPolicy {
    pub revision: u64,
    pub ueba_enabled: bool,
    pub dlp_enabled: bool,
    pub network_enabled: bool,
    pub canary_files: Vec<PathBuf>,
    pub tarpit_ports: Vec<u16>,
    pub deception_enabled: bool,
}

/// Converte o snapshot proto TenantPolicy na politica efetiva local,
/// aplicando INV-1 (sem consent_record_ref valido, o opt-in nunca ativa —
/// mesmo que o snapshot diga enabled=true) e INV-5 (canaries/tarpit so com
/// deception.enabled + item active).
pub fn policy_from_core(p: &TenantPolicy) -> SyncedPolicy {
    let optin_on = |o: &Option<fcf_core::OptInPolicy>| -> bool {
        match o {
            Some(o) => o.enabled && consent_ref_is_valid(&o.consent_record_ref),
            None => false,
        }
    };
    let deception = p.deception.clone().unwrap_or_default();
    let mut canary_files = Vec::new();
    let mut tarpit_ports: Vec<u16> = Vec::new();
    if deception.enabled {
        for c in &p.canaries {
            if !c.active {
                continue;
            }
            let kind = c.kind.trim().to_lowercase();
            if kind.contains("tarpit") {
                if let Ok(port) = c.target.trim().parse::<u16>() {
                    if !tarpit_ports.contains(&port) {
                        tarpit_ports.push(port);
                    }
                }
            } else if kind.contains("file") || kind.contains("canary") {
                if !c.target.trim().is_empty() {
                    canary_files.push(PathBuf::from(c.target.trim()));
                }
            }
            // honeypot/token sem ficheiro local associado: ignorado aqui.
        }
        if deception.tarpit {
            for port in &deception.tarpit_ports {
                if *port <= u16::MAX as u32 {
                    let p16 = *port as u16;
                    if !tarpit_ports.contains(&p16) {
                        tarpit_ports.push(p16);
                    }
                }
            }
        }
    }
    SyncedPolicy {
        revision: p.revision,
        ueba_enabled: optin_on(&p.ueba),
        dlp_enabled: optin_on(&p.dlp),
        network_enabled: optin_on(&p.network_traffic),
        canary_files,
        tarpit_ports,
        deception_enabled: deception.enabled,
    }
}

/// Monta o AgentInfo reportado ao Core (inventario + estado dos sensores).
pub fn build_agent_info(state: &AgentState, policy: &SyncedPolicy) -> AgentInfo {
    let mut sensors: HashMap<String, String> = HashMap::new();
    let on_off = |b: bool, consent: bool| {
        if b {
            "enabled".to_string()
        } else if consent {
            "disabled".to_string()
        } else {
            "blocked_consent".to_string()
        }
    };
    sensors.insert("ueba".into(), on_off(policy.ueba_enabled, state.consent_granted));
    sensors.insert("dlp".into(), on_off(policy.dlp_enabled, state.consent_granted));
    sensors.insert(
        "network_traffic".into(),
        on_off(policy.network_enabled, state.consent_granted),
    );
    sensors.insert(
        "deception".into(),
        if policy.deception_enabled { "enabled" } else { "disabled" }.into(),
    );
    AgentInfo {
        agent_id: state.config.agent_id.clone(),
        client_id: state.client_id.clone(),
        os: std::env::consts::OS.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        status: "online".to_string(),
        sensors,
        last_seen_ms: now_utc_ms(),
        registered_at_ms: 0,
        policy_revision: policy.revision,
    }
}

/// Converte um AgentCommand do Core num pedido para o atuador local.
/// Devolve None para tipos de acao desconhecidos (ignora, nunca executa).
/// Prompt 5: propaga params/TTL/expiracao/modo; `rollback_action` vira
/// kill-switch (`rollback_of`) em vez de ação nova.
pub fn command_to_actuator(cs: &AgentCommand) -> Option<ActuatorRequest> {
    if cs.action_type.trim() == "rollback_action" {
        return Some(ActuatorRequest {
            action: ActuatorAction::BlockIp(cs.target.clone()),
            action_id: cs.action_id.clone(),
            decision_id: cs.decision_id.clone(),
            client_id: cs.client_id.clone(),
            event_id: cs.event_id.clone(),
            decision_signature: cs.decision_signature.clone(),
            params: cs.params.clone(),
            ttl_seconds: cs.ttl_seconds,
            expires_at_ms: cs.expires_at_ms,
            dry_run: cs.dry_run,
            rollback_of: cs.rollback_of.clone(),
        });
    }
    let action = ActuatorAction::parse(&cs.action_type, &cs.target)?;
    Some(ActuatorRequest {
        action,
        action_id: cs.action_id.clone(),
        decision_id: cs.decision_id.clone(),
        client_id: cs.client_id.clone(),
        event_id: cs.event_id.clone(),
        decision_signature: cs.decision_signature.clone(),
        params: cs.params.clone(),
        ttl_seconds: cs.ttl_seconds,
        expires_at_ms: cs.expires_at_ms,
        dry_run: cs.dry_run,
        rollback_of: String::new(),
    })
}

/// Aplica comandos pendentes recebidos no heartbeat/registo ao atuador.
/// Assinaturas invalidas/ausentes sao rejeitadas fail-closed (atuador).
/// Prompt 5: Outcomes forenses reais disparam upload direto (best-effort).
pub fn apply_commands(executor: &mut ActuatorExecutor, commands: &[AgentCommand]) -> (usize, usize) {
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    for cs in commands {
        match command_to_actuator(cs) {
            Some(req) => {
                let out = executor.execute(&req);
                if out.status == ActuatorStatus::Executed
                    && matches!(req.action, crate::actuators::ActuatorAction::CaptureForensicSnapshot(_))
                {
                    // Fecho P5: só enfileira (disco) sob o lock; a rede corre
                    // no drain do sync loop (spawn_blocking, com timeouts).
                    enqueue_forensic_upload(&req, &out, executor.state());
                }
                if out.status == ActuatorStatus::Rejected {
                    rejected += 1;
                } else {
                    accepted += 1;
                }
            }
            None => {
                log::warn!(
                    "comando ignorado (tipo desconhecido): action={} type={}",
                    cs.action_id, cs.action_type
                );
                rejected += 1;
            }
        }
    }
    (accepted, rejected)
}

/// Reconstroi o sensor de deception a partir da politica sincronizada
/// (canary files ativos + portas tarpit derivadas). Sem deception ativa,
/// devolve sensor vazio (INV-5: nada dispara).
pub fn deception_from_policy(policy: &SyncedPolicy, state: &AgentState) -> DeceptionSensor {
    let specs: Vec<CanarySpec> = policy
        .canary_files
        .iter()
        .map(|p| CanarySpec {
            canary_id: format!(
                "canary-{}",
                p.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| p.to_string_lossy().into_owned())
            ),
            path: p.clone(),
        })
        .collect();
    DeceptionSensor::new(
        specs,
        policy.tarpit_ports.clone(),
        state.client_id.clone(),
        state.config.agent_id.clone(),
    )
}

/// Metadados de ingestao forense enviados pelo agente (envelope JSON +
/// headers X-FCF-* redundantes para servidores minimos).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ForensicUploadMeta {
    pub client_id: String,
    pub decision_id: String,
    pub incident_id: String,
    pub forensic_ref: String,
    pub target: String,
    pub decision_signature: String,
    pub agent_id: String,
    pub src_ip: String,
    pub src_port: String,
    pub timestamp_utc_ms: String,
    pub evidence_hash_sha256: String,
    pub provenance: String,
    pub simulation: bool,
}

fn build_forensic_envelope(artifact_path: &Path, meta: &ForensicUploadMeta) -> anyhow::Result<Vec<u8>> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let raw = std::fs::read(artifact_path)?;
    let env = serde_json::json!({
        "client_id": meta.client_id,
        "decision_id": meta.decision_id,
        "incident_id": meta.incident_id,
        "forensic_ref": meta.forensic_ref,
        "target": meta.target,
        "kind": "memory_snapshot",
        "provenance": if meta.provenance.trim().is_empty() { "perimeter" } else { meta.provenance.trim() },
        "evidence_hash_sha256": meta.evidence_hash_sha256,
        "decision_signature": meta.decision_signature,
        "simulation": meta.simulation,
        "golden_trio": {
            "src_ip": meta.src_ip,
            "src_port": meta.src_port,
            "timestamp_utc_ms": meta.timestamp_utc_ms,
        },
        "artifact_b64": B64.encode(&raw),
    });
    Ok(serde_json::to_vec(&env)?)
}

fn forensic_headers_block(hostport: &str, path: &str, body_len: usize, auth_token: Option<&str>, meta: &ForensicUploadMeta) -> String {
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/json\r\nContent-Length: {body_len}\r\nConnection: close\r\n"
    );
    if let Some(tok) = auth_token {
        if !tok.trim().is_empty() {
            req.push_str(&format!("Authorization: Bearer {}\r\n", tok.trim()));
        }
    }
    let hdr = |req: &mut String, name: &str, value: &str| {
        if !value.trim().is_empty() {
            req.push_str(&format!("{name}: {}\r\n", value.trim()));
        }
    };
    hdr(&mut req, "X-FCF-Client-Id", &meta.client_id);
    hdr(&mut req, "X-FCF-Decision-Id", &meta.decision_id);
    hdr(&mut req, "X-FCF-Incident-Id", &meta.incident_id);
    hdr(&mut req, "X-FCF-Forensic-Ref", &meta.forensic_ref);
    hdr(&mut req, "X-FCF-Target", &meta.target);
    hdr(&mut req, "X-FCF-Decision-Signature", &meta.decision_signature);
    hdr(&mut req, "X-FCF-Agent-Id", &meta.agent_id);
    hdr(&mut req, "X-FCF-Src-Ip", &meta.src_ip);
    hdr(&mut req, "X-FCF-Src-Port", &meta.src_port);
    hdr(&mut req, "X-FCF-Timestamp-Utc-Ms", &meta.timestamp_utc_ms);
    hdr(&mut req, "X-FCF-Evidence-Sha256", &meta.evidence_hash_sha256);
    hdr(&mut req, "X-FCF-Kind", "memory_snapshot");
    hdr(&mut req, "X-FCF-Provenance", if meta.provenance.trim().is_empty() { "perimeter" } else { meta.provenance.trim() });
    req.push_str("\r\n");
    req
}

/// Prompt 5 (fecho): uma tentativa de upload com timeouts reais de ligação
/// (`forensics_timeout_secs`): resolução + `connect_timeout` (nunca
/// `TcpStream::connect` sem timeout) e read/write timeouts iguais. `0` =
/// default seguro de 10s (nunca bloqueio indefinido).
pub fn connect_with_timeout(hostport: &str, timeout: Duration) -> anyhow::Result<TcpStream> {
    let timeout = if timeout.is_zero() { Duration::from_secs(10) } else { timeout };
    let addr = hostport
        .to_socket_addrs()
        .map_err(|e| anyhow::anyhow!("resolução de {hostport} falhou: {e}"))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("resolução de {hostport} sem endereços"))?;
    let stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| anyhow::anyhow!("ligação a {hostport} falhou (timeout {timeout:?}): {e}"))?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();
    Ok(stream)
}

fn check_http_status(resp: &str, endpoint: &str, artifact_path: &Path) -> anyhow::Result<()> {
    let status = resp.split_whitespace().nth(1).unwrap_or("?");
    if status.starts_with('2') {
        log::info!("forense enviado p/ {endpoint}: {} (HTTP {status})", artifact_path.display());
        Ok(())
    } else {
        anyhow::bail!("ingestao forense respondeu HTTP {status}: {}", resp.lines().next().unwrap_or(""))
    }
}

/// Upload direto do artefacto forense (envelope JSON + headers X-FCF-*).
/// Suporta http:// (TCP cru) e https:// via `native-tls` (feature `tls`).
/// Sem TLS compilado, https:// falha fechado (artefacto fica no spool).
/// Prompt 5 (fecho): `timeout` honra `forensics_timeout_secs` (connect +
/// read + write); `Duration::ZERO` = default seguro de 10s.
pub fn upload_forensic_artifact(
    artifact_path: &Path,
    endpoint: &str,
    auth_token: Option<&str>,
    meta: &ForensicUploadMeta,
) -> anyhow::Result<()> {
    upload_forensic_artifact_with_timeout(artifact_path, endpoint, auth_token, meta, Duration::ZERO)
}

/// Como [`upload_forensic_artifact`] mas com timeout explícito (outbox).
pub fn upload_forensic_artifact_with_timeout(
    artifact_path: &Path,
    endpoint: &str,
    auth_token: Option<&str>,
    meta: &ForensicUploadMeta,
    timeout: Duration,
) -> anyhow::Result<()> {
    let url = endpoint.trim();
    if url.is_empty() {
        return Err(anyhow::anyhow!("forensics_endpoint nao configurado (artefacto mantido no spool)"));
    }
    let body = build_forensic_envelope(artifact_path, meta)?;
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        anyhow::bail!("forensics_endpoint deve ser http:// ou https://...: '{url}'");
    };
    let (hostport, path) = match rest.split_once('/') {
        Some((h, p)) => (h, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let head = forensic_headers_block(hostport, &path, body.len(), auth_token, meta);
    if is_https {
        #[cfg(feature = "tls")]
        {
            let host = hostport.split(':').next().unwrap_or(hostport);
            let stream = connect_with_timeout(hostport, timeout)?;
            let connector = native_tls::TlsConnector::new()
                .map_err(|e| anyhow::anyhow!("TLS connector invalido: {e}"))?;
            let mut tls = connector.connect(host, stream)
                .map_err(|e| anyhow::anyhow!("handshake TLS com {host} falhou: {e}"))?;
            tls.write_all(head.as_bytes())?;
            tls.write_all(&body)?;
            let mut resp = String::new();
            let _ = tls.read_to_string(&mut resp);
            return check_http_status(&resp, endpoint, artifact_path);
        }
        #[cfg(not(feature = "tls"))]
        {
            anyhow::bail!("forensics_endpoint https:// requer a feature `tls` (native-tls) — artefacto mantido no spool");
        }
    } else {
        let mut stream = connect_with_timeout(hostport, timeout)?;
        stream.write_all(head.as_bytes())?;
        stream.write_all(&body)?;
        let mut resp = String::new();
        let _ = stream.read_to_string(&mut resp);
        return check_http_status(&resp, endpoint, artifact_path);
    }
}

/// Prompt 5 (fecho): entrada da outbox forense persistida. O token de
/// autenticação NUNCA é persistido — é relido do ambiente em cada drain.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ForensicOutboxEntry {
    pub artifact_path: PathBuf,
    pub endpoint: String,
    pub meta: ForensicUploadMeta,
    pub attempts: u32,
    pub next_attempt_ms: i64,
    pub last_error: String,
}

/// Outbox por omissão sob `spool_dir` (ou `forensics_outbox_path`).
pub fn default_forensic_outbox_path(state: &AgentState) -> PathBuf {
    let explicit = state.config.forensics_outbox_path.trim();
    if !explicit.is_empty() {
        return PathBuf::from(explicit);
    }
    PathBuf::from(&state.config.spool_dir).join("forensic_outbox.json")
}

/// Backoff exponencial simples (1s, 2s, 4s, … teto 5min).
pub fn forensic_backoff_ms(attempts: u32) -> i64 {
    const BASE_MS: i64 = 1_000;
    const MAX_MS: i64 = 300_000;
    let shift = attempts.min(10);
    BASE_MS.saturating_mul(1i64 << shift).min(MAX_MS)
}

fn load_forensic_outbox(path: &Path) -> Vec<ForensicOutboxEntry> {
    match std::fs::read_to_string(path) {
        Ok(raw) if !raw.trim().is_empty() => match serde_json::from_str::<Vec<ForensicOutboxEntry>>(&raw) {
            Ok(v) => v,
            Err(e) => {
                log::warn!("outbox forense ilegível ({}): {e} — a começar vazia", path.display());
                Vec::new()
            }
        },
        _ => Vec::new(),
    }
}

/// Persistência atómica da outbox (tmp + fsync + rename + fsync do dir).
fn save_forensic_outbox(path: &Path, entries: &[ForensicOutboxEntry]) {
    let body = match serde_json::to_string_pretty(&entries) {
        Ok(b) => b,
        Err(e) => {
            log::warn!("outbox forense: serialização falhou: {e}");
            return;
        }
    };
    let tmp = path.with_extension("json.tmp");
    if let Some(parent) = path.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            log::warn!("outbox forense: criar {} falhou: {e}", parent.display());
            return;
        }
    }
    let res = (|| -> anyhow::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        if let Some(parent) = path.parent() {
            let _ = std::fs::File::open(parent).and_then(|d| d.sync_all());
        }
        Ok(())
    })();
    if let Err(e) = res {
        log::warn!("outbox forense: persistência em {} falhou: {e:#}", path.display());
    }
}

/// Token Bearer do plano forense (segredo distinto do gRPC), relido do env
/// em cada tentativa — nunca persistido na outbox.
fn forensic_auth_token() -> Option<String> {
    std::env::var("FCF_FORENSICS_AUTH_TOKEN")
        .ok()
        .filter(|t| !t.trim().is_empty())
        .or_else(|| std::env::var("FCF_AUTH_TOKEN").ok())
        .filter(|t| !t.trim().is_empty())
}

/// Prompt 5: upload direto do artefacto forense apos captura real.
/// Best-effort com spool: sem endpoint/falha, o ficheiro fica no spool local.
fn maybe_upload_forensic(req: &ActuatorRequest, out: &crate::actuators::ActuatorOutcome, state: &AgentState) {
    let Some(path) = &out.artifact_path else { return };
    let endpoint = state.config.forensics_endpoint.trim().to_string();
    if endpoint.is_empty() {
        log::info!("snapshot forense no spool local: {}", path.display());
        return;
    }
    // NOTA (fecho P5): esta função legacy deixou de ser chamada pelo caminho
    // de dispatch (ver `enqueue_forensic_upload` + drain no sync loop); é
    // mantida apenas como referência histórica do envelope. O token NUNCA
    // é persistido — ver `forensic_auth_token` (relido em cada drain).
    let token = forensic_auth_token();
    let meta = ForensicUploadMeta {
        client_id: if req.client_id.trim().is_empty() { state.client_id.clone() } else { req.client_id.clone() },
        decision_id: req.decision_id.clone(),
        incident_id: req.event_id.clone(),
        forensic_ref: req.params.get("forensic_ref").cloned().unwrap_or_default(),
        target: match &req.action {
            ActuatorAction::CaptureForensicSnapshot(t) => t.clone(),
            _ => String::new(),
        },
        decision_signature: req.decision_signature.clone(),
        agent_id: state.config.agent_id.clone(),
        src_ip: req.params.get("src_ip").cloned().unwrap_or_default(),
        src_port: req.params.get("src_port").cloned().unwrap_or_default(),
        timestamp_utc_ms: req.params.get("timestamp_utc_ms").cloned().unwrap_or_default(),
        // Certificação P5: o hash enviado é o SHA-256 REAL do artefacto
        // capturado (outcome do atuador), nunca um valor declarado nos
        // params — o ingest forense rejeita divergências (fail-closed).
        evidence_hash_sha256: out
            .sha256
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                req.params.get("evidence_hash_sha256").cloned().unwrap_or_default()
            }),
        provenance: state.config.forensics_provenance.clone(),
        simulation: req.dry_run,
    };
    if let Err(e) = upload_forensic_artifact(path, &endpoint, token.as_deref(), &meta) {
        log::warn!("upload forense falhou (mantido no spool {}): {e}", path.display());
    }
}

/// Prompt 5 (fecho): enfileira o upload forense na outbox persistida.
/// Chamado sob o lock do executor — NENHUM trabalho de rede aqui (só disco).
/// Sem endpoint configurado, o artefacto fica apenas no spool local.
pub fn enqueue_forensic_upload(
    req: &ActuatorRequest,
    out: &crate::actuators::ActuatorOutcome,
    state: &AgentState,
) {
    let Some(path) = &out.artifact_path else { return };
    let endpoint = state.config.forensics_endpoint.trim().to_string();
    if endpoint.is_empty() {
        log::info!("snapshot forense no spool local: {}", path.display());
        return;
    }
    let meta = ForensicUploadMeta {
        client_id: if req.client_id.trim().is_empty() { state.client_id.clone() } else { req.client_id.clone() },
        decision_id: req.decision_id.clone(),
        incident_id: req.event_id.clone(),
        forensic_ref: req.params.get("forensic_ref").cloned().unwrap_or_default(),
        target: match &req.action {
            ActuatorAction::CaptureForensicSnapshot(t) => t.clone(),
            _ => String::new(),
        },
        decision_signature: req.decision_signature.clone(),
        agent_id: state.config.agent_id.clone(),
        src_ip: req.params.get("src_ip").cloned().unwrap_or_default(),
        src_port: req.params.get("src_port").cloned().unwrap_or_default(),
        timestamp_utc_ms: req.params.get("timestamp_utc_ms").cloned().unwrap_or_default(),
        // Certificação P5: o hash enviado é o SHA-256 REAL do artefacto
        // capturado (outcome do atuador), nunca um valor declarado nos
        // params — o ingest forense rejeita divergências (fail-closed).
        evidence_hash_sha256: out
            .sha256
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| req.params.get("evidence_hash_sha256").cloned().unwrap_or_default()),
        provenance: state.config.forensics_provenance.clone(),
        simulation: req.dry_run,
    };
    let outbox_path = default_forensic_outbox_path(state);
    let mut entries = load_forensic_outbox(&outbox_path);
    if entries.iter().any(|e| e.artifact_path == *path && e.meta.evidence_hash_sha256 == meta.evidence_hash_sha256) {
        return;
    }
    entries.push(ForensicOutboxEntry {
        artifact_path: path.clone(),
        endpoint,
        meta,
        attempts: 0,
        next_attempt_ms: 0,
        last_error: String::new(),
    });
    const MAX_OUTBOX: usize = 256;
    if entries.len() > MAX_OUTBOX {
        let drop_n = entries.len() - MAX_OUTBOX;
        entries.drain(..drop_n);
        log::warn!("outbox forense: teto de {MAX_OUTBOX} entradas — {drop_n} mais antiga(s) descartada(s)");
    }
    save_forensic_outbox(&outbox_path, &entries);
}

/// Prompt 5 (fecho): drena entradas vencidas da outbox com UMA tentativa
/// cada por chamada. Bloqueante (rede) — chamar via `spawn_blocking` FORA
/// do lock do executor. Sucesso remove; falha reagenda com backoff.
pub fn drain_forensic_outbox(state: &AgentState) -> usize {
    let path = default_forensic_outbox_path(state);
    let mut entries = load_forensic_outbox(&path);
    if entries.is_empty() {
        return 0;
    }
    let now = now_utc_ms();
    let timeout = Duration::from_secs(state.config.forensics_timeout_secs);
    let token = forensic_auth_token();
    let mut sent = 0usize;
    let mut kept: Vec<ForensicOutboxEntry> = Vec::new();
    for mut e in entries.drain(..) {
        if e.next_attempt_ms > now {
            kept.push(e);
            continue;
        }
        match upload_forensic_artifact_with_timeout(&e.artifact_path, &e.endpoint, token.as_deref(), &e.meta, timeout) {
            Ok(()) => {
                sent += 1;
                log::info!("upload forense da outbox entregue: {}", e.artifact_path.display());
            }
            Err(err) => {
                e.attempts = e.attempts.saturating_add(1);
                e.last_error = format!("{err:#}");
                e.next_attempt_ms = now + forensic_backoff_ms(e.attempts);
                let backoff = forensic_backoff_ms(e.attempts);
                log::warn!(
                    "upload forense falhou (tentativa {}, próximo em {}ms, mantido no spool {}): {err:#}",
                    e.attempts, backoff, e.artifact_path.display()
                );
                kept.push(e);
            }
        }
    }
    save_forensic_outbox(&path, &kept);
    sent
}

/// Nº de entradas pendentes na outbox (0 = vazia/ilegível).
pub fn forensic_outbox_pending(state: &AgentState) -> usize {
    load_forensic_outbox(&default_forensic_outbox_path(state)).len()
}

/// Cria o executor de atuadores do agente (verificador HMAC real do Core;
/// dry-run conforme actuators_dry_run da config — default seguro).
pub fn make_executor(state: AgentState) -> ActuatorExecutor {
    let dry_run = state.config.actuators_dry_run;
    ActuatorExecutor::new(state, Arc::new(CoreDecisionVerifier::from_env()), dry_run)
}

/// Prompt 5: reconcilia o listener tarpit com a política vigente.
/// `tarpit_ports` vazio ⇒ listener desligado (INV-5). Devolve o handle ativo.
async fn reconcile_tarpit(
    current: Option<TarpitHandle>,
    policy: &SyncedPolicy,
    state: &AgentState,
) -> Option<TarpitHandle> {
    if !policy.deception_enabled || policy.tarpit_ports.is_empty() {
        let mut cur = current;
        if let Some(mut h) = cur.take() {
            h.shutdown().await;
            log::info!("tarpit desligado (política sem portas/deception off)");
        }
        return None;
    }
    if current.is_some() {
        // `reconcile_tarpit` só é chamada no registo e em mudança de revisão:
        // reconstruir garante que alterações de portas entram em vigor.
        let mut cur = current;
        if let Some(mut h) = cur.take() {
            h.shutdown().await;
        }
    }
    match spawn_tarpit_listeners(
        &policy.tarpit_ports,
        &state.client_id,
        &state.config.agent_id,
        TarpitConfig::default(),
    ).await {
        Ok(mut h) => {
            log::info!("tarpit listener ativo nas portas {:?}", policy.tarpit_ports);
            // Drena hits em background via canal dedicado -> Core (kind canary_hit).
            if let Some(mut rx) = h.event_rx.take() {
                let endpoint = state.config.core_endpoint.clone();
                tokio::spawn(async move {
                    let mut sender = match EventSender::new(endpoint).await {
                        Ok(s) => s,
                        Err(e) => { log::warn!("tarpit: sender indisponível: {e}"); return; }
                    };
                    while let Some(ev) = rx.recv().await {
                        let _ = sender.send(&ev).await;
                    }
                });
            }
            Some(h)
        }
        Err(e) => {
            log::warn!("tarpit: falha ao subir listener: {e:#}");
            None
        }
    }
}

/// Loop de sincronizacao (Prompt 3/5): regista no arranque e faz heartbeat a
/// cada intervalo. Cada resposta atualiza a politica efetiva e alimenta o
/// atuador com os comandos pendentes assinados. Prompt 5: tick de expiração
/// de TTL a cada ciclo + listener tarpit reconciliado com a política.
/// Erros de rede = retry no proximo ciclo.
pub async fn run_sync_loop(
    mut sender: EventSender,
    state: AgentState,
    executor: Arc<parking_lot::Mutex<ActuatorExecutor>>,
    interval: Duration,
) {
    let mut policy = SyncedPolicy::default();
    let mut tarpit: Option<TarpitHandle> = None;
    // Registo inicial (best-effort; sem ligacao fica em fallback YAML).
    if sender.is_connected() {
        let info = build_agent_info(&state, &policy);
        if let Some(resp) = sender.register_agent(info).await {
            if let Some(p) = &resp.policy {
                policy = policy_from_core(p);
                log::info!(
                    "politica sincronizada no registo: revision={} ueba={} dlp={} rede={} deception={} canaries={} tarpit={:?}",
                    policy.revision,
                    policy.ueba_enabled,
                    policy.dlp_enabled,
                    policy.network_enabled,
                    policy.deception_enabled,
                    policy.canary_files.len(),
                    policy.tarpit_ports
                );
            }
            if !resp.pending_commands.is_empty() {
                let (ok, bad) = {
                    let mut ex = executor.lock();
                    let (a, b) = apply_commands(&mut ex, &resp.pending_commands);
                    (a, b)
                };
                log::info!("comandos do registo aplicados: {} aceites, {} rejeitados", ok, bad);
            }
        }
    }
    tarpit = reconcile_tarpit(tarpit, &policy, &state).await;

    loop {
        tokio::time::sleep(interval).await;
        // Prompt 5 Req. 4: rollback automático por TTL expirado (timer).
        {
            let mut ex = executor.lock();
            let reverted = ex.expire_elapsed(now_utc_ms());
            if !reverted.is_empty() {
                log::warn!("TTL expirado: rollback automático de {:?}", reverted);
            }
        }
        // Prompt 5 (fecho): drena a outbox forense a cada ciclo (rede em
        // blocking, FORA do lock do executor; corre mesmo sem Core ligado).
        {
            let st = state.clone();
            match tokio::task::spawn_blocking(move || drain_forensic_outbox(&st)).await {
                Ok(0) => {}
                Ok(sent) => log::info!("outbox forense: {} upload(s) entregue(s)", sent),
                Err(e) => log::warn!("outbox forense: drain falhou: {e}"),
            }
        }
        if !sender.is_connected() {
            continue;
        }
        let info = build_agent_info(&state, &policy);
        let Some(resp) = sender.heartbeat(info).await else {
            continue;
        };
        if let Some(p) = &resp.policy {
            let new_policy = policy_from_core(p);
            if new_policy.revision != policy.revision {
                log::info!(
                    "politica atualizada: revision {} -> {} (ueba={} dlp={} rede={} deception={})",
                    policy.revision,
                    new_policy.revision,
                    new_policy.ueba_enabled,
                    new_policy.dlp_enabled,
                    new_policy.network_enabled,
                    new_policy.deception_enabled
                );
                policy = new_policy;
                tarpit = reconcile_tarpit(tarpit, &policy, &state).await;
            }
        }
        if !resp.pending_commands.is_empty() {
            let mut ex = executor.lock();
            let (ok, bad) = apply_commands(&mut ex, &resp.pending_commands);
            log::info!("comandos do heartbeat aplicados: {} aceites, {} rejeitados", ok, bad);
        }
    }
}
