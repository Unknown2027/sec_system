//! Sensores de Cyber Deception: ficheiros-isca (canary files) e portas armadilhadas.
//!
//! Um canário pré-existente NÃO dispara: `new()` memoriza `(mtime,size)` de cada
//! ficheiro (baseline) e só emite `canary_hit` CRITICAL ao primeiro toque
//! (criação após ausência, ou alteração de mtime/tamanho), sempre com o
//! `canary_id` exato no campo proto (não apenas em `attributes`).
//! Tarpit (Prompt 5): listener TCP real assíncrono em Tokio por porta —
//! aceita, segura o peer com bytes lentos (sem responder a payload) e emite
//! `canary_hit` à primeira ligação de cada peer, com limite rígido de
//! conexões simultâneas (anti-DoS). A deteção passiva via `/proc/net/tcp`
//! (`established_peers`) mantém-se como rede de segurança.

use fcf_core::NormalizedEvent;
use fcf_core::Severity;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

pub fn now_utc_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn file_meta(p: &std::path::Path) -> Option<(i64, u64)> {
    let m = std::fs::metadata(p).ok()?;
    if !m.is_file() { return None; }
    let ms = m.modified().ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64).unwrap_or(0);
    Some((ms, m.len()))
}
use uuid::Uuid;

/// Specificação de um ficheiro canary (isca).
#[derive(Clone, Debug)]
pub struct CanarySpec {
    pub path: PathBuf,
    pub canary_id: String,
}

/// Sensor de Cyber Deception (canary files + tarpit ports).
pub struct DeceptionSensor {
    canaries: Vec<CanarySpec>,
    tarpit_ports: Vec<u16>,
    /// Baseline: path -> (mtime_ms, size). Ausência = estado inicial desconhecido.
    baseline: HashMap<PathBuf, (i64, u64)>,
    /// Tuplas tarpit já alertadas (dedupe por peer+pporta).
    seen_tarpit: HashSet<(String, u32, u32)>,
    client_id: String,
    agent_id: String,
}

impl DeceptionSensor {
    pub fn new(
        canaries: Vec<CanarySpec>,
        tarpit_ports: Vec<u16>,
        client_id: String,
        agent_id: String,
    ) -> Self {
        // Baseline imediato: canários já existentes NÃO disparam no próximo ciclo.
        let baseline = canaries.iter()
            .filter_map(|s| file_meta(&s.path).map(|m| (s.path.clone(), m)))
            .collect::<HashMap<_, _>>();
        Self {
            canaries,
            tarpit_ports,
            baseline,
            seen_tarpit: HashSet::new(),
            client_id,
            agent_id,
        }
    }

    /// Detecta toques nos canários e alertas de tarpit neste ciclo.
    pub fn collect_hits(&mut self) -> Vec<NormalizedEvent> {
        let mut events = Vec::new();

        // --- Canary file hits: criação após ausência ou alteração (mtime/size) ---
        for spec in self.canaries.clone() {
            let cur = file_meta(&spec.path);
            let touched = match (self.baseline.get(&spec.path), cur) {
                (None, Some(_)) => true,                    // apareceu depois do arranque
                (Some(old), Some(new)) => old != &new,      // foi tocado/editado
                (Some(_), None) => { self.baseline.remove(&spec.path); continue; }
                (None, None) => false,
            };
            if touched {
                if let Some(m) = cur { self.baseline.insert(spec.path.clone(), m); }
                let mut attrs = HashMap::new();
                attrs.insert("canary_path".into(), spec.path.to_string_lossy().into_owned());
                events.push(NormalizedEvent {
                    event_id: Uuid::new_v4().to_string(),
                    client_id: self.client_id.clone(),
                    kind: "canary_hit".into(),
                    source: format!("agent:deception:{}", self.agent_id),
                    severity: Severity::Critical as i32,
                    attributes: attrs,
                    payload: format!("Canary file touched: {}", spec.path.display()),
                    canary_id: spec.canary_id.clone(),
                    timestamp_utc_ms: now_utc_ms(),
                    ..Default::default()
                });
            }
        }

        // --- Tarpit: ligação ESTABLISHED (peer remoto) para a porta armadilhada ---
        for (src_ip, src_port, dst_port) in established_peers(&self.tarpit_ports) {
            let key = (src_ip.clone(), src_port, dst_port);
            if !self.seen_tarpit.insert(key) { continue; }
            let cid = format!("tarpit-{dst_port}");
            let mut attrs = HashMap::new();
            attrs.insert("tarpit_port".into(), dst_port.to_string());
            events.push(NormalizedEvent {
                event_id: Uuid::new_v4().to_string(),
                client_id: self.client_id.clone(),
                kind: "canary_hit".into(), // kind reconhecido pelo Core/rules
                source: format!("agent:deception:{}", self.agent_id),
                severity: Severity::Critical as i32,
                attributes: attrs,
                payload: format!("Tarpit port {dst_port} connected from {src_ip}:{src_port}"),
                canary_id: cid,
                src_ip,
                src_port,
                dst_port,
                protocol: "tcp".into(),
                timestamp_utc_ms: now_utc_ms(),
                ..Default::default()
            });
        }

        events
    }

    /// Reseta o estado interno do sensor (útil em testes / re-inicialização).
    pub fn reset(&mut self) {
        // Re-baseline: canários atuais passam a ser o novo estado normal.
        self.baseline = self.canaries.iter()
            .filter_map(|s| file_meta(&s.path).map(|m| (s.path.clone(), m)))
            .collect();
        self.seen_tarpit.clear();
    }
}

// ---------------------------------------------------------------------------
// Prompt 5: listener tarpit real (Tokio) — anti-DoS + canary_hit por peer
// ---------------------------------------------------------------------------

/// Limite rígido de conexões tarpit simultâneas (anti-DoS): acima disto,
/// novas ligações são fechadas de imediato em vez de segura-las.
pub const MAX_TARPIT_CONNECTIONS: usize = 64;

/// Configuração do listener tarpit.
#[derive(Clone, Debug)]
pub struct TarpitConfig {
    /// IP de bind (default `0.0.0.0` — a porta é a isca; restringir via rede).
    pub bind_addr: String,
    pub max_connections: usize,
    /// Intervalo entre "drips" de bytes lentos.
    pub drip_interval_ms: u64,
    /// Bytes por drip (banner lento tipo SSH tarpit clássico).
    pub drip_bytes: usize,
    /// Tempo máximo a segurar uma ligação.
    pub hold_secs: u64,
    /// Janela de cooldown de `canary_hit` por peer (segundos).
    pub hit_cooldown_secs: u64,
}

impl Default for TarpitConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0".into(),
            max_connections: MAX_TARPIT_CONNECTIONS,
            drip_interval_ms: 3_000,
            drip_bytes: 8,
            hold_secs: 120,
            hit_cooldown_secs: 60,
        }
    }
}

/// Handle de controlo do listener (parar via `shutdown`).
pub struct TarpitHandle {
    shutdown: Option<Arc<tokio::sync::Notify>>,
    pub task: Option<tokio::task::JoinHandle<()>>,
    pub event_rx: Option<mpsc::Receiver<NormalizedEvent>>,
}

impl TarpitHandle {
    /// Pede o fecho gracioso de todas as portas tarpit geridas por este handle.
    pub async fn shutdown(&mut self) {
        if let Some(n) = self.shutdown.take() {
            n.notify_waiters();
        }
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

/// Constrói o `canary_hit` de um peer tarpit (mesma forma do sensor passivo).
pub fn tarpit_hit_event(
    client_id: &str,
    agent_id: &str,
    peer_ip: &str,
    peer_port: u32,
    tarpit_port: u32,
) -> NormalizedEvent {
    let mut attrs = HashMap::new();
    attrs.insert("tarpit_port".into(), tarpit_port.to_string());
    NormalizedEvent {
        event_id: Uuid::new_v4().to_string(),
        client_id: client_id.into(),
        kind: "canary_hit".into(),
        source: format!("agent:deception:{agent_id}"),
        severity: Severity::Critical as i32,
        attributes: attrs,
        payload: format!("Tarpit port {tarpit_port} connected from {peer_ip}:{peer_port}"),
        canary_id: format!("tarpit-{tarpit_port}"),
        src_ip: peer_ip.into(),
        src_port: peer_port,
        dst_port: tarpit_port,
        protocol: "tcp".into(),
        timestamp_utc_ms: now_utc_ms(),
        ..Default::default()
    }
}

/// Listener tarpit assíncrono: uma task Tokio por porta, contador global de
/// conexões simultâneas (anti-DoS), drip lento de bytes e `canary_hit` por
/// peer (dedupe + cooldown). Devolve handle com o canal de eventos.
pub async fn spawn_tarpit_listeners(
    ports: &[u16],
    client_id: &str,
    agent_id: &str,
    cfg: TarpitConfig,
) -> anyhow::Result<TarpitHandle> {
    let (event_tx, event_rx) = mpsc::channel::<NormalizedEvent>(256);
    let shutdown = Arc::new(tokio::sync::Notify::new());
    let client_id = client_id.to_string();
    let agent_id = agent_id.to_string();
    let limiter = Arc::new(AtomicUsize::new(0));
    let seen: Arc<parking_lot::Mutex<HashMap<(String, u32, u32), i64>>> =
        Arc::new(parking_lot::Mutex::new(HashMap::new()));

    let mut join_handles = Vec::new();
    for &port in ports {
        let bind = format!("{}:{}", cfg.bind_addr, port);
        let listener = TcpListener::bind(&bind).await
            .map_err(|e| anyhow::anyhow!("tarpit: bind {bind} falhou: {e}"))?;
        let etx = event_tx.clone();
        let cid = client_id.clone();
        let aid = agent_id.clone();
        let lim = Arc::clone(&limiter);
        let seen2 = Arc::clone(&seen);
        let cfg2 = cfg.clone();
        let shutdown2 = Arc::clone(&shutdown);
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown2.notified() => break,
                    accepted = listener.accept() => {
                        let Ok((mut stream, peer)) = accepted else { continue };
                        // Anti-DoS: acima do limite, fecha sem segurar.
                        let cur = lim.fetch_add(1, Ordering::SeqCst);
                        if cur >= cfg2.max_connections {
                            lim.fetch_sub(1, Ordering::SeqCst);
                            continue; // stream drop = FIN imediato
                        }
                        let peer_ip = peer.ip().to_string();
                        let peer_port = peer.port() as u32;
                        let etx2 = etx.clone();
                        let cid2 = cid.clone();
                        let aid2 = aid.clone();
                        let lim2 = Arc::clone(&lim);
                        let seen3 = Arc::clone(&seen2);
                        let cfg3 = cfg2.clone();
                        tokio::spawn(async move {
                            // canary_hit à primeira ligação do peer (cooldown).
                            let key = (peer_ip.clone(), peer_port, port as u32);
                            let now = now_utc_ms();
                            let should_emit = {
                                let mut g = seen3.lock();
                                match g.get(&key) {
                                    Some(&last) if now - last < (cfg3.hit_cooldown_secs as i64) * 1000 => false,
                                    _ => { g.insert(key, now); true }
                                }
                            };
                            if should_emit {
                                let _ = etx2.send(tarpit_hit_event(&cid2, &aid2, &peer_ip, peer_port, port as u32)).await;
                            }
                            // Drip lento: segura o scanner/atacante sem
                            // responder a payload (nunca lê do peer).
                            let deadline = tokio::time::Instant::now() + Duration::from_secs(cfg3.hold_secs.max(1));
                            let chunk = vec![b'\r'; cfg3.drip_bytes.max(1)];
                            loop {
                                if tokio::time::Instant::now() >= deadline { break; }
                                if stream.write_all(&chunk).await.is_err() { break; }
                                let _ = stream.flush().await;
                                tokio::time::sleep(Duration::from_millis(cfg3.drip_interval_ms.max(50))).await;
                            }
                            lim2.fetch_sub(1, Ordering::SeqCst);
                        });
                    }
                }
            }
        });
        join_handles.push(handle);
    }
    drop(event_tx);

    let task = tokio::spawn(async move {
        for h in join_handles {
            let _ = h.await;
        }
    });

    Ok(TarpitHandle {
        shutdown: Some(shutdown),
        task: Some(task),
        event_rx: Some(event_rx),
    })
}


/// Ligações TCP ESTABLISHED em `/proc/net/{tcp,tcp6}` cujo `dst_port` ∈ `ports`.
/// Devolve (remote_ip, remote_port, local_port) — tupla anti-CGNAT do peer.
pub fn established_peers(ports: &[u16]) -> Vec<(String, u32, u32)> {
    let mut out = Vec::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(content) = std::fs::read_to_string(path) else { continue };
        for line in content.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 4 || !f[3].eq_ignore_ascii_case("01") { continue; } // 01=ESTABLISHED
            let Some((lip, lport)) = split_addr(f[1]) else { continue };
            let Some((rip, rport)) = split_addr(f[2]) else { continue };
            let _ = lip;
            if ports.contains(&(lport as u16)) && rport != 0 {
                out.push((rip, rport, lport));
            }
        }
    }
    out
}

fn split_addr(s: &str) -> Option<(String, u32)> {
    let (ip_hex, port_hex) = s.rsplit_once(':')?;
    let port = u32::from_str_radix(port_hex, 16).ok()?;
    Some((decode_ip(ip_hex)?, port))
}

/// `/proc/net/tcp`: IPv4 little-endian hex; tcp6: 4×u32 little-endian hex.
pub fn decode_ip(hex: &str) -> Option<String> {
    let h = hex.trim();
    if h.len() == 8 {
        let b = (0..4).map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).ok()).collect::<Option<Vec<_>>>()?;
        Some(format!("{}.{}.{}.{}", b[3], b[2], b[1], b[0]))
    } else if h.len() == 32 {
        let mut bytes = Vec::with_capacity(16);
        for w in 0..4 {
            let word = &h[w * 8..w * 8 + 8];
            for i in (0..4).rev() {
                bytes.push(u8::from_str_radix(&word[i * 2..i * 2 + 2], 16).ok()?);
            }
        }
        let parts: Vec<String> = bytes.chunks(2).map(|c| format!("{:x}{:x}", c[0], c[1])).collect();
        Some(parts.join(":"))
    } else { None }
}