//! Sensores de Cyber Deception: ficheiros-isca (canary files) e portas armadilhadas.
//!
//! Um canário pré-existente NÃO dispara: `new()` memoriza `(mtime,size)` de cada
//! ficheiro (baseline) e só emite `canary_hit` CRITICAL ao primeiro toque
//! (criação após ausência, ou alteração de mtime/tamanho), sempre com o
//! `canary_id` exato no campo proto (não apenas em `attributes`).
//! Tarpit: só dispara com ligação ESTABLISHED para a porta armadilhada
//! (peer remoto completo) — listener local nunca dispara.

use fcf_core::NormalizedEvent;
use fcf_core::Severity;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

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