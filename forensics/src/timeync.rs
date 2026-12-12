//! Sincronismo temporal (INV-F2): UTC ao milissegundo com estado NTP.
//!
//! Prompt 9: além de `timedatectl`, faz **medição ativa SNTP/UDP** contra
//! `FCF_NTP_SERVER` (defeito `pool.ntp.org:123`; host sem porta ⇒ `:123`):
//! offset = ((t2−t1)+(t3−t4))/2. Drift medido > `FCF_NTP_MAX_DRIFT_MS`
//! (defeito 500ms) ⇒ `drift_exceeded` (alerta + ingestão recusada — INV-F2).
//! Não-medível (sem rede/systemd) ⇒ `system_unverified` honesto (como antes).

use std::net::UdpSocket;
use std::process::Command;
use std::time::Duration;

/// Limite de drift configurável (`FCF_NTP_MAX_DRIFT_MS`, defeito 500).
pub fn max_drift_ms() -> i64 {
    std::env::var("FCF_NTP_MAX_DRIFT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(500)
}

/// Servidor NTP (`FCF_NTP_SERVER`, defeito `pool.ntp.org:123`).
pub fn ntp_server() -> String {
    let v = std::env::var("FCF_NTP_SERVER").unwrap_or_default();
    let v = v.trim();
    if v.is_empty() {
        return "pool.ntp.org:123".to_string();
    }
    if v.rsplit(':').next().map(|p| p.parse::<u16>().is_ok()).unwrap_or(false) && v.contains(':') {
        v.to_string()
    } else {
        format!("{v}:123")
    }
}

/// Mede offset (ms, positivo = relógio local adiantado) via SNTP UDP.
/// Devolve `None` se indisponível (sem rede/timeout) — nunca inventa.
pub fn measure_ntp_offset_ms(server: &str) -> Option<i64> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    sock.set_write_timeout(Some(Duration::from_secs(3))).ok()?;
    sock.connect(server).ok()?;
    let mut req = [0u8; 48];
    req[0] = 0x23; // LI=0, VN=4, Mode=3 (client)
    req[3] = 0xFA; // poll == -6
    let t1 = now_utc_ms();
    sock.send(&req).ok()?;
    let mut resp = [0u8; 48];
    let n = sock.recv_from(&mut resp).ok()?.0;
    let t4 = now_utc_ms();
    if n < 48 {
        return None;
    }
    let t2 = ntp_ts_to_ms(&resp[32..40]);
    let t3 = ntp_ts_to_ms(&resp[40..48]);
    // offset = ((t2-t1) + (t3-t4)) / 2
    Some(((t2 - t1) + (t3 - t4)) / 2)
}

fn ntp_ts_to_ms(b: &[u8]) -> i64 {
    if b.len() < 8 {
        return 0;
    }
    let secs = u32::from_be_bytes(b[0..4].try_into().unwrap_or([0; 4])) as i64;
    let frac = u32::from_be_bytes(b[4..8].try_into().unwrap_or([0; 4])) as i64;
    const NTP_UNIX_EPOCH_DELTA: i64 = 2_208_988_800;
    secs.saturating_sub(NTP_UNIX_EPOCH_DELTA)
        .saturating_mul(1000)
        .saturating_add(frac * 1000 / (1i64 << 32))
}

/// Origem do carimbo temporal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeSource {
    /// Sincronizado via NTP/systemd-timesyncd (confirmado).
    Ntp,
    /// Relógio do sistema sem confirmação de sincronismo.
    SystemUnverified,
    /// Fornecido externamente (testes, replay de Kafka) — para auditoria.
    External,
    /// SNTP medido com drift acima do limite — inválido p/ prova (INV-F2).
    DriftExceeded,
}

impl TimeSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            TimeSource::Ntp => "ntp",
            TimeSource::SystemUnverified => "system_unverified",
            TimeSource::External => "external",
            TimeSource::DriftExceeded => "drift_exceeded",
        }
    }
}

/// Estado do sincronismo no instante da ingestão.
#[derive(Clone, Debug)]
pub struct TimeSyncStatus {
    pub synchronized: bool,
    pub source: TimeSource,
    /// Offset estimado em ms (0 quando não medido — nunca inventado).
    pub offset_ms: i64,
    pub detail: String,
}

impl TimeSyncStatus {
    /// Drift excede o limite configurado? (só quando medido — INV-F2).
    pub fn drift_exceeded(&self) -> bool {
        self.source == TimeSource::DriftExceeded
    }

    /// Classifica um offset SNTP já medido (puro/testável sem env de processo):
    /// |offset| > limite ⇒ `DriftExceeded` (INV-F2), senão `Ntp` sincronizado.
    pub fn from_offset(server: &str, offset_ms: i64, limit_ms: i64) -> Self {
        if offset_ms.abs() > limit_ms {
            let detail = format!(
                "SNTP {server}: offset {offset_ms}ms excede o limite {limit_ms}ms (INV-F2) — ingestão INVALIDADA"
            );
            eprintln!("fcf-forensics: ALERTA INV-F2: {detail}");
            return TimeSyncStatus {
                synchronized: false,
                source: TimeSource::DriftExceeded,
                offset_ms,
                detail,
            };
        }
        TimeSyncStatus {
            synchronized: true,
            source: TimeSource::Ntp,
            offset_ms,
            detail: format!("SNTP {server}: offset {offset_ms}ms dentro do limite {limit_ms}ms"),
        }
    }

    /// Estado atual: **medição SNTP ativa** primeiro; se não-medível, cai para
    /// `timedatectl` (comportamento histórico); sem ambos ⇒ `system_unverified`.
    /// Drift medido > limite ⇒ `drift_exceeded` (alerta explícito no detalhe).
    pub fn now() -> Self {
        let server = ntp_server();
        let limit = max_drift_ms();
        if let Some(offset) = measure_ntp_offset_ms(&server) {
            return Self::from_offset(&server, offset, limit);
        }
        Self::now_system()
    }

    /// Estado via systemd (`timedatectl`) — comportamento histórico exato.
    fn now_system() -> Self {
        match Command::new("timedatectl")
            .args(["show", "--property=NTPSynchronized,TimeUSec"])
            .output()
        {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                let synced = text.lines().any(|l| l.trim() == "NTPSynchronized=yes");
                if synced {
                    TimeSyncStatus {
                        synchronized: true,
                        source: TimeSource::Ntp,
                        offset_ms: 0,
                        detail: "timedatectl: NTPSynchronized=yes".into(),
                    }
                } else {
                    TimeSyncStatus {
                        synchronized: false,
                        source: TimeSource::SystemUnverified,
                        offset_ms: 0,
                        detail: "timedatectl: NTPSynchronized=no".into(),
                    }
                }
            }
            _ => TimeSyncStatus {
                synchronized: false,
                source: TimeSource::SystemUnverified,
                offset_ms: 0,
                detail: "timedatectl indisponível; sincronismo não verificado".into(),
            },
        }
    }

    /// Estado para timestamps fornecidos externamente (replay/testes).
    pub fn external(detail: impl Into<String>) -> Self {
        TimeSyncStatus {
            synchronized: false,
            source: TimeSource::External,
            offset_ms: 0,
            detail: detail.into(),
        }
    }
}

/// UTC atual em epoch-ms (milissegundo, INV-F2).
pub fn now_utc_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Formata epoch-ms como ISO-8601 UTC com milissegundos (ex.: `2026-08-12T10:15:30.123Z`).
pub fn fmt_utc_ms(ms: i64) -> String {
    match chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms) {
        Some(dt) => dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        None => format!("invalid:{ms}"),
    }
}