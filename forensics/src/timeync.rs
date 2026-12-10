//! Sincronismo temporal (INV-F2): UTC ao milissegundo com estado NTP.
//!
//! A cadeia de custódia só é juridicamente defensável se o relógio estiver
//! sincronizado. Este módulo consulta a saúde do relógio do sistema
//! (`timedatectl`/systemd, com fallback honesto para "desconhecido") e
//! carimba cada registo do ledger com (timestamp, fonte, offset). Sem NTP
//! confirmado, o ledger regista o estado mas a verificação sinaliza o aviso.

use std::process::Command;

/// Origem do carimbo temporal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeSource {
    /// Sincronizado via NTP/systemd-timesyncd (confirmado).
    Ntp,
    /// Relógio do sistema sem confirmação de sincronismo.
    SystemUnverified,
    /// Fornecido externamente (testes, replay de Kafka) — para auditoria.
    External,
}

impl TimeSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            TimeSource::Ntp => "ntp",
            TimeSource::SystemUnverified => "system_unverified",
            TimeSource::External => "external",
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
    /// Estado atual: pergunta ao systemd via `timedatectl`; sem systemd
    /// (container/teste) devolve `system_unverified` com detalhe explícito.
    pub fn now() -> Self {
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