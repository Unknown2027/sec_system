//! Configuração partilhada (feature flags).
//!
//! Carrega config/feature_flags.yaml. Todos os sensores de monitorização de
//! utilizadores nascem DESATIVADOS por defeito (opt-in explícito).

use serde::Deserialize;
use std::fs;
use std::path::Path;

/// Flags da FCF, lidas do ficheiro YAML partilhado em /config.
#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub version: String,
    pub monitoring: MonitoringFlags,
    pub behavioral_analysis: BehavioralAnalysisFlags,
    pub threat_scoring: ThreatScoringFlags,
    pub active_response: ActiveResponseFlags,
    pub audit: AuditFlags,
    pub reversibility: ReversibilityFlags,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MonitoringFlags {
    pub ueba: bool,
    pub dlp: bool,
    pub network_traffic: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BehavioralAnalysisFlags {
    pub enabled: bool,
    pub model_version: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ThreatScoringFlags {
    pub enabled: bool,
    pub model_version: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ActiveResponseFlags {
    pub hack_back: HackBackFlags,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HackBackFlags {
    pub enabled: bool,
    pub require_legal_authorization: bool,
    pub scope_allowlist: Vec<String>,
    pub token_required: bool,
    pub revocation_policy: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuditFlags {
    pub decision_log_enabled: bool,
    pub ledger_reversibility_enabled: bool,
    pub log_sink: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReversibilityFlags {
    pub rollback_on_error: bool,
    pub max_rollback_steps: i32,
}

impl Config {
    pub fn from_file<P: AsRef<Path>>(path: P) -> anyhow::Result<Self> {
        let contents = fs::read_to_string(path)?;
        let cfg: Config = serde_yaml::from_str(&contents)?;
        Ok(cfg)
    }

    /// Retorna true se monitorização de utilizadores está opt-in para o cliente.
    pub fn ueba_enabled(&self) -> bool {
        self.monitoring.ueba
    }
    pub fn dlp_enabled(&self) -> bool {
        self.monitoring.dlp
    }
    pub fn network_traffic_enabled(&self) -> bool {
        self.monitoring.network_traffic
    }
    pub fn hack_back_enabled(&self) -> bool {
        self.active_response.hack_back.enabled
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: "1".into(),
            monitoring: MonitoringFlags {
                ueba: false,
                dlp: false,
                network_traffic: false,
            },
            behavioral_analysis: BehavioralAnalysisFlags {
                enabled: false,
                model_version: String::new(),
            },
            threat_scoring: ThreatScoringFlags {
                enabled: false,
                model_version: String::new(),
            },
            active_response: ActiveResponseFlags {
                hack_back: HackBackFlags {
                    enabled: false,
                    require_legal_authorization: true,
                    scope_allowlist: Vec::new(),
                    token_required: true,
                    revocation_policy: "immediate".into(),
                },
            },
            audit: AuditFlags {
                decision_log_enabled: true,
                ledger_reversibility_enabled: true,
                log_sink: "core/decision_log".into(),
            },
            reversibility: ReversibilityFlags {
                rollback_on_error: true,
                max_rollback_steps: 5,
            },
        }
    }
}
