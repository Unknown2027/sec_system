//! Configuração partilhada (feature flags).
//!
//! Carrega config/feature_flags.yaml. Todos os sensores de monitorização de
//! utilizadores nascem DESATIVADOS por defeito (opt-in explícito).
//!
//! Formato canónico (conforme config/feature_flags.schema.json):
//!   monitoring.ueba = { enabled: bool, consent_record_ref: Option<String> }
//!   monitoring.dlp  = { enabled: bool, consent_record_ref: Option<String> }
//!   monitoring.network_traffic = { enabled: bool, consent_record_ref: Option<String> }

use serde::Deserialize;
use std::fs;
use std::path::Path;

/// Flags da FCF, lidas do ficheiro YAML partilhado em /config.
#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub version: String,
    /// Edição do produto: `standard_b2b` (padrão comercial, sem hack_back),
    /// `enterprise_defense` ou `authorized_gov`.
    #[serde(default = "default_edition")]
    pub edition: String,
    pub monitoring: MonitoringFlags,
    pub behavioral_analysis: BehavioralAnalysisFlags,
    pub threat_scoring: ThreatScoringFlags,
    pub active_response: ActiveResponseFlags,
    /// `#[serde(default)]`: YAMLs antigos sem a secção continuam válidos.
    #[serde(default)]
    pub deception: DeceptionFlags,
    /// Contenção (Passo 2): ativos críticos que nunca podem ser alvo de
    /// `block_ip`/`isolate_endpoint`/`kill_and_quarantine`.
    /// `#[serde(default)]` para YAMLs antigos sem a secção.
    #[serde(default)]
    pub containment: ContainmentFlags,
    pub audit: AuditFlags,
    pub reversibility: ReversibilityFlags,
}

/// Flags de monitorização de utilizadores — formato canónico com
/// `enabled` (opt-in) e `consent_record_ref` (referência ao registo de consentimento).
#[derive(Debug, Clone, Deserialize)]
pub struct MonitoringFlags {
    pub ueba: UserMonitoringFlags,
    pub dlp: UserMonitoringFlags,
    pub network_traffic: UserMonitoringFlags,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UserMonitoringFlags {
    pub enabled: bool,
    pub consent_record_ref: Option<String>,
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
    /// Aprovação humana obrigatória em ações críticas (4 olhos).
    #[serde(default = "default_true")]
    pub human_in_the_loop: bool,
    pub revocation_policy: String,
}

fn default_true() -> bool {
    true
}

fn default_edition() -> String {
    "standard_b2b".into()
}

/// Cyber Deception (Camada 2): honeypots/canary/tarpit dentro do perímetro.
/// Opt-in: tudo `false` por defeito (INV-1/INV-5). Campos com defaults para
/// YAMLs antigos sem a secção continuarem a parsear.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DeceptionFlags {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub honeypots: bool,
    #[serde(default)]
    pub canary_tokens: bool,
    #[serde(default)]
    pub tarpit: bool,
}

/// Flags de contenção (nível defensivo). `protected_assets` é uma lista de
/// IPs/hosts críticos (ex.: controladores de domínio, gateways) — pedidos de
/// contenção contra estes alvos são sempre recusados e auditados.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ContainmentFlags {
    #[serde(default)]
    pub protected_assets: Vec<String>,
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

    /// Retorna true se monitorização UEBA está opt-in ativa.
    pub fn ueba_enabled(&self) -> bool {
        self.monitoring.ueba.enabled
    }
    /// Retorna true se monitorização DLP está opt-in ativa.
    pub fn dlp_enabled(&self) -> bool {
        self.monitoring.dlp.enabled
    }
    /// Retorna true se monitorização de tráfego de rede está opt-in ativa.
    pub fn network_traffic_enabled(&self) -> bool {
        self.monitoring.network_traffic.enabled
    }
    pub fn hack_back_enabled(&self) -> bool {
        self.active_response.hack_back.enabled && self.hack_back_allowed_by_edition()
    }

    /// Prompt 12: separação jurídica da Camada 3 por edição. Só
    /// `enterprise_defense`/`authorized_gov` podem ativar `hack_back`;
    /// qualquer outra (inclusive `standard_b2b`) recusa fail-closed.
    /// Os embaladores B2B podem ainda excluir a Camada 3 da compilação
    /// com `--no-default-features` (feature `hack-back` desligada).
    pub fn hack_back_allowed_by_edition(&self) -> bool {
        cfg!(feature = "hack-back")
            && matches!(self.edition_normalized().as_str(), "enterprise_defense" | "authorized_gov")
    }

    /// Edição efetiva (normalizada, sem espaços/caixa).
    pub fn edition_normalized(&self) -> String {
        self.edition.trim().to_lowercase()
    }

    /// Consentimento válido: não-`None`, não-vazio, não-espaços, não-"null"
    /// (mesma semântica de `consent_ref_is_valid` no agente — INV-1).
    pub fn consent_valid_for(&self, flag: &UserMonitoringFlags) -> bool {
        consent_ref_is_valid(flag.consent_record_ref.as_deref())
    }

    /// `true` se `target` é um ativo crítico protegido (nunca conter).
    pub fn is_protected_asset(&self, target: &str) -> bool {
        let t = target.trim();
        self.containment.protected_assets.iter().any(|a| a.trim() == t)
    }
}

/// Valida uma referência de consentimento (defesa em profundidade INV-1).
pub fn consent_ref_is_valid(v: Option<&str>) -> bool {
    match v {
        Some(s) => {
            let t = s.trim();
            !t.is_empty() && !t.eq_ignore_ascii_case("null")
        }
        None => false,
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: "1".into(),
            edition: "standard_b2b".into(),
            monitoring: MonitoringFlags {
                ueba: UserMonitoringFlags {
                    enabled: false,
                    consent_record_ref: None,
                },
                dlp: UserMonitoringFlags {
                    enabled: false,
                    consent_record_ref: None,
                },
                network_traffic: UserMonitoringFlags {
                    enabled: false,
                    consent_record_ref: None,
                },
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
                    human_in_the_loop: true,
                    revocation_policy: "immediate".into(),
                },
            },
            deception: DeceptionFlags {
                enabled: false,
                honeypots: false,
                canary_tokens: false,
                tarpit: false,
            },
            containment: ContainmentFlags::default(),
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
