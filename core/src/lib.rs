//! fcf-core — Núcleo de Deteção e Resposta do FCF.
//!
//! Este crate implementa o motor de regras, o audit-decision log e a
//! interface de ação de contenção em modo dry-run.
//!
//! Compilação:
//!   cargo build  (requer Rust toolchain instalado)

pub mod config;
pub mod decision;
pub mod rules;
pub mod action;
pub mod audit;
pub mod prost;

use std::sync::Arc;

/// Estado partilhado do serviço Core.
pub struct CoreState {
    pub cfg: Arc<config::Config>,
    pub audit: Arc<audit::AuditLog>,
    pub rules: Arc<rules::RuleEngine>,
}

impl CoreState {
    pub fn load() -> anyhow::Result<Self> {
        let cfg = Arc::new(config::Config::from_file("config/feature_flags.yaml")?);
        let audit = Arc::new(audit::AuditLog::default());
        let rules = Arc::new(rules::RuleEngine::default());
        Ok(CoreState { cfg, audit, rules })
    }
}
