//! fcf-core — Núcleo de Deteção e Resposta do FCF.
//!
//! Este crate implementa o motor de regras, o audit-decision log e a
//! interface de ação de contenção em modo dry-run.
//!
//! Compilação:
//!   cargo build  (requer Rust toolchain instalado)

// Código gRPC gerado por `tonic-build` (via build.rs) a partir de proto/core.proto.
include!(concat!(env!("OUT_DIR"), "/fcf.core.v1.rs"));

// Re-exporta os tipos e o servidor gRPC gerados para uso externo.
pub use crate::core_decision_service_server::{CoreDecisionService, CoreDecisionServiceServer};

pub mod config;
pub mod decision;
pub mod obs; // Prompt 11: métricas Prometheus + tracing OTLP
pub mod rules;
pub mod ml_scorer;
pub mod action;
pub mod signing;
pub mod grpc_server;
pub mod policy_store;

// O ficheiro src/prost.rs é mantido como espelho manual de referência
// (para ambientes sem protoc/tonic-build); não é incluído na árvore de
// módulos enquanto o build generate estiver ativo.

use std::sync::Arc;

/// Estado partilhado do serviço Core.
pub struct CoreState {
    pub cfg: Arc<config::Config>,
    pub rules: Arc<rules::RuleEngine>,
    pub decisions: Arc<decision::DecisionStore>,
    /// Scorer de ameaça (Passo 5): ML opt-in ou determinístico.
    pub scorer: Arc<dyn rules::ThreatScorer>,
    /// Políticas dinâmicas por tenant + registro de agentes (Prompt 3).
    pub policies: Arc<policy_store::PolicyStore>,
}

impl CoreState {
    pub fn load() -> anyhow::Result<Self> {
        let cfg = Arc::new(config::Config::from_file("config/feature_flags.yaml")?);
        let rules = Arc::new(rules::RuleEngine::default());
        // Persistência append-only (INV-2): falha fecha o arranque.
        let decisions = Arc::new(decision::DecisionStore::open(&cfg.audit.log_sink)?);
        // Passo 5: ML só quando threat_scoring.enabled (opt-in); sem
        // artefactos ⇒ determinístico (nunca falha o arranque).
        let scorer = ml_scorer::scorer_from_config(cfg.threat_scoring.enabled);
        // Prompt 3: políticas dinâmicas por tenant (mesmo sink de auditoria).
        let policies = Arc::new(policy_store::PolicyStore::open(&cfg.audit.log_sink)?);
        Ok(CoreState { cfg, rules, decisions, scorer, policies })
    }
}
