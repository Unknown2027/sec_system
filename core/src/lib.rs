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
pub mod rules;
pub mod action;
pub mod grpc_server;
pub mod audit;

// O ficheiro src/prost.rs é mantido como espelho manual de referência
// (para ambientes sem protoc/tonic-build); não é incluído na árvore de
// módulos enquanto o build generate estiver ativo.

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
