//! fcf-agent — Sensor/Agente de Endpoint do FCF.
//!
//! Recolhe telemetria de sistema (processos, rede, ficheiros) e respeita
//! estritamente o princípio de opt-in para monitorização (UEBA/DLP).
//! Se as flags de monitorização estiverem desativadas, o sensor de utilizador
//! recusa-se a recolher dados sensíveis.

pub mod config;
pub mod sensors;
pub mod sender;

use std::sync::Arc;
use tokio::sync::broadcast;
use log::{info, warn};

#[derive(Clone)]
pub struct AgentState {
    pub config: Arc<config::AgentConfig>,
    pub client_id: String,
    pub consent_granted: bool,
}

impl AgentState {
    pub fn new(config: config::AgentConfig, client_id: String, consent_granted: bool) -> Self {
        Self {
            config: Arc::new(config),
            client_id,
            consent_granted,
        }
    }

    /// Verifica se a monitorização de utilizadores (UEBA/DLP) está permitida
    /// tanto pela configuração global quanto pelo registo de consentimento explícito (INV-1).
    pub fn can_monitor_users(&self) -> bool {
        let cfg = &self.config.feature_flags;
        let monitoring_allowed = cfg.monitoring.ueba || cfg.monitoring.dlp;
        monitoring_allowed && self.consent_granted
    }
}
