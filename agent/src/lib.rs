//! fcf-agent — Sensor/Agente de Endpoint do FCF.
//!
//! Recolhe telemetria de sistema (processos, rede, ficheiros) e respeita
//! estritamente o princípio de opt-in para monitorização (UEBA/DLP).
//! Se as flags de monitorização estiverem desativadas, o sensor de utilizador
//! recusa-se a recolher dados sensíveis.

pub mod config;
pub mod sensors;
pub mod sender;
pub mod platform; // Prompt 6: abstração multiplataforma (#[cfg target_os])
pub mod actuators;       // Atuador (assinatura fail-closed + ledger de reversibilidade)
pub mod os_actuator;     // Prompt 5: executores reais de SO em Linux (trait OsActuator)
pub mod deception;       // canary files + tarpit (listener TCP Tokio)
pub mod sync;            // Prompt 3/5: sincronização de política + fila de ordens assinadas
pub mod obs;             // Prompt 11: métricas Prometheus + tracing OTLP

use std::sync::Arc;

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

    /// Verifica se a monitorização UEBA está permitida (INV-1).
    ///
    /// Exige a flag `monitoring.ueba.enabled` E consentimento explícito:
    /// `consent_ref` válido (não vazio, não `"null"`, não só espaços) e
    /// `consent_granted`. Ativar apenas DLP **não** autoriza UEBA.
    pub fn can_monitor_ueba(&self) -> bool {
        let cfg = &self.config.feature_flags;
        cfg.monitoring.ueba.enabled
            && self.consent_granted
            && consent_ref_is_valid(&self.config.consent_ref)
    }

    /// Verifica se a monitorização DLP está permitida (INV-1).
    ///
    /// Exige a flag `monitoring.dlp.enabled` E consentimento explícito
    /// (mesmas regras de `can_monitor_ueba`). Ativar apenas UEBA **não**
    /// autoriza DLP.
    pub fn can_monitor_dlp(&self) -> bool {
        let cfg = &self.config.feature_flags;
        cfg.monitoring.dlp.enabled
            && self.consent_granted
            && consent_ref_is_valid(&self.config.consent_ref)
    }

    /// Verifica se a monitorização de rede está permitida (INV-5).
    /// Exige a flag `monitoring.network_traffic.enabled` E consentimento explícito
    /// (mesmas regras de `can_monitor_ueba`).
    pub fn can_monitor_network(&self) -> bool {
        let cfg = &self.config.feature_flags;
        cfg.monitoring.network_traffic.enabled
            && self.consent_granted
            && consent_ref_is_valid(&self.config.consent_ref)
    }

    /// Verifica se o agente pode executar actuadores (assinatura de decisão válida).
    /// O actuador rejeita imediatamente se o comando não vier com um
    /// `decision_id` não vazio e uma assinatura HMAC válida gerada pelo Core.
    /// A verificação criptográfica real é feita no Core; aqui validamos a presença
    /// dos campos obrigatórios (política de segurança: sem decision_id/assinatura = rejeitado).
    pub fn can_execute_actuator(&self, decision_id: &str, signature: &[u8]) -> bool {
        !decision_id.trim().is_empty() && !signature.is_empty()
    }
}

/// Validação estrita de referência de consentimento (INV-1).
///
/// Válido apenas se, após `trim`, não for vazio nem `"null"`
/// (comparação case-insensitive). Espaços em branco e o placeholder
/// `"null"` (default da config) significam **sem consentimento**.
pub fn consent_ref_is_valid(consent_ref: &str) -> bool {
    let trimmed = consent_ref.trim();
    !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("null")
}
