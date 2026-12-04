//! Sensores de telemetria do endpoint (processos, rede, ficheiros e UEBA opt-in).

use crate::AgentState;
use fcf_core::prost::fcf::core::v1::{NormalizedEvent, Severity};
use sysinfo::{System, ProcessRefreshKind, RefreshKind};
use std::collections::HashMap;
use uuid::Uuid;
use log::{info, warn};

pub struct EndpointSensorEngine {
    state: AgentState,
    sys: System,
}

impl EndpointSensorEngine {
    pub fn new(state: AgentState) -> Self {
        let sys = System::new_all();
        Self { state, sys }
    }

    /// Recolhe telemetria geral do sistema (processos ativos, uso de recursos).
    pub fn collect_system_telemetry(&mut self) -> Vec<NormalizedEvent> {
        self.sys.refresh_processes(ProcessRefreshKind::everything());
        let mut events = Vec::new();

        // Exemplo: recolher processos de alto uso ou suspeitos (placeholder para deteção)
        for (pid, proc) in self.sys.processes() {
            // Apenas para demonstração, geramos eventos de auditoria leve para processos
            // se necessário, ou monitorização normal.
            let name = proc.name().to_string_lossy();
            if name.contains("suspicious_malware_placeholder") {
                let mut attrs = HashMap::new();
                attrs.insert("pid".into(), pid.to_string());
                attrs.insert("executable".into(), proc.exe().map(|p| p.to_string_lossy().into()).unwrap_or_default());

                events.push(NormalizedEvent {
                    event_id: Uuid::new_v4().to_string(),
                    client_id: self.state.client_id.clone(),
                    kind: "process_anomaly".into(),
                    source: format!("agent:{}", self.state.config.agent_id),
                    severity: Severity::SeverityCritical as i32,
                    attributes: attrs,
                    payload: format!("Processo suspeito detetado: {}", name),
                });
            }
        }

        // Evento de heartbeat / pulso normal de telemetria do agente
        events.push(NormalizedEvent {
            event_id: Uuid::new_v4().to_string(),
            client_id: self.state.client_id.clone(),
            kind: "endpoint_heartbeat".into(),
            source: format!("agent:{}", self.state.config.agent_id),
            severity: Severity::SeverityInfo as i32,
            attributes: HashMap::new(),
            payload: format!("Agente ativo. Total de processos: {}", self.sys.processes().len()),
        });

        events
    }

    /// Sensor UEBA (User Entity Behavioral Analysis) — estritamente OPT-IN (INV-1).
    pub fn collect_ueba_telemetry(&self, username: &str, activity: &str) -> Option<NormalizedEvent> {
        if !self.state.can_monitor_users() {
            warn!(
                "TENTATIVA BLOQUEADA: Sensor UEBA acionado para o utilizador '{}', mas a monitorização \
                está desativada (flags: ueba={}, dlp={}) ou consentimento em falta (consent_ref={})",
                username,
                self.state.config.feature_flags.monitoring.ueba,
                self.state.config.feature_flags.monitoring.dlp,
                self.state.consent_granted
            );
            return None;
        }

        info!("recolhendo telemetria UEBA autorizada para utilizador: {}", username);
        let mut attrs = HashMap::new();
        attrs.insert("username".into(), username.into());
        attrs.insert("consent_ref".into(), self.state.config.consent_ref.clone());

        Some(NormalizedEvent {
            event_id: Uuid::new_v4().to_string(),
            client_id: self.state.client_id.clone(),
            kind: "ueba_behavioral_event".into(),
            source: format!("agent:ueba:{}", self.state.config.agent_id),
            severity: Severity::SeverityWarning as i32,
            attributes: attrs,
            payload: format!("Atividade comportamental de utilizador: {}", activity),
        })
    }
}
