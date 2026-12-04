//! Decisão de deteção e registo no audit-decision log.
//!
//! Toda decisão é registada antes de qualquer resposta (INV-2).

use crate::prost::fcf::core::v1::Decision as DecisionProto;
use crate::rules::DecisionOutcome;
use parking_lot::Mutex;
use std::collections::HashMap;
use uuid::Uuid;

/// Entrada do audit-decision log (append-only).
#[derive(Clone)]
pub struct AuditEntry {
    pub decision_id: String,
    pub event_id: String,
    pub client_id: String,
    pub approved: bool,
    pub reason: String,
    pub matched_rule_id: Option<String>,
    pub confidence: f32,
}

pub struct DecisionStore {
    entries: Mutex<HashMap<String, AuditEntry>>,
    log: Mutex<Vec<AuditEntry>>,
}

impl Default for DecisionStore {
    fn default() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            log: Mutex::new(Vec::new()),
        }
    }
}

impl DecisionStore {
    /// Regista uma decisão no audit-decision log e devolve o ID.
    pub fn record(
        &self,
        event_id: &str,
        client_id: &str,
        outcome: &DecisionOutcome,
    ) -> String {
        let id = Uuid::new_v4().to_string();
        let entry = AuditEntry {
            decision_id: id.clone(),
            event_id: event_id.into(),
            client_id: client_id.into(),
            approved: outcome.approved,
            reason: outcome.reason.clone(),
            matched_rule_id: outcome.matched_rule_id.clone(),
            confidence: outcome.confidence,
        };
        self.entries.lock().insert(id.clone(), entry.clone());
        self.log.lock().push(entry);
        id
    }

    pub fn list(&self) -> Vec<AuditEntry> {
        self.log.lock().clone()
    }

    pub fn get(&self, id: &str) -> Option<AuditEntry> {
        self.entries.lock().get(id).cloned()
    }
}

/// Converte o resultado da regra numa Decision protobuf, registando no log.
pub fn build_decision_proto(
    decision_id: &str,
    outcome: &DecisionOutcome,
    audit_log_ref: &str,
) -> DecisionProto {
    DecisionProto {
        decision_id: decision_id.into(),
        approved: outcome.approved,
        reason: outcome.reason.clone(),
        matched_rule_id: outcome.matched_rule_id.clone().unwrap_or_default(),
        confidence: outcome.confidence,
        audit_log_ref: audit_log_ref.into(),
    }
}
