//! Audit-decision log simples (in-memory).
//!
//! Armazena todas as decisões emitidas pelo motor de regras (aprovadas ou não).
//! Integrado com o DecisionStore (src/decision.rs).

use parking_lot::Mutex;
use std::collections::HashMap;

#[derive(Default)]
pub struct AuditLog {
    entries: Mutex<HashMap<String, String>>,
}

impl AuditLog {
    pub fn append(&self, decision_id: &str, summary: String) {
        self.entries.lock().insert(decision_id.into(), summary);
    }

    pub fn get(&self, decision_id: &str) -> Option<String> {
        self.entries.lock().get(decision_id).cloned()
    }
}
