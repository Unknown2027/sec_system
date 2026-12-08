//! Interface de ação de contenção.
//!
//! Em modo DRY-RUN: apenas regista a decisão e o plano de reversibilidade,
//! sem executar ações destrutivas.

use crate::{ActionPlanResult, ContainmentActionRequest};
use crate::decision::{append_jsonl_line, load_jsonl, open_append_file, DecisionStore};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::path::Path;
use std::sync::Arc;
use uuid::Uuid;

/// Ficheiro JSONL (append-only) das ações dentro de `audit.log_sink`.
pub const ACTIONS_FILE: &str = "actions.jsonl";

/// Registo de ação em dry-run.
#[derive(Clone, Serialize, Deserialize)]
pub struct RecordedAction {
    pub action_id: String,
    pub decision_id: String,
    /// Tenant dono da decisão aprovada (multitenancy — Tarefa 7.2).
    #[serde(default)]
    pub client_id: String,
    pub action_type: String,
    pub target: String,
    pub plan: String,
}

pub struct ContainmentActionService {
    decisions: Arc<DecisionStore>,
    actions: Mutex<HashMap<String, RecordedAction>>,
    /// Sink JSONL persistente; `None` = só memória (testes unitários).
    sink: Option<Mutex<File>>,
}

impl ContainmentActionService {
    pub fn new(decisions: Arc<DecisionStore>) -> Self {
        Self {
            decisions,
            actions: Mutex::new(HashMap::new()),
            sink: None,
        }
    }

    /// Abre serviço persistente: carrega `dir/actions.jsonl` e abre sink append-only.
    pub fn open(decisions: Arc<DecisionStore>, dir: impl AsRef<Path>) -> anyhow::Result<Self> {
        let dir = dir.as_ref();
        let loaded: Vec<RecordedAction> = load_jsonl(&dir.join(ACTIONS_FILE))?;
        let actions: HashMap<String, RecordedAction> =
            loaded.into_iter().map(|a| (a.action_id.clone(), a)).collect();
        Ok(Self {
            decisions,
            actions: Mutex::new(actions),
            sink: Some(Mutex::new(open_append_file(dir, ACTIONS_FILE)?)),
        })
    }

    /// Regista um pedido de ação de contenção (dry-run).
    /// Decisão inexistente/não aprovada → status "rejected" (nada é registado).
    /// Decisão aprovada → status "dry_run_recorded".
    pub fn request(&self, req: &ContainmentActionRequest) -> anyhow::Result<ActionPlanResult> {
        // A decisão deve existir, estar aprovada e pertencer a um tenant
        // identificado (client_id não vazio) — multitenancy (Tarefa 7.2).
        let decision = match self.decisions.get(&req.decision_id) {
            Some(d) if d.approved && !d.client_id.trim().is_empty() => d,
            _ => {
                let cid = self
                    .decisions
                    .get(&req.decision_id)
                    .map(|d| d.client_id)
                    .unwrap_or_default();
                return Ok(ActionPlanResult {
                    action_id: String::new(),
                    status: "rejected".into(),
                    decision_log_ref: String::new(),
                    reversible: false,
                    reversibility_plan: format!(
                        "decisão '{}' não existe ou não foi aprovada",
                        req.decision_id
                    ),
                    client_id: cid,
                    ..Default::default()
                });
            }
        };

        let action_id = Uuid::new_v4().to_string();
        let plan = format!(
            "DRY-RUN: ação '{}' sobre '{}' (decisão {}) — rollback: desativar ação '{}' sobre '{}'. \
             Não executado em ambiente produtivo.",
            req.action_type, req.target, req.decision_id, req.action_type, req.target
        );

        let recorded = RecordedAction {
            action_id: action_id.clone(),
            decision_id: req.decision_id.clone(),
            // Preserva e regista o tenant da decisão (Tarefa 7.2).
            client_id: decision.client_id.clone(),
            action_type: req.action_type.clone(),
            target: req.target.clone(),
            plan: plan.clone(),
        };
        // INV-2: persistir (sync) antes de responder; falha de disco propaga erro.
        if let Some(sink) = &self.sink {
            append_jsonl_line(sink, &recorded)?;
        }
        self.actions.lock().insert(action_id.clone(), recorded);

        Ok(ActionPlanResult {
            action_id,
            status: "dry_run_recorded".into(),
            decision_log_ref: format!("decision:{}", req.decision_id),
            reversible: true,
            reversibility_plan: plan,
            client_id: decision.client_id.clone(),
            ..Default::default()
        })
    }

    pub fn list_actions(&self) -> Vec<RecordedAction> {
        self.actions.lock().values().cloned().collect()
    }
}
