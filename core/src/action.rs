//! Interface de ação de contenção.
//!
//! Em modo DRY-RUN: apenas regista a decisão e o plano de reversibilidade,
//! sem executar ações destrutivas.

use crate::prost::fcf::core::v1::{ActionPlanResult, ContainmentActionRequest};
use crate::decision::DecisionStore;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;
use uuid::Uuid;

/// Registo de ação em dry-run.
#[derive(Clone)]
pub struct RecordedAction {
    pub action_id: String,
    pub decision_id: String,
    pub action_type: String,
    pub target: String,
    pub plan: String,
}

pub struct ContainmentActionService {
    decisions: Arc<DecisionStore>,
    actions: Mutex<HashMap<String, RecordedAction>>,
}

impl ContainmentActionService {
    pub fn new(decisions: Arc<DecisionStore>) -> Self {
        Self {
            decisions,
            actions: Mutex::new(HashMap::new()),
        }
    }

    /// Regista um pedido de ação de contenção (dry-run).
    /// Devolve ActionPlanResult com status "dry_run_recorded".
    pub fn request(&self, req: &ContainmentActionRequest) -> anyhow::Result<ActionPlanResult> {
        // A decisão deve existir e ser aprovada.
        let _decision = match self.decisions.get(&req.decision_id) {
            Some(d) if d.approved => d,
            _ => {
                return Ok(ActionPlanResult {
                    action_id: String::new(),
                    status: "dry_run_recorded".into(),
                    decision_log_ref: String::new(),
                    reversible: false,
                    reversibility_plan: format!(
                        "decisão '{}' não existe ou não foi aprovada",
                        req.decision_id
                    ),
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
            action_type: req.action_type.clone(),
            target: req.target.clone(),
            plan: plan.clone(),
        };
        self.actions.lock().insert(action_id.clone(), recorded);

        Ok(ActionPlanResult {
            action_id,
            status: "dry_run_recorded".into(),
            decision_log_ref: format!("decision:{}", req.decision_id),
            reversible: true,
            reversibility_plan: plan,
        })
    }

    pub fn list_actions(&self) -> Vec<RecordedAction> {
        self.actions.lock().values().cloned().collect()
    }
}
