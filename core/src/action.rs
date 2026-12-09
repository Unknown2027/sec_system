//! Interface de ação de contenção (Passo 2 — níveis de escalada).
//!
//! Três níveis, sempre em DRY-RUN com plano de rollback no ledger:
//!  - Defensivo/contenção: `block_ip`/`isolate_endpoint`/`kill_and_quarantine`/
//!    `capture_forensic_snapshot` (+ legado `block_host`), respeitando
//!    `containment.protected_assets`;
//!  - Deception: `deploy_canary`/`activate_tarpit` (gate `deception.enabled`);
//!  - Contra-ofensivo: `fingerprint_attacker_infra`/`trace_c2_origin`/
//!    `active_countermeasure` — **bloqueio fail-closed triplo** (flag +
//!    allowlist + token legal HMAC válido); falha ⇒ `rejected` auditado
//!    em `rejections.jsonl` antes de qualquer resposta.

use crate::decision::{append_jsonl_line, load_jsonl, open_append_file, DecisionStore};
use crate::signing::DecisionSigner;
use crate::{ActionPlanResult, ContainmentActionRequest, RollbackRequest, RollbackResult};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::path::Path;
use std::sync::Arc;
use uuid::Uuid;

/// Ficheiros JSONL (append-only) dentro de `audit.log_sink`.
pub const ACTIONS_FILE: &str = "actions.jsonl";
pub const REJECTIONS_FILE: &str = "rejections.jsonl";
pub const ROLLBACKS_FILE: &str = "rollbacks.jsonl";
pub const FORENSICS_REQUESTS_FILE: &str = "forensic_requests.jsonl";

/// Nível de escalada de uma ação.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionLevel {
    Defensive,
    Deception,
    CounterOffensive,
}

pub fn action_level(action_type: &str) -> Option<ActionLevel> {
    match action_type.trim() {
        "block_ip" | "block_host" | "isolate_endpoint" | "kill_and_quarantine"
        | "capture_forensic_snapshot" => Some(ActionLevel::Defensive),
        "deploy_canary" | "activate_tarpit" => Some(ActionLevel::Deception),
        "fingerprint_attacker_infra" | "trace_c2_origin" | "active_countermeasure" => {
            Some(ActionLevel::CounterOffensive)
        }
        _ => None,
    }
}

/// Estado de uma ação no ledger de reversibilidade.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    #[default]
    Recorded,
    RolledBack,
}

fn default_level() -> String {
    "defensive".into()
}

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
    /// Nível de escalada (`defensive`/`deception`/`counter_offensive`).
    #[serde(default = "default_level")]
    pub level: String,
    /// Caso legal associado (preenchido em contra-ofensiva válida).
    #[serde(default)]
    pub case_id: String,
    /// Estado atual no ledger (rollback/kill-switch ⇒ `rolled_back`).
    #[serde(default)]
    pub status: ActionStatus,
    /// Motivo do rollback, quando aplicável.
    #[serde(default)]
    pub rollback_reason: String,
}

/// Recusa auditada (falha do triplo fail-closed / ativo protegido /
/// deception off / tenant divergente). Persistida em `rejections.jsonl`
/// **antes** de responder `rejected` (Req. 4).
#[derive(Clone, Serialize, Deserialize)]
pub struct RejectedAction {
    pub decision_id: String,
    pub client_id: String,
    pub action_type: String,
    pub target: String,
    /// `hack_back_disabled` | `target_not_in_scope_allowlist` |
    /// `legal_token_invalid` | `protected_asset` | `deception_disabled` |
    /// `unknown_action_type` | `client_mismatch`.
    pub reason: String,
    pub detail: String,
}

/// Evento de rollback/kill-switch persistido em `rollbacks.jsonl`.
#[derive(Clone, Serialize, Deserialize)]
pub struct RollbackEvent {
    pub action_id: String,
    pub decision_id: String,
    pub case_id: String,
    pub client_id: String,
    pub reason: String,
}

/// Pedido de captura forense publicado para consumo do pipeline/forensics
/// (`forensic_requests.jsonl` + `forensic_ref` na resposta — Req. 5).
#[derive(Clone, Serialize, Deserialize)]
pub struct ForensicRequest {
    pub forensic_ref: String,
    pub decision_id: String,
    pub client_id: String,
    pub target: String,
    /// Trio anti-CGNAT quando presente em `params`.
    pub src_ip: String,
    pub src_port: String,
    pub timestamp_utc_ms: String,
    pub evidence_hash_sha256: String,
}

pub struct ContainmentActionService {
    decisions: Arc<DecisionStore>,
    actions: Mutex<HashMap<String, RecordedAction>>,
    /// Sink JSONL persistente; `None` = só memória (testes unitários).
    sink: Option<Mutex<File>>,
    rejections_sink: Option<Mutex<File>>,
    rollbacks_sink: Option<Mutex<File>>,
    forensics_sink: Option<Mutex<File>>,
    cfg: Arc<crate::config::Config>,
    signer: DecisionSigner,
}

impl ContainmentActionService {
    /// Sem config ⇒ `Config::default()` (hack_back e deception **desligados**)
    /// — fail-closed por omissão, compatível com os testes existentes.
    pub fn new(decisions: Arc<DecisionStore>) -> Self {
        Self::with_config(decisions, Arc::new(crate::config::Config::default()), DecisionSigner::from_env())
    }

    /// Com config + assinador (produção / triplo fail-closed em teste).
    pub fn with_config(
        decisions: Arc<DecisionStore>,
        cfg: Arc<crate::config::Config>,
        signer: DecisionSigner,
    ) -> Self {
        Self {
            decisions,
            actions: Mutex::new(HashMap::new()),
            sink: None,
            rejections_sink: None,
            rollbacks_sink: None,
            forensics_sink: None,
            cfg,
            signer,
        }
    }

    /// Abre serviço persistente: carrega JSONLs e abre sinks append-only.
    pub fn open(decisions: Arc<DecisionStore>, dir: impl AsRef<Path>) -> anyhow::Result<Self> {
        Self::open_with_config(decisions, dir, Arc::new(crate::config::Config::default()), DecisionSigner::from_env())
    }

    pub fn open_with_config(
        decisions: Arc<DecisionStore>,
        dir: impl AsRef<Path>,
        cfg: Arc<crate::config::Config>,
        signer: DecisionSigner,
    ) -> anyhow::Result<Self> {
        let dir = dir.as_ref();
        let mut actions: HashMap<String, RecordedAction> = load_jsonl(&dir.join(ACTIONS_FILE))?
            .into_iter().map(|a: RecordedAction| (a.action_id.clone(), a)).collect();
        // Reaplica rollbacks persistidos sobre o estado carregado (INV-3).
        let rollbacks: Vec<RollbackEvent> = load_jsonl(&dir.join(ROLLBACKS_FILE))?;
        for rb in &rollbacks {
            if let Some(a) = actions.get_mut(&rb.action_id) {
                a.status = ActionStatus::RolledBack;
                a.rollback_reason = rb.reason.clone();
            }
        }
        Ok(Self {
            decisions,
            actions: Mutex::new(actions),
            sink: Some(Mutex::new(open_append_file(dir, ACTIONS_FILE)?)),
            rejections_sink: Some(Mutex::new(open_append_file(dir, REJECTIONS_FILE)?)),
            rollbacks_sink: Some(Mutex::new(open_append_file(dir, ROLLBACKS_FILE)?)),
            forensics_sink: Some(Mutex::new(open_append_file(dir, FORENSICS_REQUESTS_FILE)?)),
            cfg,
            signer,
        })
    }

    /// Audita a recusa em `rejections.jsonl` ANTES de responder (Req. 4).
    fn reject(
        &self,
        req: &ContainmentActionRequest,
        client_id: &str,
        reason: &str,
        detail: String,
    ) -> anyhow::Result<ActionPlanResult> {
        let rej = RejectedAction {
            decision_id: req.decision_id.clone(),
            client_id: client_id.to_string(),
            action_type: req.action_type.clone(),
            target: req.target.clone(),
            reason: reason.into(),
            detail: detail.clone(),
        };
        if let Some(sink) = &self.rejections_sink {
            append_jsonl_line(sink, &rej)?;
        } else {
            log::warn!("ação recusada ({reason}): {detail}");
        }
        Ok(ActionPlanResult {
            action_id: String::new(),
            status: "rejected".into(),
            decision_log_ref: format!("decision:{}", req.decision_id),
            reversible: false,
            reversibility_plan: detail,
            client_id: client_id.to_string(),
            ..Default::default()
        })
    }

    /// Token legal: `case:<id>|action:<t>|target:<alvo>|exp:<epoch_ms>|sig:<hmac256:…>`
    /// com `sig = HMAC(signer, "legal|<case>|<action>|<target>|<exp>")`.
    /// Não expirado + assinatura válida + técnica(ação)/alvo/caso vinculados.
    /// Sem chave no signer ⇒ nunca válido (fail-closed).
    fn legal_token_case(&self, req: &ContainmentActionRequest, now_ms: i64) -> Result<String, String> {
        let tok = req.legal_authorization_token.trim();
        if tok.is_empty() {
            return Err("token de autorização legal ausente".into());
        }
        let (mut case, mut exp, mut sig) = (None, None, None);
        for part in tok.split('|') {
            if let Some(v) = part.strip_prefix("case:") { case = Some(v.to_string()); }
            else if let Some(v) = part.strip_prefix("exp:") { exp = v.trim().parse::<i64>().ok(); }
            else if let Some(v) = part.strip_prefix("sig:") { sig = Some(v.trim().to_string()); }
        }
        let (case, exp, sig) = match (case, exp, sig) {
            (Some(c), Some(e), Some(s)) if !c.is_empty() => (c, e, s),
            _ => return Err("token legal malformado (esperado case:|exp:|sig:)".into()),
        };
        if now_ms > exp {
            return Err("token legal expirado".into());
        }
        if !self.signer.is_configured() {
            return Err("sem chave de assinatura (FCF_DECISION_HMAC_KEY) — fail-closed".into());
        }
        let msg = format!("legal|{case}|{}|{}|{exp}", req.action_type.trim(), req.target.trim());
        if !self.signer.verify(msg.as_bytes(), &sig) {
            return Err("assinatura do token legal inválida".into());
        }
        Ok(case)
    }

    fn now_ms() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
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

        let client_id = decision.client_id.clone();

        // Tenant declarado no pedido não pode divergir do tenant da decisão.
        if !req.client_id.trim().is_empty() && req.client_id.trim() != client_id.trim() {
            return self.reject(req, &client_id, "client_mismatch",
                "client_id do pedido não corresponde ao tenant da decisão".into());
        }

        let Some(level) = action_level(&req.action_type) else {
            return self.reject(req, &client_id, "unknown_action_type",
                format!("tipo de ação desconhecido: '{}'", req.action_type));
        };

        let mut case_id = String::new();
        match level {
            ActionLevel::Defensive => {
                if matches!(req.action_type.trim(), "block_ip" | "block_host" | "isolate_endpoint" | "kill_and_quarantine")
                    && self.cfg.is_protected_asset(&req.target)
                {
                    return self.reject(req, &client_id, "protected_asset",
                        format!("ativo crítico protegido, contenção recusada: '{}'", req.target));
                }
            }
            ActionLevel::Deception => {
                if !self.cfg.deception.enabled {
                    return self.reject(req, &client_id, "deception_disabled",
                        "deception desligado (deception.enabled=false, opt-in)".into());
                }
            }
            ActionLevel::CounterOffensive => {
                // BLOQUEIO FAIL-CLOSED TRIPLO (Req. 4): qualquer falha recusa.
                let hb = &self.cfg.active_response.hack_back;
                if !self.cfg.hack_back_enabled() {
                    return self.reject(req, &client_id, "hack_back_disabled",
                        "active_response.hack_back.enabled=false — contra-ofensiva recusada".into());
                }
                let in_cfg = hb.scope_allowlist.iter().any(|a| a.trim() == req.target.trim());
                let in_req = req.scope_allowlist.iter().any(|a| a.trim() == req.target.trim());
                if !in_cfg && !in_req {
                    return self.reject(req, &client_id, "target_not_in_scope_allowlist",
                        format!("alvo '{}' fora da scope_allowlist — recusado", req.target));
                }
                if hb.token_required || hb.require_legal_authorization {
                    match self.legal_token_case(req, Self::now_ms()) {
                        Ok(c) => case_id = c,
                        Err(why) => {
                            return self.reject(req, &client_id, "legal_token_invalid",
                                format!("token legal inválido: {why}"));
                        }
                    }
                }
            }
        }

        let action_id = Uuid::new_v4().to_string();
        let level_s = match level {
            ActionLevel::Defensive => "defensive",
            ActionLevel::Deception => "deception",
            ActionLevel::CounterOffensive => "counter_offensive",
        };
        let mut plan = format!(
            "DRY-RUN: ação '{}' ({level_s}) sobre '{}' (decisão {}) — rollback: desativar ação '{}' sobre '{}'. \
             Não executado em ambiente produtivo.",
            req.action_type, req.target, req.decision_id, req.action_type, req.target
        );
        if !req.rollback_plan.trim().is_empty() {
            plan = format!("{} [rollback_plan do requerente: {}]", plan, req.rollback_plan.trim());
        }

        let recorded = RecordedAction {
            action_id: action_id.clone(),
            decision_id: req.decision_id.clone(),
            // Preserva e regista o tenant da decisão (Tarefa 7.2).
            client_id: client_id.clone(),
            action_type: req.action_type.clone(),
            target: req.target.clone(),
            plan: plan.clone(),
            level: level_s.into(),
            case_id,
            status: ActionStatus::Recorded,
            rollback_reason: String::new(),
        };
        // INV-2: persistir (sync) antes de responder; falha de disco propaga erro.
        if let Some(sink) = &self.sink {
            append_jsonl_line(sink, &recorded)?;
        }
        self.actions.lock().insert(action_id.clone(), recorded);

        // Publicação forensics (Req. 5): captura gera pedido persistido.
        let mut forensic_ref = String::new();
        if req.action_type.trim() == "capture_forensic_snapshot" {
            forensic_ref = format!("forensic:{}", Uuid::new_v4());
            let fr = ForensicRequest {
                forensic_ref: forensic_ref.clone(),
                decision_id: req.decision_id.clone(),
                client_id: client_id.clone(),
                target: req.target.clone(),
                src_ip: req.params.get("src_ip").cloned().unwrap_or_default(),
                src_port: req.params.get("src_port").cloned().unwrap_or_default(),
                timestamp_utc_ms: req.params.get("timestamp_utc_ms").cloned().unwrap_or_default(),
                evidence_hash_sha256: req.params.get("evidence_hash_sha256").cloned().unwrap_or_default(),
            };
            if let Some(sink) = &self.forensics_sink {
                append_jsonl_line(sink, &fr)?;
            }
            log::info!("pedido forensic publicado: {} (decisão {}, alvo {})", fr.forensic_ref, fr.decision_id, fr.target);
        }

        Ok(ActionPlanResult {
            action_id,
            status: "dry_run_recorded".into(),
            decision_log_ref: format!("decision:{}", req.decision_id),
            reversible: true,
            reversibility_plan: plan,
            client_id,
            forensic_ref,
        })
    }

    pub fn list_actions(&self) -> Vec<RecordedAction> {
        self.actions.lock().values().cloned().collect()
    }

    pub fn get_action(&self, action_id: &str) -> Option<RecordedAction> {
        self.actions.lock().get(action_id).cloned()
    }

    /// Kill-switch por ação, decisão ou caso legal (Req. 5). Idempotente:
    /// ações já revertidas não contam novamente. Persiste em
    /// `rollbacks.jsonl` (INV-3 — rollback auditado e durável).
    pub fn rollback(&self, req: &RollbackRequest) -> anyhow::Result<RollbackResult> {
        let (kind, key) = if !req.action_id.trim().is_empty() {
            ("action", req.action_id.trim().to_string())
        } else if !req.decision_id.trim().is_empty() {
            ("decision", req.decision_id.trim().to_string())
        } else if !req.case_id.trim().is_empty() {
            ("case", req.case_id.trim().to_string())
        } else {
            return Ok(RollbackResult {
                status: "not_found".into(),
                rolled_back: 0,
                detail: "nenhum seletor (action_id/decision_id/case_id) preenchido".into(),
                ..Default::default()
            });
        };
        let tenant = req.client_id.trim().to_string();
        let hits = |a: &RecordedAction| match kind {
            "action" => a.action_id == key,
            "decision" => a.decision_id == key,
            _ => a.case_id == key,
        };
        let mut ids: Vec<String> = Vec::new();
        let mut events: Vec<RollbackEvent> = Vec::new();
        {
            let mut guard = self.actions.lock();
            for a in guard.values_mut() {
                if !hits(a) || a.status == ActionStatus::RolledBack {
                    continue;
                }
                if !tenant.is_empty() && a.client_id != tenant {
                    continue;
                }
                a.status = ActionStatus::RolledBack;
                a.rollback_reason = req.reason.clone();
                ids.push(a.action_id.clone());
                events.push(RollbackEvent {
                    action_id: a.action_id.clone(),
                    decision_id: a.decision_id.clone(),
                    case_id: a.case_id.clone(),
                    client_id: a.client_id.clone(),
                    reason: req.reason.clone(),
                });
            }
        }
        if ids.is_empty() {
            let exists = self.actions.lock().values().any(hits);
            return Ok(RollbackResult {
                status: if exists { "already_rolled_back" } else { "not_found" }.into(),
                rolled_back: 0,
                detail: format!("rollback por {kind} '{key}': nada para reverter"),
                ..Default::default()
            });
        }
        if let Some(sink) = &self.rollbacks_sink {
            for ev in &events {
                append_jsonl_line(sink, ev)?;
            }
        }
        log::warn!("kill-switch: {} ação(ões) revertida(s) por {kind} '{key}'", ids.len());
        Ok(RollbackResult {
            status: "rollback_recorded".into(),
            rolled_back: ids.len() as i32,
            detail: format!("{} ação(ões) revertida(s) por {kind} '{key}'", ids.len()),
            action_ids: ids,
        })
    }
}
