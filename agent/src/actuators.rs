//! Camada de Atuadores (interface dry-run por defeito + rollback).
//!
//! **Regra de segurança obrigatória:** o atuador só aceita executar (mesmo
//! em dry-run) ordens vinculadas a um `decision_id` com assinatura
//! criptográfica válida emitida pelo `fcf-core` — rejeitando (e auditando)
//! qualquer comando não assinado ou com `decision_id` ausente.

use crate::AgentState;
use fcf_core::signing::DecisionSigner;
use std::sync::Arc;

/// Ação suportada pelo atuador.
#[derive(Clone, Debug, PartialEq)]
pub enum ActuatorAction {
    BlockIp(String),
    BlockPort(String),
    IsolateInterface(String),
    SuspendProcess(String),
    KillProcess(String),
    QuarantineProcess(String),
    TarpitSlowResponse(String),
    CaptureForensicSnapshot(String),
    TraceOrigin(String),
}

impl ActuatorAction {
    pub fn name(&self) -> &'static str {
        match self {
            ActuatorAction::BlockIp(_) => "block_ip",
            ActuatorAction::BlockPort(_) => "block_port",
            ActuatorAction::IsolateInterface(_) => "isolate_interface",
            ActuatorAction::SuspendProcess(_) => "suspend_process",
            ActuatorAction::KillProcess(_) => "kill_process",
            ActuatorAction::QuarantineProcess(_) => "quarantine_process",
            ActuatorAction::TarpitSlowResponse(_) => "tarpit_slow_response",
            ActuatorAction::CaptureForensicSnapshot(_) => "capture_forensic_snapshot",
            ActuatorAction::TraceOrigin(_) => "trace_origin",
        }
    }

    /// Nome canónico Core (`ContainmentActionRequest.action_type`).
    pub fn core_name(&self) -> &'static str {
        match self {
            ActuatorAction::BlockIp(_) => "block_ip",
            ActuatorAction::BlockPort(_) => "isolate_endpoint",
            ActuatorAction::IsolateInterface(_) => "isolate_endpoint",
            ActuatorAction::SuspendProcess(_) | ActuatorAction::KillProcess(_) | ActuatorAction::QuarantineProcess(_) => "kill_and_quarantine",
            ActuatorAction::TarpitSlowResponse(_) => "activate_tarpit",
            ActuatorAction::CaptureForensicSnapshot(_) => "capture_forensic_snapshot",
            ActuatorAction::TraceOrigin(_) => "trace_c2_origin",
        }
    }

    /// Aceita o nome canónico do Core e os sinónimos locais históricos.
    pub fn parse(name: &str, target: &str) -> Option<Self> {
        Some(match name {
            "block_ip" => ActuatorAction::BlockIp(target.to_string()),
            "block_port" => ActuatorAction::BlockPort(target.to_string()),
            "isolate_interface" => ActuatorAction::IsolateInterface(target.to_string()),
            "suspend_process" => ActuatorAction::SuspendProcess(target.to_string()),
            "kill_process" => ActuatorAction::KillProcess(target.to_string()),
            "quarantine_process" => ActuatorAction::QuarantineProcess(target.to_string()),
            "tarpit_slow_response" | "activate_tarpit" => ActuatorAction::TarpitSlowResponse(target.to_string()),
            "capture_forensic_snapshot" => ActuatorAction::CaptureForensicSnapshot(target.to_string()),
            "trace_origin" | "trace_c2_origin" => ActuatorAction::TraceOrigin(target.to_string()),
            "isolate_endpoint" => ActuatorAction::IsolateInterface(target.to_string()),
            "kill_and_quarantine" => ActuatorAction::QuarantineProcess(target.to_string()),
            _ => return None,
        })
    }
}

/// Ordem de atuador entregue ao agente (vinculada à decisão assinada do Core).
#[derive(Clone, Debug)]
pub struct ActuatorRequest {
    pub action: ActuatorAction,
    pub action_id: String,
    pub decision_id: String,
    /// Tenant + evento vinculados à assinatura (anti-replay/tamper, tal como no Core).
    pub client_id: String,
    pub event_id: String,
    pub decision_signature: String,
}

/// Resultado da execução (ou rejeição) de uma ordem.
#[derive(Clone, Debug)]
pub struct ActuatorOutcome {
    pub action_id: String,
    pub decision_id: String,
    pub status: ActuatorStatus,
    pub dry_run: bool,
    pub rollback_plan: Vec<String>,
    pub rejection_reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ActuatorStatus {
    DryRunRecorded,
    Executed,
    Rejected,
}

/// Verificador de assinaturas de decisão (testável/injetável).
pub trait ActuatorSignatureVerifier: Send + Sync {
    fn verify_decision(&self, decision_id: &str, client_id: &str, event_id: &str, signature_hex: &str) -> bool;
    /// `true` apenas com chave real configurada (fail-closed em produção).
    fn is_configured(&self) -> bool { true }
}

/// Verificador HMAC real do Core (`decision|id|client|event`).
pub struct CoreDecisionVerifier(pub DecisionSigner);

impl CoreDecisionVerifier {
    /// Chave via env `FCF_DECISION_HMAC_KEY` (mesma do Core).
    pub fn from_env() -> Self { Self(DecisionSigner::from_env()) }
    pub fn from_key(key: &[u8]) -> Self { Self(DecisionSigner::from_key(key)) }
}

impl ActuatorSignatureVerifier for CoreDecisionVerifier {
    fn verify_decision(&self, decision_id: &str, client_id: &str, event_id: &str, signature_hex: &str) -> bool {
        // Ao contrário de `DecisionSigner::disabled()` (dev), aqui é fail-closed:
        // sem chave configurada NUNCA aceita, mesmo com assinatura vazia.
        self.0.is_configured()
            && self.0.verify_decision(decision_id, client_id, event_id, signature_hex)
    }
    fn is_configured(&self) -> bool { self.0.is_configured() }
}

/// Executor de atuadores do agente (dry-run por defeito, com ledger de reversibilidade).
pub struct ActuatorExecutor {
    state: AgentState,
    verifier: Arc<dyn ActuatorSignatureVerifier>,
    dry_run: bool,
    /// Ledger mínimo: (action_id, action_name, rollback_plan).
    ledger: Vec<(String, String, Vec<String>)>,
    /// Auditoria de rejeições (ação, decision_id, motivo).
    rejections: Vec<(String, String, String)>,
}

impl ActuatorExecutor {
    pub fn new(
        state: AgentState,
        verifier: Arc<dyn ActuatorSignatureVerifier>,
        dry_run: bool,
    ) -> Self {
        Self { state, verifier, dry_run, ledger: Vec::new(), rejections: Vec::new() }
    }

    /// Executa (ou planeia, em dry-run) uma ordem.
    /// REJEITA (fail-closed) sem `decision_id`, sem assinatura, ou assinatura inválida.
    pub fn execute(&mut self, req: &ActuatorRequest) -> ActuatorOutcome {
        let plan = self.rollback_plan(&req.action);
        if req.decision_id.trim().is_empty() {
            return self.reject(req, "decision_id_missing");
        }
        if req.decision_signature.trim().is_empty() {
            return self.reject(req, "signature_missing");
        }
        if !self.verifier.is_configured() {
            return self.reject(req, "signer_not_configured");
        }
        if !self.verifier.verify_decision(
            req.decision_id.trim(), req.client_id.trim(), req.event_id.trim(),
            req.decision_signature.trim(),
        ) {
            return self.reject(req, "signature_invalid");
        }
        self.ledger.push((req.action_id.clone(), req.action.name().to_string(), plan.clone()));
        let status = if self.dry_run { ActuatorStatus::DryRunRecorded } else { ActuatorStatus::Executed };
        ActuatorOutcome {
            action_id: req.action_id.clone(),
            decision_id: req.decision_id.clone(),
            status,
            dry_run: self.dry_run,
            rollback_plan: plan,
            rejection_reason: None,
        }
    }

    fn reject(&mut self, req: &ActuatorRequest, reason: &str) -> ActuatorOutcome {
        // Auditoria fail-closed (INV-2): toda a rejeição fica registada.
        self.rejections.push((
            req.action.name().to_string(),
            req.decision_id.clone(),
            reason.to_string(),
        ));
        log::warn!("atuador REJEITOU {} decision_id={:?}: {}", req.action.name(), req.decision_id, reason);
        ActuatorOutcome {
            action_id: req.action_id.clone(),
            decision_id: req.decision_id.clone(),
            status: ActuatorStatus::Rejected,
            dry_run: self.dry_run,
            rollback_plan: Vec::new(),
            rejection_reason: Some(reason.to_string()),
        }
    }

    /// Plano de rollback (INV-4) para cada tipo de ação.
    pub fn rollback_plan(&self, action: &ActuatorAction) -> Vec<String> {
        match action {
            ActuatorAction::BlockIp(ip) => vec![format!("unblock_ip:{ip}")],
            ActuatorAction::BlockPort(port) => vec![format!("unblock_port:{port}")],
            ActuatorAction::IsolateInterface(iface) => vec![format!("deisolate_interface:{iface}")],
            ActuatorAction::SuspendProcess(pid) => vec![format!("resume_process:{pid}")],
            ActuatorAction::KillProcess(pid) => vec![format!("respawn_process:{pid}")],
            ActuatorAction::QuarantineProcess(pid) => vec![format!("dequarantine_process:{pid}")],
            ActuatorAction::TarpitSlowResponse(t) => vec![format!("stop_tarpit:{t}")],
            ActuatorAction::CaptureForensicSnapshot(case) => vec![format!("discard_snapshot:{case}")],
            ActuatorAction::TraceOrigin(t) => vec![format!("stop_tracing:{t}")],
        }
    }

    /// Kill-switch / rollback total: desfaz todas as ações.
    pub fn rollback_all(&mut self) -> Vec<(String, Vec<String>)> {
        self.ledger.drain(..).map(|(id, _n, plan)| (id, plan)).collect()
    }

    /// Rollback pontual por `action_id` (idempotente).
    pub fn rollback_action(&mut self, action_id: &str) -> bool {
        if let Some(pos) = self.ledger.iter().position(|(id, _, _)| id == action_id) {
            self.ledger.remove(pos);
            true
        } else {
            false
        }
    }

    pub fn pending_count(&self) -> usize { self.ledger.len() }
    pub fn rejection_count(&self) -> usize { self.rejections.len() }
    pub fn rejections(&self) -> &[(String, String, String)] { &self.rejections }
    pub fn state(&self) -> &AgentState { &self.state }
}

/// Verificador em memória para testes/demos: aceita apenas o par configurado.
pub struct StaticVerifier {
    pub valid_decision_id: String,
    pub valid_signature: String,
}

impl ActuatorSignatureVerifier for StaticVerifier {
    fn verify_decision(&self, decision_id: &str, _client_id: &str, _event_id: &str, signature_hex: &str) -> bool {
        decision_id == self.valid_decision_id && signature_hex == self.valid_signature
    }
}
