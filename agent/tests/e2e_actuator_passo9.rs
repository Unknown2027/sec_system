//! Passo 9 — atuador ponta-a-ponta (dry_run): recebe a ordem assinada pelo
//! fcf-core real (decision_id + HMAC via env FCF_E2E_DECISION_ID /
//! FCF_E2E_DECISION_SIGNATURE / FCF_E2E_EVENT_ID / FCF_E2E_ACTION_ID),
//! regista contenção em dry-run com plano de rollback, e o kill-switch
//! (rollback_all) esvazia o ledger. Sem envs ⇒ ordem sem assinatura é
//! REJEITADA (fail-closed) — o teste também cobre esse ramo e nunca quebra
//! em `cargo test` normal.

use fcf_agent::actuators::{
    ActuatorAction, ActuatorExecutor, ActuatorRequest, ActuatorStatus, CoreDecisionVerifier,
};
use fcf_agent::config::AgentConfig;
use fcf_agent::AgentState;

fn state() -> AgentState {
    let cfg = AgentConfig {
        client_id: "sim-lab-01".into(),
        actuators_dry_run: true,
        ..Default::default()
    };
    AgentState::new(cfg, "sim-lab-01".into(), true)
}

fn request(action: ActuatorAction, decision_id: &str, sig: &str, event_id: &str) -> ActuatorRequest {
    ActuatorRequest {
        action,
        action_id: std::env::var("FCF_E2E_ACTION_ID").unwrap_or_else(|_| "act-e2e-01".into()),
        decision_id: decision_id.to_string(),
        client_id: "sim-lab-01".into(),
        event_id: event_id.to_string(),
        decision_signature: sig.to_string(),
        ..Default::default()
    }
}


#[test]
fn e2e_actuator_dry_run_assinado_e_kill_switch() {
    let verifier = CoreDecisionVerifier::from_env();
    let mut exec = ActuatorExecutor::new(state(), std::sync::Arc::new(verifier), true);

    // Ramo fail-closed: sem assinatura válida (caso normal sem envs) ⇒ rejeita.
    let forged = request(
        ActuatorAction::BlockIp("198.51.100.42".into()),
        "dec-forged",
        "hmac256:deadbeef",
        "evt-forged",
    );
    let out = exec.execute(&forged);
    assert_eq!(out.status, ActuatorStatus::Rejected);
    // Sem chave HMAC no env ⇒ signer_not_configured; com chave ⇒ signature_invalid.
    let expect = if std::env::var("FCF_DECISION_HMAC_KEY").map(|v| !v.trim().is_empty()).unwrap_or(false) {
        "signature_invalid"
    } else {
        "signer_not_configured"
    };
    assert_eq!(out.rejection_reason.as_deref(), Some(expect));
    assert_eq!(exec.pending_count(), 0);

    // Ordem real do Core (envs do orquestrador Python): dry-run + rollback.
    let dec = std::env::var("FCF_E2E_DECISION_ID").unwrap_or_default();
    let sig = std::env::var("FCF_E2E_DECISION_SIGNATURE").unwrap_or_default();
    let evt = std::env::var("FCF_E2E_EVENT_ID").unwrap_or_default();
    if dec.is_empty() || sig.is_empty() {
        eprintln!("sem envs E2E: coberto apenas o ramo de rejeição (fail-closed)");
        return;
    }
    let ok = request(
        ActuatorAction::BlockIp("198.51.100.42".into()),
        &dec,
        &sig,
        &evt,
    );
    let out = exec.execute(&ok);
    assert_eq!(out.status, ActuatorStatus::DryRunRecorded, "rejeitado: {:?}", out.rejection_reason);
    assert!(out.dry_run);
    assert!(!out.rollback_plan.is_empty(), "plano de rollback obrigatorio (INV-4)");
    assert_eq!(exec.pending_count(), 1);

    // Kill-switch local do atuador: desfaz tudo o que foi registado.
    let undone = exec.rollback_all();
    assert_eq!(undone.len(), 1);
    assert_eq!(exec.pending_count(), 0);
}
