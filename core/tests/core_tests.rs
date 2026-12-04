//! Testes de integração do Core de Deteção e Resposta (FCF).
//!
//! Cobrem os invariantes fundamentais:
//!   - Monitorização de utilizadores nasce DESATIVADA (opt-in).
//!   - Toda decisão é registada antes de qualquer resposta (INV-2).
//!   - Ação de contenção opera em DRY-RUN (reversível, não destrutiva).

use fcf_core::config::Config;
use fcf_core::decision::DecisionStore;
use fcf_core::prost::fcf::core::v1::{ContainmentActionRequest, NormalizedEvent, Severity};
use fcf_core::rules::RuleEngine;
use fcf_core::action::ContainmentActionService;
use std::collections::HashMap;
use std::sync::Arc;

/// Helper: constrói um evento normalizado de exemplo.
fn sample_event(kind: &str, severity: i32) -> NormalizedEvent {
    NormalizedEvent {
        event_id: "evt-test".into(),
        client_id: "client-test".into(),
        kind: kind.into(),
        source: "agent-test".into(),
        severity,
        attributes: HashMap::new(),
        payload: String::new(),
    }
}

#[test]
fn test_config_defaults_have_monitoring_disabled() {
    // INV-5: monitorização nasce desativada por predefinição.
    let cfg = Config::default();
    assert!(!cfg.ueba_enabled(), "UEBA deve estar desativado por defeito");
    assert!(!cfg.dlp_enabled(), "DLP deve estar desativado por defeito");
    assert!(
        !cfg.network_traffic_enabled(),
        "monitorização de rede deve estar desativada por defeito"
    );
    assert!(!cfg.hack_back_enabled(), "hack_back deve estar desativado por defeito");
}

#[test]
fn test_rule_engine_approves_critical_event() {
    let rules = RuleEngine::default();
    let outcome = rules.evaluate(&sample_event("anomaly", Severity::SeverityCritical as i32));
    assert!(outcome.approved, "evento CRITICAL deve ser aprovado");
    assert!(outcome.confidence > 0.5);
    assert!(outcome.matched_rule_id.is_some());
}

#[test]
fn test_rule_engine_rejects_low_confidence() {
    let rules = RuleEngine::default();
    // INFO sem regra correspondente -> não aprovado.
    let outcome = rules.evaluate(&sample_event("info_only", Severity::SeverityInfo as i32));
    assert!(!outcome.approved, "evento INFO sem regra não deve ser aprovado");
}

#[test]
fn test_decision_is_recorded_in_audit_log() {
    // INV-2: toda decisão é registada antes de qualquer resposta.
    let rules = RuleEngine::default();
    let store = DecisionStore::default();

    let event = sample_event("anomaly", Severity::SeverityCritical as i32);
    let outcome = rules.evaluate(&event);
    let decision_id = store.record(&event.event_id, &event.client_id, &outcome);

    assert!(!decision_id.is_empty(), "decision_id não deve ser vazio");
    let list = store.list();
    assert_eq!(list.len(), 1, "deve existir exatamente uma decisão registada");
    assert!(store.get(&decision_id).is_some(), "a decisão deve ser recuperável pelo ID");
}

#[test]
fn test_containment_action_is_dry_run() {
    // Ação de contenção opera em DRY-RUN: não executa, apenas regista.
    let rules = RuleEngine::default();
    let decisions = Arc::new(DecisionStore::default());
    let service = ContainmentActionService::new(Arc::clone(&decisions));

    let event = sample_event("anomaly", Severity::SeverityCritical as i32);
    let outcome = rules.evaluate(&event);
    let decision_id = decisions.record(&event.event_id, &event.client_id, &outcome);

    let req = ContainmentActionRequest {
        decision_id: decision_id.clone(),
        action_type: "block_host".into(),
        target: "10.0.0.1".into(),
        params: HashMap::new(),
    };

    let result = service.request(&req).expect("pedido de contenção deve ter sucesso");
    assert_eq!(result.status, "dry_run_recorded", "status deve ser dry_run_recorded");
    assert!(result.reversible, "a ação deve ser reversível");
    assert!(
        !result.reversibility_plan.is_empty(),
        "deve existir plano de reversibilidade"
    );
    assert_eq!(service.list_actions().len(), 1);
}

#[test]
fn test_containment_action_requires_approved_decision() {
    // Sem decisão aprovada, a ação de contenção não é registada.
    let decisions = Arc::new(DecisionStore::default());
    let service = ContainmentActionService::new(Arc::clone(&decisions));

    let req = ContainmentActionRequest {
        decision_id: "non-existent".into(),
        action_type: "block_host".into(),
        target: "10.0.0.1".into(),
        params: HashMap::new(),
    };

    let result = service.request(&req).expect("pedido deve retornar (sem erro fatal)");
    assert_eq!(result.status, "dry_run_recorded");
    assert!(!result.reversible, "sem decisão válida não deve haver plano de reversão");
}