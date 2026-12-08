//! Testes de integração do Core de Deteção e Resposta (FCF).
//!
//! Cobrem os invariantes fundamentais:
//!   - Monitorização de utilizadores nasce DESATIVADA (opt-in).
//!   - Toda decisão é registada antes de qualquer resposta (INV-2).
//!   - Ação de contenção opera em DRY-RUN (reversível, não destrutiva).

use fcf_core::config::Config;
use fcf_core::decision::DecisionStore;
use fcf_core::grpc_server::{auth_interceptor, bind_addr_from_env, CoreDecisionServiceImpl};
use fcf_core::{ContainmentActionRequest, CoreDecisionService, NormalizedEvent, Severity};
use fcf_core::rules::RuleEngine;
use fcf_core::action::ContainmentActionService;
use std::collections::HashMap;
use std::sync::Arc;
use tonic::{Code, Request};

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
        ..Default::default()
    }
}

/// Helper: constrói o serviço gRPC com a Config injetada.
fn make_service(cfg: Config) -> (CoreDecisionServiceImpl, Arc<DecisionStore>) {
    let decisions = Arc::new(DecisionStore::default());
    let service = CoreDecisionServiceImpl::new(
        Arc::clone(&decisions),
        Arc::new(RuleEngine::default()),
        Arc::new(ContainmentActionService::new(Arc::clone(&decisions))),
        Arc::new(cfg),
    );
    (service, decisions)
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

    // Formato canónico: enabled=false e consent_record_ref=null por defeito.
    assert!(!cfg.monitoring.ueba.enabled, "ueba.enabled deve ser false por defeito");
    assert!(!cfg.monitoring.dlp.enabled, "dlp.enabled deve ser false por defeito");
    assert!(
        !cfg.monitoring.network_traffic.enabled,
        "network_traffic.enabled deve ser false por defeito"
    );
    assert!(
        cfg.monitoring.ueba.consent_record_ref.is_none(),
        "ueba.consent_record_ref deve ser None por defeito"
    );
    assert!(
        cfg.monitoring.dlp.consent_record_ref.is_none(),
        "dlp.consent_record_ref deve ser None por defeito"
    );
    assert!(
        cfg.monitoring.network_traffic.consent_record_ref.is_none(),
        "network_traffic.consent_record_ref deve ser None por defeito"
    );
}

#[test]
fn test_core_feature_flags_yaml_parses_canonical_schema() {
    // O ficheiro real core/config/feature_flags.yaml deve usar o esquema
    // canónico ({ enabled, consent_record_ref }) e ser parseável por Config.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/config/feature_flags.yaml");
    let cfg = Config::from_file(path)
        .expect("core/config/feature_flags.yaml deve ser válido segundo o esquema canónico");

    // Todos os valores de exemplo têm enabled=false (opt-in) e consent_record_ref=null.
    assert!(!cfg.monitoring.ueba.enabled, "UEBA deve nascer desativada");
    assert!(!cfg.monitoring.dlp.enabled, "DLP deve nascer desativado");
    assert!(!cfg.monitoring.network_traffic.enabled, "rede deve nascer desativada");
    assert!(cfg.monitoring.ueba.consent_record_ref.is_none());
    assert!(cfg.monitoring.dlp.consent_record_ref.is_none());
    assert!(cfg.monitoring.network_traffic.consent_record_ref.is_none());
    assert_eq!(cfg.version, "1");
}

#[test]
fn test_rule_engine_approves_critical_event() {
    let rules = RuleEngine::default();
    let outcome = rules.evaluate(&sample_event("anomaly", Severity::Critical as i32));
    assert!(outcome.approved, "evento CRITICAL deve ser aprovado");
    assert!(outcome.confidence > 0.5);
    assert!(outcome.matched_rule_id.is_some());
}

#[test]
fn test_rule_engine_rejects_low_confidence() {
    let rules = RuleEngine::default();
    // INFO sem regra correspondente -> não aprovado.
    let outcome = rules.evaluate(&sample_event("info_only", Severity::Info as i32));
    assert!(!outcome.approved, "evento INFO sem regra não deve ser aprovado");
}

#[test]
fn test_decision_is_recorded_in_audit_log() {
    // INV-2: toda decisão é registada antes de qualquer resposta.
    let rules = RuleEngine::default();
    let store = DecisionStore::default();

    let event = sample_event("anomaly", Severity::Critical as i32);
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

    let event = sample_event("anomaly", Severity::Critical as i32);
    let outcome = rules.evaluate(&event);
    let decision_id = decisions.record(&event.event_id, &event.client_id, &outcome);

    let req = ContainmentActionRequest {
        decision_id: decision_id.clone(),
        action_type: "block_host".into(),
        target: "10.0.0.1".into(),
        params: HashMap::new(),
        ..Default::default()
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
        ..Default::default()
    };

    let result = service.request(&req).expect("pedido deve retornar (sem erro fatal)");
    assert_eq!(result.status, "rejected");
    assert!(!result.reversible, "sem decisão válida não deve haver plano de reversão");
    assert!(service.list_actions().is_empty(), "rejeição não deve registar ação");
}

// ---------------------------------------------------------------------------
// Tarefa 3: gate de eventos, injeção de Config e auditoria de recusas (INV-2)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_grpc_blocks_ueba_kinds_and_audits_refusal() {
    // INV-1/INV-2/INV-5: com UEBA desativado, ambos os nomes são recusados
    // e a recusa é registada antes do erro (approved=false, confidence=0.0).
    for kind in ["ueba_behavioral_event", "ueba_signal"] {
        let (service, decisions) = make_service(Config::default());

        let mut event = sample_event(kind, Severity::Warning as i32);
        event.event_id = format!("evt-{kind}");

        let response = service
            .handle_normalized_event(Request::new(event))
            .await;
        let status = response.expect_err("evento UEBA deve ser recusado quando desativado");
        assert_eq!(status.code(), Code::FailedPrecondition);

        let list = decisions.list();
        assert_eq!(list.len(), 1, "recusa deve estar auditada ({kind})");
        assert!(!list[0].approved, "recusa deve ter approved=false");
        assert_eq!(list[0].confidence, 0.0, "recusa deve ter confidence=0.0");
        assert!(
            list[0].reason.contains("UEBA"),
            "motivo deve ser explícito: {}",
            list[0].reason
        );
    }
}

#[tokio::test]
async fn test_grpc_blocks_dlp_and_network_traffic_and_audits_refusal() {
    for (kind, needle) in [
        ("dlp_violation", "DLP"),
        ("network_traffic", "tráfego de rede"),
    ] {
        let (service, decisions) = make_service(Config::default());

        let mut event = sample_event(kind, Severity::Warning as i32);
        event.event_id = format!("evt-{kind}");

        let status = service
            .handle_normalized_event(Request::new(event))
            .await
            .expect_err("evento deve ser recusado quando desativado");
        assert_eq!(status.code(), Code::FailedPrecondition);

        let list = decisions.list();
        assert_eq!(list.len(), 1, "recusa deve estar auditada ({kind})");
        assert!(!list[0].approved);
        assert_eq!(list[0].confidence, 0.0);
        assert!(
            list[0].reason.contains(needle),
            "motivo deve mencionar {needle}: {}",
            list[0].reason
        );
    }
}

#[tokio::test]
async fn test_grpc_uses_injected_config_to_allow_opt_in_ueba() {
    // Prova 18.1: a Config injetada (não Config::default()) governa o gate.
    let mut cfg = Config::default();
    cfg.monitoring.ueba.enabled = true;
    cfg.monitoring.ueba.consent_record_ref = Some("consent-doc-123".into());
    let (service, decisions) = make_service(cfg);

    let mut event = sample_event("ueba_behavioral_event", Severity::Warning as i32);
    event.event_id = "evt-ueba-opt-in".into();

    let response = service
        .handle_normalized_event(Request::new(event))
        .await
        .expect("UEBA com opt-in ativo deve ser processado");
    let decision = response.into_inner();
    assert!(!decision.decision_id.is_empty());
    assert_eq!(decisions.list().len(), 1);
}

#[test]
fn test_bind_addr_from_env_fallback_and_override() {
    // Sem a variável, o fallback seguro é IPv4 loopback (não apenas [::1]).
    std::env::remove_var("FCF_CORE_BIND_ADDR");
    assert_eq!(bind_addr_from_env(), "127.0.0.1:50051");

    // Com a variável definida, é respeitada (trim).
    std::env::set_var("FCF_CORE_BIND_ADDR", " 0.0.0.0:50051 ");
    assert_eq!(bind_addr_from_env(), "0.0.0.0:50051");

    // Variável vazia volta ao fallback seguro.
    std::env::set_var("FCF_CORE_BIND_ADDR", "   ");
    assert_eq!(bind_addr_from_env(), "127.0.0.1:50051");

    std::env::remove_var("FCF_CORE_BIND_ADDR");
}

// ---------------------------------------------------------------------------
// Tarefa 4: persistência append-only (decisões + ações) com load no arranque
// ---------------------------------------------------------------------------

#[test]
fn test_decision_store_persists_and_reloads() {
    let dir = std::env::temp_dir().join(format!("fcf-dec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let outcome = RuleEngine::default().evaluate(&sample_event("anomaly", Severity::Critical as i32));
    let id = {
        let store = DecisionStore::open(&dir).expect("open persistente");
        store.record("evt-p1", "client-p1", &outcome)
    };
    let store2 = DecisionStore::open(&dir).expect("reopen");
    assert_eq!(store2.list().len(), 1);
    assert_eq!(store2.get(&id).expect("decisão recarregada").event_id, "evt-p1");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_containment_actions_persist_and_reload() {
    let dir = std::env::temp_dir().join(format!("fcf-act-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let outcome = RuleEngine::default().evaluate(&sample_event("anomaly", Severity::Critical as i32));
    let decisions = Arc::new(DecisionStore::open(&dir).expect("open decisions"));
    let id = decisions.record("evt-a1", "client-a1", &outcome);
    {
        let svc = ContainmentActionService::open(Arc::clone(&decisions), &dir).expect("open actions");
        let req = ContainmentActionRequest {
            decision_id: id.clone(),
            action_type: "block_host".into(),
            target: "10.0.0.2".into(),
            params: HashMap::new(),
            ..Default::default()
        };
        assert_eq!(svc.request(&req).expect("request").status, "dry_run_recorded");
    }
    let svc2 = ContainmentActionService::open(Arc::clone(&decisions), &dir).expect("reopen actions");
    let list = svc2.list_actions();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].decision_id, id);
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Tarefa 7: client_id obrigatório (multitenancy) + Bearer interceptor
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_grpc_rejects_empty_client_id_and_audits() {
    let (service, decisions) = make_service(Config::default());
    let mut event = sample_event("anomaly", Severity::Critical as i32);
    event.client_id = "   ".into();

    let status = service
        .handle_normalized_event(Request::new(event))
        .await
        .expect_err("client_id vazio deve ser recusado");
    assert_eq!(status.code(), Code::InvalidArgument);

    let list = decisions.list();
    assert_eq!(list.len(), 1, "recusa deve estar auditada (INV-2)");
    assert!(!list[0].approved);
    assert!(list[0].reason.contains("client_id"));
}

#[test]
fn test_containment_action_records_client_id() {
    let rules = RuleEngine::default();
    let decisions = Arc::new(DecisionStore::default());
    let service = ContainmentActionService::new(Arc::clone(&decisions));

    let event = sample_event("anomaly", Severity::Critical as i32);
    let outcome = rules.evaluate(&event);
    let decision_id = decisions.record(&event.event_id, "tenant-alpha", &outcome);

    let req = ContainmentActionRequest {
        decision_id: decision_id.clone(),
        action_type: "block_host".into(),
        target: "10.0.0.9".into(),
        params: HashMap::new(),
        ..Default::default()
    };
    let result = service.request(&req).expect("request");
    assert_eq!(result.status, "dry_run_recorded");

    let actions = service.list_actions();
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0].client_id, "tenant-alpha", "ação deve registar o tenant da decisão");
}

#[test]
fn test_auth_interceptor_bearer() {
    use tonic::service::Interceptor;

    // Sem token configurado: passa sempre (dev).
    let mut open = auth_interceptor(None);
    assert!(open.call(Request::new(())).is_ok());

    // Com token: exige "Bearer <token>" exato.
    let mut secured = auth_interceptor(Some("s3cr3t".into()));
    let err = secured.call(Request::new(())).expect_err("sem token deve falhar");
    assert_eq!(err.code(), Code::Unauthenticated);

    let mut bad = Request::new(());
    bad.metadata_mut().insert("authorization", "Bearer errado".parse().unwrap());
    assert_eq!(secured.call(bad).expect_err("token errado").code(), Code::Unauthenticated);

    let mut ok = Request::new(());
    ok.metadata_mut().insert("authorization", "Bearer s3cr3t".parse().unwrap());
    assert!(secured.call(ok).is_ok());
}