//! Testes do BLOCO 2 / Passo 2 (Req. 6): triplo fail-closed do hack_back,
//! assinatura HMAC de decision_id, ledger + rollback/kill-switch, gates de
//! consentimento, ativos protegidos, deception e publicação forensics.

use fcf_core::action::{ContainmentActionService, REJECTIONS_FILE};
use fcf_core::config::Config;
use fcf_core::decision::DecisionStore;
use fcf_core::grpc_server::CoreDecisionServiceImpl;
use fcf_core::rules::RuleEngine;
use fcf_core::signing::DecisionSigner;
use fcf_core::{
    ContainmentActionRequest, CoreDecisionService, NormalizedEvent, RollbackRequest, Severity,
};
use std::collections::HashMap;
use std::sync::Arc;
use tonic::{Code, Request};

const KEY: &[u8] = b"test-signing-key-b2";

fn signer() -> DecisionSigner {
    DecisionSigner::from_key(KEY)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}

/// Token legal válido para (case, action, target, exp).
fn legal_token(case: &str, action: &str, target: &str, exp: i64) -> String {
    let msg = format!("legal|{case}|{action}|{target}|{exp}");
    let sig = signer().sign(msg.as_bytes()).expect("assinatura");
    format!("case:{case}|action:{action}|target:{target}|exp:{exp}|sig:{sig}")
}

/// Serviço de ações com decisão aprovada; devolve (svc, decision_id).
fn service_with_approved(cfg: Config) -> (ContainmentActionService, String) {
    let decisions = Arc::new(DecisionStore::default());
    let event = NormalizedEvent {
        event_id: "evt-b2".into(), client_id: "tenant-b2".into(), kind: "anomaly".into(),
        source: "agent-test".into(), severity: Severity::Critical as i32,
        attributes: HashMap::new(), payload: String::new(), ..Default::default()
    };
    let outcome = RuleEngine::default().evaluate(&event);
    let id = decisions.record(&event.event_id, &event.client_id, &outcome);
    (ContainmentActionService::with_config(decisions, Arc::new(cfg), signer()), id)
}

fn req(decision_id: &str, action_type: &str, target: &str) -> ContainmentActionRequest {
    ContainmentActionRequest {
        decision_id: decision_id.into(), action_type: action_type.into(), target: target.into(),
        params: HashMap::new(), ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// Req. 4 — triplo fail-closed do hack_back
// ---------------------------------------------------------------------------

#[test]
fn hack_back_rejected_when_flag_disabled() {
    let mut cfg = Config::default();
    cfg.active_response.hack_back.scope_allowlist = vec!["203.0.113.9".into()];
    let (svc, did) = service_with_approved(cfg);
    let mut r = req(&did, "fingerprint_attacker_infra", "203.0.113.9");
    r.scope_allowlist = vec!["203.0.113.9".into()];
    r.legal_authorization_token =
        legal_token("case-1", "fingerprint_attacker_infra", "203.0.113.9", now_ms() + 60_000);
    let res = svc.request(&r).expect("request");
    assert_eq!(res.status, "rejected");
    assert!(res.reversibility_plan.contains("hack_back"), "{}", res.reversibility_plan);
    assert!(svc.list_actions().is_empty());
}

#[test]
fn hack_back_rejected_when_target_not_in_allowlist() {
    let mut cfg = Config::default();
    cfg.edition = "enterprise_defense".into();
    cfg.active_response.hack_back.enabled = true;
    cfg.active_response.hack_back.scope_allowlist = vec!["203.0.113.1".into()];
    let (svc, did) = service_with_approved(cfg);
    let mut r = req(&did, "trace_c2_origin", "198.51.100.7");
    r.legal_authorization_token =
        legal_token("case-2", "trace_c2_origin", "198.51.100.7", now_ms() + 60_000);
    let res = svc.request(&r).expect("request");
    assert_eq!(res.status, "rejected");
    assert!(res.reversibility_plan.contains("allowlist"), "{}", res.reversibility_plan);
    assert!(svc.list_actions().is_empty());
}

#[test]
fn hack_back_rejected_without_valid_legal_token() {
    let mut cfg = Config::default();
    cfg.edition = "enterprise_defense".into();
    cfg.active_response.hack_back.enabled = true;
    cfg.active_response.hack_back.scope_allowlist = vec!["203.0.113.9".into()];
    let (svc, did) = service_with_approved(cfg);

    let res = svc.request(&req(&did, "active_countermeasure", "203.0.113.9")).expect("sem token");
    assert_eq!(res.status, "rejected");
    assert!(res.reversibility_plan.contains("token"), "{}", res.reversibility_plan);

    let mut r = req(&did, "active_countermeasure", "203.0.113.9");
    r.legal_authorization_token =
        legal_token("case-3", "active_countermeasure", "203.0.113.9", now_ms() - 1_000);
    assert_eq!(svc.request(&r).expect("expirado").status, "rejected");

    let forged = {
        let s = DecisionSigner::from_key(b"outra-chave");
        let exp = now_ms() + 60_000;
        let sig = s.sign(format!("legal|case-3|active_countermeasure|203.0.113.9|{exp}").as_bytes()).unwrap();
        format!("case:case-3|exp:{exp}|sig:{sig}")
    };
    let mut r = req(&did, "active_countermeasure", "203.0.113.9");
    r.legal_authorization_token = forged;
    assert_eq!(svc.request(&r).expect("forjado").status, "rejected");

    let mut r = req(&did, "active_countermeasure", "203.0.113.9");
    r.legal_authorization_token =
        legal_token("case-3", "fingerprint_attacker_infra", "203.0.113.9", now_ms() + 60_000);
    assert_eq!(svc.request(&r).expect("técnica errada").status, "rejected");

    assert!(svc.list_actions().is_empty());
}

#[test]
fn hack_back_accepted_dry_run_when_all_gates_pass() {
    let mut cfg = Config::default();
    cfg.edition = "enterprise_defense".into();
    cfg.active_response.hack_back.enabled = true;
    cfg.active_response.hack_back.scope_allowlist = vec!["203.0.113.9".into()];
    let (svc, did) = service_with_approved(cfg);
    let mut r = req(&did, "fingerprint_attacker_infra", "203.0.113.9");
    r.legal_authorization_token =
        legal_token("case-42", "fingerprint_attacker_infra", "203.0.113.9", now_ms() + 60_000);
    r.rollback_plan = "remover fingerprint em 5 min".into();
    let res = svc.request(&r).expect("request");
    assert_eq!(res.status, "dry_run_recorded");
    assert!(res.reversible);
    assert!(res.reversibility_plan.contains("remover fingerprint"));
    let acts = svc.list_actions();
    assert_eq!(acts.len(), 1);
    assert_eq!(acts[0].level, "counter_offensive");
    assert_eq!(acts[0].case_id, "case-42", "caso legal deve ficar no ledger");
}


// ---------------------------------------------------------------------------
// Rejeição auditada em disco ANTES da resposta (Req. 4)
// ---------------------------------------------------------------------------

#[test]
fn hack_back_rejection_is_persisted() {
    let dir = std::env::temp_dir().join(format!("fcf-b2rej-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let decisions = Arc::new(DecisionStore::default());
    let event = NormalizedEvent {
        event_id: "evt-r".into(), client_id: "tenant-r".into(), kind: "anomaly".into(),
        source: "agent-test".into(), severity: Severity::Critical as i32,
        attributes: HashMap::new(), payload: String::new(), ..Default::default()
    };
    let outcome = RuleEngine::default().evaluate(&event);
    let did = decisions.record(&event.event_id, &event.client_id, &outcome);
    let svc = ContainmentActionService::open_with_config(
        decisions, &dir, Arc::new(Config::default()), signer(),
    ).expect("open");
    let res = svc.request(&req(&did, "active_countermeasure", "203.0.113.9")).expect("request");
    assert_eq!(res.status, "rejected");
    let body = std::fs::read_to_string(dir.join(REJECTIONS_FILE)).expect("rejections.jsonl deve existir");
    assert!(body.contains("hack_back_disabled"), "recusa auditada em disco: {body}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Req. 5 — ledger de reversibilidade + kill-switch/rollback
// ---------------------------------------------------------------------------

#[test]
fn rollback_by_decision_and_idempotent() {
    let (svc, did) = service_with_approved(Config::default());
    let res = svc.request(&req(&did, "block_ip", "10.9.9.9")).expect("request");
    assert_eq!(res.status, "dry_run_recorded");
    let action_id = res.action_id.clone();
    assert!(!action_id.is_empty());

    let rb = svc.rollback(&RollbackRequest {
        decision_id: did.clone(), reason: "teste: ordem judicial".into(), ..Default::default()
    }).expect("rollback");
    assert_eq!(rb.status, "rollback_recorded");
    assert_eq!(rb.rolled_back, 1);
    assert_eq!(rb.action_ids, vec![action_id.clone()]);

    let a = svc.get_action(&action_id).expect("ação no ledger");
    assert_eq!(a.status, fcf_core::action::ActionStatus::RolledBack);
    assert!(a.rollback_reason.contains("ordem judicial"));

    // Idempotente: segundo rollback não reverte nada.
    let rb2 = svc.rollback(&RollbackRequest {
        decision_id: did.clone(), reason: "repetido".into(), ..Default::default()
    }).expect("rollback 2");
    assert_eq!(rb2.status, "already_rolled_back");
    assert_eq!(rb2.rolled_back, 0);
}

#[test]
fn rollback_by_case_and_by_action_and_not_found() {
    let mut cfg = Config::default();
    cfg.edition = "enterprise_defense".into();
    cfg.active_response.hack_back.enabled = true;
    cfg.active_response.hack_back.scope_allowlist = vec!["203.0.113.9".into()];
    let (svc, did) = service_with_approved(cfg);
    let mut r = req(&did, "active_countermeasure", "203.0.113.9");
    r.legal_authorization_token =
        legal_token("case-99", "active_countermeasure", "203.0.113.9", now_ms() + 60_000);
    let res = svc.request(&r).expect("request");
    assert_eq!(res.status, "dry_run_recorded");

    // por caso legal
    let rb = svc.rollback(&RollbackRequest {
        case_id: "case-99".into(), reason: "kill-switch legal".into(), ..Default::default()
    }).expect("rollback por caso");
    assert_eq!(rb.status, "rollback_recorded");
    assert_eq!(rb.rolled_back, 1);

    // seletor inexistente / vazio
    let rb = svc.rollback(&RollbackRequest { action_id: "nope".into(), ..Default::default() }).expect("rb");
    assert_eq!(rb.status, "not_found");
    let rb = svc.rollback(&RollbackRequest::default()).expect("rb vazio");
    assert_eq!(rb.status, "not_found");
}

#[test]
fn rollback_persists_across_reopen() {
    let dir = std::env::temp_dir().join(format!("fcf-b2rb-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let decisions = Arc::new(DecisionStore::open(&dir).expect("open decisions"));
    let event = NormalizedEvent {
        event_id: "evt-rb".into(), client_id: "tenant-rb".into(), kind: "anomaly".into(),
        source: "agent-test".into(), severity: Severity::Critical as i32,
        attributes: HashMap::new(), payload: String::new(), ..Default::default()
    };
    let outcome = RuleEngine::default().evaluate(&event);
    let did = decisions.record(&event.event_id, &event.client_id, &outcome);
    let action_id;
    {
        let svc = ContainmentActionService::open_with_config(
            Arc::clone(&decisions), &dir, Arc::new(Config::default()), signer(),
        ).expect("open actions");
        let res = svc.request(&req(&did, "isolate_endpoint", "host-7")).expect("request");
        action_id = res.action_id.clone();
        let rb = svc.rollback(&RollbackRequest {
            action_id: action_id.clone(), reason: "reabertura".into(), ..Default::default()
        }).expect("rollback");
        assert_eq!(rb.status, "rollback_recorded");
    }
    let svc2 = ContainmentActionService::open_with_config(
        Arc::clone(&decisions), &dir, Arc::new(Config::default()), signer(),
    ).expect("reopen");
    let a = svc2.get_action(&action_id).expect("ação recarregada");
    assert_eq!(a.status, fcf_core::action::ActionStatus::RolledBack, "rollback deve sobreviver ao reopen");
    let _ = std::fs::remove_dir_all(&dir);
}


// ---------------------------------------------------------------------------
// Req. 3 — assinatura de decision_id (HMAC) + scorer/TTPs/estágio
// ---------------------------------------------------------------------------

fn grpc_service(cfg: Config) -> (CoreDecisionServiceImpl, Arc<DecisionStore>) {
    let decisions = Arc::new(DecisionStore::default());
    let svc = CoreDecisionServiceImpl::with_scorer(
        Arc::clone(&decisions),
        Arc::new(RuleEngine::default()),
        Arc::new(ContainmentActionService::with_config(Arc::clone(&decisions), Arc::new(cfg.clone()), signer())),
        Arc::new(cfg),
        Arc::new(fcf_core::rules::DeterministicScorer::default()),
        signer(),
    );
    (svc, decisions)
}

#[tokio::test]
async fn decision_signature_valid_and_tamper_detected() {
    let (svc, _store) = grpc_service(Config::default());
    let event = NormalizedEvent {
        event_id: "evt-sig".into(), client_id: "tenant-sig".into(), kind: "canary_hit".into(),
        source: "agent-test".into(), severity: Severity::Critical as i32,
        attributes: HashMap::new(), payload: String::new(), ..Default::default()
    };
    let decision = svc.handle_normalized_event(Request::new(event)).await.expect("handle").into_inner();
    assert!(!decision.decision_id.is_empty());
    assert!(decision.decision_signature.starts_with("hmac256:"), "assinatura presente: {}", decision.decision_signature);
    assert_eq!(decision.client_id, "tenant-sig");
    assert!(!decision.ttps.is_empty(), "scorer determinístico deve classificar TTPs");
    assert!(!decision.attack_stage.is_empty(), "estágio de ataque deve vir preenchido");
    assert!(!decision.rationale.is_empty());

    assert!(signer().verify_decision(&decision.decision_id, "tenant-sig", "evt-sig", &decision.decision_signature));
    assert!(!signer().verify_decision(&decision.decision_id, "tenant-atacante", "evt-sig", &decision.decision_signature));
    assert!(!signer().verify_decision("outro-id", "tenant-sig", "evt-sig", &decision.decision_signature));
    let wrong = DecisionSigner::from_key(b"chave-errada");
    assert!(!wrong.verify_decision(&decision.decision_id, "tenant-sig", "evt-sig", &decision.decision_signature));
}

#[test]
fn signer_disabled_and_verify_semantics() {
    let off = DecisionSigner::disabled();
    assert!(off.sign(b"x").is_none());
    assert!(off.verify(b"x", ""), "sem chave (dev): só assinatura vazia verifica");
    assert!(!off.verify(b"x", "hmac256:00"));

    let on = signer();
    let sig = on.sign(b"mensagem").unwrap();
    assert!(on.verify(b"mensagem", &sig));
    assert!(!on.verify(b"outra", &sig));
    assert!(!on.verify(b"mensagem", "hmac256:00"));
}

// ---------------------------------------------------------------------------
// Req. 1 — consent_record_ref obrigatório nos gates UEBA/DLP/rede
// ---------------------------------------------------------------------------

#[tokio::test]
async fn monitoring_enabled_without_consent_is_refused_and_audited() {
    let mut cfg = Config::default();
    cfg.monitoring.ueba.enabled = true; // sem consent_record_ref
    let (svc, decisions) = grpc_service(cfg);
    let event = NormalizedEvent {
        event_id: "evt-noconsent".into(), client_id: "tenant-c".into(), kind: "ueba_behavioral_event".into(),
        source: "agent-test".into(), severity: Severity::Warning as i32,
        attributes: HashMap::new(), payload: String::new(), ..Default::default()
    };
    let status = svc.handle_normalized_event(Request::new(event)).await.expect_err("sem consent deve recusar");
    assert_eq!(status.code(), Code::FailedPrecondition);
    let list = decisions.list();
    assert_eq!(list.len(), 1, "recusa por consentimento deve ser auditada (INV-2)");
    assert!(!list[0].approved);
    assert!(list[0].reason.contains("consent"), "motivo explícito: {}", list[0].reason);
}


// ---------------------------------------------------------------------------
// Req. 4 (defensivo/deception) — ativos protegidos, gate deception, forensics
// ---------------------------------------------------------------------------

#[test]
fn protected_asset_blocks_container_but_not_forensic_capture() {
    let mut cfg = Config::default();
    cfg.containment.protected_assets = vec!["10.0.0.1".into(), "dc01.corp".into()];
    let (svc, did) = service_with_approved(cfg);
    for at in ["block_ip", "isolate_endpoint", "kill_and_quarantine"] {
        let res = svc.request(&req(&did, at, "10.0.0.1")).expect("request");
        assert_eq!(res.status, "rejected", "{at} sobre ativo protegido deve recusar");
        assert!(res.reversibility_plan.contains("protegido"), "{}", res.reversibility_plan);
    }
    let res = svc.request(&req(&did, "capture_forensic_snapshot", "10.0.0.1")).expect("capture");
    assert_eq!(res.status, "dry_run_recorded");
    assert!(res.forensic_ref.starts_with("forensic:"), "deve publicar pedido forensics: {}", res.forensic_ref);
}

#[test]
fn deception_actions_gated_by_flag() {
    let (svc, did) = service_with_approved(Config::default());
    let res = svc.request(&req(&did, "deploy_canary", "host-3")).expect("request");
    assert_eq!(res.status, "rejected");
    assert!(res.reversibility_plan.contains("deception"), "{}", res.reversibility_plan);

    let mut cfg = Config::default();
    cfg.deception.enabled = true;
    let (svc, did) = service_with_approved(cfg);
    let res = svc.request(&req(&did, "activate_tarpit", "host-3")).expect("request");
    assert_eq!(res.status, "dry_run_recorded");
    let acts = svc.list_actions();
    assert_eq!(acts[0].level, "deception");
}

#[test]
fn forensic_request_is_persisted_with_cgnat_trio() {
    let dir = std::env::temp_dir().join(format!("fcf-b2for-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let decisions = Arc::new(DecisionStore::default());
    let event = NormalizedEvent {
        event_id: "evt-for".into(), client_id: "tenant-f".into(), kind: "anomaly".into(),
        source: "agent-test".into(), severity: Severity::Critical as i32,
        attributes: HashMap::new(), payload: String::new(), ..Default::default()
    };
    let outcome = RuleEngine::default().evaluate(&event);
    let did = decisions.record(&event.event_id, &event.client_id, &outcome);
    let svc = ContainmentActionService::open_with_config(
        decisions, &dir, Arc::new(Config::default()), signer(),
    ).expect("open");
    let mut r = req(&did, "capture_forensic_snapshot", "host-x");
    r.params.insert("src_ip".into(), "198.51.100.23".into());
    r.params.insert("src_port".into(), "51234".into());
    r.params.insert("timestamp_utc_ms".into(), "1780000000000".into());
    r.params.insert("evidence_hash_sha256".into(), "abc123".into());
    let res = svc.request(&r).expect("request");
    assert_eq!(res.status, "dry_run_recorded");
    assert!(res.forensic_ref.starts_with("forensic:"));
    let body = std::fs::read_to_string(dir.join(fcf_core::action::FORENSICS_REQUESTS_FILE))
        .expect("forensic_requests.jsonl deve existir");
    assert!(body.contains("198.51.100.23") && body.contains("51234") && body.contains("abc123"),
        "trio anti-CGNAT + hash persistidos: {body}");
    let _ = std::fs::remove_dir_all(&dir);
}

