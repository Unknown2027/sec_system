//! Prompt 5 — Core: modo efetivo (auto_contain vs dry_run), TTL, fila real
//! para agentes e ordens de rollback assinadas no kill-switch.

use fcf_core::action::{action_level, resolve_ttl_seconds, ActionLevel, ContainmentActionService, DEFAULT_REAL_TTL_SECONDS, MAX_TTL_SECONDS};
use fcf_core::decision::DecisionStore;
use fcf_core::policy_store::{PolicyStore, TenantPolicyStored};
use fcf_core::signing::DecisionSigner;
use fcf_core::{ContainmentActionRequest, RollbackRequest};
use std::collections::HashMap;
use std::sync::Arc;

const KEY: &[u8] = b"chave-core-prompt5";
const CLIENT: &str = "tenant-p5";

fn approved_decision() -> (Arc<DecisionStore>, String) {
    let dir = std::env::temp_dir().join(format!("fcf-p5-dec-{}", uuid::Uuid::new_v4()));
    let decisions = Arc::new(DecisionStore::open(&dir).expect("DecisionStore::open"));
    let signer = DecisionSigner::from_key(KEY);
    let did = "dec-p5-1".to_string();
    let outcome = fcf_core::rules::DecisionOutcome {
        approved: true,
        reason: "teste prompt5".into(),
        matched_rule_id: Some("r1".into()),
        confidence: 0.99,
        ttps: vec![],
        attack_stage: String::new(),
        rationale: String::new(),
    };
    let signature = signer.sign_decision(&did, CLIENT, "evt-p5-1").unwrap_or_default();
    decisions.record_with_id(&did, "evt-p5-1", CLIENT, &outcome, &signature);
    (decisions, did)
}

fn service_with_policy(level: &str) -> (ContainmentActionService, String, Arc<PolicyStore>) {
    let (decisions, did) = approved_decision();
    let cfg = Arc::new(fcf_core::config::Config::default());
    let svc = ContainmentActionService::with_config(
        decisions,
        cfg,
        DecisionSigner::from_key(KEY),
    );
    let store = Arc::new(PolicyStore::new_memory());
    let mut policy = TenantPolicyStored::default();
    policy.client_id = CLIENT.into();
    policy.automation_level = level.into();
    policy.revision = 1;
    store.sync_policy(policy, "test:p5").expect("sync");
    svc.set_policy_store(Arc::clone(&store));
    (svc, did, store)
}

fn req(did: &str, action: &str, target: &str, ttl: Option<i64>) -> ContainmentActionRequest {
    let mut params: HashMap<String, String> = HashMap::new();
    if let Some(t) = ttl {
        params.insert("ttl_seconds".into(), t.to_string());
    }
    ContainmentActionRequest {
        decision_id: did.into(),
        action_type: action.into(),
        target: target.into(),
        params,
        legal_authorization_token: String::new(),
        scope_allowlist: vec![],
        rollback_plan: "kill-switch imediato".into(),
        client_id: CLIENT.into(),
    }
}

#[test]
fn dry_run_level_records_without_real_order() {
    let (svc, did, store) = service_with_policy("dry_run");
    let res = svc.request(&req(&did, "block_ip", "203.0.113.9", Some(1800))).expect("req");
    assert_eq!(res.status, "dry_run_recorded");
    assert!(res.dry_run);
    assert_eq!(store.pending_count(CLIENT), 1, "ordem dry-run tambem e entregue (registo)");
    let cmds = store.drain_commands(CLIENT);
    assert_eq!(cmds.len(), 1);
    assert!(cmds[0].dry_run, "agente so regista em dry_run");
    assert_eq!(cmds[0].ttl_seconds, 1800);
}

#[test]
fn auto_contain_queues_real_order_with_default_ttl() {
    let (svc, did, store) = service_with_policy("auto_contain");
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0);
    let res = svc.request(&req(&did, "block_ip", "203.0.113.10", None)).expect("req");
    let after = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0);
    assert_eq!(res.status, "queued_for_agent");
    assert!(!res.dry_run);
    assert_eq!(res.ttl_seconds, DEFAULT_REAL_TTL_SECONDS);
    assert!(res.expires_at_ms >= before + DEFAULT_REAL_TTL_SECONDS * 1000);
    assert!(res.expires_at_ms <= after + DEFAULT_REAL_TTL_SECONDS * 1000);
    let cmds = store.drain_commands(CLIENT);
    assert_eq!(cmds.len(), 1);
    assert!(!cmds[0].dry_run, "ordem real para execucao no SO");
    assert_eq!(cmds[0].expires_at_ms, res.expires_at_ms);
    assert!(cmds[0].decision_signature.starts_with("hmac256:"), "INV-2: assinada");
}

#[test]
fn auto_contain_honors_requested_ttl_and_caps_it() {
    let (svc, did, _store) = service_with_policy("auto_contain");
    let res = svc.request(&req(&did, "block_ip", "203.0.113.11", Some(600))).expect("req");
    assert_eq!(res.status, "queued_for_agent");
    assert_eq!(res.ttl_seconds, 600);
    let res2 = svc.request(&req(&did, "block_ip", "203.0.113.12", Some(999_999_999))).expect("req2");
    assert_eq!(res2.ttl_seconds, MAX_TTL_SECONDS);
}

#[test]
fn no_policy_store_means_dry_run() {
    let (decisions, did) = approved_decision();
    let svc = ContainmentActionService::with_config(
        decisions,
        Arc::new(fcf_core::config::Config::default()),
        DecisionSigner::from_key(KEY),
    );
    let res = svc.request(&req(&did, "block_ip", "203.0.113.13", None)).expect("req");
    assert_eq!(res.status, "dry_run_recorded");
    assert!(res.dry_run);
}

#[test]
fn resolve_ttl_rules() {
    let mut p: HashMap<String, String> = HashMap::new();
    assert_eq!(resolve_ttl_seconds(&p, 3600), 3600);
    p.insert("ttl_seconds".into(), "120".into());
    assert_eq!(resolve_ttl_seconds(&p, 3600), 120);
    p.insert("ttl_seconds".into(), "-5".into());
    assert_eq!(resolve_ttl_seconds(&p, 3600), 3600, "TTL invalido cai no default");
    p.insert("ttl_seconds".into(), "99999999".into());
    assert_eq!(resolve_ttl_seconds(&p, 3600), MAX_TTL_SECONDS);
    let mut p2: HashMap<String, String> = HashMap::new();
    p2.insert("ttl".into(), "45".into());
    assert_eq!(resolve_ttl_seconds(&p2, 0), 45);
}


#[test]
fn kill_switch_enqueues_signed_rollback_order() {
    let (svc, did, store) = service_with_policy("auto_contain");
    let res = svc.request(&req(&did, "block_ip", "198.51.100.55", Some(1800))).expect("req");
    assert_eq!(res.status, "queued_for_agent");
    let action_id = res.action_id.clone();
    // Drena a ordem original (entrega ao agente).
    assert_eq!(store.drain_commands(CLIENT).len(), 1);
    // Kill-switch pelo action_id.
    let rb = svc.rollback(&RollbackRequest {
        action_id: action_id.clone(),
        decision_id: String::new(),
        case_id: String::new(),
        client_id: CLIENT.into(),
        reason: "kill-switch teste p5".into(),
    }).expect("rollback");
    assert_eq!(rb.status, "rollback_recorded");
    assert_eq!(rb.rolled_back, 1);
    // Deve existir exatamente uma ordem rollback_action assinada.
    let cmds = store.drain_commands(CLIENT);
    assert_eq!(cmds.len(), 1);
    let c = &cmds[0];
    assert_eq!(c.action_type, "rollback_action");
    assert_eq!(c.rollback_of, action_id);
    assert!(!c.dry_run);
    assert!(c.decision_signature.starts_with("hmac256:"), "rollback assinado (INV-2)");
    // A assinatura verifica com a MESMA chave/formato da decisão original
    // E com o vínculo INV-2 real (decision|id|client|event do ledger).
    let verifier = DecisionSigner::from_key(KEY);
    assert!(verifier.verify_decision(&c.decision_id, CLIENT, "evt-p5-1", &c.decision_signature));
    assert_eq!(c.event_id, "evt-p5-1", "ordem rollback carrega o event_id original");
}

#[test]
fn kill_switch_on_dry_run_action_enqueues_nothing() {
    let (svc, did, store) = service_with_policy("dry_run");
    let res = svc.request(&req(&did, "block_ip", "203.0.113.20", None)).expect("req");
    assert_eq!(res.status, "dry_run_recorded");
    let _ = store.drain_commands(CLIENT); // ordem de registo
    let rb = svc.rollback(&RollbackRequest {
        action_id: res.action_id.clone(),
        decision_id: String::new(),
        case_id: String::new(),
        client_id: CLIENT.into(),
        reason: "ks dry".into(),
    }).expect("rollback");
    assert_eq!(rb.status, "rollback_recorded");
    assert!(store.drain_commands(CLIENT).is_empty(),
        "ação dry-run nunca foi executada: nada para reverter no SO");
}

// --- Prompt 5 (fecho): aliases granulares + protegido + entrega durável ---

#[test]
fn granular_aliases_are_defensive() {
    for a in ["block_port", "isolate_interface", "suspend_process",
              "kill_process", "quarantine_process"] {
        assert_eq!(action_level(a), Some(ActionLevel::Defensive),
                   "{a} devia ser Defensive");
    }
    assert_eq!(action_level("capture_forensic_snapshot"), Some(ActionLevel::Defensive));
    assert_eq!(action_level("nao_existe"), None);
}

#[test]
fn protected_target_rejects_aliases_but_not_forensic() {
    let (svc, did, store) = service_with_policy("auto_contain");
    // Protege o alvo via snapshot dinâmico do tenant.
    let mut policy = TenantPolicyStored::default();
    policy.client_id = CLIENT.into();
    policy.automation_level = "auto_contain".into();
    policy.protected_assets = vec!["203.0.113.99".into(), "4242".into()];
    policy.revision = 2;
    store.sync_policy(policy, "test:p5-prot").expect("sync");
    for (act, tgt) in [("block_port", "203.0.113.99"), ("isolate_interface", "203.0.113.99"),
                      ("suspend_process", "4242"), ("kill_process", "4242"),
                      ("quarantine_process", "4242")] {
        let res = svc.request(&req(&did, act, tgt, Some(60))).expect("req");
        assert_eq!(res.status, "rejected", "{act} -> {tgt} protegido devia ser recusado");
    }
    // Forense sobre o mesmo alvo protegido NÃO é recusado (leitura).
    let res = svc.request(&req(&did, "capture_forensic_snapshot", "203.0.113.99", None)).expect("req forensic");
    assert_ne!(res.status, "rejected", "forensic sobre protegido devia passar: {res:?}");
}

#[test]
fn aliases_queue_real_orders_in_auto_contain() {
    let (svc, did, store) = service_with_policy("auto_contain");
    for (act, tgt) in [("block_port", "8443"), ("isolate_interface", "eth9"),
                      ("suspend_process", "7777"), ("kill_process", "7778"),
                      ("quarantine_process", "7779")] {
        let res = svc.request(&req(&did, act, tgt, Some(300))).expect("req");
        assert_eq!(res.status, "queued_for_agent", "{act}: {res:?}");
        assert!(!res.dry_run);
    }
    assert_eq!(store.pending_count(CLIENT), 5);
}

#[test]
fn delivered_commands_survive_reopen() {
    let dir = std::env::temp_dir().join(format!("fcf-p5-deliv-{}", uuid::Uuid::new_v4()));
    let cmd = |id: &str| fcf_core::policy_store::PendingCommandRecord {
        action_id: id.into(), decision_id: "dec-x".into(), event_id: "evt-x".into(),
        client_id: CLIENT.into(), action_type: "block_ip".into(), target: "203.0.113.5".into(),
        decision_signature: "hmac256:x".into(), created_at_ms: 1,
        params: HashMap::new(), ttl_seconds: 60, expires_at_ms: 0,
        dry_run: false, rollback_of: String::new(),
    };
    let store = PolicyStore::open(&dir).expect("open 1");
    store.enqueue_command(cmd("act-del-1")).expect("enqueue");
    store.enqueue_command(cmd("act-del-2")).expect("enqueue");
    assert_eq!(store.drain_commands(CLIENT).len(), 2);
    assert!(store.drain_commands(CLIENT).is_empty(), "entregue nao repete na mesma vida");
    drop(store);
    // Reopen (restart do Core): entregas restauradas do disco.
    let store2 = PolicyStore::open(&dir).expect("open 2");
    assert_eq!(store2.pending_count(CLIENT), 0, "entrega duravel restaurada apos reopen");
    assert!(store2.drain_commands(CLIENT).is_empty(), "nada re-entregue apos restart");
    // Comando novo continua a ser entregue exatamente uma vez.
    store2.enqueue_command(cmd("act-del-3")).expect("enqueue 3");
    assert_eq!(store2.drain_commands(CLIENT).len(), 1);
    assert!(store2.drain_commands(CLIENT).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}


