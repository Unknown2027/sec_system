//! Prompt 3 — policy store: revisao monotonica, persistencia JSONL,
//! normalizacao INV-1, registo/listagem de agentes e entrega de comandos.

use fcf_core::policy_store::{
    DeceptionStored, OptInStored, PendingCommandRecord, PolicyStore, TenantPolicyStored,
};
use fcf_core::AgentInfo;
use std::collections::HashMap;

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("fcf-p3-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("criar tmp");
    dir
}

fn optin(enabled: bool, consent: &str) -> OptInStored {
    OptInStored { enabled, consent_record_ref: consent.to_string() }
}

fn stored(client: &str, revision: u64, ueba: OptInStored) -> TenantPolicyStored {
    let mut optins = HashMap::new();
    optins.insert("ueba".to_string(), ueba);
    optins.insert("dlp".to_string(), OptInStored::default());
    optins.insert("network_traffic".to_string(), OptInStored::default());
    TenantPolicyStored {
        client_id: client.to_string(),
        automation_level: "dry_run".to_string(),
        optins,
        protected_assets: vec!["dc01".to_string()],
        canaries: vec![],
        deception: DeceptionStored::default(),
        revision,
        updated_at_ms: 0,
    }
}

fn agent(id: &str, client: &str) -> AgentInfo {
    let mut sensors = HashMap::new();
    sensors.insert("ueba".to_string(), "enabled".to_string());
    AgentInfo {
        agent_id: id.into(), client_id: client.into(),
        os: "linux".into(), version: "0.1".into(), status: "online".into(),
        sensors, last_seen_ms: 0, registered_at_ms: 0, policy_revision: 2,
    }
}

#[test]
fn sync_assigns_monotonic_revision_and_rejects_stale() {
    let s = PolicyStore::new_memory();
    let o1 = s.sync_policy(stored("t1", 0, optin(true, "consent-1")), "api:posture_update").unwrap();
    assert_eq!(o1.status, "synced");
    assert_eq!(o1.revision, 1);
    let o2 = s.sync_policy(stored("t1", 0, optin(true, "consent-1")), "api:optin_update").unwrap();
    assert_eq!(o2.revision, 2, "revision 0 => vigente+1");
    let stale = s.sync_policy(stored("t1", 1, optin(false, "")), "api:replay").unwrap();
    assert_eq!(stale.status, "stale_revision");
    assert_eq!(stale.revision, 2, "vigente nao muda em stale");
    assert_eq!(s.optin("t1", "ueba"), Some((true, true)));
    assert_eq!(s.policy("t1").unwrap().revision, 2);
}

#[test]
fn sync_normalizes_optin_without_valid_consent() {
    let s = PolicyStore::new_memory();
    s.sync_policy(stored("t1", 0, optin(true, "")), "api").unwrap();
    assert_eq!(s.optin("t1", "ueba"), Some((false, false)), "INV-1: sem consent persiste desligado");
    let s2 = PolicyStore::new_memory();
    s2.sync_policy(stored("t1", 0, optin(true, "null")), "api").unwrap();
    assert_eq!(s2.optin("t1", "ueba"), Some((false, false)), "consent 'null' invalido");
    let s3 = PolicyStore::new_memory();
    s3.sync_policy(stored("t1", 0, optin(true, "consent-real")), "api").unwrap();
    assert_eq!(s3.optin("t1", "ueba"), Some((true, true)));
    assert!(s3.optin("tenant-desconhecido", "ueba").is_none(), "sem snapshot => None (fallback YAML/INV-5)");
}

#[test]
fn policy_and_agents_survive_reopen() {
    let dir = tmpdir("reopen");
    {
        let s = PolicyStore::open(&dir).expect("open");
        s.sync_policy(stored("t1", 0, optin(true, "consent-1")), "api:posture_update").unwrap();
        s.register_agent(&agent("ag-1", "t1")).unwrap();
        s.register_agent(&agent("ag-2", "t2")).unwrap();
    }
    let s2 = PolicyStore::open(&dir).expect("reopen");
    assert_eq!(s2.policy("t1").map(|p| p.revision), Some(1));
    assert_eq!(s2.optin("t1", "ueba"), Some((true, true)));
    let all = s2.list_agents("");
    assert_eq!(all.len(), 2);
    let only_t1 = s2.list_agents("t1");
    assert_eq!(only_t1.len(), 1);
    assert_eq!(only_t1[0].agent_id, "ag-1");
    assert!(only_t1[0].registered_at_ms > 0);
    assert!(only_t1[0].last_seen_ms > 0);
    let _ = std::fs::remove_dir_all(&dir);
}

fn cmd(action_id: &str, client: &str) -> PendingCommandRecord {
    PendingCommandRecord {
        action_id: action_id.into(), decision_id: "dec-1".into(), event_id: "evt-1".into(),
        client_id: client.into(), action_type: "block_ip".into(), target: "203.0.113.9".into(),
        decision_signature: "hmac256:abc".into(), created_at_ms: 1,
        // Prompt 5: campos novos com defaults seguros (dry-run legado).
        params: Default::default(), ttl_seconds: 1800, expires_at_ms: 0,
        dry_run: true, rollback_of: String::new(),
    }
}

#[test]
fn commands_delivered_once_and_tenant_scoped() {
    let s = PolicyStore::new_memory();
    s.enqueue_command(cmd("act-1", "t1")).unwrap();
    s.enqueue_command(cmd("act-2", "t2")).unwrap();
    assert_eq!(s.pending_count("t1"), 1);
    let got = s.drain_commands("t1");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].action_id, "act-1");
    assert_eq!(got[0].decision_signature, "hmac256:abc");
    assert!(s.drain_commands("t1").is_empty(), "at-least-once: entregue nao repete");
    assert_eq!(s.pending_count("t2"), 1, "outro tenant nao foi consumido");
    assert_eq!(s.drain_commands("t2").len(), 1);
}

#[test]
fn register_agent_updates_seen_and_preserves_registration() {
    let s = PolicyStore::new_memory();
    let r1 = s.register_agent(&agent("ag-1", "t1")).unwrap();
    assert!(r1.registered_at_ms > 0 && r1.last_seen_ms > 0);
    let mut a2 = agent("ag-1", "t1");
    a2.status = "degraded".into();
    let r2 = s.register_agent(&a2).unwrap();
    assert_eq!(r2.registered_at_ms, r1.registered_at_ms, "registo original preservado");
    assert_eq!(r2.status, "degraded");
    assert_eq!(s.list_agents("t1").len(), 1, "upsert por (agent_id, client_id)");
}

