//! Prompt 3 — agente: INV-1/INV-5 em `policy_from_core`, `build_agent_info`,
//! e comandos assinados rejeitados/aceites no atuador.

use fcf_agent::actuators::{ActuatorExecutor, ActuatorStatus, CoreDecisionVerifier};
use fcf_agent::config::AgentConfig;
use fcf_agent::sync::{apply_commands, build_agent_info, policy_from_core, SyncedPolicy};
use fcf_agent::AgentState;
use fcf_core::signing::DecisionSigner;
use fcf_core::{AgentCommand, CanaryPolicy, DeceptionPolicy, OptInPolicy, TenantPolicy};

const KEY: &[u8] = b"chave-sync-p3";

fn optin(enabled: bool, consent: &str) -> Option<OptInPolicy> {
    Some(OptInPolicy { enabled, consent_record_ref: consent.into() })
}

fn base_policy() -> TenantPolicy {
    TenantPolicy {
        client_id: "client-test".into(),
        automation_level: "dry_run".into(),
        ueba: optin(true, "consent-1"),
        dlp: optin(true, ""),
        network_traffic: optin(false, "consent-1"),
        protected_assets: vec![],
        canaries: vec![],
        deception: Some(DeceptionPolicy::default()),
        revision: 7,
        updated_at_ms: 0,
    }
}

#[test]
fn policy_from_core_enforces_inv1_consent_gate() {
    let p = policy_from_core(&base_policy());
    assert!(p.ueba_enabled, "enabled + consent valido => ativo");
    assert!(!p.dlp_enabled, "INV-1: enabled sem consent nunca ativa");
    assert!(!p.network_enabled, "disabled mesmo com consent fica desligado");
    assert_eq!(p.revision, 7);
    let mut none = base_policy();
    none.ueba = None;
    assert!(!policy_from_core(&none).ueba_enabled, "opt-in ausente => desligado (INV-5)");
}

#[test]
fn policy_from_core_gates_deception_and_tarpit() {
    let mut pol = base_policy();
    pol.deception = Some(DeceptionPolicy { enabled: true, tarpit: true, tarpit_ports: vec![9999], ..Default::default() });
    pol.canaries = vec![
        CanaryPolicy { id: "c1".into(), kind: "canary_file".into(), target: "/tmp/isca.txt".into(), active: true },
        CanaryPolicy { id: "c2".into(), kind: "canary_file".into(), target: "/tmp/off.txt".into(), active: false },
    ];
    let p = policy_from_core(&pol);
    assert!(p.deception_enabled);
    assert_eq!(p.canary_files.len(), 1, "so canary ativo entra");
    assert_eq!(p.canary_files[0].to_string_lossy(), "/tmp/isca.txt");
    assert!(p.tarpit_ports.contains(&9999));

    let mut off = pol.clone();
    off.deception = Some(DeceptionPolicy::default());
    let p2 = policy_from_core(&off);
    assert!(!p2.deception_enabled && p2.canary_files.is_empty() && p2.tarpit_ports.is_empty(),
        "INV-5: sem deception.enabled nada ativa");
}

#[test]
fn build_agent_info_reports_sensor_states() {
    let mut cfg = AgentConfig::default();
    cfg.agent_id = "ag-test".into();
    let state = AgentState::new(cfg, "client-test".into(), true);
    let pol = SyncedPolicy { revision: 3, ueba_enabled: true, deception_enabled: true, ..Default::default() };
    let info = build_agent_info(&state, &pol);
    assert_eq!(info.agent_id, "ag-test");
    assert_eq!(info.policy_revision, 3);
    assert_eq!(info.sensors.get("ueba").map(|s| s.as_str()), Some("enabled"));
    assert_eq!(info.sensors.get("dlp").map(|s| s.as_str()), Some("disabled"), "consent dado, modulo desligado");
    assert_eq!(info.sensors.get("deception").map(|s| s.as_str()), Some("enabled"));

    let no_consent = AgentState::new(AgentConfig::default(), "client-test".into(), false);
    let info2 = build_agent_info(&no_consent, &SyncedPolicy::default());
    assert_eq!(info2.sensors.get("ueba").map(|s| s.as_str()), Some("blocked_consent"));
}

fn cmd(type_: &str, target: &str, sig: String) -> AgentCommand {
    AgentCommand {
        action_id: "act-1".into(), decision_id: "dec-1".into(), event_id: "evt-1".into(),
        client_id: "client-test".into(), action_type: type_.into(), target: target.into(),
        decision_signature: sig, created_at_ms: 1,
        ..Default::default() // Prompt 5: dry_run=false -> executor local dry-run domina
    }
}

fn executor() -> ActuatorExecutor {
    let state = AgentState::new(AgentConfig::default(), "client-test".into(), false);
    ActuatorExecutor::new(state, std::sync::Arc::new(CoreDecisionVerifier::from_key(KEY)), true)
}

#[test]
fn apply_commands_accepts_signed_and_rejects_forged() {
    let signer = DecisionSigner::from_key(KEY);
    let good = signer.sign_decision("dec-1", "client-test", "evt-1").unwrap();
    let mut ex = executor();
    let (ok, bad) = apply_commands(&mut ex, &[cmd("block_ip", "203.0.113.9", good)]);
    assert_eq!((ok, bad), (1, 0));
    assert_eq!(ex.pending_count(), 1);

    let mut ex2 = executor();
    let (ok2, bad2) = apply_commands(&mut ex2, &[cmd("block_ip", "203.0.113.9", "hmac256:deadbeef".into())]);
    assert_eq!((ok2, bad2), (0, 1), "assinatura forjada rejeitada fail-closed");
    assert_eq!(ex2.rejection_count(), 1);
    assert_eq!(ex2.pending_count(), 0);

    let mut ex3 = executor();
    let (ok3, bad3) = apply_commands(&mut ex3, &[cmd("acao_que_nao_existe", "x", String::new())]);
    assert_eq!((ok3, bad3), (0, 1), "tipo desconhecido ignorado, nunca executado");
    assert_eq!(ex3.execute(&fcf_agent::sync::command_to_actuator(&cmd("block_ip", "1.2.3.4", String::new())).unwrap()).status,
        ActuatorStatus::Rejected, "sem assinatura => rejeitado");
}
