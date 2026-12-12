//! Testes do Passo 3: deception (canários), metadados CGNAT/LAN,
//! atuadores (assinatura HMAC real do Core) e dry-run/rollback.

use fcf_agent::actuators::{
    ActuatorAction, ActuatorExecutor, ActuatorRequest, ActuatorStatus, CoreDecisionVerifier,
};
use fcf_agent::config::AgentConfig;
use fcf_agent::deception::{decode_ip, CanarySpec, DeceptionSensor};
use fcf_agent::sensors::{read_connections, EndpointSensorEngine};
use fcf_agent::AgentState;
use fcf_core::signing::DecisionSigner;
use fcf_core::Severity;
use std::{env, fs};
use uuid::Uuid;

fn opt_in_state(mut cfg: AgentConfig) -> AgentState {
    cfg.feature_flags.monitoring.network_traffic.enabled = true;
    cfg.feature_flags.monitoring.network_traffic.consent_record_ref = Some("consent-doc-123".into());
    cfg.consent_ref = "consent-doc-123".into();
    AgentState::new(cfg, "client-test".into(), true)
}

#[test]
fn canary_touch_generates_critical_with_exact_id() {
    let dir = env::temp_dir().join(format!("fcf-canary-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("segredo-salarial.txt");
    fs::write(&path, b"isca").unwrap();
    let mut sensor = DeceptionSensor::new(
        vec![CanarySpec { path: path.clone(), canary_id: "canary-salarial-001".into() }],
        vec![], "client-test".into(), "agent-test".into(),
    );
    assert!(sensor.collect_hits().is_empty(), "pré-existente não deve disparar");
    fs::write(&path, b"isca-tocada-pelo-atacante").unwrap();
    let hits = sensor.collect_hits();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].kind, "canary_hit");
    assert_eq!(hits[0].severity, Severity::Critical as i32);
    assert_eq!(hits[0].canary_id, "canary-salarial-001");
    assert!(hits[0].timestamp_utc_ms > 0);
    assert!(sensor.collect_hits().is_empty(), "sem novo toque não repete");
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn canary_created_after_start_also_alerts() {
    let dir = env::temp_dir().join(format!("fcf-canary2-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("novo.txt");
    let mut sensor = DeceptionSensor::new(
        vec![CanarySpec { path: path.clone(), canary_id: "canary-novo-002".into() }],
        vec![], "client-test".into(), "agent-test".into(),
    );
    assert!(sensor.collect_hits().is_empty(), "ausente não dispara");
    fs::write(&path, b"plantado-depois").unwrap();
    let hits = sensor.collect_hits();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].canary_id, "canary-novo-002");
    fs::remove_dir_all(&dir).ok();
}


#[test]
fn network_events_carry_cgnat_tuple_and_lan_context() {
    assert_eq!(decode_ip("0100007F").as_deref(), Some("127.0.0.1"));
    assert_eq!(decode_ip("00FFFFFF").as_deref(), Some("255.255.255.0"));
    if !cfg!(target_os = "linux") { return; }
    let state = opt_in_state(AgentConfig::default());
    let mut engine = EndpointSensorEngine::new(state);
    let conns = read_connections();
    let events = engine.collect_connection_telemetry();
    let with_tuple: Vec<_> = events.iter().filter(|e| !e.src_ip.is_empty() && e.src_port > 0).collect();
    // As ligações mudam entre leituras: não exigir contagem exata, apenas que
    // toda a ligação com peer real tenha telemetria completa e nada a mais.
    assert!(with_tuple.len() <= conns.len());
    if conns.iter().any(|c| c.remote_port > 0) {
        assert!(!with_tuple.is_empty(), "deve haver telemetria das ligações ativas");
    }
    for e in &with_tuple {
        assert_eq!(e.kind, "network_traffic");
        assert!(!e.protocol.is_empty());
        assert!(e.timestamp_utc_ms > 0, "timestamp_utc_ms obrigatório");
        assert!(!e.dst_ip.is_empty() && e.dst_port > 0);
    }
    let off = AgentState::new(AgentConfig::default(), "client-test".into(), false);
    let mut engine_off = EndpointSensorEngine::new(off);
    assert!(engine_off.collect_connection_telemetry().is_empty());
}

fn mk_req(signer: &DecisionSigner, did: &str, evt: &str, action: ActuatorAction) -> ActuatorRequest {
    ActuatorRequest {
        action,
        action_id: Uuid::new_v4().to_string(),
        decision_id: did.into(),
        client_id: "client-test".into(),
        event_id: evt.into(),
        decision_signature: signer.sign_decision(did, "client-test", evt).unwrap_or_default(),
        ..Default::default() // Prompt 5: dry_run=true por omissão (legado)
    }
}

#[test]
fn actuator_rejects_unsigned_and_forged_commands() {
    let signer = DecisionSigner::from_key(b"chave-de-teste-passo3");
    let did = Uuid::new_v4().to_string();
    let blk = || ActuatorAction::BlockIp("203.0.113.9".into());
    let state = AgentState::new(AgentConfig::default(), "client-test".into(), false);
    let mut exec = ActuatorExecutor::new(state,
        std::sync::Arc::new(CoreDecisionVerifier::from_key(b"chave-de-teste-passo3")), true);

    let mut r = mk_req(&signer, &did, "evt-1", blk()); r.decision_id = String::new();
    assert_eq!(exec.execute(&r).status, ActuatorStatus::Rejected);
    let mut r = mk_req(&signer, &did, "evt-1", blk()); r.decision_signature = String::new();
    assert_eq!(exec.execute(&r).status, ActuatorStatus::Rejected);
    let mut r = mk_req(&signer, &did, "evt-1", blk()); r.decision_signature = "hmac256:deadbeef".into();
    assert_eq!(exec.execute(&r).status, ActuatorStatus::Rejected);
    let mut r = mk_req(&signer, &did, "evt-1", blk()); r.client_id = "tenant-atacante".into();
    assert_eq!(exec.execute(&r).status, ActuatorStatus::Rejected);
    assert_eq!(exec.rejection_count(), 4, "todas as rejeições auditadas");
    assert_eq!(exec.pending_count(), 0);

    let out = exec.execute(&mk_req(&signer, &did, "evt-1", blk()));
    assert_eq!(out.status, ActuatorStatus::DryRunRecorded);
    assert!(out.dry_run);
    assert_eq!(out.rollback_plan, vec!["unblock_ip:203.0.113.9".to_string()]);
    assert_eq!(exec.pending_count(), 1);
}

#[test]
fn actuator_without_configured_key_is_fail_closed() {
    let state = AgentState::new(AgentConfig::default(), "client-test".into(), false);
    let mut exec = ActuatorExecutor::new(state,
        std::sync::Arc::new(CoreDecisionVerifier(DecisionSigner::disabled())), true);
    let req = ActuatorRequest {
        action: ActuatorAction::KillProcess("4242".into()),
        action_id: Uuid::new_v4().to_string(),
        decision_id: Uuid::new_v4().to_string(),
        client_id: "client-test".into(), event_id: "evt-1".into(),
        decision_signature: String::new(),
        ..Default::default()
    };
    let out = exec.execute(&req);
    assert_eq!(out.status, ActuatorStatus::Rejected);
    assert_eq!(out.rejection_reason.as_deref(), Some("signature_missing"));
}

#[test]
fn actuator_dry_run_and_idempotent_rollback() {
    let signer = DecisionSigner::from_key(b"chave-rollback");
    let did = Uuid::new_v4().to_string();
    let action = ActuatorAction::parse("capture_forensic_snapshot", "caso-42").unwrap();
    assert_eq!(action.core_name(), "capture_forensic_snapshot");
    let mut req = mk_req(&signer, &did, "evt-rb", action);
    req.action_id = "act-rb-1".into();
    let state = AgentState::new(AgentConfig::default(), "client-test".into(), false);
    let mut exec = ActuatorExecutor::new(state,
        std::sync::Arc::new(CoreDecisionVerifier::from_key(b"chave-rollback")), true);
    let out = exec.execute(&req);
    assert_eq!(out.status, ActuatorStatus::DryRunRecorded);
    assert_eq!(out.rollback_plan, vec!["discard_snapshot:caso-42".to_string()]);
    assert!(exec.rollback_action("act-rb-1"));
    assert!(!exec.rollback_action("act-rb-1"), "rollback é idempotente");
    assert_eq!(exec.pending_count(), 0);
    assert!(exec.rollback_all().is_empty());
}
