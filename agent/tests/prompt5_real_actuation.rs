//! Prompt 5 — testes unitários/integração com mock de SO:
//!  INV-2 fail-closed antes do SO; dry_run Core vs real; kill-switch
//!  rollback_action; expiração por TTL; validação anti-reuse; tarpit real
//!  em loopback (Tokio).

use fcf_agent::actuators::{
    ActuatorAction, ActuatorExecutor, ActuatorRequest, ActuatorStatus, CoreDecisionVerifier,
};
use fcf_agent::config::AgentConfig;
use fcf_agent::deception::{spawn_tarpit_listeners, TarpitConfig};
use fcf_agent::os_actuator::{validate_iface, validate_ip, validate_port, MockOsActuator};
use fcf_agent::sync::command_to_actuator;
use fcf_agent::AgentState;
use fcf_core::signing::DecisionSigner;
use fcf_core::{AgentCommand, Severity};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

const KEY: &[u8] = b"chave-prompt5-teste";
const CLIENT: &str = "client-p5";

fn signer() -> DecisionSigner { DecisionSigner::from_key(KEY) }
fn sig(dec: &str, evt: &str) -> String {
    signer().sign_decision(dec, CLIENT, evt).unwrap()
}

fn signed_req(action: ActuatorAction, action_id: &str, dec: &str, evt: &str) -> ActuatorRequest {
    ActuatorRequest {
        action,
        action_id: action_id.into(),
        decision_id: dec.into(),
        client_id: CLIENT.into(),
        event_id: evt.into(),
        decision_signature: sig(dec, evt),
        ..Default::default()
    }
}

fn executor_with(os: Arc<MockOsActuator>, local_dry: bool) -> ActuatorExecutor {
    let mut cfg = AgentConfig::default();
    cfg.actuators_dry_run = local_dry;
    cfg.quarantine_dir = std::env::temp_dir().join("fcf-p5-quar").to_string_lossy().into_owned();
    let state = AgentState::new(cfg, CLIENT.into(), false);
    ActuatorExecutor::with_os(
        state,
        Arc::new(CoreDecisionVerifier::from_key(KEY)),
        local_dry,
        os,
    )
}

#[test]
fn forged_signature_never_touches_os() {
    let os = Arc::new(MockOsActuator::new());
    let mut ex = executor_with(os.clone(), false);
    let mut req = signed_req(ActuatorAction::BlockIp("203.0.113.9".into()), "a1", "d1", "e1");
    req.decision_signature = "hmac256:deadbeef".into();
    req.dry_run = false;
    let out = ex.execute(&req);
    assert_eq!(out.status, ActuatorStatus::Rejected);
    assert_eq!(out.rejection_reason.as_deref(), Some("signature_invalid"));
    assert_eq!(os.calls_count(), 0, "INV-2: nada toca no SO sem assinatura válida");
}

#[test]
fn missing_signature_rejected_before_os() {
    let os = Arc::new(MockOsActuator::new());
    let mut ex = executor_with(os.clone(), false);
    let mut req = signed_req(ActuatorAction::KillProcess("4242".into()), "a2", "d2", "e2");
    req.decision_signature = String::new();
    req.dry_run = false;
    let out = ex.execute(&req);
    assert_eq!(out.status, ActuatorStatus::Rejected);
    assert_eq!(out.rejection_reason.as_deref(), Some("signature_missing"));
    assert_eq!(os.calls_count(), 0);
}

#[test]
fn unsigned_key_rejected_fail_closed() {
    let state = AgentState::new(AgentConfig::default(), CLIENT.into(), false);
    let os = Arc::new(MockOsActuator::new());
    let mut ex = ActuatorExecutor::with_os(
        state,
        Arc::new(CoreDecisionVerifier(DecisionSigner::disabled())),
        false,
        os.clone(),
    );
    let mut req = signed_req(ActuatorAction::BlockIp("203.0.113.9".into()), "a3", "d3", "e3");
    req.dry_run = false;
    let out = ex.execute(&req);
    assert_eq!(out.status, ActuatorStatus::Rejected);
    assert_eq!(os.calls_count(), 0);
}

#[test]
fn dry_run_core_order_records_without_os() {
    let os = Arc::new(MockOsActuator::new());
    let mut ex = executor_with(os.clone(), false);
    let req = signed_req(ActuatorAction::BlockIp("203.0.113.9".into()), "a4", "d4", "e4");
    let out = ex.execute(&req);
    assert_eq!(out.status, ActuatorStatus::DryRunRecorded);
    assert!(out.dry_run);
    assert_eq!(os.calls_count(), 0, "ordem dry-run do Core nunca executa");
    assert_eq!(ex.pending_count(), 1);
}

#[test]
fn local_lock_forces_dry_run_even_for_real_core_order() {
    let os = Arc::new(MockOsActuator::new());
    let mut ex = executor_with(os.clone(), true);
    let mut req = signed_req(ActuatorAction::BlockIp("203.0.113.9".into()), "a5", "d5", "e5");
    req.dry_run = false;
    let out = ex.execute(&req);
    assert_eq!(out.status, ActuatorStatus::DryRunRecorded);
    assert_eq!(os.calls_count(), 0, "trava local prevalece sobre auto_contain");
}

#[test]
fn real_block_ip_executes_and_rollback_unblocks() {
    let os = Arc::new(MockOsActuator::new());
    let mut ex = executor_with(os.clone(), false);
    let mut req = signed_req(ActuatorAction::BlockIp("203.0.113.9".into()), "a6", "d6", "e6");
    req.dry_run = false;
    let out = ex.execute(&req);
    assert_eq!(out.status, ActuatorStatus::Executed);
    assert_eq!(os.calls(), vec!["block_ip:203.0.113.9".to_string()]);
    assert!(ex.rollback_action("a6"));
    assert_eq!(
        os.calls(),
        vec!["block_ip:203.0.113.9".to_string(), "unblock_ip:203.0.113.9".to_string()]
    );
    assert_eq!(ex.pending_count(), 0);
    assert!(!ex.rollback_action("a6"), "rollback idempotente");
}

#[test]
fn real_block_port_parses_proto() {
    let os = Arc::new(MockOsActuator::new());
    let mut ex = executor_with(os.clone(), false);
    let mut req = signed_req(ActuatorAction::BlockPort("443/tcp".into()), "a7", "d7", "e7");
    req.dry_run = false;
    let out = ex.execute(&req);
    assert_eq!(out.status, ActuatorStatus::Executed);
    assert_eq!(os.calls(), vec!["block_port:443/tcp".to_string()]);
    assert!(ex.rollback_action("a7"));
    assert!(os.calls().contains(&"unblock_port:443/tcp".to_string()));
}

#[test]
fn real_isolate_interface_roundtrip() {
    let os = Arc::new(MockOsActuator::new());
    let mut ex = executor_with(os.clone(), false);
    let mut req = signed_req(ActuatorAction::IsolateInterface("eth0".into()), "a8", "d8", "e8");
    req.dry_run = false;
    let out = ex.execute(&req);
    assert_eq!(out.status, ActuatorStatus::Executed);
    assert_eq!(os.calls(), vec!["isolate_interface:eth0".to_string()]);
    assert!(ex.rollback_action("a8"));
    assert!(os.calls().contains(&"deisolate_interface:eth0".to_string()));
}

#[test]
fn real_suspend_resume_roundtrip() {
    let os = Arc::new(MockOsActuator::new());
    let mut ex = executor_with(os.clone(), false);
    let mut params = std::collections::HashMap::new();
    params.insert("pid".into(), "4242".into());
    params.insert("start_time".into(), "12345".into());
    let mut req = signed_req(ActuatorAction::SuspendProcess("4242".into()), "a9", "d9", "e9");
    req.dry_run = false;
    req.params = params;
    let out = ex.execute(&req);
    assert_eq!(out.status, ActuatorStatus::Executed);
    assert_eq!(os.calls(), vec!["suspend_process:4242:12345".to_string()]);
    assert!(ex.rollback_action("a9"));
    assert!(os.calls().contains(&"resume_process:4242:12345".to_string()));
}

#[test]
fn real_quarantine_roundtrip_uses_sidecar() {
    let os = Arc::new(MockOsActuator::new());
    let mut ex = executor_with(os.clone(), false);
    let mut params = std::collections::HashMap::new();
    params.insert("pid".into(), "777".into());
    params.insert("start_time".into(), "999".into());
    let mut req = signed_req(ActuatorAction::QuarantineProcess("777".into()), "a10", "d10", "e10");
    req.dry_run = false;
    req.params = params;
    let out = ex.execute(&req);
    assert_eq!(out.status, ActuatorStatus::Executed);
    assert_eq!(out.sha256.as_deref(), Some("mock-sha256"));
    assert!(out.artifact_path.is_some(), "sidecar de reversão registado");
    assert!(ex.rollback_action("a10"));
    assert!(os.calls().iter().any(|c| c.starts_with("dequarantine_process:")));
}

#[test]
fn os_failure_is_audited_and_not_ledgered() {
    let os = Arc::new(MockOsActuator::new());
    *os.fail_next.lock() = Some("nft: permission denied".into());
    let mut ex = executor_with(os.clone(), false);
    let mut req = signed_req(ActuatorAction::BlockIp("203.0.113.9".into()), "a11", "d11", "e11");
    req.dry_run = false;
    let out = ex.execute(&req);
    assert_eq!(out.status, ActuatorStatus::Failed);
    assert_eq!(ex.pending_count(), 0, "falha de SO não entra no ledger");
    assert_eq!(ex.failures().len(), 1);
    assert!(ex.failures()[0].2.contains("permission denied"));
}

#[test]
fn kill_switch_order_reverts_real_action() {
    let os = Arc::new(MockOsActuator::new());
    let mut ex = executor_with(os.clone(), false);
    let mut req = signed_req(ActuatorAction::BlockIp("198.51.100.9".into()), "act-real", "d12", "e12");
    req.dry_run = false;
    assert_eq!(ex.execute(&req).status, ActuatorStatus::Executed);
    // Ordem kill-switch assinada (rollback_of = act-real).
    let mut ks = signed_req(ActuatorAction::BlockIp("198.51.100.9".into()), "ks-1", "d12", "e12");
    ks.dry_run = false;
    ks.rollback_of = "act-real".into();
    let out = ex.execute(&ks);
    assert_eq!(out.status, ActuatorStatus::RolledBack);
    assert_eq!(ex.pending_count(), 0);
    assert!(os.calls().contains(&"unblock_ip:198.51.100.9".to_string()));
    // Idempotente: segundo kill-switch não é erro.
    let out2 = ex.execute(&ks);
    assert_eq!(out2.status, ActuatorStatus::RolledBack);
}

#[test]
fn ttl_expiry_auto_rollbacks() {
    let os = Arc::new(MockOsActuator::new());
    let mut ex = executor_with(os.clone(), false);
    let mut req = signed_req(ActuatorAction::BlockIp("203.0.113.77".into()), "a13", "d13", "e13");
    req.dry_run = false;
    req.ttl_seconds = 60;
    req.expires_at_ms = 1_700_000_000_000;
    let out = ex.execute(&req);
    assert_eq!(out.status, ActuatorStatus::Executed);
    assert_eq!(out.expires_at_ms, 1_700_000_000_000);
    // Antes da expiração: nada.
    assert!(ex.expire_elapsed(1_699_999_999_999).is_empty());
    assert_eq!(ex.pending_count(), 1);
    // Depois: reverte automaticamente.
    let reverted = ex.expire_elapsed(1_700_000_000_001);
    assert_eq!(reverted, vec!["a13".to_string()]);
    assert_eq!(ex.pending_count(), 0);
    assert!(os.calls().contains(&"unblock_ip:203.0.113.77".to_string()));
    assert!(ex.rolled_back_log.iter().any(|(_, r)| r == "ttl-expired"));
}


#[test]
fn forensic_capture_real_returns_artifact() {
    let os = Arc::new(MockOsActuator::new());
    let mut ex = executor_with(os.clone(), false);
    let mut req = signed_req(
        ActuatorAction::CaptureForensicSnapshot("caso-42".into()),
        "a14", "d14", "e14",
    );
    req.dry_run = false;
    let out = ex.execute(&req);
    assert_eq!(out.status, ActuatorStatus::Executed);
    assert!(out.artifact_path.is_some());
    assert_eq!(out.sha256.as_deref(), Some("mock-sha256"));
    assert!(os.calls().contains(&"capture_forensic_snapshot:caso-42".to_string()));
}

#[test]
fn validation_helpers_reject_garbage() {
    assert!(validate_ip("203.0.113.9").is_ok());
    assert!(validate_ip("2001:db8::1").is_ok());
    assert!(validate_ip("203.0.113.9; rm -rf /").is_err());
    assert!(validate_ip("").is_err());
    assert!(validate_ip("999.1.1.1").is_err());
    assert_eq!(validate_port("443", "tcp").unwrap(), ("443".into(), "tcp".into()));
    assert_eq!(validate_port("80-90", "udp").unwrap().0, "80-90");
    assert!(validate_port("0", "tcp").is_err());
    assert!(validate_port("abc", "tcp").is_err());
    assert!(validate_port("443", "icmp").is_err());
    assert_eq!(validate_iface("eth0").unwrap(), "eth0");
    assert!(validate_iface("eth0;id").is_err());
    assert!(validate_iface("").is_err());
}

#[test]
fn mock_validates_before_recording() {
    use fcf_agent::os_actuator::OsActuator as _;
    let os = MockOsActuator::new();
    assert!(os.block_ip("não-é-ip").is_err());
    assert_eq!(os.calls_count(), 0, "input inválido nem chega à chamada registada");
    assert!(os.block_ip("203.0.113.9").is_ok());
    assert_eq!(os.calls_count(), 1);
}

#[test]
fn agent_command_rollback_maps_to_kill_switch() {
    let mut p = std::collections::HashMap::new();
    p.insert("ttl_seconds".into(), "1800".into());
    let cmd = AgentCommand {
        action_id: "ks-9".into(), decision_id: "d15".into(), event_id: String::new(),
        client_id: CLIENT.into(), action_type: "rollback_action".into(),
        target: "203.0.113.9".into(), decision_signature: sig("d15", ""),
        created_at_ms: 1, params: p, ttl_seconds: 0, expires_at_ms: 0,
        dry_run: false, rollback_of: "act-orig".into(),
    };
    let req = command_to_actuator(&cmd).expect("rollback_action deve mapear");
    assert_eq!(req.rollback_of, "act-orig");
    assert!(!req.dry_run);
    assert_eq!(req.params.get("ttl_seconds").map(|s| s.as_str()), Some("1800"));
}

#[test]
fn agent_command_real_propagates_params_and_expiry() {
    let mut p = std::collections::HashMap::new();
    p.insert("pid".into(), "4242".into());
    let cmd = AgentCommand {
        action_id: "act-16".into(), decision_id: "d16".into(), event_id: "e16".into(),
        client_id: CLIENT.into(), action_type: "block_ip".into(),
        target: "203.0.113.16".into(), decision_signature: sig("d16", "e16"),
        created_at_ms: 5, params: p, ttl_seconds: 900, expires_at_ms: 1_700_000_900_000,
        dry_run: false, rollback_of: String::new(),
    };
    let req = command_to_actuator(&cmd).expect("block_ip deve mapear");
    assert!(!req.dry_run);
    assert_eq!(req.ttl_seconds, 900);
    assert_eq!(req.expires_at_ms, 1_700_000_900_000);
    assert_eq!(req.params.get("pid").map(|s| s.as_str()), Some("4242"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tarpit_listener_holds_peer_and_emits_hit() {
    // Porta efémera via bind 0 não é suportada nesta API (portas fixas):
    // usa uma porta alta improvável de colisão.
    let port = 18765u16;
    let cfg = TarpitConfig {
        bind_addr: "127.0.0.1".into(),
        max_connections: 4,
        drip_interval_ms: 80,
        drip_bytes: 8,
        hold_secs: 2,
        hit_cooldown_secs: 60,
    };
    let mut handle = match spawn_tarpit_listeners(&[port], CLIENT, "agent-p5", cfg).await {
        Ok(h) => h,
        Err(e) => { eprintln!("tarpit indisponível neste ambiente: {e:#}"); return; }
    };
    let mut rx = handle.event_rx.take().expect("canal de eventos");

    // Cliente conecta e deve receber bytes lentos (drip) sem enviar nada.
    let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).await
        .expect("connect ao tarpit");
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await
        .expect("timeout à espera do drip")
        .expect("leitura do drip");
    assert!(n > 0, "tarpit deve segurar com bytes lentos");

    // canary_hit emitido com a forma proto correta.
    let hit = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await
        .expect("timeout do hit")
        .expect("hit presente");
    assert_eq!(hit.kind, "canary_hit");
    assert_eq!(hit.severity, Severity::Critical as i32);
    assert_eq!(hit.dst_port, port as u32);
    assert_eq!(hit.canary_id, format!("tarpit-{port}"));
    assert!(hit.src_port > 0);

    handle.shutdown().await;
    drop(stream);
}
