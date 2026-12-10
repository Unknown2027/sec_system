//! Testes de integração e unidade do Agente FCF.
//! Valida estritamente que o sensor UEBA é recusado sem consentimento/flag (INV-1).

use fcf_agent::config::AgentConfig;
use fcf_agent::{consent_ref_is_valid, AgentState};
use fcf_agent::sensors::EndpointSensorEngine;
use std::{env, fs};
use uuid::Uuid;

#[test]
fn test_ueba_sensor_blocked_by_default() {
    let cfg = AgentConfig::default(); // flags de monitorização = false, consent_ref = "null"
    let state = AgentState::new(cfg, "client-test".into(), false);
    let engine = EndpointSensorEngine::new(state);

    let event = engine.collect_ueba_telemetry("alice", "login_unusual_hour");
    assert!(
        event.is_none(),
        "Sensor UEBA deve recusar recolha quando desativado e sem consentimento"
    );
}

#[test]
fn test_ueba_sensor_allowed_with_opt_in() {
    let mut cfg = AgentConfig::default();
    cfg.feature_flags.monitoring.ueba.enabled = true;
    cfg.feature_flags.monitoring.ueba.consent_record_ref = Some("consent-doc-123".into());
    cfg.consent_ref = "consent-doc-123".into();

    let state = AgentState::new(cfg, "client-test".into(), true);
    let engine = EndpointSensorEngine::new(state);

    let event = engine.collect_ueba_telemetry("alice", "login_unusual_hour");
    assert!(
        event.is_some(),
        "Sensor UEBA deve permitir recolha quando flag ueba=true e consent_granted=true"
    );

    let evt = event.unwrap();
    assert_eq!(evt.kind, "ueba_behavioral_event");
    assert_eq!(evt.client_id, "client-test");
}

#[test]
fn test_system_telemetry_collection() {
    let cfg = AgentConfig::default();
    let state = AgentState::new(cfg, "client-test".into(), false);
    let mut engine = EndpointSensorEngine::new(state);

    let events = engine.collect_system_telemetry();
    assert!(!events.is_empty(), "deve recolher pelo menos o heartbeat do sistema");
    assert_eq!(events[0].kind, "endpoint_heartbeat");
}

#[test]
fn test_network_sensor_disabled_by_default() {
    // INV-5: monitorização de tráfego de rede nasce desativada por predefinição.
    let cfg = AgentConfig::default();
    assert!(!cfg.feature_flags.monitoring.network_traffic.enabled);

    let state = AgentState::new(cfg, "client-test".into(), false);
    let mut engine = EndpointSensorEngine::new(state);

    let events = engine.collect_network_telemetry();
    assert!(
        events.is_empty(),
        "sensor de rede não deve recolher sem opt-in explícito na configuração"
    );
}

#[test]
fn test_network_sensor_collects_when_enabled() {
    let mut cfg = AgentConfig::default();
    cfg.feature_flags.monitoring.network_traffic.enabled = true;

    let state = AgentState::new(cfg, "client-test".into(), false);
    let mut engine = EndpointSensorEngine::new(state);

    let events = engine.collect_network_telemetry();
    for evt in &events {
        assert_eq!(evt.kind, "network_traffic");
        assert!(evt.attributes.contains_key("interface"));
        assert!(evt.attributes.contains_key("rx_bytes"));
        assert!(evt.attributes.contains_key("tx_bytes"));
    }
}

#[test]
fn test_file_sensor_detects_created_and_modified() {
    let dir = env::temp_dir().join(format!("fcf-agent-fs-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).expect("criar diretório de teste");

    let cfg = AgentConfig { watch_paths: vec![dir.to_string_lossy().into_owned()], ..Default::default() };
    let state = AgentState::new(cfg, "client-test".into(), false);
    let mut engine = EndpointSensorEngine::new(state);

    // Prime: o primeiro varrimento memoriza o estado sem emitir eventos.
    assert!(
        engine.collect_file_telemetry().is_empty(),
        "prime scan não deve emitir eventos"
    );

    // Criação de ficheiro.
    let file = dir.join("sample.txt");
    fs::write(&file, b"v1").expect("criar ficheiro");
    let created = engine.collect_file_telemetry();
    assert_eq!(created.len(), 1);
    assert_eq!(created[0].kind, "file_change");
    assert_eq!(
        created[0].attributes.get("change").map(String::as_str),
        Some("created")
    );

    // Alteração de ficheiro (tamanho diferente deteta mesmo com mtime igual).
    fs::write(&file, b"v2-with-more-bytes").expect("alterar ficheiro");
    let modified = engine.collect_file_telemetry();
    assert_eq!(modified.len(), 1);
    assert_eq!(
        modified[0].attributes.get("change").map(String::as_str),
        Some("modified")
    );

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_collect_all_includes_heartbeat() {
    let cfg = AgentConfig::default();
    let state = AgentState::new(cfg, "client-test".into(), false);
    let mut engine = EndpointSensorEngine::new(state);

    let events = engine.collect_all();
    assert!(
        events.iter().any(|e| e.kind == "endpoint_heartbeat"),
        "collect_all deve incluir o heartbeat do endpoint"
    );
}

#[test]
fn test_example_agent_config_parses() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/config/agent.yaml");
    let cfg = AgentConfig::from_file(path).expect("agent/config/agent.yaml deve ser válido");

    assert_eq!(cfg.agent_id, "agent-default-01");
    assert!(!cfg.feature_flags.monitoring.ueba.enabled, "UEBA deve nascer desativada");
    assert!(!cfg.feature_flags.monitoring.dlp.enabled, "DLP deve nascer desativado");
    assert!(
        !cfg.feature_flags.monitoring.network_traffic.enabled,
        "tráfego de rede deve nascer desativado"
    );
}

// ---------------------------------------------------------------------------
// Tarefa 5: flags UEBA vs DLP separadas + validação estrita de consent_ref
// ---------------------------------------------------------------------------

fn state_with(ueba: bool, dlp: bool, consent_ref: &str, granted: bool) -> AgentState {
    let mut cfg = AgentConfig::default();
    cfg.feature_flags.monitoring.ueba.enabled = ueba;
    cfg.feature_flags.monitoring.dlp.enabled = dlp;
    cfg.consent_ref = consent_ref.into();
    AgentState::new(cfg, "client-test".into(), granted)
}

#[test]
fn test_dlp_alone_does_not_authorize_ueba_telemetry() {
    // dlp=true, ueba=false, consentimento válido → UEBA continua bloqueado (INV-1).
    let state = state_with(false, true, "consent-doc-123", true);
    assert!(!state.can_monitor_ueba(), "DLP sozinho não autoriza UEBA");
    assert!(state.can_monitor_dlp(), "DLP com opt-in + consentimento é permitido");
    let engine = EndpointSensorEngine::new(state);
    assert!(
        engine.collect_ueba_telemetry("alice", "login_unusual_hour").is_none(),
        "collect_ueba_telemetry deve ser recusado com apenas dlp=true"
    );
}

#[test]
fn test_ueba_alone_does_not_authorize_dlp() {
    // Inverso: ueba=true, dlp=false → DLP bloqueado, UEBA permitido.
    let state = state_with(true, false, "consent-doc-123", true);
    assert!(state.can_monitor_ueba());
    assert!(!state.can_monitor_dlp(), "UEBA sozinho não autoriza DLP");
    let engine = EndpointSensorEngine::new(state);
    assert!(engine.collect_ueba_telemetry("alice", "login_unusual_hour").is_some());
}

#[test]
fn test_invalid_consent_ref_blocks_monitoring() {
    // consent_ref vazio / "null" / só espaços ⇒ sem consentimento, mesmo com flags on.
    for bad in ["", "null", "NULL", "  null  ", "   ", "\t\n"] {
        assert!(!consent_ref_is_valid(bad), "consent_ref {bad:?} deve ser inválido");
        let state = state_with(true, true, bad, true);
        assert!(!state.can_monitor_ueba(), "UEBA bloqueado com consent_ref={bad:?}");
        assert!(!state.can_monitor_dlp(), "DLP bloqueado com consent_ref={bad:?}");
        let engine = EndpointSensorEngine::new(state);
        assert!(
            engine.collect_ueba_telemetry("alice", "activity").is_none(),
            "UEBA recusado com consent_ref={bad:?}"
        );
    }
    assert!(consent_ref_is_valid("consent-doc-123"));
    assert!(consent_ref_is_valid("  consent-doc-123  "), "trim deve aceitar ref com espaços à volta");
}
