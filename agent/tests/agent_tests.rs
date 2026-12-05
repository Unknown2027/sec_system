//! Testes de integração e unidade do Agente FCF.
//! Valida estritamente que o sensor UEBA é recusado sem consentimento/flag (INV-1).

use fcf_agent::config::AgentConfig;
use fcf_agent::AgentState;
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
    cfg.feature_flags.monitoring.ueba = true;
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
    assert!(!cfg.feature_flags.monitoring.network_traffic);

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
    cfg.feature_flags.monitoring.network_traffic = true;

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

    let mut cfg = AgentConfig::default();
    cfg.watch_paths = vec![dir.to_string_lossy().into_owned()];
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
    assert!(!cfg.feature_flags.monitoring.ueba, "UEBA deve nascer desativada");
    assert!(!cfg.feature_flags.monitoring.dlp, "DLP deve nascer desativado");
    assert!(
        !cfg.feature_flags.monitoring.network_traffic,
        "tráfego de rede deve nascer desativado"
    );
}
