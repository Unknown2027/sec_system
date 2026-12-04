//! Testes de integração e unidade do Agente FCF.
//! Valida estritamente que o sensor UEBA é recusado sem consentimento/flag (INV-1).

use fcf_agent::config::AgentConfig;
use fcf_agent::AgentState;
use fcf_agent::sensors::EndpointSensorEngine;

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
