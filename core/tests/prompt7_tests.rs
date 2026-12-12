//! Prompt 7 — motor de regras dinâmico: YAML, validação, hot-reload, Sigma.

use fcf_core::rules::{builtin_rules, parse_rules_yaml, sigma_yaml_to_rule, RuleEngine};
use fcf_core::NormalizedEvent;
use std::collections::HashMap;

fn ev(kind: &str, sev: i32, payload: &str) -> NormalizedEvent {
    NormalizedEvent {
        event_id: "e1".into(),
        client_id: "c1".into(),
        kind: kind.into(),
        source: "agent".into(),
        severity: sev,
        attributes: HashMap::new(),
        payload: payload.into(),
        ..Default::default()
    }
}

#[test]
fn builtin_has_at_least_25_rules_and_covers_examples() {
    let rules = builtin_rules();
    assert!(rules.len() >= 25, "builtin deve ter >=25 regras, tem {}", rules.len());
    let ids: Vec<&str> = rules.iter().map(|r| r.id.as_str()).collect();
    for want in [
        "mimikatz-sekurlsa",
        "reverse-shell-netcat",
        "ransomware-burst",
        "lateral-psexec",
        "c2-beaconing",
        "dns-exfiltration",
        "https-exfiltration",
        "ti-known-malicious",
        "canary-touch",
    ] {
        assert!(ids.contains(&want), "regra {want} em falta no builtin");
    }
    assert!(rules.iter().filter(|r| !r.ttps.is_empty()).count() >= 20);
}

#[test]
fn builtin_matches_credential_dumping_and_c2() {
    let eng = RuleEngine::default();
    let dump = eng.evaluate(&ev("process_anomaly", 2, "sekurlsa::logonpasswords mimikatz"));
    assert!(dump.approved && dump.matched_rule_id.as_deref() == Some("mimikatz-sekurlsa"), "{dump:?}");
    assert!(dump.ttps.contains(&"T1003.001".to_string()));
    assert_eq!(dump.attack_stage, "credential-access");

    let c2 = eng.evaluate(&ev("network_traffic", 1, "periodic beacon to 203.0.113.5"));
    assert!(c2.approved, "{c2:?}");
    assert!(c2.ttps.contains(&"T1071".to_string()));

    let benign = eng.evaluate(&ev("endpoint_heartbeat", 0, "ok"));
    assert!(!benign.approved, "heartbeat INFO não deve aprovar: {benign:?}");
}

#[test]
fn cidr_port_canary_attribute_operators() {
    let yaml = r#"
rules:
  - id: r1
    match:
      kind: network_traffic
      min_severity: warning
      src_ip_cidr: ["203.0.113.0/24"]
      dst_port: [445]
      attributes:
        process: { contains: SMB }
        parent: { regex: "(?i)services" }
    ttps: ["T1021.002"]
    attack_stage: lateral-movement
    confidence: 0.9
    weight: 1.0
  - id: r2
    match:
      canary: true
      payload: { startswith: "canary touched" }
    ttps: ["T1189"]
    attack_stage: initial-access
    confidence: 0.9
"#;
    let eng = RuleEngine::from_yaml_str(yaml).expect("yaml válido");
    let mut e = ev("network_traffic", 1, "x");
    e.src_ip = "203.0.113.9".into();
    e.dst_port = 445;
    e.attributes.insert("process".into(), "smbclient".into());
    e.attributes.insert("parent".into(), "Services".into());
    let out = eng.evaluate(&e);
    assert!(out.approved && out.matched_rule_id.as_deref() == Some("r1"), "{out:?}");
    e.src_ip = "198.51.100.9".into();
    assert!(!eng.evaluate(&e).approved);
    let mut c = ev("canary_hit", 1, "canary touched file");
    c.canary_id = "can-1".into();
    assert_eq!(eng.evaluate(&c).matched_rule_id.as_deref(), Some("r2"));
}

#[test]
fn validation_rejects_bad_rules() {
    let bad_conf = "rules:\n  - id: x\n    match: {kind: anomaly}\n    confidence: 1.5\n";
    assert!(parse_rules_yaml(bad_conf).is_err(), "confidence>1 deve falhar");
    let dup = "rules:\n  - id: x\n    match: {kind: anomaly}\n    confidence: 0.9\n  - id: x\n    match: {kind: anomaly}\n    confidence: 0.9\n";
    assert!(parse_rules_yaml(dup).is_err(), "id duplicado deve falhar");
    let bad_cidr = "rules:\n  - id: x\n    match: {src_ip_cidr: [\"999.0.0.0/24\"]}\n    confidence: 0.9\n";
    assert!(parse_rules_yaml(bad_cidr).is_err(), "CIDR inválido deve falhar");
    let bad_regex = "rules:\n  - id: x\n    match:\n      payload: {regex: \"([\"}\n    confidence: 0.9\n";
    assert!(parse_rules_yaml(bad_regex).is_err(), "regex inválida deve falhar");
    let unknown = "rules:\n  - id: x\n    bogus_field: 1\n    confidence: 0.9\n";
    assert!(parse_rules_yaml(unknown).is_err(), "campo desconhecido deve falhar");
}

#[test]
fn hot_reload_invalid_keeps_previous_set() {
    let eng = RuleEngine::from_yaml_str(
        "rules:\n  - id: ok\n    match: {kind: anomaly, min_severity: warning}\n    confidence: 0.9\n",
    )
    .unwrap();
    assert_eq!(eng.len(), 1);
    assert!(eng.reload_from_str("rules:\n  - id: bad\n    confidence: 9\n").is_err());
    assert_eq!(eng.len(), 1);
    assert!(eng.evaluate(&ev("anomaly", 1, "x")).approved, "conjunto anterior deve vigorar");
    let n = eng
        .reload_from_str(
            "rules:\n  - id: novo\n    match: {kind: anomaly, min_severity: warning}\n    confidence: 0.9\n",
        )
        .unwrap();
    assert_eq!(n, 1);
    assert_eq!(eng.evaluate(&ev("anomaly", 1, "x")).matched_rule_id.as_deref(), Some("novo"));
}

#[test]
fn sigma_basic_conversion() {
    let sigma = r#"
title: Mimikatz Credential Dumping
id: 12345678-1234-1234-1234-123456789abc
level: critical
tags:
  - attack.credential_access
  - attack.t1003.001
detection:
  selection:
    kind: process_anomaly
    Payload|contains: sekurlsa
  condition: selection
"#;
    let rule = sigma_yaml_to_rule(sigma).expect("sigma válido");
    assert_eq!(rule.id, "12345678-1234-1234-1234-123456789abc");
    assert!(rule.ttps.contains(&"T1003.001".to_string()), "{:?}", rule.ttps);
    assert_eq!(rule.attack_stage, "credential-access");
    assert_eq!(rule.match_.kind.as_deref(), Some("process_anomaly"));
    let p = rule.match_.payload.as_ref().expect("payload");
    assert_eq!(p.contains.as_deref(), Some("sekurlsa"));
    let bad = sigma.replace("condition: selection", "condition: selection or filter_main");
    assert!(sigma_yaml_to_rule(&bad).is_err(), "OR deve ser rejeitado");
}

#[test]
fn legacy_semantics_preserved() {
    let eng = RuleEngine::default();
    let crit = eng.evaluate(&ev("anomaly", 2, "x"));
    assert!(
        crit.approved && crit.matched_rule_id.as_deref() == Some("rule-critical-severity"),
        "{crit:?}"
    );
    assert!(!eng.evaluate(&ev("info_only", 0, "")).approved);
    let dlp = eng.evaluate(&ev("dlp_violation", 1, "generic"));
    assert!(dlp.approved, "{dlp:?}");
}


// Prompt 7 (auditoria): equals é case-insensitive ASCII (Malicious == malicious).
#[test]
fn equals_is_case_insensitive() {
    let mut e = ev("anomaly", 1, "x");
    e.attributes.insert("ti_reputation".into(), "Malicious".into());
    let eng = RuleEngine::default();
    let out = eng.evaluate(&e);
    assert!(out.ttps.contains(&"T1071".to_string()), "{out:?}");
}

// Prompt 7 (auditoria): watcher de ficheiro recarrega em tempo real sobre a
// MESMA instância partilhada; inválido mantém o conjunto anterior.
#[test]
fn watch_file_hot_reloads_on_disk() {
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    let dir = std::env::temp_dir().join(format!("fcf-w7-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("rules.yaml");
    std::fs::write(
        &path,
        "rules:\n  - id: v1\n    match: {kind: anomaly, min_severity: warning}\n    confidence: 0.9\n",
    )
    .unwrap();
    let eng = Arc::new(
        RuleEngine::from_yaml_str(&std::fs::read_to_string(&path).unwrap()).unwrap(),
    );
    eng.load_file(&path).unwrap();
    let _watch = eng
        .watch_file(Duration::from_millis(50))
        .expect("watcher ativo após load_file");
    // Ficheiro válido novo ⇒ aplica.
    std::fs::write(
        &path,
        "rules:\n  - id: v2\n    match: {kind: anomaly, min_severity: warning}\n    confidence: 0.9\n",
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ok = false;
    while Instant::now() < deadline {
        if eng.evaluate(&ev("anomaly", 1, "x")).matched_rule_id.as_deref() == Some("v2") {
            ok = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ok, "watcher devia ter aplicado v2");
    // Ficheiro inválido ⇒ mantém v2.
    std::fs::write(&path, "rules:\n  - id: bad\n    confidence: 9\n").unwrap();
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(
        eng.evaluate(&ev("anomaly", 1, "x")).matched_rule_id.as_deref(),
        Some("v2"),
        "reload inválido devia manter v2"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

