//! prompt8_tests.rs — Prompt 8: gate elegibilidade, drift PSI, paridade ONNX.

use fcf_core::ml_scorer::{artifacts_dir, eligibility_allows, production_eligibility,
                          ScoreDrift, N_FEATURES};
#[allow(unused_imports)]
use fcf_core::rules::ThreatScorer;

#[test]
fn test_eligibility_gate_logic() {
    assert!(!eligibility_allows(Some(false), false), "inelegível sem override rejeita");
    assert!(eligibility_allows(Some(false), true), "override dev permite");
    assert!(eligibility_allows(Some(true), false));
    assert!(eligibility_allows(None, false), "sem metrics.json não bloqueia (compat)");
}

#[test]
fn test_metrics_eligibility_read() {
    let dir = artifacts_dir();
    assert!(dir.join("metrics.json").exists(), "metrics.json deve existir: {}", dir.display());
    assert_eq!(production_eligibility(&dir), Some(false),
        "artefactos actuais são sintéticos (n_real_rows=0)");
}

#[test]
fn test_score_drift_psi() {
    let mut d = ScoreDrift::new(vec![80.0, 10.0, 5.0, 5.0, 0.0, 0.0]);
    for _ in 0..80 { d.record(0.05); }
    for _ in 0..20 { d.record(0.95); }
    assert_eq!(d.total(), 100);
    assert!(d.psi() >= 0.2, "distribuição divergente deve alertar drift: {}", d.psi());
    let mut same = ScoreDrift::new(vec![80.0, 10.0, 5.0, 5.0, 0.0, 0.0]);
    for _ in 0..80 { same.record(0.05); }
    for _ in 0..10 { same.record(0.2); }
    for _ in 0..5 { same.record(0.4); }
    for _ in 0..5 { same.record(0.6); }
    assert!(same.psi() < 0.2, "distribuição igual à baseline não deve alertar: {}", same.psi());
}

#[cfg(feature = "ml-onnx")]
#[test]
fn test_onnx_vs_linear_parity() {
    use fcf_core::ml_scorer::{extract_features, load_linear_model, MlThreatScorer};
    use fcf_core::{NormalizedEvent, Severity};
    use std::collections::HashMap;
    let dir = artifacts_dir();
    if !dir.join("threat_scorer.onnx").exists() { eprintln!("skip: ONNX ausente"); return; }
    let ml = MlThreatScorer::from_artifacts_dir(&dir).expect("ML carrega");
    let lin = load_linear_model(&dir.join("coefficients.json")).expect("coef");
    let mut atk = NormalizedEvent { event_id: "p8".into(), client_id: "c".into(),
        kind: "canary_hit".into(), source: "s".into(), severity: Severity::Critical as i32,
        attributes: HashMap::new(), payload: "canary touched lateral movement".into(),
        timestamp_utc_ms: 1_700_000_000_000, canary_id: "canary-001".into(),
        src_ip: "203.0.113.9".into(), dst_port: 445, ..Default::default() };
    let x = extract_features(&atk);
    assert_eq!(x.len(), N_FEATURES);
    let a = ml.assess(&atk);
    let b = lin.score(&x);
    assert!((a.confidence - b).abs() < 1e-4, "ONNX vs linear: {} vs {}", a.confidence, b);
    assert!(a.rationale.contains("ml"), "rationale XAI: {}", a.rationale);
    atk.kind = "endpoint_heartbeat".into(); atk.payload = "heartbeat ok".into();
    atk.severity = Severity::Info as i32; atk.canary_id = "".into();
    let benign = ml.assess(&atk);
    assert!(benign.confidence < 0.5, "benigno baixo: {}", benign.confidence);
}
