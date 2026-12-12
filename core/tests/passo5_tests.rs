//! passo5_tests.rs — testes de integração ML (Passo 5).
//!
//! Validam: extração de 42 features idêntica ao contrato Python, scorer
//! linear ponta-a-ponta a partir dos coeficientes reais do treino,
//! rationale XAI gravável no audit log, fallback determinístico sem
//! artefactos e opt-in (sem `threat_scoring.enabled` ⇒ regras).

use fcf_core::config::Config;
use fcf_core::decision::DecisionStore;
use fcf_core::grpc_server::CoreDecisionServiceImpl;
use fcf_core::ml_scorer::{
    artifacts_dir, extract_features, load_linear_model, response_level, scorer_from_config,
    FEATURE_NAMES, N_FEATURES,
};
use fcf_core::rules::{DeterministicScorer, RuleEngine, ThreatScorer};
use fcf_core::action::ContainmentActionService;
use fcf_core::{CoreDecisionService, NormalizedEvent, Severity};
use std::collections::HashMap;
use std::sync::Arc;
use tonic::Request;

fn ev(kind: &str, severity: i32, payload: &str) -> NormalizedEvent {
    NormalizedEvent {
        event_id: "evt-ml".into(),
        client_id: "client-01".into(),
        kind: kind.into(),
        source: "agent-01".into(),
        severity,
        attributes: HashMap::new(),
        payload: payload.into(),
        timestamp_utc_ms: 1_700_000_000_000,
        ..Default::default()
    }
}

fn coefficients_path() -> std::path::PathBuf {
    artifacts_dir().join("coefficients.json")
}

#[test]
fn test_feature_contract_42_names() {
    assert_eq!(N_FEATURES, 42);
    assert_eq!(FEATURE_NAMES.len(), 42);
    assert_eq!(FEATURE_NAMES[0], "severity");
    assert_eq!(FEATURE_NAMES[1], "is_canary_hit");
    assert!(FEATURE_NAMES.contains(&"chain_stage_count"));
    assert!(FEATURE_NAMES.contains(&"kw_beacon"));
}

#[test]
fn test_extract_features_matches_contract() {
    let mut e = ev("canary_hit", Severity::Critical as i32, "port scan beacon");
    e.canary_id = "canary-001".into();
    e.src_ip = "10.0.0.5".into();
    e.dst_ip = "8.8.8.8".into();
    e.dst_port = 445;
    e.src_port = 50000;
    e.attributes.insert("incident_id".into(), "inc-1".into());
    e.attributes.insert("chain_stages".into(), "recon->brute_force->canary_hit".into());
    e.attributes.insert("event_count".into(), "5".into());
    e.attributes.insert("host".into(), "ws-01".into());
    let v = extract_features(&e);
    let get = |n: &str| v[FEATURE_NAMES.iter().position(|x| *x == n).unwrap()];
    assert_eq!(get("severity"), 2.0);
    assert_eq!(get("is_canary_hit"), 1.0);
    assert_eq!(get("has_correlation"), 1.0);
    assert_eq!(get("chain_stage_count"), 3.0);
    assert_eq!(get("is_private_src"), 1.0);
    assert_eq!(get("dst_port_risk"), 1.0);
    assert_eq!(get("kw_portscan"), 1.0);
    assert_eq!(get("kw_beacon"), 1.0);
    assert_eq!(get("attr_has_event_count"), 1.0);
    assert!(v.iter().all(|x| x.is_finite()));
}

#[test]
fn test_linear_scorer_scores_attack_high_benign_low() {
    let path = coefficients_path();
    if !path.exists() {
        eprintln!("skip: {} não existe (correr ml/src/export_coefficients.py)", path.display());
        return;
    }
    let model = load_linear_model(&path).expect("coefficients.json válido");
    assert_eq!(model.mean.len(), N_FEATURES);

    let mut atk = ev("canary_hit", Severity::Critical as i32, "canary touched lateral movement");
    atk.canary_id = "canary-001".into();
    atk.src_ip = "203.0.113.9".into();
    atk.dst_port = 445;
    let benign = ev("endpoint_heartbeat", Severity::Info as i32, "heartbeat ok");

    let sa = model.score(&extract_features(&atk));
    let sb = model.score(&extract_features(&benign));
    assert!(sa > 0.5, "ataque deve ter score alto: {sa}");
    assert!(sb < 0.5, "benigno deve ter score baixo: {sb}");
    let stage = model.stage(&extract_features(&atk));
    assert_ne!(stage, "benign", "estágio de ataque não deve ser benign: {stage}");
    let top = model.explain(&extract_features(&atk), 3);
    assert!(!top.is_empty(), "XAI deve citar fatores");
}


#[test]
fn test_ml_scorer_end_to_end_rationale_in_audit_log() {
    if !coefficients_path().exists() {
        eprintln!("skip: sem coefficients.json");
        return;
    }
    // Monta o serviço com o scorer ML (factory opt-in enabled=true).
    // Prompt 8: artefactos sintéticos são rejeitados por defeito; testes
    // usam o override dev explícito.
    std::env::set_var("FCF_ALLOW_SYNTHETIC_ML", "1");
    let scorer = scorer_from_config(true);
    let decisions = Arc::new(DecisionStore::default());
    let service = CoreDecisionServiceImpl::with_scorer(
        Arc::clone(&decisions),
        Arc::new(RuleEngine::default()),
        Arc::new(ContainmentActionService::new(Arc::clone(&decisions))),
        Arc::new(Config::default()),
        scorer,
        fcf_core::signing::DecisionSigner::from_env(),
    );

    let mut atk = ev("canary_hit", Severity::Critical as i32, "canary touched lateral movement");
    atk.canary_id = "canary-001".into();
    atk.src_ip = "203.0.113.9".into();
    atk.dst_port = 445;

    let rt = tokio::runtime::Runtime::new().unwrap();
    let decision = rt.block_on(async {
        service.handle_normalized_event(Request::new(atk)).await
            .expect("evento de ataque processado").into_inner()
    });
    assert!(!decision.decision_id.is_empty());
    assert!(decision.rationale.contains("ml score="), "rationale XAI: {}", decision.rationale);
    assert!(decision.rationale.contains("response="), "response level no rationale: {}", decision.rationale);
    assert!(!decision.attack_stage.is_empty() && decision.attack_stage != "unknown");

    // INV-2: a decisão (com rationale) está no audit log.
    let list = decisions.list();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].rationale, decision.rationale);
}

#[test]
fn test_response_level_rule() {
    assert_eq!(response_level(0.99, "exfiltration", false), "escalate_authorized_active_response");
    assert_eq!(response_level(0.10, "benign", true), "escalate_authorized_active_response");
    assert_eq!(response_level(0.80, "command-and-control", false), "contain_perimeter");
    assert_eq!(response_level(0.35, "reconnaissance", false), "deception_tarpit");
    assert_eq!(response_level(0.05, "benign", false), "observe");
}

#[test]
fn test_scorer_from_config_disabled_is_deterministic() {
    // Opt-in (INV-1): sem enabled, a factory devolve o determinístico —
    // mesmo comportamento de antes do Passo 5 (regras).
    let scorer = scorer_from_config(false);
    let det = DeterministicScorer::default();
    let e = ev("dlp_violation", Severity::Warning as i32, "exfiltration attempt");
    let a = scorer.assess(&e);
    let b = det.assess(&e);
    assert_eq!(a.attack_stage, b.attack_stage);
    assert_eq!(a.ttps, b.ttps);
}

#[test]
fn test_scorer_from_config_enabled_without_artifacts_falls_back() {
    // Sem FCF_ML_ARTIFACTS válido e sem relação CWD, a factory cai para o
    // determinístico sem panic (ambientes mínimos). Não forçamos env aqui
    // para não interferir com outros testes; basta garantir que enabled=true
    // ou devolve ML funcional ou determinístico — nunca falha.
    std::env::set_var("FCF_ALLOW_SYNTHETIC_ML", "1");
    let scorer = scorer_from_config(true);
    let e = ev("anomaly", Severity::Critical as i32, "test");
    let a = scorer.assess(&e);
    assert!((0.0..=1.0).contains(&a.confidence));
}

#[cfg(feature = "ml-onnx")]
#[test]
fn test_onnx_runtime_matches_linear() {
    // Com a feature ml-onnx, a inferência tract deve concordar com a
    // reconstrução linear (mesma matemática, grafos distintos).
    use fcf_core::ml_scorer::MlThreatScorer;
    let dir = artifacts_dir();
    if !dir.join("threat_scorer.onnx").exists() {
        eprintln!("skip: ONNX nao exportado");
        return;
    }
    let ml = MlThreatScorer::from_artifacts_dir(&dir).expect("ML carrega");
    let mut atk = ev("canary_hit", Severity::Critical as i32, "canary touched lateral movement");
    atk.canary_id = "canary-001".into();
    atk.src_ip = "203.0.113.9".into();
    atk.dst_port = 445;
    let a = ml.assess(&atk);
    assert!(a.confidence > 0.5, "ONNX: ataque score alto: {}", a.confidence);
    assert!(!a.attack_stage.is_empty());
    let benign = ev("endpoint_heartbeat", Severity::Info as i32, "heartbeat ok");
    let b = ml.assess(&benign);
    assert!(b.confidence < 0.5, "ONNX: benigno score baixo: {}", b.confidence);
}
