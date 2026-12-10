//! Motor de regras (placeholder). Avalia eventos normalizados e produz uma
//! decisão (aprovado/rejeitado) + score de confiança.
//!
//! Substituir mais tarde pela integração com o modelo de ML em /ml.

use crate::{NormalizedEvent, Severity};
use parking_lot::Mutex;

/// Uma regra de deteção.
pub struct Rule {
    pub id: String,
    pub kind: Option<String>,
    pub min_severity: Severity,
    pub confidence: f32,
    pub weight: f32,
}

impl Default for RuleEngine {
    fn default() -> Self {
        // Regras placeholder de exemplo (não são destrutivas).
        let rules = vec![
            Rule {
                id: "rule-critical-severity".into(),
                kind: None,
                min_severity: Severity::Critical,
                confidence: 0.95,
                weight: 1.0,
            },
            Rule {
                id: "rule-dlp-violation".into(),
                kind: Some("dlp_violation".into()),
                min_severity: Severity::Warning,
                confidence: 0.80,
                weight: 0.8,
            },
        ];

        Self {
            rules: Mutex::new(rules),
        }
    }
}

pub struct RuleEngine {
    rules: Mutex<Vec<Rule>>,
}

/// Resultado da avaliação de uma regra contra um evento.
#[derive(Clone, Debug, Default)]
pub struct DecisionOutcome {
    pub approved: bool,
    pub reason: String,
    pub matched_rule_id: Option<String>,
    pub confidence: f32, // 0.0..1.0
    /// Técnicas MITRE ATT&CK observadas (preenchido pelo `ThreatScorer`).
    pub ttps: Vec<String>,
    /// Estágio/tática de ataque normalizada (MITRE tactic slug).
    pub attack_stage: String,
    /// Explicação legível (XAI) — espelha `reason` no fallback determinístico.
    pub rationale: String,
}

/// Interface limpa de scoring de ameaça (Passo 5 ligará o modelo ONNX).
pub trait ThreatScorer: Send + Sync {
    fn assess(&self, event: &NormalizedEvent) -> ThreatAssessment;
}

/// Avaliação completa produzida por um `ThreatScorer`.
#[derive(Clone, Debug, Default)]
pub struct ThreatAssessment {
    pub confidence: f32,
    pub ttps: Vec<String>,
    pub attack_stage: String,
    pub rationale: String,
}

/// Scorer determinístico (regras) — fallback enquanto ONNX (Passo 5) não carregar.
#[derive(Default)]
pub struct DeterministicScorer {
    engine: RuleEngine,
}
impl DeterministicScorer {
    pub fn new(engine: RuleEngine) -> Self {
        Self { engine }
    }

    pub fn outcome(&self, event: &NormalizedEvent) -> DecisionOutcome {
        let base = self.engine.evaluate(event);
        let a = self.assess_from(&base, event);
        DecisionOutcome { ttps: a.ttps, attack_stage: a.attack_stage, rationale: a.rationale, ..base }
    }

    fn assess_from(&self, base: &DecisionOutcome, event: &NormalizedEvent) -> ThreatAssessment {
        let (ttps, stage) = classify(&event.kind);
        ThreatAssessment {
            confidence: base.confidence,
            ttps,
            attack_stage: stage.into(),
            rationale: format!(
                "{} [stage={}, ttps={}]",
                base.reason,
                stage,
                classify(&event.kind).0.join(",")
            ),
        }
    }
}

impl ThreatScorer for DeterministicScorer {
    fn assess(&self, event: &NormalizedEvent) -> ThreatAssessment {
        let base = self.engine.evaluate(event);
        self.assess_from(&base, event)
    }
}

/// Classificação heurística determinística kind → (TTPs MITRE, estágio).
/// Substituta pelo modelo ONNX no Passo 5 — manter pura/testável.
pub fn classify(kind: &str) -> (Vec<String>, &'static str) {
    let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    match kind {
        "canary_hit" | "honeypot_hit" | "deception_alert" => {
            (v(&["T1189", "TA0001"]), "initial-access")
        }
        "dlp_violation" => (v(&["T1048", "TA0010"]), "exfiltration"),
        "ueba_signal" | "ueba_behavioral_event" => (v(&["TA0005"]), "defense-evasion"),
        "process_anomaly" => (v(&["T1059", "TA0002"]), "execution"),
        "network_traffic" => (v(&["TA0011"]), "command-and-control"),
        "file_change" => (v(&["T1204.002"]), "execution"),
        "anomaly" => (v(&["TA0001"]), "initial-access"),
        _ => (Vec::new(), "unknown"),
    }
}

impl RuleEngine {
    /// Avalia um evento normalizado e devolve o resultado da decisão.
    /// Não acessa fontes externas; é um placeholder determinístico.
    pub fn evaluate(&self, event: &NormalizedEvent) -> DecisionOutcome {
        let rules = self.rules.lock();
        let mut best_confidence: f32 = 0.0;
        let mut matched_rule: Option<String> = None;
        let mut reasons: Vec<String> = Vec::new();

        for rule in rules.iter() {
            // Condição básica: severity igual ou acima do mínimo da regra,
            // e (opcional) o kind do evento coincide.
            let severity_ok = event.severity >= (rule.min_severity as i32);
            let kind_ok = match &rule.kind {
                Some(k) => event.kind == *k,
                None => true,
            };

            if severity_ok && kind_ok {
                matched_rule = Some(rule.id.clone());
                best_confidence = best_confidence.max(rule.confidence * rule.weight);
                reasons.push(format!("regra '{}' correspondente", rule.id));
            }
        }

        let approved = best_confidence > 0.5;

        if !approved {
            return DecisionOutcome {
                approved: false,
                reason: "nenhuma regra correspondeu ou confiança insuficiente".into(),
                matched_rule_id: None,
                confidence: best_confidence,
                ..Default::default()
            };
        }

        DecisionOutcome {
            approved: true,
            reason: format!("{}; confiança {}", reasons.join(", "), best_confidence),
            matched_rule_id: matched_rule,
            confidence: best_confidence,
            ..Default::default()
        }
    }
}
