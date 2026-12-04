//! Motor de regras (placeholder). Avalia eventos normalizados e produz uma
//! decisão (aprovado/rejeitado) + score de confiança.
//!
//! Substituir mais tarde pela integração com o modelo de ML em /ml.

use crate::prost::fcf::core::v1::{NormalizedEvent, Severity};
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
        let mut rules: Vec<Rule> = Vec::new();

        // Regras placeholder de exemplo (não são destrutivas).
        rules.push(Rule {
            id: "rule-critical-severity".into(),
            kind: None,
            min_severity: Severity::SeverityCritical,
            confidence: 0.95,
            weight: 1.0,
        });
        rules.push(Rule {
            id: "rule-dlp-violation".into(),
            kind: Some("dlp_violation".into()),
            min_severity: Severity::SeverityWarning,
            confidence: 0.80,
            weight: 0.8,
        });

        Self {
            rules: Mutex::new(rules),
        }
    }
}

pub struct RuleEngine {
    rules: Mutex<Vec<Rule>>,
}

/// Resultado da avaliação de uma regra contra um evento.
pub struct DecisionOutcome {
    pub approved: bool,
    pub reason: String,
    pub matched_rule_id: Option<String>,
    pub confidence: f32, // 0.0..1.0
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
            let severity_ok = (event.severity as i32) >= (rule.min_severity.clone() as i32);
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
            };
        }

        DecisionOutcome {
            approved: true,
            reason: format!("{}; confiança {}", reasons.join(", "), best_confidence),
            matched_rule_id: matched_rule,
            confidence: best_confidence,
        }
    }
}
