//! Motor de regras dinâmico (Prompt 7) — regras declarativas YAML com
//! hot-reload seguro, validação de schema e importação Sigma básica.
//!
//! Schema (`config/rules.yaml`, campo `rules`): ver `MatchSpec`/`RuleYaml`.
//! Hot-reload seguro: parse+validação completos ANTES do swap; inválido
//! mantém o conjunto anterior (fail-safe).

use crate::{NormalizedEvent, Severity};
use parking_lot::Mutex;
use regex::Regex;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

/// Variável de ambiente com o caminho das regras YAML (hot-reload file).
pub const ENV_RULES_PATH: &str = "FCF_RULES_PATH";
/// Nº máximo de regras por ficheiro (segurança operacional).
pub const MAX_RULES: usize = 10_000;

/// Operadores sobre um valor textual (atributo/payload).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FieldMatch {
    pub equals: Option<String>,
    pub contains: Option<String>,
    pub regex: Option<String>,
    pub startswith: Option<String>,
    pub endswith: Option<String>,
}

impl FieldMatch {
    fn is_empty(&self) -> bool {
        self.equals.is_none()
            && self.contains.is_none()
            && self.regex.is_none()
            && self.startswith.is_none()
            && self.endswith.is_none()
    }
    fn matches(&self, value: &str, re: Option<&Regex>) -> bool {
        // equals é case-insensitive (ASCII), coerente com contains/startswith/
        // endswith: "Malicious" == "malicious" (regras TI, protocolo udp, ...).
        if let Some(eq) = &self.equals {
            if !value.eq_ignore_ascii_case(eq) {
                return false;
            }
        }
        if let Some(c) = &self.contains {
            if !value.to_ascii_lowercase().contains(&c.to_ascii_lowercase()) {
                return false;
            }
        }
        if let Some(re) = re {
            if !re.is_match(value) {
                return false;
            }
        }
        if let Some(p) = &self.startswith {
            if !value.to_ascii_lowercase().starts_with(&p.to_ascii_lowercase()) {
                return false;
            }
        }
        if let Some(s) = &self.endswith {
            if !value.to_ascii_lowercase().ends_with(&s.to_ascii_lowercase()) {
                return false;
            }
        }
        true
    }
}

/// Condições de match (todas as presentes têm de corresponder — AND).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MatchSpec {
    pub kind: Option<String>,
    pub kinds: Vec<String>,
    pub min_severity: Option<serde_yaml::Value>,
    pub max_severity: Option<serde_yaml::Value>,
    pub src_ip_cidr: Vec<String>,
    pub dst_ip_cidr: Vec<String>,
    pub dst_port: Vec<u16>,
    pub dst_ports: Vec<u16>,
    pub canary: bool,
    pub canary_id: Vec<String>,
    pub attributes: HashMap<String, FieldMatch>,
    pub payload: Option<FieldMatch>,
}

/// Uma regra declarativa (schema YAML).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleYaml {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, rename = "match")]
    pub match_: MatchSpec,
    #[serde(default)]
    pub ttps: Vec<String>,
    #[serde(default)]
    pub attack_stage: String,
    pub confidence: f32,
    #[serde(default = "default_one")]
    pub weight: f32,
}

fn default_true() -> bool {
    true
}
fn default_one() -> f32 {
    1.0
}

/// Ficheiro de regras: `{ version?, rules: [...] }` (ou lista top-level).
/// `version`/metadados extra são tolerados; cada regra é estrita
/// (`deny_unknown_fields` em `RuleYaml`/`MatchSpec`/`FieldMatch`).
#[derive(Clone, Debug, Default, Deserialize)]
pub struct RuleFile {
    #[serde(default)]
    pub version: Option<serde_yaml::Value>,
    #[serde(default)]
    pub rules: Vec<RuleYaml>,
}

/// Regra compilada (regex/CIDR pré-validados).
#[derive(Clone, Debug)]
pub struct CompiledRule {
    pub id: String,
    pub kind: Option<String>,
    pub min_severity: Severity,
    pub max_severity: Severity,
    pub src_cidrs: Vec<(IpAddr, u8)>,
    pub dst_cidrs: Vec<(IpAddr, u8)>,
    pub dst_ports: Vec<u16>,
    pub require_canary: bool,
    pub canary_ids: Vec<String>,
    pub attributes: HashMap<String, (FieldMatch, Option<Regex>)>,
    pub payload: Option<(FieldMatch, Option<Regex>)>,
    pub ttps: Vec<String>,
    pub attack_stage: String,
    pub confidence: f32,
    pub weight: f32,
}

/// Compatibilidade com o tipo histórico (campos públicos preservados).
pub struct Rule {
    pub id: String,
    pub kind: Option<String>,
    pub min_severity: Severity,
    pub confidence: f32,
    pub weight: f32,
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
        // Prompt 7: MITRE explícito da regra (evaluate) tem precedência;
        // classify(kind) é fallback. outcome() funde base+assessment.
        let (ctts, cstage) = classify(&event.kind);
        let ttps = if base.ttps.is_empty() { ctts } else { base.ttps.clone() };
        let stage = if base.attack_stage.is_empty() {
            cstage.to_string()
        } else {
            base.attack_stage.clone()
        };
        ThreatAssessment {
            confidence: base.confidence,
            ttps: ttps.clone(),
            attack_stage: stage.clone(),
            rationale: format!("{} [stage={}, ttps={}]", base.reason, stage, ttps.join(",")),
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

impl CompiledRule {
    fn matches(&self, event: &NormalizedEvent) -> bool {
        if event.severity < (self.min_severity as i32) || event.severity > (self.max_severity as i32) {
            return false;
        }
        if let Some(k) = &self.kind {
            if event.kind != *k {
                return false;
            }
        }
        if !self.src_cidrs.is_empty() && !cidr_matches_any(&self.src_cidrs, &event.src_ip) {
            return false;
        }
        if !self.dst_cidrs.is_empty() && !cidr_matches_any(&self.dst_cidrs, &event.dst_ip) {
            return false;
        }
        if !self.dst_ports.is_empty()
            && !self.dst_ports.iter().any(|p| *p as u32 == event.dst_port)
        {
            return false;
        }
        if self.require_canary && event.canary_id.trim().is_empty() {
            return false;
        }
        if !self.canary_ids.is_empty() && !self.canary_ids.iter().any(|c| c == &event.canary_id) {
            return false;
        }
        for (key, (fm, re)) in &self.attributes {
            let val = event.attributes.get(key).map(|s| s.as_str()).unwrap_or("");
            if !fm.matches(val, re.as_ref()) {
                return false;
            }
        }
        if let Some((fm, re)) = &self.payload {
            if !fm.matches(&event.payload, re.as_ref()) {
                return false;
            }
        }
        true
    }
}

fn parse_ip(s: &str) -> Option<IpAddr> {
    s.trim().parse::<IpAddr>().ok()
}

fn cidr_matches_any(cidrs: &[(IpAddr, u8)], ip: &str) -> bool {
    let Some(addr) = parse_ip(ip) else { return false };
    cidrs.iter().any(|(net, prefix)| match (addr, *net) {
        (IpAddr::V4(x), IpAddr::V4(y)) => {
            let (x, y) = (u32::from(x), u32::from(y));
            *prefix == 0 || x >> (32 - prefix) == y >> (32 - prefix)
        }
        (IpAddr::V6(x), IpAddr::V6(y)) => {
            let (x, y) = (u128::from(x), u128::from(y));
            *prefix == 0 || x >> (128 - prefix) == y >> (128 - prefix)
        }
        _ => false,
    })
}

fn parse_cidr(s: &str) -> Result<(IpAddr, u8), String> {
    let s = s.trim();
    let (ip_s, pfx_s) = match s.split_once('/') {
        Some((a, b)) => (a, b.trim()),
        None => (s, ""),
    };
    let ip: IpAddr = ip_s.trim().parse().map_err(|_| format!("CIDR inválido: {s:?}"))?;
    let max = match ip {
        IpAddr::V4(_) => 32u32,
        IpAddr::V6(_) => 128u32,
    };
    let prefix: u32 = if pfx_s.is_empty() {
        max
    } else {
        pfx_s.parse().map_err(|_| format!("prefixo CIDR inválido: {s:?}"))?
    };
    if prefix > max {
        return Err(format!("prefixo CIDR fora de gama: {s:?}"));
    }
    Ok((ip, prefix as u8))
}

fn severity_from_value(v: &serde_yaml::Value) -> Result<Severity, String> {
    if let Some(n) = v.as_i64() {
        return match n {
            0 => Ok(Severity::Info),
            1 => Ok(Severity::Warning),
            2 => Ok(Severity::Critical),
            _ => Err(format!("severidade numérica fora de gama: {n}")),
        };
    }
    if let Some(s) = v.as_str() {
        return match s.trim().to_ascii_lowercase().as_str() {
            "info" | "information" | "low" => Ok(Severity::Info),
            "warning" | "warn" | "medium" => Ok(Severity::Warning),
            "critical" | "high" => Ok(Severity::Critical),
            _ => Err(format!("severidade desconhecida: {s:?}")),
        };
    }
    Err("severidade deve ser string ou número".into())
}

fn compile_field(fm: &FieldMatch, ctx: &str) -> Result<Option<Regex>, String> {
    if fm.is_empty() {
        return Err(format!("{ctx}: nenhum operador (equals/contains/regex/startswith/endswith)"));
    }
    match &fm.regex {
        Some(p) => Regex::new(p).map(Some).map_err(|e| format!("{ctx}: regex inválida: {e}")),
        None => Ok(None),
    }
}

/// Valida + compila um conjunto de regras YAML.
pub fn compile_rules(rules: Vec<RuleYaml>) -> Result<Vec<CompiledRule>, String> {
    if rules.len() > MAX_RULES {
        return Err(format!("demasiadas regras: {} > {MAX_RULES}", rules.len()));
    }
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for r in rules {
        if !r.enabled {
            continue;
        }
        let id = r.id.trim().to_string();
        if id.is_empty() {
            return Err("regra sem id".into());
        }
        if !seen.insert(id.clone()) {
            return Err(format!("id de regra duplicado: {id}"));
        }
        if !(r.confidence > 0.0 && r.confidence <= 1.0) {
            return Err(format!("{id}: confidence fora de (0,1]: {}", r.confidence));
        }
        if !(r.weight > 0.0) {
            return Err(format!("{id}: weight deve ser > 0"));
        }
        let m = &r.match_;
        if m.kinds.len() > 1 {
            return Err(format!("{id}: 'kinds' com >1 valor não suportado (um kind por regra)"));
        }
        let kind = m.kind.clone().or_else(|| m.kinds.first().cloned());
        let min_severity = match &m.min_severity {
            Some(v) => severity_from_value(v).map_err(|e| format!("{id}: {e}"))?,
            None => Severity::Info,
        };
        let max_severity = match &m.max_severity {
            Some(v) => severity_from_value(v).map_err(|e| format!("{id}: {e}"))?,
            None => Severity::Critical,
        };
        if (min_severity as i32) > (max_severity as i32) {
            return Err(format!("{id}: min_severity > max_severity"));
        }
        let mut src_cidrs = Vec::new();
        for c in &m.src_ip_cidr {
            src_cidrs.push(parse_cidr(c).map_err(|e| format!("{id}: src_ip_cidr {e}"))?);
        }
        let mut dst_cidrs = Vec::new();
        for c in &m.dst_ip_cidr {
            dst_cidrs.push(parse_cidr(c).map_err(|e| format!("{id}: dst_ip_cidr {e}"))?);
        }
        let mut dst_ports = m.dst_port.clone();
        dst_ports.extend(m.dst_ports.iter().copied());
        let mut attributes = HashMap::new();
        for (k, fm) in &m.attributes {
            let re = compile_field(fm, &format!("{id}.attributes.{k}"))?;
            attributes.insert(k.clone(), (fm.clone(), re));
        }
        let payload = match &m.payload {
            Some(fm) => Some((fm.clone(), compile_field(fm, &format!("{id}.payload"))?)),
            None => None,
        };
        out.push(CompiledRule {
            id,
            kind,
            min_severity,
            max_severity,
            src_cidrs,
            dst_cidrs,
            dst_ports,
            require_canary: m.canary,
            canary_ids: m.canary_id.clone(),
            attributes,
            payload,
            ttps: r.ttps,
            attack_stage: r.attack_stage,
            confidence: r.confidence,
            weight: r.weight,
        });
    }
    Ok(out)
}

/// Parseia YAML (mapa `{rules:[...]}` ou lista top-level) e compila.
pub fn parse_rules_yaml(text: &str) -> Result<Vec<CompiledRule>, String> {
    let as_file: Result<RuleFile, _> = serde_yaml::from_str(text);
    let rules = match as_file {
        Ok(f) if !f.rules.is_empty() || text.contains("rules:") => f.rules,
        _ => serde_yaml::from_str::<Vec<RuleYaml>>(text)
            .map_err(|e| format!("YAML de regras inválido: {e}"))?,
    };
    compile_rules(rules)
}


pub struct RuleEngine {
    rules: Mutex<Vec<CompiledRule>>,
    path: Mutex<Option<std::path::PathBuf>>,
}

impl Default for RuleEngine {
    fn default() -> Self {
        let engine = RuleEngine { rules: Mutex::new(builtin_rules()), path: Mutex::new(None) };
        if let Ok(p) = std::env::var(ENV_RULES_PATH) {
            let p = p.trim().to_string();
            if !p.is_empty() && engine.load_file(Path::new(&p)).is_err() {
                log::warn!("regras: FCF_RULES_PATH ilegível ({p}); uso builtin");
            }
        }
        engine
    }
}

impl RuleEngine {
    pub fn from_rules(rules: Vec<RuleYaml>) -> Result<Self, String> {
        Ok(Self { rules: Mutex::new(compile_rules(rules)?), path: Mutex::new(None) })
    }

    pub fn from_yaml_str(text: &str) -> Result<Self, String> {
        Ok(Self { rules: Mutex::new(parse_rules_yaml(text)?), path: Mutex::new(None) })
    }

    pub fn len(&self) -> usize {
        self.rules.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Carrega de ficheiro (define path p/ reload). Erro ⇒ conjunto atual intacto.
    pub fn load_file(&self, path: &Path) -> Result<usize, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("ler regras {}: {e}", path.display()))?;
        let compiled = parse_rules_yaml(&text)?;
        let n = compiled.len();
        *self.rules.lock() = compiled;
        *self.path.lock() = Some(path.to_path_buf());
        Ok(n)
    }

    /// Hot-reload por texto: valida TUDO antes do swap (fail-safe).
    pub fn reload_from_str(&self, text: &str) -> Result<usize, String> {
        let compiled = parse_rules_yaml(text)?;
        let n = compiled.len();
        *self.rules.lock() = compiled;
        Ok(n)
    }

    /// Relê o ficheiro associado (sem path ⇒ no-op Ok(0)).
    pub fn reload(&self) -> Result<usize, String> {
        match self.path.lock().clone() {
            Some(p) => self.load_file(&p),
            None => Ok(0),
        }
    }

    /// Hot-reload com observação de ficheiro (polling por mtime+size).
    ///
    /// Deve ser chamado sobre a MESMA instância `Arc<RuleEngine>` usada pelo
    /// serviço (senão o watcher recarrega uma cópia inútil). Devolve um handle
    /// com `stop()`; a thread termina graciosamente. Sem path associado
    /// (`load_file` nunca chamado) ⇒ watcher inativo (None).
    /// Modo de falha: ficheiro inválido/ilegível mantém o conjunto anterior e
    /// regista `warn` — o engine nunca fica sem regras por causa do reload.
    pub fn watch_file(self: &std::sync::Arc<Self>, poll: std::time::Duration) -> Option<WatchHandle> {
        let path = self.path.lock().clone()?;
        // Assinatura capturada SINCRONAMENTE aqui: se a thread lesse o meta
        // depois de uma escrita rápida, a mudança seria invisível (race).
        let meta = |p: &Path| {
            std::fs::metadata(p)
                .ok()
                .and_then(|m| m.modified().ok().map(|t| (t, m.len())))
        };
        let sig0 = meta(&path);
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let engine = std::sync::Arc::clone(self);
        std::thread::spawn(move || {
            let mut sig = sig0;
            loop {
                match stop_rx.recv_timeout(poll) {
                    Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                }
                let now = meta(&path);
                if now != sig {
                    sig = now;
                    match engine.reload() {
                        Ok(n) => log::info!(
                            "regras: hot-reload de {} aplicado ({} regras)",
                            path.display(),
                            n
                        ),
                        Err(e) => log::warn!(
                            "regras: hot-reload de {} rejeitado, mantém anterior: {e}",
                            path.display()
                        ),
                    }
                }
            }
        });
        Some(WatchHandle { stop: Some(stop_tx) })
    }

    /// Avalia um evento; aprovado se melhor score (confidence*weight) > 0.5.
    pub fn evaluate(&self, event: &NormalizedEvent) -> DecisionOutcome {
        let rules = self.rules.lock();
        let mut best: Option<&CompiledRule> = None;
        let mut best_score: f32 = 0.0;
        let mut reasons: Vec<String> = Vec::new();
        let mut all_ttps: Vec<String> = Vec::new();
        for rule in rules.iter() {
            if rule.matches(event) {
                let score = (rule.confidence * rule.weight).clamp(0.0, 1.0);
                reasons.push(format!("regra '{}' correspondente", rule.id));
                for t in &rule.ttps {
                    if !all_ttps.contains(t) {
                        all_ttps.push(t.clone());
                    }
                }
                let better = match best {
                    None => true,
                    Some(b) => {
                        score > best_score
                            || (score == best_score
                                && (!rule.ttps.is_empty() || !rule.attack_stage.is_empty())
                                && (b.ttps.is_empty() && b.attack_stage.is_empty()))
                    }
                };
                if better {
                    best_score = score;
                    best = Some(rule);
                }
            }
        }
        let approved = best_score > 0.5;
        if !approved {
            return DecisionOutcome {
                approved: false,
                reason: "nenhuma regra correspondeu ou confiança insuficiente".into(),
                matched_rule_id: None,
                confidence: best_score,
                ttps: all_ttps,
                ..Default::default()
            };
        }
        let best = best.expect("best quando aprovado");
        DecisionOutcome {
            approved: true,
            reason: format!("{}; confiança {}", reasons.join(", "), best_score),
            matched_rule_id: Some(best.id.clone()),
            confidence: best_score,
            ttps: if all_ttps.is_empty() { best.ttps.clone() } else { all_ttps },
            attack_stage: best.attack_stage.clone(),
            rationale: format!(
                "{} [stage={}, ttps={}]",
                reasons.join(", "),
                best.attack_stage,
                best.ttps.join(",")
            ),
        }
    }
}

/// Handle do watcher de hot-reload (`RuleEngine::watch_file`).
/// `stop()` sinaliza a thread a terminar; `Drop` também sinaliza (best-effort).
pub struct WatchHandle {
    stop: Option<std::sync::mpsc::Sender<()>>,
}

impl WatchHandle {
    pub fn stop(mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for WatchHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
    }
}

/// Conjunto builtin inicial (Prompt 7): 28 regras curadas + 2 legadas.

pub const BUILTIN_RULES_YAML: &str = include_str!("../config/rules.yaml");

pub fn builtin_rules() -> Vec<CompiledRule> {
    parse_rules_yaml(BUILTIN_RULES_YAML).expect("BUILTIN_RULES_YAML deve ser válido")
}

// ---------------------------------------------------------------------------
// Prompt 7 (§2): importação básica Sigma → schema YAML do Core
// ---------------------------------------------------------------------------

/// Regra Sigma mínima (subset): title/id/tags/level/detection.
/// Campos extra comuns (logsource/status/...) absorvidos por `extra`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct SigmaRule {
    pub title: String,
    pub id: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub level: String,
    #[serde(default)]
    pub detection: HashMap<String, serde_yaml::Value>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_yaml::Value>,
}

fn sigma_level(level: &str) -> (f32, &'static str) {
    match level.trim().to_ascii_lowercase().as_str() {
        "critical" => (0.95, "critical"),
        "high" => (0.85, "critical"),
        "medium" => (0.70, "warning"),
        _ => (0.55, "warning"),
    }
}

fn sigma_tags(tags: &[String]) -> (Vec<String>, String) {
    let mut ttps = Vec::new();
    let mut stage = String::new();
    for t in tags {
        let low = t.trim().to_ascii_lowercase();
        if let Some(rest) = low.strip_prefix("attack.") {
            if rest.starts_with('t')
                && rest[1..].chars().next().is_some_and(|c| c.is_ascii_digit())
            {
                ttps.push(rest.to_ascii_uppercase());
            } else {
                stage = rest.replace('_', "-");
            }
        }
    }
    (ttps, stage)
}

/// Converte uma seleção Sigma (mapa campo→valor/modificador) para `MatchSpec`.
/// Modificadores: `contains`, `re`, `startswith`, `endswith`. Valor
/// não-escalar/modificador desconhecido ⇒ erro. `kind`/`event_type`,
/// `src_ip`, `dst_ip`, `dst_port`, `canary_id` mapeiam para campos do
/// evento; restantes ⇒ atributos; `Payload`/`message` ⇒ payload contém.
pub fn sigma_selection_to_match(sel: &serde_yaml::Mapping) -> Result<MatchSpec, String> {
    let mut spec = MatchSpec::default();
    for (k, v) in sel.iter() {
        let field = k.as_str().unwrap_or("").to_string();
        if field.is_empty() {
            return Err("Sigma: campo vazio na seleção".into());
        }
        let (base, modifier) = match field.split_once('|') {
            Some((b, m)) => (b.to_string(), Some(m.to_string())),
            None => (field.clone(), None),
        };
        let value = match v {
            serde_yaml::Value::String(s) => s.clone(),
            serde_yaml::Value::Number(n) => n.to_string(),
            serde_yaml::Value::Bool(b) => b.to_string(),
            _ => return Err(format!("Sigma: valor não escalar em {field}")),
        };
        let fm = match modifier.as_deref() {
            None => FieldMatch { equals: Some(value.clone()), ..Default::default() },
            Some("contains") => FieldMatch { contains: Some(value.clone()), ..Default::default() },
            Some("re") => FieldMatch { regex: Some(value.clone()), ..Default::default() },
            Some("startswith") => {
                FieldMatch { startswith: Some(value.clone()), ..Default::default() }
            }
            Some("endswith") => {
                FieldMatch { endswith: Some(value.clone()), ..Default::default() }
            }
            Some(other) => {
                return Err(format!(
                    "Sigma: modificador {other:?} não suportado (contains|re|startswith|endswith)"
                ))
            }
        };
        match base.to_ascii_lowercase().as_str() {
            "kind" | "event_type" | "eventtype" => {
                spec.kind = fm.equals.clone().or_else(|| fm.contains.clone())
            }
            "src_ip" | "sourceip" => spec.src_ip_cidr = vec![value],
            "dst_ip" | "destinationip" => spec.dst_ip_cidr = vec![value],
            "dst_port" | "destinationport" => {
                let p: u16 =
                    value.parse().map_err(|_| format!("Sigma: dst_port inválido {value:?}"))?;
                spec.dst_port = vec![p];
            }
            "canary_id" | "canary" => spec.canary_id = vec![value],
            "payload" | "message" => spec.payload = Some(fm),
            other => {
                spec.attributes.insert(other.to_string(), fm);
            }
        }
    }
    Ok(spec)
}

/// Converte uma regra Sigma básica para `RuleYaml` do Core.
/// Suporta `detection.<selection>` + condition AND/single; OR ⇒ erro.
/// Chaves `filter*` são ignoradas (documentado, não suportadas).
pub fn sigma_to_rule(sigma: &SigmaRule) -> Result<RuleYaml, String> {
    let det = &sigma.detection;
    if det.is_empty() {
        return Err("Sigma: detection vazia".into());
    }
    let condition = det
        .get("condition")
        .and_then(|v| v.as_str())
        .unwrap_or("selection")
        .trim()
        .to_ascii_lowercase();
    let mut selections: Vec<(&String, &serde_yaml::Mapping)> = Vec::new();
    let mut other_keys: Vec<String> = Vec::new();
    for (k, v) in det.iter() {
        if k == "condition" || k.to_ascii_lowercase().starts_with("filter") {
            continue;
        }
        match v.as_mapping() {
            Some(m) => selections.push((k, m)),
            None => other_keys.push(k.clone()),
        }
    }
    if !other_keys.is_empty() {
        return Err(format!("Sigma: seleções não-map {other_keys:?} não suportadas"));
    }
    if selections.is_empty() {
        return Err("Sigma: nenhuma seleção".into());
    }
    if condition.contains(" or ") {
        return Err(format!("Sigma: condition {condition:?} com OR não suportado (AND apenas)"));
    }
    let main_name = if condition == "selection" || condition == "sel" {
        "selection"
    } else {
        condition.split_whitespace().next().unwrap_or("selection")
    };
    let sel_map = selections
        .iter()
        .find(|(n, _)| n.as_str() == main_name)
        .or_else(|| selections.first())
        .map(|(_, m)| *m)
        .ok_or("Sigma: seleção principal não encontrada")?;
    let mut spec = sigma_selection_to_match(sel_map)?;
    let (conf, sev) = sigma_level(&sigma.level);
    spec.min_severity = Some(serde_yaml::Value::String(sev.to_string()));
    let (ttps, stage) = sigma_tags(&sigma.tags);
    let id = if sigma.id.trim().is_empty() {
        format!("sigma:{}", sigma.title.trim().to_ascii_lowercase().replace(' ', "-"))
    } else {
        sigma.id.trim().to_string()
    };
    Ok(RuleYaml {
        id,
        enabled: true,
        match_: spec,
        ttps,
        attack_stage: stage,
        confidence: conf,
        weight: 1.0,
    })
}

/// Parseia YAML Sigma e converte para `RuleYaml` (validado/compilável).
pub fn sigma_yaml_to_rule(text: &str) -> Result<RuleYaml, String> {
    let sigma: SigmaRule =
        serde_yaml::from_str(text).map_err(|e| format!("Sigma YAML inválido: {e}"))?;
    sigma_to_rule(&sigma)
}

