//! ml_scorer — integração ML (Passo 5) no `ThreatScorer` do Core.
//!
//! Duas vias, mesma extração (`extract_features`, espelho exato de
//! `ml/src/features.py` e de `ml/schemas/feature_contract.json` — 42 features):
//!   - **ONNX** (`feature = "ml-onnx"`): `threat_scorer.onnx` +
//!     `attack_stage.onnx` via `tract-onnx` quando os ficheiros existem.
//!   - **Fallback determinístico**: reconstrução logística a partir de
//!     `ml/artifacts/coefficients.json` (scaler + coef + intercept).
//!     Sem ficheiros ⇒ `DeterministicScorer` (regras) — nunca falha.
//!
//! Opt-in: só é construído quando `threat_scoring.enabled == true`.

use crate::rules::{classify, ThreatAssessment, ThreatScorer};
use crate::NormalizedEvent;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Nº de features do contrato (deve bater com `feature_contract.json`).
pub const N_FEATURES: usize = 42;

const RISKY_PORTS: &[u32] = &[22, 23, 3389, 445, 135, 139, 5900, 21, 25, 110, 143, 993, 995, 4444];

/// Nomes das 42 features, na ordem do contrato (para o rationale XAI).
pub const FEATURE_NAMES: [&str; N_FEATURES] = [
    "severity", "is_canary_hit", "has_correlation", "chain_stage_count",
    "has_network_fields", "is_private_src", "is_private_dst", "dst_port_risk",
    "src_port_ephemeral", "is_udp", "payload_len_log", "has_evidence_hash",
    "has_mac", "attr_count", "hour_of_day_sin", "hour_of_day_cos",
    "kind_is_process_anomaly", "kind_is_network_traffic", "kind_is_file_change",
    "kind_is_ueba", "kind_is_dlp", "kind_is_anomaly", "kind_is_heartbeat",
    "kind_is_other", "kw_portscan", "kw_bruteforce", "kw_beacon", "kw_lateral",
    "kw_ransomware", "kw_exfil", "kw_encoded_ps", "kw_mimikatz", "kw_curl_sh",
    "kw_temp_exec", "kw_off_hours", "kw_failed_logons", "kw_new_process_tree",
    "kw_large_transfer", "attr_has_user", "attr_has_host", "attr_has_dst_port",
    "attr_has_event_count",
];

fn is_private_ip(ip: &str) -> bool {
    // RFC1918: 10/8, 172.16/12, 192.168/16 (parse manual, determinístico).
    let mut it = ip.split('.');
    let (a, b) = match (it.next().and_then(|s| s.parse::<u32>().ok()),
                       it.next().and_then(|s| s.parse::<u32>().ok())) {
        (Some(a), Some(b)) => (a, b),
        _ => return false,
    };
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

fn f(attrs: &HashMap<String, String>, keys: &[&str]) -> String {
    keys.iter().find_map(|k| attrs.get(*k)).cloned().unwrap_or_default()
}

/// Extrai o vetor de 42 features de um `NormalizedEvent`.
/// Espelho de `ml/src/features.py::extract_features` (mesma ordem/valores).
pub fn extract_features(e: &NormalizedEvent) -> [f32; N_FEATURES] {
    let attrs = &e.attributes;
    let kind = e.kind.to_ascii_lowercase();
    let payload = &e.payload;
    let mut text = payload.to_ascii_lowercase();
    for (k, v) in attrs {
        text.push(' ');
        text.push_str(&k.to_ascii_lowercase());
        text.push(' ');
        text.push_str(&v.to_ascii_lowercase());
    }
    let kw = |subs: &[&str]| -> f32 {
        if subs.iter().any(|s| text.contains(s)) { 1.0 } else { 0.0 }
    };
    let chain = f(attrs, &["chain_stages"]);
    let chain_count = if chain.is_empty() { 0.0 } else { (chain.matches("->").count() + 1) as f32 };
    let hour = if e.timestamp_utc_ms > 0 {
        (((e.timestamp_utc_ms / 1000) % 86400) / 3600) as f64
    } else { 12.0 };
    let angle = 2.0 * std::f64::consts::PI * hour / 24.0;
    let event_count_ok = attrs.get("event_count")
        .and_then(|s| s.trim().parse::<i64>().ok()).map(|_| 1.0).unwrap_or(0.0);
    let is_one_hot = matches!(kind.as_str(),
        "process_anomaly" | "network_traffic" | "file_change" | "ueba_signal"
        | "ueba_behavioral_event" | "dlp_violation" | "anomaly" | "endpoint_heartbeat" | "canary_hit");

    let mut v = [0f32; N_FEATURES];
    v[0] = e.severity.clamp(0, 2) as f32;
    v[1] = if kind == "canary_hit" || !e.canary_id.is_empty() { 1.0 } else { 0.0 };
    v[2] = if f(attrs, &["incident_id"]).is_empty() { 0.0 } else { 1.0 };
    v[3] = chain_count;
    v[4] = if !e.src_ip.is_empty() || !e.dst_ip.is_empty() { 1.0 } else { 0.0 };
    v[5] = if is_private_ip(&e.src_ip) { 1.0 } else { 0.0 };
    v[6] = if is_private_ip(&e.dst_ip) { 1.0 } else { 0.0 };
    v[7] = if RISKY_PORTS.contains(&e.dst_port) { 1.0 } else { 0.0 };
    v[8] = if e.src_port >= 1024 { 1.0 } else { 0.0 };
    v[9] = if e.protocol.eq_ignore_ascii_case("udp") { 1.0 } else { 0.0 };
    v[10] = (payload.len() as f32).ln_1p();
    v[11] = if e.evidence_hash_sha256.is_empty() { 0.0 } else { 1.0 };
    v[12] = if e.mac_address.is_empty() { 0.0 } else { 1.0 };
    v[13] = attrs.len() as f32;
    v[14] = angle.sin() as f32;
    v[15] = angle.cos() as f32;
    v[16] = if kind == "process_anomaly" { 1.0 } else { 0.0 };
    v[17] = if kind == "network_traffic" { 1.0 } else { 0.0 };
    v[18] = if kind == "file_change" { 1.0 } else { 0.0 };
    v[19] = if kind == "ueba_signal" || kind == "ueba_behavioral_event" { 1.0 } else { 0.0 };
    v[20] = if kind == "dlp_violation" { 1.0 } else { 0.0 };
    v[21] = if kind == "anomaly" { 1.0 } else { 0.0 };
    v[22] = if kind == "endpoint_heartbeat" { 1.0 } else { 0.0 };
    v[23] = if is_one_hot { 0.0 } else { 1.0 };
    v[24] = kw(&["port scan", "port-scan"]);
    v[25] = kw(&["bruteforce", "brute force"]);
    v[26] = kw(&["beacon"]);
    v[27] = kw(&["lateral", "psexec", "pass-the-hash"]);
    v[28] = kw(&["ransomware"]);
    v[29] = kw(&["exfiltr"]);
    v[30] = kw(&["encoded"]);
    v[31] = kw(&["mimikatz"]);
    v[32] = kw(&["curl"]);
    v[33] = kw(&["temp"]);
    v[34] = kw(&["off-hours", "unusual hour"]);
    v[35] = kw(&["failed logon"]);
    v[36] = kw(&["new process", "spawn"]);
    v[37] = kw(&["large transfer", "upload"]);
    v[38] = if f(attrs, &["user", "username"]).is_empty() { 0.0 } else { 1.0 };
    v[39] = if f(attrs, &["host", "hostname"]).is_empty() { 0.0 } else { 1.0 };
    v[40] = if f(attrs, &["dst_port", "port"]).is_empty() { 0.0 } else { 1.0 };
    v[41] = event_count_ok;
    v
}


/// Parâmetros logísticos reconstruídos (fallback determinístico).
#[derive(Clone, Debug)]
pub struct LinearModel {
    pub mean: Vec<f64>,
    pub scale: Vec<f64>,
    pub scorer_coef: Vec<f64>,
    pub scorer_intercept: f64,
    pub stage_classes: Vec<String>,
    pub stage_coef: Vec<Vec<f64>>,
    pub stage_intercept: Vec<f64>,
}

fn sigmoid(z: f64) -> f64 { 1.0 / (1.0 + (-z).exp()) }

impl LinearModel {
    /// Score P(ataque) ∈ [0,1] — mesma matemática do ONNX (Pipeline scaler+logreg).
    pub fn score(&self, x: &[f32; N_FEATURES]) -> f32 {
        let mut z = self.scorer_intercept;
        for (j, &xv) in x.iter().enumerate() {
            let s = self.scale.get(j).copied().unwrap_or(1.0);
            let s = if s == 0.0 { 1.0 } else { s };
            let m = self.mean.get(j).copied().unwrap_or(0.0);
            let w = self.scorer_coef.get(j).copied().unwrap_or(0.0);
            z += w * (xv as f64 - m) / s;
        }
        sigmoid(z) as f32
    }

    /// Estágio previsto (argmax dos logits multinomial).
    pub fn stage(&self, x: &[f32; N_FEATURES]) -> String {
        let mut best = (f64::MIN, "benign");
        for (k, cls) in self.stage_classes.iter().enumerate() {
            let mut z = self.stage_intercept.get(k).copied().unwrap_or(0.0);
            if let Some(coef) = self.stage_coef.get(k) {
                for (j, &xv) in x.iter().enumerate() {
                    let s = self.scale.get(j).copied().unwrap_or(1.0);
                    let s = if s == 0.0 { 1.0 } else { s };
                    let m = self.mean.get(j).copied().unwrap_or(0.0);
                    let w = coef.get(j).copied().unwrap_or(0.0);
                    z += w * (xv as f64 - m) / s;
                }
            }
            if z > best.0 { best = (z, cls.as_str()); }
        }
        best.1.to_string()
    }

    /// Contribuições XAI (espaço linear): coef_j * (x_j - mean_j)/scale_j.
    pub fn explain(&self, x: &[f32; N_FEATURES], top_k: usize) -> Vec<(String, f64)> {
        let mut out: Vec<(String, f64)> = Vec::new();
        for (j, &xv) in x.iter().enumerate() {
            let s = self.scale.get(j).copied().unwrap_or(1.0);
            let s = if s == 0.0 { 1.0 } else { s };
            let m = self.mean.get(j).copied().unwrap_or(0.0);
            let w = self.scorer_coef.get(j).copied().unwrap_or(0.0);
            let c = w * (xv as f64 - m) / s;
            if c.abs() > 1e-9 { out.push((FEATURE_NAMES[j].to_string(), c)); }
        }
        out.sort_by(|a, b| b.1.abs().partial_cmp(&a.1.abs()).unwrap_or(std::cmp::Ordering::Equal));
        out.truncate(top_k);
        out
    }
}

/// Nível de resposta recomendado — regra única partilhada com `train.py`
/// (score + estágio + canary). Devolve `observe|deception_tarpit|
/// contain_perimeter|escalate_authorized_active_response`.
pub fn response_level(score: f32, stage: &str, is_canary: bool) -> &'static str {
    if is_canary || score >= 0.90 || matches!(stage, "exfiltration" | "impact") && score >= 0.50 {
        "escalate_authorized_active_response"
    } else if score >= 0.50 {
        "contain_perimeter"
    } else if stage == "reconnaissance" && score >= 0.30 {
        "deception_tarpit"
    } else {
        "observe"
    }
}

/// TTPs MITRE por estágio (Modelo 1) — fallback para `classify(kind)` quando
/// o estágio é `benign`/`execution` genérico.
pub fn ttps_for_stage(stage: &str, kind: &str) -> Vec<String> {
    let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    match stage {
        "reconnaissance" => v(&["T1046", "TA0043"]),
        "initial-access" => v(&["T1189", "TA0001"]),
        "credential-access" => v(&["T1110", "TA0006"]),
        "lateral-movement" => v(&["T1021", "TA0008"]),
        "execution" => v(&["T1059", "TA0002"]),
        "defense-evasion" => v(&["TA0005"]),
        "command-and-control" => v(&["T1071", "TA0011"]),
        "exfiltration" => v(&["T1048", "TA0010"]),
        "impact" => v(&["T1486", "TA0040"]),
        _ => classify(kind).0,
    }
}


/// Scorer ML (Passo 5). Com `feature = "ml-onnx"` e ficheiros `.onnx`
/// presentes, infere via tract; caso contrário usa a reconstrução linear.
/// Se nem isso existir, a fábrica devolve `DeterministicScorer`.
/// Telemetria de distribuição de scores (Prompt 8 — drift monitoring):
/// histograma por faixas `[0,.1,.3,.5,.7,.9,1]` + PSI vs baseline de treino
/// (`metrics.json: score_baseline_train.counts`). PSI >= 0.2 = drift relevante.
#[derive(Debug, Clone, Default)]
pub struct ScoreDrift {
    bins: [u64; 6],
    baseline_frac: Vec<f64>,
}

impl ScoreDrift {
    pub fn new(baseline_counts: Vec<f64>) -> Self {
        let total: f64 = baseline_counts.iter().sum();
        let frac = if total > 0.0 {
            baseline_counts.iter().map(|c| c / total).collect()
        } else { Vec::new() };
        Self { bins: [0; 6], baseline_frac: frac }
    }
    pub fn record(&mut self, score: f32) {
        let s = score.clamp(0.0, 1.0);
        let i = if s < 0.1 { 0 } else if s < 0.3 { 1 } else if s < 0.5 { 2 }
            else if s < 0.7 { 3 } else if s < 0.9 { 4 } else { 5 };
        self.bins[i] += 1;
    }
    pub fn total(&self) -> u64 { self.bins.iter().sum() }
    /// PSI (Population Stability Index) vs baseline; 0 se amostra < 50.
    pub fn psi(&self) -> f64 {
        let n = self.total();
        if n < 50 || self.baseline_frac.len() != 6 { return 0.0; }
        let eps = 1e-4f64;
        let mut psi = 0.0f64;
        for (i, &e) in self.baseline_frac.iter().enumerate() {
            let a = (self.bins[i] as f64 / n as f64).max(eps);
            let e = e.max(eps);
            psi += (a - e) * (a / e).ln();
        }
        psi
    }
    pub fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "n": self.total(), "bins": self.bins, "psi": self.psi(),
            "drift_alert": self.psi() >= 0.2,
        })
    }
}

#[cfg(any(feature = "ml-onnx", test))]
fn drift_from_metrics(dir: &Path) -> std::sync::Arc<std::sync::Mutex<ScoreDrift>> {
    let counts = std::fs::read_to_string(dir.join("metrics.json")).ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.get("score_baseline_train")?.get("counts")?.as_array().map(|a| {
            a.iter().map(|n| n.as_f64().unwrap_or(0.0)).collect::<Vec<_>>()
        }))
        .unwrap_or_default();
    std::sync::Arc::new(std::sync::Mutex::new(ScoreDrift::new(counts)))
}

/// `provenance.eligible_for_production` de `metrics.json` (None = sem ficheiro).
pub fn production_eligibility(dir: &Path) -> Option<bool> {
    let txt = std::fs::read_to_string(dir.join("metrics.json")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&txt).ok()?;
    v.get("provenance")?.get("eligible_for_production")?.as_bool()
}

/// Dev override: `FCF_ALLOW_SYNTHETIC_ML=1` permite ML não elegível em dev.
pub fn synthetic_ml_allowed_env() -> bool {
    std::env::var("FCF_ALLOW_SYNTHETIC_ML").map(|v| v.trim() == "1").unwrap_or(false)
}

/// Gate de arranque (Prompt 8): ML inelegível é rejeitado, salvo override dev.
pub fn eligibility_allows(eligible: Option<bool>, synthetic_allowed: bool) -> bool {
    match eligible {
        Some(false) => synthetic_allowed,
        _ => true,
    }
}

pub struct MlThreatScorer {
    linear: Option<LinearModel>,
    #[cfg(feature = "ml-onnx")]
    onnx: Option<OnnxModels>,
    /// Distribuição de scores observada (drift PSI vs baseline de treino).
    pub drift: std::sync::Arc<std::sync::Mutex<ScoreDrift>>,
}

#[cfg(feature = "ml-onnx")]
struct OnnxModels {
    scorer: tract_onnx::prelude::TypedRunnableModel<tract_onnx::prelude::TypedModel>,
    stage: tract_onnx::prelude::TypedRunnableModel<tract_onnx::prelude::TypedModel>,
    stage_classes: Vec<String>,
}

impl MlThreatScorer {
    pub fn from_linear(model: LinearModel) -> Self {
        Self { linear: Some(model), #[cfg(feature = "ml-onnx")] onnx: None,
               drift: std::sync::Arc::new(std::sync::Mutex::new(ScoreDrift::default())) }
    }

    /// Carrega coeficientes de `coefficients.json` (fallback determinístico).
    pub fn from_coefficients_file(path: &Path) -> anyhow::Result<Self> {
        Ok(Self::from_linear(load_linear_model(path)?))
    }

    /// Tenta ONNX (só com feature) e cai para o linear. Nunca falha:
    /// sem ficheiros devolve `Err` para a fábrica usar as regras.
    pub fn from_artifacts_dir(dir: &Path) -> anyhow::Result<Self> {
        #[cfg(feature = "ml-onnx")]
        {
            let scorer_p = dir.join("threat_scorer.onnx");
            let stage_p = dir.join("attack_stage.onnx");
            if scorer_p.exists() && stage_p.exists() {
                match OnnxModels::load(&scorer_p, &stage_p) {
                    Ok(onnx) => {
                        log::info!("ML: ONNX carregado de {}", dir.display());
                        let linear = load_linear_model(&dir.join("coefficients.json")).ok();
                        return Ok(Self { linear, onnx: Some(onnx), drift: drift_from_metrics(dir) });
                    }
                    Err(e) => log::warn!("ML: ONNX ilegível ({e}); fallback linear"),
                }
            }
        }
        let coef = dir.join("coefficients.json");
        if coef.exists() {
            let m = load_linear_model(&coef)?;
            // Prompt 8: modelo não-linear (gbm) só existe como ONNX — sem ele
            // o fallback linear seria constante; recusar e usar regras.
            if m.scorer_coef.is_empty() {
                anyhow::bail!("modelo nao-linear (gbm) requer threat_scorer.onnx em {}", dir.display());
            }
            log::info!("ML: fallback linear (coefficients.json) em {}", dir.display());
            return Ok(Self::from_linear(m));
        }
        anyhow::bail!("sem artefactos ML em {}", dir.display())
    }

    fn predict(&self, x: &[f32; N_FEATURES]) -> Option<(f32, String)> {
        #[cfg(feature = "ml-onnx")]
        if let Some(onnx) = &self.onnx {
            if let Some(r) = onnx.predict(x) { return Some(r); }
            log::warn!("ML: inferência ONNX falhou; fallback linear");
        }
        self.linear.as_ref().map(|m| (m.score(x), m.stage(x)))
    }
}

#[cfg(feature = "ml-onnx")]
impl OnnxModels {
    fn load(scorer: &Path, stage_p: &Path) -> anyhow::Result<Self> {
        use tract_onnx::prelude::*;
        let scorer = tract_onnx::onnx().model_for_path(scorer)?
            .into_optimized()?.into_runnable()?;
        let stage = tract_onnx::onnx().model_for_path(stage_p)?
            .into_optimized()?.into_runnable()?;
        // ordem de classes do stage: lida do coefficients.json ao lado, se existir
        let stage_classes = stage_p.parent()
            .map(|p| load_linear_model(&p.join("coefficients.json"))
                .map(|m| m.stage_classes).unwrap_or_default())
            .unwrap_or_default();
        Ok(Self { scorer, stage, stage_classes })
    }

    fn predict(&self, x: &[f32; N_FEATURES]) -> Option<(f32, String)> {
        use tract_onnx::prelude::*;
        let input: Tensor = tract_ndarray::Array2::from_shape_vec((1, N_FEATURES), x.to_vec()).ok()?.into();
        let out_s = self.scorer.run(tvec![input.clone().into()]).ok()?;
        // saida [1] = probabilidades; [1][1] = P(classe positiva=ataque)
        let probs: Vec<f32> = out_s[1].to_array_view::<f32>().ok()?.iter().copied().collect();
        let score = *probs.get(1).unwrap_or(&0.0);
        let out_t = self.stage.run(tvec![input.into()]).ok()?;
        let sprobs: Vec<f32> = out_t[1].to_array_view::<f32>().ok()?.iter().copied().collect();
        let mut best = (f32::MIN, "benign".to_string());
        for (i, &p) in sprobs.iter().enumerate() {
            let cls = self.stage_classes.get(i).cloned().unwrap_or_else(|| format!("stage-{i}"));
            if p > best.0 { best = (p, cls); }
        }
        Some((score, best.1))
    }
}


/// Lê `coefficients.json` (exportado por `ml/src/export_coefficients.py`).
pub fn load_linear_model(path: &Path) -> anyhow::Result<LinearModel> {
    let txt = std::fs::read_to_string(path)?;
    let v: serde_json::Value = serde_json::from_str(&txt)?;
    let arr = |key: &str| -> Vec<f64> {
        v.get(key).and_then(|x| x.as_array()).map(|a| a.iter().map(|n| n.as_f64().unwrap_or(0.0)).collect()).unwrap_or_default()
    };
    let scorer = &v["scorer"];
    let stage = &v["stage"];
    let stage_coef: Vec<Vec<f64>> = stage.get("coef").and_then(|x| x.as_array())
        .map(|rows| rows.iter().map(|r| r.as_array().map(|c| c.iter().map(|n| n.as_f64().unwrap_or(0.0)).collect()).unwrap_or_default()).collect())
        .unwrap_or_default();
    Ok(LinearModel {
        mean: arr("scaler_mean"),
        scale: arr("scaler_scale"),
        scorer_coef: scorer.get("coef").and_then(|x| x.as_array())
            .map(|a| a.iter().map(|n| n.as_f64().unwrap_or(0.0)).collect()).unwrap_or_default(),
        scorer_intercept: scorer.get("intercept").and_then(|x| x.as_f64()).unwrap_or(0.0),
        stage_classes: stage.get("classes").and_then(|x| x.as_array())
            .map(|a| a.iter().map(|n| n.as_str().unwrap_or("").to_string()).collect()).unwrap_or_default(),
        stage_coef,
        stage_intercept: stage.get("intercept").and_then(|x| x.as_array())
            .map(|a| a.iter().map(|n| n.as_f64().unwrap_or(0.0)).collect()).unwrap_or_default(),
    })
}

/// Localiza o diretório de artefactos: `FCF_ML_ARTIFACTS` ou
/// `ml/artifacts` relativo ao CWD / ao manifest do crate.
pub fn artifacts_dir() -> PathBuf {
    if let Ok(d) = std::env::var("FCF_ML_ARTIFACTS") {
        if !d.trim().is_empty() { return PathBuf::from(d.trim()); }
    }
    let rel = Path::new("ml").join("artifacts");
    if rel.exists() { return rel; }
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("ml").join("artifacts")
}

/// Fábrica opt-in (Passo 5): só constrói ML quando `enabled` é true.
/// Qualquer falha ⇒ `DeterministicScorer` (regras) — o Core nunca quebra
/// por causa de ML (fail-safe para o determinístico, INV-1 respeitado).
pub fn scorer_from_config(enabled: bool) -> std::sync::Arc<dyn ThreatScorer> {
    if !enabled {
        return std::sync::Arc::new(crate::rules::DeterministicScorer::default());
    }
    // Prompt 8: rejeitar ML inelegível para produção (salvo override dev).
    let dir = artifacts_dir();
    let eligible = production_eligibility(&dir);
    if !eligibility_allows(eligible, synthetic_ml_allowed_env()) {
        log::error!("ML rejeitado no arranque: metrics.json indica eligible_for_production=false \
            (sem FCF_ALLOW_SYNTHETIC_ML=1); fallback determinístico");
        return std::sync::Arc::new(crate::rules::DeterministicScorer::default());
    }
    if eligible == Some(false) {
        log::warn!("ML ativo com artefactos NÃO elegíveis (FCF_ALLOW_SYNTHETIC_ML=1, dev apenas)");
    }
    match MlThreatScorer::from_artifacts_dir(&dir) {
        Ok(m) => {
            log::info!("ML ativo (threat_scoring.enabled=true)");
            std::sync::Arc::new(m)
        }
        Err(e) => {
            log::warn!("ML pedido mas indisponível ({e}); fallback determinístico");
            std::sync::Arc::new(crate::rules::DeterministicScorer::default())
        }
    }
}

impl ThreatScorer for MlThreatScorer {
    fn assess(&self, event: &NormalizedEvent) -> ThreatAssessment {
        let x = extract_features(event);
        let (score, stage) = self.predict(&x)
            .unwrap_or_else(|| (0.0, classify(&event.kind).1.to_string()));
        { let mut d = self.drift.lock().unwrap();
          d.record(score);
          if d.psi() >= 0.2 { log::warn!("ML drift: PSI={:.3} distribuição de scores diverge da baseline", d.psi()); } }
        let stage = if stage == "benign" && score < 0.30 {
            classify(&event.kind).1.to_string()
        } else { stage };
        let ttps = ttps_for_stage(&stage, &event.kind);
        let is_canary = x[1] > 0.5;
        let resp = response_level(score, &stage, is_canary);
        let rationale = match &self.linear {
            Some(m) => {
                let top = m.explain(&x, 3);
                let parts: Vec<String> = top.iter()
                    .map(|(n, c)| if *c >= 0.0 { format!("{n} (+{c:.2})") } else { format!("{n} ({c:.2})") })
                    .collect();
                if parts.is_empty() {
                    format!("ml score={score:.2} [stage={stage}, response={resp}]")
                } else {
                    format!("ml score={score:.2}; fatores: {} [stage={}, response={}]", parts.join(", "), stage, resp)
                }
            }
            None => format!("ml(onnx) score={score:.2} [stage={stage}, response={resp}]"),
        };
        ThreatAssessment { confidence: score, ttps, attack_stage: stage, rationale }
    }
}
