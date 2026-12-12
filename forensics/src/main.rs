//! fcf-forensics — CLI do Setor de Perícia Digital (Camada 4, Passo 8).
//!
//! Comandos:
//! ```text
//! fcf-forensics serve [--kafka | --file <path>] [--store <dir>]
//! fcf-forensics ingest-file <decision_record.jsonl> [--store <dir>]
//! fcf-forensics verify-chain [--store <dir>] [--client <id>]
//! fcf-forensics bundle <forensic_ref> [--store <dir>] [--out <dir>]
//! fcf-forensics dossier <forensic_ref> [--store <dir>] [--out <ficheiro.zip>] [--reason <motivo>]
//! fcf-forensics verify-bundle <arquivo.zip>
//! fcf-forensics verify <bundle.json>
//! ```
//! Ambiente: `FCF_FORENSICS_STORE`, `FCF_FORENSICS_BYOK_KEY` /
//! `FCF_FORENSICS_BYOK_<CLIENT_ID>`, `FCF_FORENSICS_ED25519_SEED`,
//! `FCF_KAFKA_BROKERS`, `FCF_KAFKA_DECISIONS_TOPIC`, `FCF_KAFKA_FORENSICS_TOPIC`.

use fcf_forensics::attribution::{self, AttributionTables};
use fcf_forensics::bundle::{self, XaiExplanation};
use fcf_forensics::chain::{self, ChainRecord};
use fcf_forensics::ingest::{IngestRequest, IngestService};
use fcf_forensics::model::GoldenTrio;
use fcf_forensics::timeync;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

fn store_from_args(args: &[String]) -> PathBuf {
    if let Some(pos) = args.iter().position(|a| a == "--store") {
        if let Some(v) = args.get(pos + 1) {
            return PathBuf::from(v);
        }
    }
    std::env::var("FCF_FORENSICS_STORE")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("forensics/store"))
}

fn opt_arg(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|p| args.get(p + 1))
        .cloned()
}

/// Registo `DecisionRecord` publicado pelo pipeline em `decisions` /
/// `forensics.artifacts` (mesmo formato JSON nos dois transportes).
#[derive(Debug, serde::Deserialize, serde::Serialize)]
struct DecisionRecord {
    #[serde(default)]
    event_id: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    decision_id: String,
    #[serde(default)]
    approved: bool,
    #[serde(default)]
    confidence: f32,
    #[serde(default)]
    rationale: String,
    #[serde(default)]
    matched_rule_id: String,
    #[serde(default)]
    decision_signature: String,
    #[serde(default)]
    attack_stage: String,
    #[serde(default)]
    ttps: Vec<String>,
    #[serde(default)]
    incident_id: String,
    #[serde(default)]
    forensic_ref: String,
    #[serde(default)]
    attributes: BTreeMap<String, String>,
}

impl DecisionRecord {
    fn attr(&self, k: &str) -> String {
        self.attributes.get(k).cloned().unwrap_or_default()
    }
    fn is_simulation(&self) -> bool {
        matches!(
            self.attr("mode").to_lowercase().as_str(),
            "simulation" | "simulacao" | "dry_run" | "sim"
        ) || self.attributes.get("simulation").map(|v| v == "true").unwrap_or(false)
    }
}

/// Converte um `DecisionRecord` + artefacto em pedido de ingestão.
/// Proveniência/tipo vêm de `attributes` (defeitos seguros `perimeter`/`log`);
/// valores desconhecidos são recusados pelo `validate_ingest` (fail-closed).
/// Os campos XAI da decisão são persistidos nos atributos do item para o
/// bundle CLI os reconstruir (`xai_from_case`) — sem isto o dossier nasceria
/// com a explicação vazia.
fn record_to_ingest(rec: &DecisionRecord, artifact: Vec<u8>) -> IngestRequest {
    let mut attributes = rec.attributes.clone();
    let put = |attrs: &mut BTreeMap<String, String>, key: &str, value: &str| {
        if !value.is_empty() && !attrs.contains_key(key) {
            attrs.insert(key.to_string(), value.to_string());
        }
    };
    put(&mut attributes, "approved", if rec.approved { "true" } else { "" });
    put(&mut attributes, "confidence", &rec.confidence.to_string());
    put(&mut attributes, "rationale", &rec.rationale);
    put(&mut attributes, "matched_rule_id", &rec.matched_rule_id);
    put(&mut attributes, "decision_signature", &rec.decision_signature);
    put(&mut attributes, "attack_stage", &rec.attack_stage);
    if !rec.ttps.is_empty() {
        put(&mut attributes, "ttps", &rec.ttps.join(","));
    }
    let provenance_raw = {
        let p = rec.attr("forensic_provenance");
        if p.is_empty() { "perimeter".to_string() } else { p }
    };
    let kind_raw = {
        let k = rec.attr("evidence_kind");
        if k.is_empty() { "log".to_string() } else { k }
    };
    IngestRequest {
        client_id: rec.client_id.clone(),
        decision_id: rec.decision_id.clone(),
        incident_id: if rec.incident_id.is_empty() {
            rec.attr("incident_id")
        } else {
            rec.incident_id.clone()
        },
        forensic_ref: if rec.forensic_ref.is_empty() {
            format!("forensic:dec-{}", rec.decision_id)
        } else {
            rec.forensic_ref.clone()
        },
        kind_raw,
        provenance_raw,
        artifact,
        target: rec.attr("target"),
        golden_trio: GoldenTrio {
            src_ip: rec.attr("src_ip"),
            src_port: rec.attr("src_port"),
            timestamp_utc_ms: rec.attr("timestamp_utc_ms"),
        },
        evidence_hash_sha256: rec.attr("evidence_hash_sha256"),
        simulation: rec.is_simulation(),
        attributes,
    }
}

/// Handler partilhado Kafka/ficheiro: ingere o artefacto do registo
/// (base64 em `artifact_b64`, texto em `artifact_text`, ou bytes do registo).
fn handle_record(svc: &IngestService, rec: &DecisionRecord) -> anyhow::Result<()> {
    let __obs_start = std::time::Instant::now();
    let __res = handle_record_inner(svc, rec);
    match &__res {
        Ok(()) => {
            fcf_forensics::obs::INGEST_TOTAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            fcf_forensics::obs::observe_ingest(__obs_start);
        }
        Err(_) => {
            fcf_forensics::obs::INGEST_REJECTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    fcf_forensics::obs::emit_span("forensics.ingest", __obs_start, "fcf-forensics");
    __res
}

fn handle_record_inner(svc: &IngestService, rec: &DecisionRecord) -> anyhow::Result<()> {
    let artifact = match rec.attributes.get("artifact_b64") {
        Some(b64) if !b64.trim().is_empty() => {
            use base64::{engine::general_purpose::STANDARD as B64, Engine};
            B64.decode(b64.trim()).unwrap_or_else(|_| b64.as_bytes().to_vec())
        }
        _ => rec
            .attributes
            .get("artifact_text")
            .map(|t| t.as_bytes().to_vec())
            .unwrap_or_else(|| serde_json::to_vec(rec).unwrap_or_default()),
    };
    let req = record_to_ingest(rec, artifact);
    let item = svc.ingest(&req)?;
    println!(
        "forense selado: {} ({} sha256={}…)",
        item.evidence_id,
        item.kind.as_str(),
        &item.sha256_hex[..12.min(item.sha256_hex.len())]
    );
    Ok(())
}

/// Prompt 5: servidor HTTP de ingestão para o spool do agente
/// (POST /ingest). Bind `FCF_FORENSICS_HTTP_BIND` (loopback por omissão),
/// auth `FCF_FORENSICS_AUTH_TOKEN` (Bearer) quando definida.
fn cmd_serve_http(args: &[String]) -> anyhow::Result<()> {
    let svc = IngestService::open(store_from_args(args))?;
    fcf_forensics::http_ingest::serve_http(svc)
}

fn cmd_ingest_file(args: &[String]) -> anyhow::Result<()> {
    let path = args
        .iter()
        .find(|a| !a.starts_with('-') && a.as_str() != "ingest-file")
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("uso: ingest-file <decision_record.jsonl>"))?;
    let svc = IngestService::open(store_from_args(args))?;
    let file = std::fs::File::open(&path)?;
    let mut n = 0;
    for line in BufReader::new(file).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        n += 1;
        match serde_json::from_str::<DecisionRecord>(&line) {
            Ok(rec) => {
                if let Err(e) = handle_record(&svc, &rec) {
                    eprintln!("fcf-forensics: registo {n} recusado: {e}");
                }
            }
            Err(e) => eprintln!("fcf-forensics: linha {n} inválida: {e}"),
        }
    }
    println!("ingest-file: {n} registo(s) processado(s)");
    Ok(())
}

fn cmd_verify_chain(args: &[String]) -> anyhow::Result<()> {
    let svc = IngestService::open(store_from_args(args))?;
    let records: Vec<ChainRecord> = svc.store.load_chain()?;
    let by_client = chain::group_by_client(&records);
    let want = opt_arg(args, "--client");
    if by_client.is_empty() {
        println!("sem registos de cadeia no store");
        return Ok(());
    }
    let mut all_valid = true;
    for (client, recs) in &by_client {
        if let Some(w) = &want {
            if w != client {
                continue;
            }
        }
        let verdict = chain::verify_chain(recs);
        let any_ntp = recs.iter().any(|r| r.time_source == "ntp");
        println!(
            "[{}] {} — veredito={} verificado={} head={}{}",
            client,
            verdict.detail,
            verdict.valid,
            verdict.checked,
            &verdict.head_hash[..16.min(verdict.head_hash.len())],
            if any_ntp {
                ""
            } else {
                " ⚠ sem NTP confirmado (sincronismo não verificado)"
            }
        );
        if !verdict.valid {
            all_valid = false;
        }
    }
    if !all_valid {
        anyhow::bail!("cadeia de custódia inválida (adulteração detetada)");
    }
    Ok(())
}

/// Reconstrói a explicação XAI a partir dos atributos persistidos no item
/// mais recente do caso (o `DecisionRecord` original não é persistido como
/// blob — os campos de auditoria vivem nos atributos do item).
fn xai_from_case(
    case: &fcf_forensics::model::ForensicCase,
    items: &[fcf_forensics::model::EvidenceItem],
) -> XaiExplanation {
    let mut xai = XaiExplanation {
        decision_id: case.decision_id.clone(),
        ..Default::default()
    };
    if let Some(item) = items
        .iter()
        .filter(|i| i.decision_id == case.decision_id && i.client_id == case.client_id)
        .max_by_key(|i| i.ingested_at_utc_ms)
    {
        xai.approved = item.attributes.get("approved").map(|v| v == "true").unwrap_or(false);
        xai.confidence = item.attributes.get("confidence").and_then(|v| v.parse().ok()).unwrap_or(0.0);
        xai.rationale = item.attributes.get("rationale").cloned().unwrap_or_default();
        xai.matched_rule_id = item.attributes.get("matched_rule_id").cloned().unwrap_or_default();
        xai.decision_signature = item.attributes.get("decision_signature").cloned().unwrap_or_default();
        xai.attack_stage = item.attributes.get("attack_stage").cloned().unwrap_or_default();
        xai.ttps = item
            .attributes
            .get("ttps")
            .map(|v| v.split(',').filter(|s| !s.is_empty()).map(|s| s.to_string()).collect())
            .unwrap_or_default();
    }
    xai
}

/// dst/protocolo do caso a partir dos atributos do item mais recente.
fn case_net_attrs(
    case: &fcf_forensics::model::ForensicCase,
    items: &[fcf_forensics::model::EvidenceItem],
) -> (String, String, String) {
    if let Some(item) = items
        .iter()
        .filter(|i| i.decision_id == case.decision_id && i.client_id == case.client_id)
        .max_by_key(|i| i.ingested_at_utc_ms)
    {
        let get = |k: &str| item.attributes.get(k).cloned().unwrap_or_default();
        return (get("dst_ip"), get("dst_port"), get("protocol"));
    }
    (String::new(), String::new(), String::new())
}

fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect()
}

fn cmd_bundle(args: &[String]) -> anyhow::Result<()> {
    let forensic_ref = args
        .iter()
        .find(|a| !a.starts_with('-') && a.as_str() != "bundle")
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("uso: bundle <forensic_ref>"))?;
    let store_dir = store_from_args(args);
    let svc = IngestService::open(&store_dir)?;
    let cases = svc.store.load_cases()?;
    let case = cases
        .iter()
        .filter(|c| c.forensic_ref == forensic_ref)
        .max_by_key(|c| c.opened_at_utc_ms)
        .ok_or_else(|| anyhow::anyhow!("caso '{forensic_ref}' não encontrado no store"))?
        .clone();
    let items = svc.store.load_items()?;
    let records = svc.store.load_chain()?;
    let tenant_records: Vec<ChainRecord> = records
        .into_iter()
        .filter(|r| r.client_id == case.client_id)
        .collect();
    let verdict = chain::verify_chain(&tenant_records);
    let tables = AttributionTables::load_from_dir(store_dir.parent().unwrap_or(Path::new(".")))
        .unwrap_or_default();

    let trio = case.golden_trio.clone();
    let internal = attribution::attribute_internal(&trio.src_ip, timeync::now_utc_ms(), &tables);
    let history_refs: Vec<String> = items
        .iter()
        .filter(|i| i.client_id == case.client_id && i.decision_id == case.decision_id)
        .filter_map(|i| i.attributes.get("history_ref"))
        .filter(|v| !v.is_empty())
        .cloned()
        .collect();
    let (dst_ip, dst_port, protocol) = case_net_attrs(&case, &items);
    let external = attribution::attribute_external(
        &trio,
        &dst_ip,
        &dst_port,
        &protocol,
        history_refs,
        &tables,
    );
    let xai = xai_from_case(&case, &items);
    let bundle = bundle::build_bundle(&case, &items, xai, internal, external, verdict, &svc.signer)?;

    // Regista o acesso/exportação (chain_of_custody_access) ANTES de servir.
    for item in &bundle.evidence {
        svc.store.append_access(&chain::AccessRecord {
            client_id: case.client_id.clone(),
            evidence_id: item.evidence_id.clone(),
            action: "export".into(),
            actor: "cli".into(),
            reason: format!("bundle {forensic_ref}"),
            at_utc_ms: timeync::now_utc_ms(),
        })?;
    }

    let out_dir = opt_arg(args, "--out").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    std::fs::create_dir_all(&out_dir)?;
    let json_path = out_dir.join(format!("{}.bundle.json", sanitize(&forensic_ref)));
    let stix_path = out_dir.join(format!("{}.stix.json", sanitize(&forensic_ref)));
    let pdf_path = out_dir.join(format!("{}.pdf", sanitize(&forensic_ref)));
    std::fs::write(&json_path, bundle::bundle_to_json(&bundle)?)?;
    std::fs::write(&stix_path, serde_json::to_vec_pretty(&bundle::bundle_to_stix(&bundle))?)?;
    std::fs::write(&pdf_path, bundle::bundle_to_pdf(&bundle)?)?;
    println!(
        "bundle escrito: {} (hash {})",
        json_path.display(),
        &bundle.bundle_hash_sha256[..16.min(bundle.bundle_hash_sha256.len())]
    );
    println!("STIX 2.1:       {}", stix_path.display());
    println!("PDF:            {}", pdf_path.display());
    Ok(())
}

/// Prompt 9: Dossier Judicial completo em `.zip` assinado (manifest, cadeia,
/// blobs cifrados, wrapped keys, access log, correlação, HTML/PDF/STIX).
fn cmd_dossier(args: &[String]) -> anyhow::Result<()> {
    let forensic_ref = args
        .iter()
        .find(|a| !a.starts_with('-') && a.as_str() != "dossier")
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("uso: dossier <forensic_ref> [--store <dir>] [--out <ficheiro.zip>] [--reason <motivo>]"))?;
    let store_dir = store_from_args(args);
    let svc = IngestService::open(&store_dir)?;
    let cases = svc.store.load_cases()?;
    let case = cases
        .iter()
        .filter(|c| c.forensic_ref == forensic_ref)
        .max_by_key(|c| c.opened_at_utc_ms)
        .ok_or_else(|| anyhow::anyhow!("caso '{forensic_ref}' não encontrado no store"))?
        .clone();
    let items = svc.store.load_items()?;
    let records = svc.store.load_chain()?;
    let tenant_records: Vec<ChainRecord> = records.iter().filter(|r| r.client_id == case.client_id).cloned().collect();
    let verdict = chain::verify_chain(&tenant_records);
    if !verdict.valid {
        anyhow::bail!("cadeia inválida — dossier recusado: {}", verdict.detail);
    }
    let tables = AttributionTables::load_from_dir(store_dir.parent().unwrap_or(Path::new("."))).unwrap_or_default();
    let trio = case.golden_trio.clone();
    let internal = attribution::attribute_internal(&trio.src_ip, timeync::now_utc_ms(), &tables);
    let history_refs: Vec<String> = items.iter()
        .filter(|i| i.client_id == case.client_id && i.decision_id == case.decision_id)
        .filter_map(|i| i.attributes.get("history_ref")).filter(|v| !v.is_empty()).cloned().collect();
    let (dst_ip, dst_port, protocol) = case_net_attrs(&case, &items);
    let external = attribution::attribute_external(&trio, &dst_ip, &dst_port, &protocol, history_refs, &tables);
    let xai = xai_from_case(&case, &items);
    let bundle = bundle::build_bundle(&case, &items, xai, internal, external, verdict.clone(), &svc.signer)?;

    // chain.jsonl do tenant (linhas crus do ledger, ordem preservada).
    let chain_jsonl: Vec<u8> = tenant_records.iter()
        .map(|r| serde_json::to_string(r).unwrap_or_default())
        .collect::<Vec<_>>().join("\n").into_bytes();
    // Blobs cifrados + wrapped keys + access log (só do caso/tenant).
    let mut blobs: Vec<(String, Vec<u8>)> = Vec::new();
    for item in &bundle.evidence {
        let ct = svc.store.read_blob(&case.client_id, &item.evidence_id)?;
        blobs.push((format!("blobs/{}.bin.enc", item.evidence_id), ct));
    }
    let wk: Vec<_> = svc.store.load_wrapped_keys()?.into_iter()
        .filter(|w| w.client_id == case.client_id && bundle.evidence.iter().any(|e| e.evidence_id == w.evidence_id))
        .collect();
    let wrapped_keys_jsonl: Vec<u8> = wk.iter().map(|w| serde_json::to_string(w).unwrap_or_default())
        .collect::<Vec<_>>().join("\n").into_bytes();
    let reason = opt_arg(args, "--reason").unwrap_or_else(|| format!("dossier {forensic_ref}"));
    let access = svc.store.load_access()?;
    let mut access_lines: Vec<String> = access.iter()
        .filter(|a| a.client_id == case.client_id)
        .map(|a| serde_json::to_string(a).unwrap_or_default()).collect();
    // Regista a exportação DESTE dossier antes de o servir (cadeia de custódia).
    for item in &bundle.evidence {
        let rec = chain::AccessRecord {
            client_id: case.client_id.clone(),
            evidence_id: item.evidence_id.clone(),
            action: "export".into(),
            actor: "cli".into(),
            reason: reason.clone(),
            at_utc_ms: timeync::now_utc_ms(),
        };
        svc.store.append_access(&rec)?;
        access_lines.push(serde_json::to_string(&rec).unwrap_or_default());
    }
    let correlation_json = serde_json::to_vec_pretty(&serde_json::json!({
        "internal_attribution": bundle.internal_attribution,
        "external_attribution": bundle.external_attribution,
        "xai": bundle.xai,
        "timeline": bundle.timeline,
        "golden_trio": bundle.golden_trio,
    }))?;
    let inputs = bundle::DossierInputs {
        bundle_json: bundle::bundle_to_json(&bundle)?,
        chain_jsonl,
        blobs,
        wrapped_keys_jsonl,
        access_jsonl: access_lines.join("\n").into_bytes(),
        correlation_json,
    };
    let zip = bundle::build_dossier_zip(&inputs, &bundle, &svc.signer)?;
    let out_path = opt_arg(args, "--out").map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("{}.dossier.zip", sanitize(&forensic_ref))));
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() { std::fs::create_dir_all(parent)?; }
    }
    std::fs::write(&out_path, &zip)?;
    // Auto-verificação offline imediata (o que um perito externo faria).
    let detail = bundle::verify_dossier_zip(&zip)?;
    println!("dossier escrito: {} ({} bytes)", out_path.display(), zip.len());
    println!("verificação offline: {detail}");
    println!("verificar externamente: fcf-forensics verify-bundle {}", out_path.display());
    Ok(())
}

/// Prompt 9: verificação offline standalone de um dossier zipado.
fn cmd_verify_bundle(args: &[String]) -> anyhow::Result<()> {
    let path = args
        .iter()
        .find(|a| !a.starts_with('-') && a.as_str() != "verify-bundle")
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("uso: verify-bundle <arquivo.zip>"))?;
    let zip = std::fs::read(&path)?;
    match bundle::verify_dossier_zip(&zip) {
        Ok(detail) => {
            println!("verificação {}: {}", path, detail);
            Ok(())
        }
        Err(e) => {
            eprintln!("verificação FALHOU ✗ {}: {e}", path);
            anyhow::bail!("dossier não íntegro: {e}")
        }
    }
}

fn cmd_verify(args: &[String]) -> anyhow::Result<()> {
    let path = args
        .iter()
        .find(|a| !a.starts_with('-') && a.as_str() != "verify")
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("uso: verify <bundle.json>"))?;
    let text = std::fs::read_to_string(&path)?;
    let parsed: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| anyhow::anyhow!("bundle inválido (JSON): {e}"))?;
    let bundle: bundle::EvidenceBundle = serde_json::from_value(parsed)
        .map_err(|e| anyhow::anyhow!("bundle inválido (schema): {e}"))?;
    let (valid, detail) = bundle::verify_bundle(&bundle);
    println!("verificação {}: {}", if valid { "OK ✓" } else { "FALHOU ✗" }, detail);
    if bundle.simulation {
        println!("(bundle de SIMULAÇÃO/dry_run — não é prova real)");
    }
    if !valid {
        anyhow::bail!("bundle não íntegro");
    }
    Ok(())
}

fn cmd_serve_file(args: &[String], path: &Path) -> anyhow::Result<()> {
    eprintln!(
        "fcf-forensics serve (file={}): a ingerir registos JSONL (Ctrl-C para parar)",
        path.display()
    );
    let svc = IngestService::open(store_from_args(args))?;
    let file = std::fs::File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut buf = String::new();
    // Tail simples: lê linhas novas à medida que surgem (poll de 1s).
    loop {
        use std::io::BufRead as _;
        buf.clear();
        let n = reader.read_line(&mut buf)?;
        if n == 0 {
            std::thread::sleep(std::time::Duration::from_millis(1000));
            continue;
        }
        if buf.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<DecisionRecord>(&buf) {
            Ok(rec) => {
                if let Err(e) = handle_record(&svc, &rec) {
                    eprintln!("fcf-forensics: registo recusado: {e}");
                }
            }
            Err(e) => eprintln!("fcf-forensics: linha inválida ignorada: {e}"),
        }
    }
}

#[cfg(feature = "kafka")]
fn cmd_serve_kafka(args: &[String]) -> anyhow::Result<()> {
    use rdkafka::consumer::{Consumer, StreamConsumer};
    use rdkafka::message::Message;
    let brokers = std::env::var("FCF_KAFKA_BROKERS").unwrap_or_else(|_| "localhost:9092".into());
    let decisions_topic = std::env::var("FCF_KAFKA_DECISIONS_TOPIC").unwrap_or_else(|_| "decisions".into());
    let forensics_topic = std::env::var("FCF_KAFKA_FORENSICS_TOPIC").unwrap_or_else(|_| "forensics.artifacts".into());
    let svc = IngestService::open(store_from_args(args))?;
    let consumer: StreamConsumer = rdkafka::ClientConfig::new()
        .set("group.id", "fcf-forensics")
        .set("bootstrap.servers", &brokers)
        .set("enable.auto.commit", "true")
        .create()
        .map_err(|e| anyhow::anyhow!("cliente Kafka: {e}"))?;
    consumer.subscribe(&[&decisions_topic, &forensics_topic])?;
    eprintln!(
        "fcf-forensics serve (kafka): a consumir {} / {} via {}",
        decisions_topic, forensics_topic, brokers
    );
    loop {
        match consumer.recv() {
            Ok(msg) => {
                let Some(payload) = msg.payload() else { continue };
                let text = String::from_utf8_lossy(payload);
                match serde_json::from_str::<DecisionRecord>(&text) {
                    Ok(rec) => {
                        if let Err(e) = handle_record(&svc, &rec) {
                            eprintln!("fcf-forensics: registo recusado: {e}");
                        }
                    }
                    Err(e) => eprintln!("fcf-forensics: mensagem inválida ignorada: {e}"),
                }
            }
            Err(e) => eprintln!("fcf-forensics: erro Kafka: {e}"),
        }
    }
}

#[cfg(not(feature = "kafka"))]
fn cmd_serve_kafka(_args: &[String]) -> anyhow::Result<()> {
    anyhow::bail!(
        "modo Kafka requer a feature `kafka` (cargo build --features kafka) e librdkafka instalada; \
         use `serve --file <path>` (mesmo handler)"
    )
}

fn main() -> anyhow::Result<()> {
    // Prompt 11: métricas + healthcheck p/ Docker distroless.
    fcf_forensics::obs::init_start_time();
    fcf_forensics::obs::start_metrics_server("fcf-forensics");
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--healthcheck" || a == "-healthcheck") {
        let target = std::env::var("FCF_FORENSICS_HTTP_BIND")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "127.0.0.1:8087".to_string());
        let target = if let Some(rest) = target.strip_prefix("0.0.0.0") {
            format!("127.0.0.1{rest}")
        } else if target.starts_with(':') {
            format!("127.0.0.1{target}")
        } else {
            target
        };
        match std::net::TcpStream::connect(&target) {
            Ok(_) => return Ok(()),
            Err(e) => anyhow::bail!("healthcheck falhou ({target}): {e}"),
        }
    }
    let cmd = args.first().cloned().unwrap_or_else(|| "serve".into());
    match cmd.as_str() {
        "ingest-file" => cmd_ingest_file(&args),
        "serve-http" => cmd_serve_http(&args),
        "verify-chain" => cmd_verify_chain(&args),
        "bundle" => cmd_bundle(&args),
        "dossier" => cmd_dossier(&args),
        "verify-bundle" => cmd_verify_bundle(&args),
        "verify" => cmd_verify(&args),
        "serve" => {
            if let Some(path) = opt_arg(&args, "--file") {
                cmd_serve_file(&args, Path::new(&path))
            } else if args.iter().any(|a| a == "--kafka") {
                cmd_serve_kafka(&args)
            } else {
                Err(anyhow::anyhow!(
                    "uso: serve --kafka | serve --file <decision_record.jsonl>"
                ))
            }
        }
        "-h" | "--help" | "help" => {
            println!(
                "fcf-forensics — Perícia Digital (Passo 8)\n\n\
                 Comandos:\n  \
                 serve [--kafka|--file <path>] [--store <dir>]\n  \
                 ingest-file <decision_record.jsonl> [--store <dir>]\n  \
                 verify-chain [--store <dir>] [--client <id>]\n  \
                 bundle <forensic_ref> [--store <dir>] [--out <dir>]\n  \
                 dossier <forensic_ref> [--store <dir>] [--out <ficheiro.zip>] [--reason <motivo>]\n  \
                 verify-bundle <arquivo.zip>\n  \
                 verify <bundle.json>\n\nAmbiente: FCF_FORENSICS_STORE, FCF_FORENSICS_BYOK_KEY, \
                 FCF_FORENSICS_KMS_PROVIDER (env|vault-transit|aws-kms), FCF_TSA_URL, \
                 FCF_NTP_SERVER, FCF_NTP_MAX_DRIFT_MS, FCF_S3_BUCKET, \
                 FCF_FORENSICS_ED25519_SEED, FCF_KAFKA_BROKERS"
            );
            Ok(())
        }
        other => Err(anyhow::anyhow!("comando desconhecido: '{other}' (ver --help)")),
    }
}
