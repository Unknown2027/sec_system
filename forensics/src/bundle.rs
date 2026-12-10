//! Etapa 4 — Gerador de Dossier Judicial e Pedido de Preservação.
//!
//! `EvidenceBundle` = alerta urgente de preservação (ISP/cloud) + dossier
//! pericial completo (**JSON + STIX 2.1 + PDF assinado**): cronologia da
//! kill chain (com toque em canaries), explicação XAI da decisão
//! (`decision_signature`/rationale do Core), evidências com SHA-256/UTC e
//! assinatura da cadeia, e o comando verificador independente
//! (`fcf-forensics verify <bundle>`). Marcação explícita `SIMULAÇÃO/dry_run`
//! quando o caso tem origem simulada — nunca apresentável como prova real.

use crate::attribution::{ExternalAttribution, InternalAttribution};
use crate::chain::ChainVerdict;
use crate::crypto::{sha256_hex, ChainSigner};
use crate::model::{EvidenceItem, ForensicCase};
use crate::timeync;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Evento da cronologia (decisão/evento do caso).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub at_utc_ms: i64,
    pub label: String,
    pub detail: String,
    /// Toque em canary/honeypot = prova de acesso não autorizado.
    pub canary_touch: bool,
}

/// Explicação XAI da decisão associada (do `auditdecision log` do Core).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct XaiExplanation {
    pub decision_id: String,
    pub approved: bool,
    pub confidence: f32,
    pub rationale: String,
    pub matched_rule_id: String,
    pub decision_signature: String,
    pub attack_stage: String,
    pub ttps: Vec<String>,
}

/// Alerta urgente de preservação de logs (ISP/cloud) — Etapa 4.1.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PreservationAlert {
    pub kind: String,
    pub src_ip: String,
    pub src_port: String,
    pub timestamp_utc_ms: String,
    pub timestamp_iso8601: String,
    pub asn: String,
    pub abuse_contact: String,
    pub dst_ip: String,
    pub dst_port: String,
    pub protocol: String,
    pub simulation: bool,
    pub text: String,
}

/// Dossier pericial completo (JSON) — Etapa 4.2.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvidenceBundle {
    /// `FCF-EVIDENCE-BUNDLE/1.0`
    pub schema: String,
    pub client_id: String,
    pub forensic_ref: String,
    pub decision_id: String,
    pub incident_id: String,
    pub target: String,
    pub simulation: bool,
    /// Marca explícita quando `simulation=true` (cabeçalho do dossier).
    pub simulation_banner: String,
    pub generated_at_utc_ms: i64,
    pub golden_trio: String,
    pub preservation_alert: PreservationAlert,
    pub timeline: Vec<TimelineEvent>,
    pub xai: XaiExplanation,
    pub internal_attribution: InternalAttribution,
    pub external_attribution: ExternalAttribution,
    /// Evidências seladas (hashes + cadeia) incluídas no bundle.
    pub evidence: Vec<EvidenceItem>,
    /// Veredito da cadeia de custódia do tenant.
    pub chain_of_custody: ChainVerdict,
    /// Chave pública do signatário (verificação independente).
    pub signer_public_key_hex: String,
    /// Assinatura Ed25519 do bundle (hex) sobre `bundle_hash_sha256`.
    pub bundle_signature_hex: String,
    /// SHA-256 do conteúdo canónico do bundle.
    pub bundle_hash_sha256: String,
    /// Comando verificador independente para peritos/autoridades.
    pub verify_command: String,
}

pub const BUNDLE_SCHEMA: &str = "FCF-EVIDENCE-BUNDLE/1.0";

/// Constrói o alerta de preservação. Sem Trio completo ⇒ erro (nunca inventa).
pub fn preservation_alert(
    case: &ForensicCase,
    external: &ExternalAttribution,
) -> anyhow::Result<PreservationAlert> {
    if !case.golden_trio.is_complete() {
        anyhow::bail!(
            "trio anti-CGNAT incompleto (src_ip/src_port/timestamp_utc_ms) — alerta ISP recusado"
        );
    }
    let ts_ms: i64 = case
        .golden_trio
        .timestamp_utc_ms
        .trim()
        .parse()
        .unwrap_or(0);
    let iso = timeync::fmt_utc_ms(ts_ms);
    let text = format!(
        "ALERTA URGENTE DE PRESERVAÇÃO DE LOGS\n\
         Operador: {abuse}\n\
         ASN: {asn}\n\
         Trio anti-CGNAT: (src_ip={src_ip}, src_port={src_port}, timestamp_utc_ms={ts_ms} [{iso} UTC])\n\
         Destino observado: {dst_ip}:{dst_port} ({proto})\n\
         Caso FCF: {fref} | decisão {dec} | incidente {inc}\n\
         Pedido: preservação imediata dos registos CGNAT correspondentes antes da rotação.\n\
         {sim}",
        abuse = if external.abuse_contact.is_empty() {
            "(contacto abuse@ a confirmar pelo operador)"
        } else {
            &external.abuse_contact
        },
        asn = if external.asn.is_empty() { "(a confirmar)" } else { &external.asn },
        src_ip = case.golden_trio.src_ip,
        src_port = case.golden_trio.src_port,
        dst_ip = external.dst_ip,
        dst_port = external.dst_port,
        proto = external.protocol,
        fref = case.forensic_ref,
        dec = case.decision_id,
        inc = case.incident_id,
        sim = if case.simulation {
            "⚠ CASO DE SIMULAÇÃO (dry_run) — NÃO APRESENTAR COMO PROVA REAL"
        } else {
            ""
        },
    );
    Ok(PreservationAlert {
        kind: "preservation_alert".into(),
        src_ip: case.golden_trio.src_ip.clone(),
        src_port: case.golden_trio.src_port.clone(),
        timestamp_utc_ms: case.golden_trio.timestamp_utc_ms.clone(),
        timestamp_iso8601: iso,
        asn: external.asn.clone(),
        abuse_contact: external.abuse_contact.clone(),
        dst_ip: external.dst_ip.clone(),
        dst_port: external.dst_port.clone(),
        protocol: external.protocol.clone(),
        simulation: case.simulation,
        text,
    })
}

/// Itens de evidência pertencentes ao caso (mesmo tenant/decisão/incidente).
fn case_items<'a>(case: &ForensicCase, items: &'a [EvidenceItem]) -> Vec<&'a EvidenceItem> {
    items
        .iter()
        .filter(|i| {
            i.client_id == case.client_id
                && i.decision_id == case.decision_id
                && i.incident_id == case.incident_id
        })
        .collect()
}

/// Monta a cronologia da kill chain a partir das evidências do caso
/// (ordenada por ingestão; toque em canary destacado).
pub fn build_timeline(case: &ForensicCase, items: &[EvidenceItem]) -> Vec<TimelineEvent> {
    let mut case_items = case_items(case, items);
    case_items.sort_by_key(|i| i.ingested_at_utc_ms);
    let mut events = Vec::new();
    for item in case_items {
        let canary = item.attributes.contains_key("canary_id")
            || item
                .attributes
                .get("deception")
                .map(|v| v == "true")
                .unwrap_or(false)
            || (item.kind.as_str() == "log"
                && item
                    .attributes
                    .get("source")
                    .map(|s| s.contains("canary") || s.contains("tarpit") || s.contains("honeypot"))
                    .unwrap_or(false));
        events.push(TimelineEvent {
            at_utc_ms: item.ingested_at_utc_ms,
            label: format!("{} ({})", item.kind.as_str(), item.provenance.as_str()),
            detail: format!(
                "evidência {} sha256={}",
                item.evidence_id,
                &item.sha256_hex[..16.min(item.sha256_hex.len())]
            ),
            canary_touch: canary,
        });
    }
    events
}

/// Constrói e sela o Evidence Bundle completo de um caso.
pub fn build_bundle(
    case: &ForensicCase,
    items: &[EvidenceItem],
    xai: XaiExplanation,
    internal: InternalAttribution,
    external: ExternalAttribution,
    chain: ChainVerdict,
    signer: &ChainSigner,
) -> anyhow::Result<EvidenceBundle> {
    let alert = preservation_alert(case, &external)?;
    let timeline = build_timeline(case, items);
    let owned_items: Vec<EvidenceItem> =
        case_items(case, items).into_iter().cloned().collect();
    let mut bundle = EvidenceBundle {
        schema: BUNDLE_SCHEMA.to_string(),
        client_id: case.client_id.clone(),
        forensic_ref: case.forensic_ref.clone(),
        decision_id: case.decision_id.clone(),
        incident_id: case.incident_id.clone(),
        target: case.target.clone(),
        simulation: case.simulation,
        simulation_banner: if case.simulation {
            "⚠ SIMULAÇÃO · dry_run — dossier fictício, não usar como prova".into()
        } else {
            String::new()
        },
        generated_at_utc_ms: timeync::now_utc_ms(),
        golden_trio: case.golden_trio.as_canonical(),
        preservation_alert: alert,
        timeline,
        xai,
        internal_attribution: internal,
        external_attribution: external,
        evidence: owned_items,
        chain_of_custody: chain,
        signer_public_key_hex: signer.verifying_key_hex(),
        bundle_signature_hex: String::new(),
        bundle_hash_sha256: String::new(),
        verify_command: "fcf-forensics verify <bundle.json>".into(),
    };
    bundle.bundle_hash_sha256 = bundle_content_hash(&bundle);
    bundle.bundle_signature_hex = signer.sign(bundle.bundle_hash_sha256.as_bytes());
    Ok(bundle)
}

/// SHA-256 do conteúdo canónico do bundle (exclui hash/assinatura).
pub fn bundle_content_hash(bundle: &EvidenceBundle) -> String {
    let probe = serde_json::json!({
        "schema": bundle.schema,
        "client_id": bundle.client_id,
        "forensic_ref": bundle.forensic_ref,
        "decision_id": bundle.decision_id,
        "incident_id": bundle.incident_id,
        "target": bundle.target,
        "signer_public_key_hex": bundle.signer_public_key_hex,
        "generated_at_utc_ms": bundle.generated_at_utc_ms,
        "golden_trio": bundle.golden_trio,
        "preservation_alert": bundle.preservation_alert,
        "timeline": bundle.timeline,
        "xai": bundle.xai,
        "internal_attribution": bundle.internal_attribution,
        "external_attribution": bundle.external_attribution,
        "evidence": bundle.evidence,
        "chain_of_custody": bundle.chain_of_custody,
        "simulation": bundle.simulation,
    });
    sha256_hex(probe.to_string().as_bytes())
}

/// Serializa o bundle em JSON (pretty) — artefacto do dossier.
pub fn bundle_to_json(bundle: &EvidenceBundle) -> anyhow::Result<Vec<u8>> {
    Ok(serde_json::to_vec_pretty(bundle)?)
}

/// Converte o bundle para STIX 2.1 (`bundle` com objetos válidos:
/// identity, file×2/item, observed-data, indicator, report).
pub fn bundle_to_stix(bundle: &EvidenceBundle) -> Value {
    let now = timeync::fmt_utc_ms(bundle.generated_at_utc_ms);
    let mut objects: Vec<Value> = Vec::new();
    objects.push(json!({
        "type": "identity",
        "spec_version": "2.1",
        "id": "identity--11111111-2222-4333-8444-555555555555",
        "created": now, "modified": now,
        "name": "FCF SOC Forensics",
        "identity_class": "organization"
    }));
    for (idx, item) in bundle.evidence.iter().enumerate() {
        for (hidx, (k, v)) in [("sha256", &item.sha256_hex), ("sha512", &item.sha512_hex)]
            .iter()
            .enumerate()
        {
            objects.push(json!({
                "type": "file",
                "spec_version": "2.1",
                "id": format!("file--{:08x}-0000-4000-8000-{:012x}", idx, hidx),
                "name": item.evidence_id,
                "hashes": { (*k): v },
                "size": item.size_bytes,
            }));
        }
        objects.push(json!({
            "type": "observed-data",
            "spec_version": "2.1",
            "id": format!("observed-data--{:08x}-0000-4000-8000-{:012x}", idx, 99),
            "created": now, "modified": now,
            "first_observed": timeync::fmt_utc_ms(item.ingested_at_utc_ms),
            "last_observed": timeync::fmt_utc_ms(item.ingested_at_utc_ms),
            "number_observed": 1,
            "object_refs": [
                format!("file--{:08x}-0000-4000-8000-{:012x}", idx, 0),
                format!("file--{:08x}-0000-4000-8000-{:012x}", idx, 1),
            ],
        }));
    }
    objects.push(json!({
        "type": "indicator",
        "spec_version": "2.1",
        "id": "indicator--99999999-8888-4777-8666-555555555555",
        "created": now, "modified": now,
        "pattern": format!("[ipv4-addr:value='{}']", bundle.preservation_alert.src_ip),
        "pattern_type": "stix",
        "name": "FCF golden trio src_ip",
        "labels": ["malicious-activity"],
    }));
    let refs: Vec<Value> = objects
        .iter()
        .skip(1)
        .map(|o| o["id"].clone())
        .collect();
    objects.push(json!({
        "type": "report",
        "spec_version": "2.1",
        "id": "report--77777777-6666-4555-8444-333333333333",
        "created": now, "modified": now,
        "name": format!("FCF Evidence Bundle {}", bundle.forensic_ref),
        "description": format!(
            "Dossier pericial FCF caso {} decisão {} ({}). Trio anti-CGNAT {}.",
            bundle.forensic_ref, bundle.decision_id,
            if bundle.simulation { "SIMULAÇÃO/dry_run" } else { "real" },
            bundle.golden_trio
        ),
        "published": now,
        "object_refs": refs,
    }));
    json!({
        "type": "bundle",
        "id": "bundle--00000000-1111-4222-8333-444444444444",
        "objects": objects,
    })
}

/// Gera o PDF do dossier (documento legível + hash/assinatura embutidos).
/// O PDF **não** é criptograficamente assinado no sentido PAdES — é um
/// documento com o hash e a assinatura Ed25519 do bundle impressos, cuja
/// verificação independente se faz sobre o JSON (`fcf-forensics verify`).
pub fn bundle_to_pdf(bundle: &EvidenceBundle) -> anyhow::Result<Vec<u8>> {
    use printpdf::{BuiltinFont, Mm, PdfDocument};
    let sim_banner = if bundle.simulation {
        "SIMULACAO / dry_run — dossier ficticio, NAO usar como prova"
    } else {
        ""
    };
    let (doc, page, layer) = PdfDocument::new(
        format!("FCF Evidence Bundle {}", bundle.forensic_ref).as_str(),
        Mm(210.0),
        Mm(297.0),
        "Layer 1",
    );
    let font = doc
        .add_builtin_font(BuiltinFont::Helvetica)
        .map_err(|e| anyhow::anyhow!("fonte PDF: {e}"))?;
    let font_bold = doc
        .add_builtin_font(BuiltinFont::HelveticaBold)
        .map_err(|e| anyhow::anyhow!("fonte PDF: {e}"))?;
    let current_layer = doc.get_page(page).get_layer(layer);
    let mut y = 280.0f32;
    let mut line = |text: &str, bold: bool, size: f32| {
        current_layer.use_text(text, size, Mm(15.0), Mm(y), if bold { &font_bold } else { &font });
        y -= size * 0.55;
    };
    line("FCF — DOSSIER PERICIAL / EVIDENCE BUNDLE", true, 16.0);
    if bundle.simulation {
        line(sim_banner, true, 12.0);
    }
    line(&format!("Caso: {}  Decisao: {}  Incidente: {}", bundle.forensic_ref, bundle.decision_id, bundle.incident_id), false, 10.0);
    line(&format!("Tenant: {}  Alvo: {}", bundle.client_id, bundle.target), false, 10.0);
    line(&format!("Gerado (UTC): {}", timeync::fmt_utc_ms(bundle.generated_at_utc_ms)), false, 10.0);
    line(&format!("Trio anti-CGNAT: {}", bundle.golden_trio), false, 10.0);
    line(&format!("Bundle hash (SHA-256): {}", bundle.bundle_hash_sha256), false, 9.0);
    line(&format!("Assinatura Ed25519: {}", bundle.bundle_signature_hex), false, 8.0);
    line(&format!("Verificar: {}", bundle.verify_command), false, 9.0);
    line("", false, 10.0);
    line("ALERTA DE PRESERVACAO (ISP):", true, 11.0);
    for l in bundle.preservation_alert.text.lines() {
        line(&format!("  {l}"), false, 9.0);
    }
    line("", false, 10.0);
    line("CRONOLOGIA:", true, 11.0);
    for ev in &bundle.timeline {
        let tag = if ev.canary_touch { " [CANARY]" } else { "" };
        line(&format!("{} {} — {}{}", timeync::fmt_utc_ms(ev.at_utc_ms), ev.label, ev.detail, tag), false, 9.0);
    }
    line("", false, 10.0);
    line("EXPLICACAO XAI:", true, 11.0);
    line(&format!("Rationale: {}", bundle.xai.rationale), false, 9.0);
    line(&format!("Confidence: {:.3}  Rule: {}  Estagio: {}", bundle.xai.confidence, bundle.xai.matched_rule_id, bundle.xai.attack_stage), false, 9.0);
    line("", false, 10.0);
    line("EVIDENCIAS (SHA-256):", true, 11.0);
    for item in &bundle.evidence {
        line(&format!("{} {} ({} bytes)", item.evidence_id, item.sha256_hex, item.size_bytes), false, 8.0);
    }
    line("", false, 10.0);
    line(&format!("Cadeia de custodia: valida={} verificados={} head={}", bundle.chain_of_custody.valid, bundle.chain_of_custody.checked, bundle.chain_of_custody.head_hash), false, 9.0);
    let mut buf = Vec::new();
    let mut writer = std::io::BufWriter::new(std::io::Cursor::new(&mut buf));
    doc.save(&mut writer)
        .map_err(|e| anyhow::anyhow!("gerar PDF: {e}"))?;
    drop(writer);
    Ok(buf)
}

/// Verificação independente de um bundle (o que `fcf-forensics verify` faz):
/// recomputa o hash do conteúdo, verifica a assinatura Ed25519 e confere a
/// cadeia de custódia declarada. Devolve `(valid, detail)`.
pub fn verify_bundle(bundle: &EvidenceBundle) -> (bool, String) {
    if bundle.schema != BUNDLE_SCHEMA {
        return (false, format!("schema desconhecido: {}", bundle.schema));
    }
    let recomputed = bundle_content_hash(bundle);
    if recomputed != bundle.bundle_hash_sha256 {
        return (
            false,
            format!(
                "hash do bundle diverge (declarado {} ≠ recomputado {}) — conteúdo adulterado",
                bundle.bundle_hash_sha256, recomputed
            ),
        );
    }
    if !crate::crypto::verify_signature(
        &bundle.signer_public_key_hex,
        bundle.bundle_hash_sha256.as_bytes(),
        &bundle.bundle_signature_hex,
    ) {
        return (false, "assinatura Ed25519 do bundle inválida".into());
    }
    if !bundle.chain_of_custody.valid {
        return (
            false,
            format!("cadeia de custódia inválida no bundle: {}", bundle.chain_of_custody.detail),
        );
    }
    // Trio íntegro: o alerta de preservação tem de bater com o trio declarado.
    let a = &bundle.preservation_alert;
    let expect = format!(
        "({}, {}, {})",
        a.src_ip.trim(),
        a.src_port.trim(),
        a.timestamp_utc_ms.trim()
    );
    if expect != bundle.golden_trio {
        return (false, "trio anti-CGNAT do alerta diverge do declarado no bundle".into());
    }
    (
        true,
        format!(
            "bundle íntegro: hash={}, evidências={} (cadeia válida sobre {} registos, head={})",
            &bundle.bundle_hash_sha256[..12.min(bundle.bundle_hash_sha256.len())],
            bundle.evidence.len(),
            bundle.chain_of_custody.checked,
            &bundle.chain_of_custody.head_hash[..12.min(bundle.chain_of_custody.head_hash.len())]
        ),
    )
}