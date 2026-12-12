//! Prompt 5 — Servidor HTTP de ingestão forense (agente -> /forensics).
//!
//! Antes desta peca o agente so tinha spool local: nao existia endpoint de
//! ingestao. Este servidor (std-only, sem dependencias novas) recebe o
//! artefacto do snapshot do agente e sela-o com o MESMO caminho de sempre
//! (`IngestService::ingest`: valida invariantes -> hashes -> cifra BYOK ->
//! blob WORM -> ledger encadeado assinado). Um handler Go nao poderia fazer
//! isto (nao tem KEK nem chave Ed25519 da cadeia) — a ingestao tem de viver
//! aqui.
//!
//! Contrato (POST /ingest):
//!  - Body JSON (envelope): `{client_id, decision_id, incident_id,
//!    forensic_ref, target, kind, provenance, simulation, golden_trio,
//!    evidence_hash_sha256, decision_signature, artifact_b64}`; ou, com
//!    `Content-Type` nao-JSON, os bytes crus do artefacto + metadados nos
//!    headers `X-FCF-Client-Id`, `X-FCF-Decision-Id`, `X-FCF-Incident-Id`,
//!    `X-FCF-Forensic-Ref`, `X-FCF-Target`, `X-FCF-Kind`, `X-FCF-Provenance`,
//!    `X-FCF-Evidence-Sha256`, `X-FCF-Decision-Signature`, `X-FCF-Agent-Id`.
//!  - Auth: se `FCF_FORENSICS_AUTH_TOKEN` estiver definida, exige
//!    `Authorization: Bearer <token>` (401 caso contrario). Sem token,
//!    aceita (bind loopback por omissao — 127.0.0.1:8799).
//!  - Resposta: 201 `{evidence_id, forensic_ref, sha256_hex, kind,
//!    provenance}`; 400 invariantes/corpo invalido; 401 auth; 413 corpo > 16MiB.

use crate::ingest::{IngestRequest, IngestService};
use crate::model::GoldenTrio;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

/// Limite de corpo aceite (snapshots sao JSON pequeno; 16MiB e generoso).
pub const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Bind por omissao: loopback apenas (nunca exposto por defeito).
pub const DEFAULT_BIND: &str = "127.0.0.1:8799";

/// Trio anti-CGNAT no envelope JSON.
#[derive(Clone, Debug, Default, serde::Deserialize)]
pub struct GoldenTrioJson {
    #[serde(default)]
    pub src_ip: String,
    #[serde(default)]
    pub src_port: String,
    #[serde(default)]
    pub timestamp_utc_ms: String,
}

/// Envelope JSON do agente (espelha os headers X-FCF-*; o JSON tem precedencia).
#[derive(Clone, Debug, Default, serde::Deserialize)]
pub struct IngestEnvelope {
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub decision_id: String,
    #[serde(default)]
    pub incident_id: String,
    #[serde(default)]
    pub forensic_ref: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub provenance: String,
    #[serde(default)]
    pub evidence_hash_sha256: String,
    #[serde(default)]
    pub decision_signature: String,
    #[serde(default)]
    pub simulation: bool,
    #[serde(default)]
    pub golden_trio: Option<GoldenTrioJson>,
    #[serde(default)]
    pub artifact_b64: String,
}

/// Resultado de um pedido de ingestao (status HTTP + corpo JSON).
pub struct IngestOutcome {
    pub status: u16,
    pub body: String,
}

fn outcome(status: u16, body: serde_json::Value) -> IngestOutcome {
    IngestOutcome { status, body: body.to_string() }
}

fn header<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    headers.get(&name.to_lowercase()).map(|s| s.as_str())
}

fn pick(primary: &str, headers: &HashMap<String, String>, name: &str) -> String {
    if !primary.trim().is_empty() {
        primary.to_string()
    } else {
        header(headers, name).unwrap_or("").trim().to_string()
    }
}

/// Autenticacao Bearer quando `expected_token` esta configurado (fail-closed).
fn authorized(headers: &HashMap<String, String>, expected_token: Option<&str>) -> bool {
    match expected_token.map(str::trim).filter(|t| !t.is_empty()) {
        None => true,
        Some(token) => header(headers, "authorization")
            .map(|v| v.trim() == format!("Bearer {token}"))
            .unwrap_or(false),
    }
}

/// Nucleo testavel: valida auth, resolve metadados (envelope > headers),
/// extrai artefacto e sela via `IngestService` (a cadeia e serializada pelo
/// lock que o servidor mantem a volta do servico).
pub fn handle_ingest(
    svc: &IngestService,
    headers: &HashMap<String, String>,
    body: &[u8],
    expected_token: Option<&str>,
) -> IngestOutcome {
    if !authorized(headers, expected_token) {
        return outcome(401, serde_json::json!({"error": "token Bearer invalido ou ausente"}));
    }
    if body.len() > MAX_BODY_BYTES {
        return outcome(413, serde_json::json!({"error": "corpo excede 16MiB"}));
    }
    let mut env = IngestEnvelope::default();
    let mut artifact: Vec<u8> = body.to_vec();
    let ctype = header(headers, "content-type").unwrap_or("").to_lowercase();
    let looks_json = ctype.contains("json") || body.first() == Some(&b'{');
    if looks_json {
        if let Ok(parsed) = serde_json::from_slice::<IngestEnvelope>(body) {
            env = parsed;
            if !env.artifact_b64.trim().is_empty() {
                match B64.decode(env.artifact_b64.trim()) {
                    Ok(bytes) => artifact = bytes,
                    Err(e) => {
                        return outcome(400, serde_json::json!({"error": format!("artifact_b64 invalido: {e}")}));
                    }
                }
            }
        }
    }
    let client_id = pick(&env.client_id, headers, "x-fcf-client-id");
    let decision_id = pick(&env.decision_id, headers, "x-fcf-decision-id");
    let incident_id = pick(&env.incident_id, headers, "x-fcf-incident-id");
    let forensic_ref = {
        let r = pick(&env.forensic_ref, headers, "x-fcf-forensic-ref");
        if r.is_empty() { format!("forensic:dec-{decision_id}") } else { r }
    };
    let target = pick(&env.target, headers, "x-fcf-target");
    let kind_raw = {
        let k = pick(&env.kind, headers, "x-fcf-kind");
        if k.is_empty() { "memory_snapshot".to_string() } else { k }
    };
    let provenance_raw = {
        let p = pick(&env.provenance, headers, "x-fcf-provenance");
        if p.is_empty() { "perimeter".to_string() } else { p }
    };
    let evidence_hash = pick(&env.evidence_hash_sha256, headers, "x-fcf-evidence-sha256");
    let decision_signature = pick(&env.decision_signature, headers, "x-fcf-decision-signature");
    let (src_ip, src_port, ts_ms) = match &env.golden_trio {
        Some(t) => (t.src_ip.clone(), t.src_port.clone(), t.timestamp_utc_ms.clone()),
        None => (
            header(headers, "x-fcf-src-ip").unwrap_or("").to_string(),
            header(headers, "x-fcf-src-port").unwrap_or("").to_string(),
            header(headers, "x-fcf-timestamp-utc-ms").unwrap_or("").to_string(),
        ),
    };
    let mut attributes: BTreeMap<String, String> = BTreeMap::new();
    if !decision_signature.is_empty() {
        attributes.insert("decision_signature".into(), decision_signature);
    }
    if let Some(agent) = header(headers, "x-fcf-agent-id") {
        if !agent.trim().is_empty() {
            attributes.insert("agent_id".into(), agent.trim().to_string());
        }
    }
    attributes.insert("source".into(), "agent-http-ingest".into());
    let req = IngestRequest {
        client_id,
        decision_id,
        incident_id,
        forensic_ref: forensic_ref.clone(),
        kind_raw,
        provenance_raw,
        artifact,
        target,
        golden_trio: GoldenTrio { src_ip, src_port, timestamp_utc_ms: ts_ms },
        evidence_hash_sha256: evidence_hash,
        simulation: env.simulation,
        attributes,
    };
    match svc.ingest(&req) {
        Ok(item) => outcome(201, serde_json::json!({
            "evidence_id": item.evidence_id,
            "forensic_ref": item.forensic_ref,
            "sha256_hex": item.sha256_hex,
            "kind": item.kind.as_str(),
            "provenance": item.provenance.as_str(),
            "simulation": item.simulation,
        })),
        Err(e) => {
            let msg = format!("{e:#}");
            let status = if msg.contains("invariante") || msg.contains("recusado") || msg.contains("invalido") || msg.contains("inválid") {
                400
            } else if msg.contains("sem chave BYOK") {
                503
            } else {
                500
            };
            outcome(status, serde_json::json!({"error": msg}))
        }
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

/// Le o pedido HTTP (request line + headers + Content-Length) de um stream.
/// Devolve (metodo, caminho, headers-minusculas, corpo). Limites rigidos:
/// header block <= 64KiB, corpo <= MAX_BODY_BYTES+64KiB (rejeitado depois).
fn read_request(stream: &mut TcpStream) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 { return None; }
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return None,
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }
    let len: usize = header(&headers, "content-length")
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    let mut body: Vec<u8> = buf[header_end + 4..].to_vec();
    while body.len() < len {
        if body.len() > MAX_BODY_BYTES + 64 * 1024 { break; }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    body.truncate(len);
    Some((method, path, headers, body))
}

fn write_response(stream: &mut TcpStream, out: &IngestOutcome) {
    let _ = write!(
        stream,
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        out.status,
        reason_phrase(out.status),
        out.body.len(),
        out.body
    );
    let _ = stream.flush();
}

/// Trata uma ligacao: so POST /ingest (e GET /healthz de sonda).
fn handle_conn(mut stream: TcpStream, svc: &Mutex<IngestService>, token: Option<String>) {
    let Some((method, path, headers, body)) = read_request(&mut stream) else { return };
    let route = path.split('?').next().unwrap_or("");
    let out = if method == "GET" && route == "/healthz" {
        outcome(200, serde_json::json!({"status": "ok"}))
    } else if method == "POST" && route == "/ingest" {
        // Serializa a selagem: a cadeia por tenant nao admite concorrencia.
        let guard = svc.lock();
        handle_ingest(&guard, &headers, &body, token.as_deref())
    } else if route == "/ingest" {
        outcome(405, serde_json::json!({"error": "metodo nao suportado (usar POST)"}))
    } else {
        outcome(404, serde_json::json!({"error": "rota nao encontrada"}))
    };
    write_response(&mut stream, &out);
}

/// Corre o listener ate erro fatal. Bloqueante (thread dedicada no binario).
/// Bind de `FCF_FORENSICS_HTTP_BIND` ou `DEFAULT_BIND` (loopback).
pub fn serve_http(svc: IngestService) -> anyhow::Result<()> {
    let bind = std::env::var("FCF_FORENSICS_HTTP_BIND")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_BIND.to_string());
    let token = std::env::var("FCF_FORENSICS_AUTH_TOKEN")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let listener = TcpListener::bind(&bind)
        .map_err(|e| anyhow::anyhow!("bind {bind} falhou: {e}"))?;
    eprintln!(
        "fcf-forensics: HTTP de ingestao em http://{bind}/ingest (auth Bearer: {})",
        if token.is_some() { "ligada" } else { "desligada (dev)" }
    );
    let shared = Arc::new(Mutex::new(svc));
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let svc = Arc::clone(&shared);
                let token = token.clone();
                std::thread::spawn(move || handle_conn(stream, &svc, token));
            }
            Err(e) => eprintln!("fcf-forensics: aceitacao falhou: {e}"),
        }
    }
    Ok(())
}
