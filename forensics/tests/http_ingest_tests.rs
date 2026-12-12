//! Prompt 5 — endpoint HTTP de ingestao forense.
//!
//! Cobre: envelope JSON (201 + cadeia valida), headers X-FCF-* com bytes
//! crus, auth Bearer (401 sem token), invariantes (400 sem incident_id),
//! e o retrieve_artifact a descifrar o que entrou pelo HTTP.

use fcf_forensics::chain;
use fcf_forensics::crypto::{sha256_hex, ChainSigner, EnvKeyProvider};
use fcf_forensics::http_ingest::handle_ingest;
use fcf_forensics::ingest::IngestService;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use std::collections::{BTreeMap, HashMap};

const CLIENT: &str = "tenant-http";

fn svc(dir: &std::path::Path) -> IngestService {
    let mut keys = BTreeMap::new();
    keys.insert(CLIENT.to_string(), ([7u8; 32], "test:tenant-http".to_string()));
    IngestService {
        store: fcf_forensics::store::ForensicStore::open(dir).expect("store"),
        keys: Box::new(EnvKeyProvider::from_map(keys)),
        signer: ChainSigner::from_seed([9u8; 32]),
    }
}

fn headers(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_lowercase(), v.to_string())).collect()
}

#[test]
fn ingest_envelope_json_seals_and_chain_verifies() {
    let dir = tempfile::tempdir().expect("tmp");
    let s = svc(dir.path());
    let artifact = br#"{"processes":[{"pid":42}]}"#;
    let env = serde_json::json!({
        "client_id": CLIENT,
        "decision_id": "dec-http-1",
        "incident_id": "inc-http-1",
        "forensic_ref": "forensic:http-1",
        "target": "WS-HTTP-1",
        "kind": "memory_snapshot",
        "provenance": "perimeter",
        "evidence_hash_sha256": sha256_hex(artifact),
        "decision_signature": "hmac256:deadbeef",
        "golden_trio": {"src_ip": "198.51.100.23", "src_port": "51234", "timestamp_utc_ms": "1789545600000"},
        "artifact_b64": B64.encode(artifact),
    });
    let body = serde_json::to_vec(&env).unwrap();
    let h = headers(&[("content-type", "application/json")]);
    let out = handle_ingest(&s, &h, &body, None);
    assert_eq!(out.status, 201, "body={}", out.body);
    let v: serde_json::Value = serde_json::from_str(&out.body).unwrap();
    assert!(v["evidence_id"].as_str().unwrap().starts_with("evidence:"));
    // Cadeia valida pelo verificador Rust.
    let recs = s.store.load_chain().expect("chain");
    assert_eq!(recs.len(), 1);
    let verdict = chain::verify_chain(&recs);
    assert!(verdict.valid, "cadeia invalida: {}", verdict.detail);
    // Descifra o artefacto selado e confirma integridade.
    let plain = s.retrieve_artifact(CLIENT, &recs[0].evidence_id, "perito@teste", "teste http").expect("retrieve");
    assert_eq!(plain, artifact);
    // Caso presente no store (o que a API Go le).
    let cases = s.store.load_cases().expect("cases");
    assert_eq!(cases.len(), 1);
    assert_eq!(cases[0].forensic_ref, "forensic:http-1");
    assert_eq!(cases[0].golden_trio.src_ip, "198.51.100.23");
}

#[test]
fn ingest_headers_raw_artifact_works_without_envelope() {
    let dir = tempfile::tempdir().expect("tmp");
    let s = svc(dir.path());
    let artifact = b"snapshot-json-sem-envelope";
    let h = headers(&[
        ("content-type", "application/octet-stream"),
        ("x-fcf-client-id", CLIENT),
        ("x-fcf-decision-id", "dec-http-2"),
        ("x-fcf-incident-id", "inc-http-2"),
        ("x-fcf-target", "WS-HTTP-2"),
    ]);
    let out = handle_ingest(&s, &h, artifact, None);
    assert_eq!(out.status, 201, "body={}", out.body);
    let v: serde_json::Value = serde_json::from_str(&out.body).unwrap();
    assert!(v["evidence_id"].as_str().unwrap().starts_with("evidence:"));
    assert_eq!(v["kind"], "memory_snapshot", "kind por defeito");
    assert_eq!(v["provenance"], "perimeter", "proveniencia por defeito");
}

#[test]
fn ingest_rejects_mismatched_evidence_hash() {
    // Certificação P5: hash externo divergente do artefacto = recusado
    // (400) e nada é selado no store.
    let dir = tempfile::tempdir().expect("tmp");
    let s = svc(dir.path());
    let artifact = br#"{"processes":[{"pid":99}]}"#;
    let env = serde_json::json!({
        "client_id": CLIENT, "decision_id": "d-hash", "incident_id": "i-hash",
        "evidence_hash_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
        "artifact_b64": B64.encode(artifact),
    });
    let body = serde_json::to_vec(&env).unwrap();
    let h = headers(&[("content-type", "application/json")]);
    let out = handle_ingest(&s, &h, &body, None);
    assert_eq!(out.status, 400, "body={}", out.body);
    assert!(s.store.load_items().expect("items").is_empty(), "nada selado com hash divergente");
}

#[test]
fn ingest_requires_bearer_when_token_configured() {
    let dir = tempfile::tempdir().expect("tmp");
    let s = svc(dir.path());
    let env = serde_json::json!({
        "client_id": CLIENT, "decision_id": "d3", "incident_id": "i3",
        "artifact_b64": B64.encode(b"x"),
    });
    let body = serde_json::to_vec(&env).unwrap();
    let no_auth = headers(&[("content-type", "application/json")]);
    assert_eq!(handle_ingest(&s, &no_auth, &body, Some("segredo-http")).status, 401);
    let wrong = headers(&[("content-type", "application/json"), ("authorization", "Bearer errado")]);
    assert_eq!(handle_ingest(&s, &wrong, &body, Some("segredo-http")).status, 401);
    let ok = headers(&[("content-type", "application/json"), ("authorization", "Bearer segredo-http")]);
    assert_eq!(handle_ingest(&s, &ok, &body, Some("segredo-http")).status, 201);
}

#[test]
fn ingest_rejects_missing_incident_id() {
    let dir = tempfile::tempdir().expect("tmp");
    let s = svc(dir.path());
    let env = serde_json::json!({
        "client_id": CLIENT, "decision_id": "d4",
        "artifact_b64": B64.encode(b"x"),
    });
    let body = serde_json::to_vec(&env).unwrap();
    let h = headers(&[("content-type", "application/json")]);
    let out = handle_ingest(&s, &h, &body, None);
    assert_eq!(out.status, 400, "body={}", out.body);
}
