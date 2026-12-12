//! Prompt 9 — Enterprise Forensics: KEK externa (Vault Transit / AWS KMS),
//! TSA RFC 3161 real (openssl), S3 Object Lock WORM, drift SNTP ativo,
//! Dossier ZIP assinado + verificação offline com testes de adulteração
//! de 1 byte (cadeia, token TSA, manifesto, blob e CRC do ZIP).
//!
//! Os servidores falsos são HTTP loopback mínimos (sem dependências novas):
//! Vault/KMS simulam encrypt/decrypt com XOR reversível; S3 simula
//! HEAD/PUT/GET path-style com Object Lock.

use fcf_forensics::attribution::{ExternalAttribution, InternalAttribution};
use fcf_forensics::bundle::{
    build_bundle, build_dossier_zip, bundle_to_json, verify_dossier_zip, zip_read,
    zip_store, DossierInputs, XaiExplanation,
};
use fcf_forensics::chain::{group_by_client, verify_chain, AccessRecord};
use fcf_forensics::crypto::{
    open_blob, seal_blob, sha256_hex, AwsKmsKeyProvider, ChainSigner, EnvKeyProvider,
    KeyProvider, VaultTransitKeyProvider,
};
use fcf_forensics::ingest::{IngestRequest, IngestService};
use fcf_forensics::model::{EvidenceItem, EvidenceKind, ForensicCase, GoldenTrio, IngestProvenance};
use fcf_forensics::store::{BlobStore, ForensicStore, S3BlobStore, WrappedKey};
use fcf_forensics::timeync::{max_drift_ms, measure_ntp_offset_ms, TimeSource, TimeSyncStatus};
use fcf_forensics::tsa::{self, verify_token};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::sync::{Arc, Mutex};

/// Serializa testes que mutam/dependem de env (`FCF_S3_BUCKET`, credenciais
/// AWS): testes Rust correm em paralelo no mesmo processo e o `ForensicStore`
/// é fail-closed se vir S3 configurado — contaminação cruzada causava flake.
static ENV_LOCK: Mutex<()> = Mutex::new(());
fn env_lock() -> std::sync::MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn xor_crypt(data: &[u8], key: &[u8]) -> Vec<u8> {
    data.iter().enumerate().map(|(i, b)| b ^ key[i % key.len()]).collect()
}

fn b64(data: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    B64.encode(data)
}

fn b64_decode(s: &str) -> Vec<u8> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    B64.decode(s).expect("base64 válido")
}

/// Servidor HTTP mínimo p/ fakes loopback: lê pedido completo (headers +
/// Content-Length), chama `handler(método, path, corpo)` e responde.
fn spawn_http<F: Fn(&str, &str, &[u8]) -> (u16, Vec<u8>) + Send + 'static>(
    handler: F,
) -> (String, Arc<std::sync::atomic::AtomicBool>) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("addr");
    listener.set_nonblocking(true).ok();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_t = stop.clone();
    std::thread::spawn(move || {
        while !stop_t.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let mut buf: Vec<u8> = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let mut header_end: Option<usize> = None;
                    let mut content_len: usize = 0;
                    loop {
                        match stream.read(&mut chunk) {
                            Ok(0) => break,
                            Ok(n) => {
                                buf.extend_from_slice(&chunk[..n]);
                                if header_end.is_none() {
                                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                        header_end = Some(p + 4);
                                        let head = String::from_utf8_lossy(&buf[..p]).to_string();
                                        content_len = head
                                            .lines()
                                            .find_map(|l| {
                                                l.trim()
                                                    .to_lowercase()
                                                    .strip_prefix("content-length:")
                                                    .and_then(|v| v.trim().parse::<usize>().ok())
                                            })
                                            .unwrap_or(0);
                                    }
                                }
                                if let Some(he) = header_end {
                                    if buf.len() >= he + content_len {
                                        break;
                                    }
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let text = String::from_utf8_lossy(&buf).to_string();
                    let mut parts = text.splitn(3, ' ');
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();
                    let body: Vec<u8> = match header_end {
                        Some(he) if he <= buf.len() => {
                            buf[he..(he + content_len).min(buf.len())].to_vec()
                        }
                        _ => Vec::new(),
                    };
                    let (status, resp_body) = handler(&method, &path, &body);
                    let reason = match status {
                        200 => "OK",
                        400 => "Bad Request",
                        403 => "Forbidden",
                        404 => "Not Found",
                        405 => "Method Not Allowed",
                        _ => "Error",
                    };
                    let mut out = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    )
                    .into_bytes();
                    out.extend_from_slice(&resp_body);
                    let _ = stream.write_all(&out);
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (format!("http://{addr}"), stop)
}

/// Fake Vault Transit: encrypt ⇢ `vault:v1:<b64(xor(pt, kek))>`; decrypt inverte.
fn spawn_fake_vault(kek: &[u8]) -> (String, Arc<std::sync::atomic::AtomicBool>, Arc<Mutex<Vec<String>>>) {
    let calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let calls_h = calls.clone();
    let kek = kek.to_vec();
    let (addr, stop) = spawn_http(move |method, path, body| {
        calls_h.lock().unwrap().push(format!("{method} {path}"));
        let v: serde_json::Value = serde_json::from_slice(body).unwrap_or(json!({}));
        if path.contains("/encrypt/") {
            let pt_b64 = v["plaintext"].as_str().unwrap_or("");
            if pt_b64.is_empty() {
                return (400, b"{\"errors\":[\"plaintext ausente ou corpo truncado\"]}".to_vec());
            }
            let pt = b64_decode(pt_b64);
            let ct = b64(&xor_crypt(&pt, &kek));
            (200, json!({"data": {"ciphertext": format!("vault:v1:{ct}")}}).to_string().into_bytes())
        } else if path.contains("/decrypt/") {
            let ct_b64 = v["ciphertext"].as_str().unwrap_or("");
            if ct_b64.is_empty() {
                return (400, b"{\"errors\":[\"ciphertext ausente ou corpo truncado\"]}".to_vec());
            }
            let raw = ct_b64.strip_prefix("vault:v1:").unwrap_or(ct_b64);
            let pt = xor_crypt(&b64_decode(raw), &kek);
            (200, json!({"data": {"plaintext": b64(&pt)}}).to_string().into_bytes())
        } else {
            (404, b"{}".to_vec())
        }
    });
    (addr, stop, calls)
}

/// Fake AWS KMS: Encrypt ⇢ CiphertextBlob b64(tenant || xor(pt, kek));
/// Decrypt exige o mesmo EncryptionContext `fcf-client` (senão 400).
fn spawn_fake_kms(kek: &[u8]) -> (String, Arc<std::sync::atomic::AtomicBool>) {
    let kek = kek.to_vec();
    spawn_http(move |_method, _path, body| {
        let v: serde_json::Value = serde_json::from_slice(body).unwrap_or(json!({}));
        let tenant = v["EncryptionContext"]["fcf-client"].as_str().unwrap_or("").to_string();
        if let Some(pt_b64) = v["Plaintext"].as_str() {
            // Encrypt: embrulha a DEK da app (xor reversível) guardando o
            // tenant no blob p/ o Decrypt exigir o mesmo EncryptionContext.
            let plain = xor_crypt(&b64_decode(pt_b64), &kek);
            let blob = b64(&[tenant.as_bytes(), &plain].concat());
            (200, json!({"CiphertextBlob": blob, "KeyId": "fake-kms-key"}).to_string().into_bytes())
        } else if let Some(blob_b64) = v["CiphertextBlob"].as_str() {
            if tenant.is_empty() {
                return (400, b"{\"message\":\"EncryptionContext divergente\"}".to_vec());
            }
            let raw = b64_decode(blob_b64);
            // Segurança do fake: só devolve se o EncryptionContext bater com
            // o tenant gravado pelo wrap (prefixo antes dos últimos 32B).
            let (stored_tenant, ct) = raw.split_at(raw.len().saturating_sub(32));
            if stored_tenant != tenant.as_bytes() {
                return (400, b"{\"message\":\"EncryptionContext divergente do embrulho\"}".to_vec());
            }
            let plain = xor_crypt(ct, &kek);
            (200, json!({"Plaintext": b64(&plain)}).to_string().into_bytes())
        } else {
            (400, b"{\"message\":\"pedido KMS invalido\"}".to_vec())
        }
    })
}

/// Fake S3 path-style: HEAD 404/200, PUT guarda (recusa se existir = WORM,
/// 403 estilo Object Lock), GET devolve. Devolve o mapa de objetos.
fn spawn_fake_s3() -> (String, Arc<std::sync::atomic::AtomicBool>, Arc<Mutex<HashMap<String, Vec<u8>>>>) {
    let objects: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let objects_h = objects.clone();
    let (addr, stop) = spawn_http(move |method, path, body| {
        let mut objs = objects_h.lock().unwrap();
        match method {
            "HEAD" => {
                if objs.contains_key(path) {
                    (200, Vec::new())
                } else {
                    (404, Vec::new())
                }
            }
            "PUT" => {
                if objs.contains_key(path) {
                    (403, b"AccessDenied: ObjectLockCompliance".to_vec())
                } else {
                    objs.insert(path.to_string(), body.to_vec());
                    (200, b"<PutObjectResult/>".to_vec())
                }
            }
            "GET" => match objs.get(path) {
                Some(b) => (200, b.clone()),
                None => (404, b"NoSuchKey".to_vec()),
            },
            _ => (405, Vec::new()),
        }
    });
    (addr, stop, objects)
}

fn signer() -> ChainSigner {
    ChainSigner::from_seed([0xB2; 32])
}

fn env_keys(client: &str, byte: u8) -> Box<dyn KeyProvider> {
    let mut map = BTreeMap::new();
    map.insert(client.to_string(), ([byte; 32], "test:tenant".to_string()));
    Box::new(EnvKeyProvider::from_map(map))
}

fn sample_item(client: &str, artifact: &[u8]) -> EvidenceItem {
    use sha2::{Digest, Sha512};
    EvidenceItem {
        evidence_id: "evidence:11111111-2222-4333-8444-555555555555".to_string(),
        client_id: client.to_string(),
        decision_id: "decision-1".to_string(),
        incident_id: "incident-1".to_string(),
        forensic_ref: "forensic:aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_string(),
        kind: EvidenceKind::Log,
        provenance: IngestProvenance::Perimeter,
        sha256_hex: sha256_hex(artifact),
        sha512_hex: hex::encode(Sha512::digest(artifact)),
        size_bytes: artifact.len() as u64,
        blob_path: format!("blobs/{client}/evidence:x.bin.enc"),
        encryption_nonce_b64: b64(&[0u8; 12]),
        encryption_key_id: "test:tenant".to_string(),
        ingested_at_utc_ms: 1_700_000_000_000,
        time_source: "ntp".to_string(),
        ntp_synchronized: true,
        simulation: false,
        attributes: BTreeMap::new(),
    }
}

#[allow(dead_code)]
fn sample_case(client: &str) -> ForensicCase {
    ForensicCase {
        forensic_ref: "forensic:aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_string(),
        client_id: client.to_string(),
        decision_id: "decision-1".to_string(),
        incident_id: "incident-1".to_string(),
        target: "10.0.0.5".to_string(),
        golden_trio: GoldenTrio {
            src_ip: "100.64.12.34".to_string(),
            src_port: "54321".to_string(),
            timestamp_utc_ms: "1789545600000".to_string(),
        },
        evidence_hash_sha256: String::new(),
        simulation: false,
        evidence_ids: vec!["evidence:11111111-2222-4333-8444-555555555555".to_string()],
        opened_at_utc_ms: 1_700_000_000_000,
        closed_at_utc_ms: 0,
    }
}

#[test]
fn vault_transit_roundtrip_via_fake() {
    let (addr, stop, calls) = spawn_fake_vault(&[0x5A; 32]);
    let provider = VaultTransitKeyProvider::new(addr, "fcf-bykek".into(), "test-token-123".into());
    assert_eq!(provider.key_id_for("tenant-a").is_some(), true);
    assert_eq!(provider.provider_name(), "vault-transit");

    let sealed = seal_blob(&provider, "tenant-a", b"artefacto-canary-123", b"aad-1").expect("seal via Vault");
    assert!(sealed.wrapped_dek_hex.starts_with("vault:v1:"), "embrulho opaco Vault: {}", sealed.wrapped_dek_hex);
    assert!(sealed.key_id.contains("fcf-bykek"), "key_id: {}", sealed.key_id);

    let plain = open_blob(&provider, "tenant-a", &sealed.nonce_b64, &sealed.wrapped_dek_hex, &sealed.ciphertext, b"aad-1")
        .expect("open via Vault");
    assert_eq!(plain, b"artefacto-canary-123");

    let calls = calls.lock().unwrap();
    assert!(calls.iter().any(|c| c.contains("/encrypt/")), "chamadas: {calls:?}");
    assert!(calls.iter().any(|c| c.contains("/decrypt/")), "chamadas: {calls:?}");
    drop(calls);
    use std::sync::atomic::Ordering;
    stop.store(true, Ordering::SeqCst);
}

#[test]
fn vault_rejects_non_vault_wrapped() {
    let err = {
        let p = VaultTransitKeyProvider::new("http://127.0.0.1:1".into(), "k".into(), "t".into());
        p.unwrap_dek("tenant-a", "deadbeef-not-vault")
    };
    assert!(err.is_err(), "embrulho não-Vault recusado sem rede");
}

#[test]
fn kms_encrypt_roundtrip_via_fake() {
    let (addr, stop) = spawn_fake_kms(&[0x33; 32]);
    let provider = AwsKmsKeyProvider::new(
        "us-east-1".into(),
        "fake-kms-key".into(),
        "AKIAFAKE".into(),
        "fake-secret".into(),
        None,
        Some(addr),
    );
    assert_eq!(provider.provider_name(), "aws-kms");
    assert_eq!(provider.key_id_for("tenant-a").unwrap(), "kms:fake-kms-key");

    let sealed = seal_blob(&provider, "tenant-a", b"payload-kms-xyz", b"aad-kms").expect("seal via KMS");
    // CiphertextBlob opaco persistido — o plaintext da DEK nunca aparece.
    assert!(!sealed.wrapped_dek_hex.is_empty(), "embrulho KMS persistido");

    let plain = open_blob(&provider, "tenant-a", &sealed.nonce_b64, &sealed.wrapped_dek_hex, &sealed.ciphertext, b"aad-kms")
        .expect("open via KMS (Decrypt devolve a DEK do seal)");
    assert_eq!(plain, b"payload-kms-xyz");

    // Outro tenant (EncryptionContext divergente) não descifra.
    let err = open_blob(&provider, "tenant-b", &sealed.nonce_b64, &sealed.wrapped_dek_hex, &sealed.ciphertext, b"aad-kms");
    assert!(err.is_err(), "tenant errado recusado: {:?}", err.map(|v| String::from_utf8_lossy(&v).into_owned()));

    use std::sync::atomic::Ordering;
    stop.store(true, Ordering::SeqCst);
}


#[test]
fn s3_object_lock_worm_and_one_byte_tamper() {
    let (addr, stop, objects) = spawn_fake_s3();
    let s3 = S3BlobStore::new(
        "forensic-worm-test".into(),
        addr,
        "us-east-1".into(),
        365,
        "AKIAFAKE".into(),
        "fake-secret".into(),
        None,
    );
    assert!(s3.describe().contains("Object Lock"), "describe: {}", s3.describe());
    s3.write_once("tenant-a", "evidence:s3-1", b"ciphertext-original-1234").expect("PUT 1º");
    let err = s3.write_once("tenant-a", "evidence:s3-1", b"sobrescrita").expect_err("WORM S3 recusa 2ª escrita");
    assert!(err.to_string().contains("WORM S3") || err.to_string().contains("Object Lock"), "erro: {err}");
    assert_eq!(s3.read("tenant-a", "evidence:s3-1").expect("GET"), b"ciphertext-original-1234");

    // Tamper de 1 byte no objeto guardado ⇒ o seal aberto falha (AEAD).
    let keys = env_keys("tenant-a", 0xA1);
    let sealed = seal_blob(keys.as_ref(), "tenant-a", b"evidencia-s3-real", b"aad-s3").expect("seal");
    let s3b = S3BlobStore::new("b".into(), spawn_fake_s3().0, "us-east-1".into(), 365, "AK".into(), "SK".into(), None);
    s3b.write_once("tenant-a", "evidence:s3-2", &sealed.ciphertext).expect("PUT seal");
    let mut tampered = s3b.read("tenant-a", "evidence:s3-2").expect("GET seal");
    tampered[0] ^= 0xFF;
    let err = open_blob(keys.as_ref(), "tenant-a", &sealed.nonce_b64, &sealed.wrapped_dek_hex, &tampered, b"aad-s3");
    assert!(err.is_err(), "1 byte adulterado no blob S3 recusado na descifra");

    // O mapa do fake prova o anti-overwrite: só 1 objeto gravado.
    assert_eq!(objects.lock().unwrap().len(), 1);
    use std::sync::atomic::Ordering;
    stop.store(true, Ordering::SeqCst);
}

#[test]
fn s3_fail_closed_when_configured_but_invalid() {
    let _guard = env_lock();
    // FCF_S3_BUCKET definido sem credenciais ⇒ erro (nunca degrada p/ local).
    let prev_key = std::env::var("AWS_ACCESS_KEY_ID").ok();
    let prev_secret = std::env::var("AWS_SECRET_ACCESS_KEY").ok();
    std::env::set_var("FCF_S3_BUCKET", "bucket-sem-creds");
    std::env::remove_var("AWS_ACCESS_KEY_ID");
    std::env::remove_var("AWS_SECRET_ACCESS_KEY");
    let dir = tempfile::tempdir().expect("tempdir");
    let err = ForensicStore::open(dir.path()).err().expect("S3 inválido recusado (fail-closed)");
    assert!(err.to_string().contains("fail-closed"), "erro: {err}");
    std::env::remove_var("FCF_S3_BUCKET");
    match prev_key { Some(v) => std::env::set_var("AWS_ACCESS_KEY_ID", v), None => std::env::remove_var("AWS_ACCESS_KEY_ID") }
    match prev_secret { Some(v) => std::env::set_var("AWS_SECRET_ACCESS_KEY", v), None => std::env::remove_var("AWS_SECRET_ACCESS_KEY") }
}

fn svc_at(dir: &std::path::Path) -> IngestService {
    IngestService {
        store: ForensicStore::open(dir).expect("store"),
        keys: env_keys("tenant-a", 0xA1),
        signer: signer(),
    }
}

fn ingest_req(caseref: &str, kind: &str, prov: &str, artifact: Vec<u8>) -> IngestRequest {
    let mut attrs = BTreeMap::new();
    attrs.insert("host".to_string(), "WS-VICTIM-01".to_string());
    IngestRequest {
        client_id: "tenant-a".to_string(),
        decision_id: "decision-1".to_string(),
        incident_id: "incident-1".to_string(),
        forensic_ref: caseref.to_string(),
        kind_raw: kind.to_string(),
        provenance_raw: prov.to_string(),
        artifact,
        target: "10.0.0.5".to_string(),
        golden_trio: GoldenTrio {
            src_ip: "100.64.12.34".to_string(),
            src_port: "54321".to_string(),
            timestamp_utc_ms: "1789545600000".to_string(),
        },
        evidence_hash_sha256: String::new(),
        simulation: false,
        attributes: attrs,
    }
}


fn bundle_for(svc: &IngestService, forensic_ref: &str) -> fcf_forensics::bundle::EvidenceBundle {
    let case = svc.store.load_cases().expect("cases").into_iter()
        .find(|c| c.forensic_ref == forensic_ref).expect("caso").clone();
    let items = svc.store.load_items().expect("items");
    let all = svc.store.load_chain().expect("chain");
    let tenant = group_by_client(&all)["tenant-a"].clone();
    let verdict = verify_chain(&tenant);
    assert!(verdict.valid, "cadeia: {}", verdict.detail);
    let external = ExternalAttribution {
        golden_trio: case.golden_trio.clone(),
        dst_ip: "203.0.113.66".to_string(),
        dst_port: "443".to_string(),
        protocol: "tcp".to_string(),
        is_cgnat_range: true,
        asn: "AS12345 Exemplo ISP".to_string(),
        bgp_prefix: "100.64.0.0/10".to_string(),
        geo_approx: "-".to_string(),
        abuse_contact: "abuse@isp.example".to_string(),
        history_refs: vec!["fingerprint_attacker_infra:caso-7".to_string()],
        detail: "trio anti-CGNAT".to_string(),
    };
    let internal = InternalAttribution {
        ip: "10.0.0.5".to_string(),
        mac: "AA:BB:CC:DD:EE:FF".to_string(),
        hostname: "WS-VICTIM-01".to_string(),
        switch_port: "Gi1/0/12".to_string(),
        user_account: "utilizador@org".to_string(),
        sources: vec!["arp/dhcp".to_string(), "iam/ad".to_string()],
        detail: "10.0.0.5 -> AA:BB:CC:DD:EE:FF -> WS-VICTIM-01 -> utilizador@org".to_string(),
    };
    build_bundle(&case, &items, XaiExplanation::default(), internal, external, verdict, &svc.signer)
        .expect("bundle")
}


#[test]
fn dossier_zip_verified_and_one_byte_tamper_detected() {
    let _guard = env_lock();
    // Store local pretendido: garantir que env externo/paralelo de S3 não contamina.
    let prev_bucket = std::env::var("FCF_S3_BUCKET").ok();
    std::env::remove_var("FCF_S3_BUCKET");
    let dir = tempfile::tempdir().expect("tempdir");
    let svc = svc_at(dir.path());
    match prev_bucket { Some(v) => std::env::set_var("FCF_S3_BUCKET", v), None => {} }
    let forensic_ref = "forensic:aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    svc.ingest(&ingest_req(forensic_ref, "log", "deception", b"TOQUE CANARY: leitura suspeita".to_vec()))
        .expect("ingest canario");
    svc.ingest(&ingest_req(forensic_ref, "quarantined_binary", "perimeter", b"MZ binario C2 beacon".to_vec()))
        .expect("ingest binario");
    let bundle = bundle_for(&svc, forensic_ref);
    let all = svc.store.load_chain().expect("chain");
    let tenant = group_by_client(&all)["tenant-a"].clone();
    let mut chain_jsonl: Vec<u8> = Vec::new();
    for r in &tenant {
        chain_jsonl.extend_from_slice(serde_json::to_string(r).unwrap().as_bytes());
        chain_jsonl.push(b'\n');
    }
    let wk: Vec<WrappedKey> = svc.store.load_wrapped_keys().expect("wrapped")
        .into_iter().filter(|w| w.client_id == "tenant-a").collect();
    let mut wrapped_jsonl: Vec<u8> = Vec::new();
    for w in &wk {
        wrapped_jsonl.extend_from_slice(serde_json::to_string(w).unwrap().as_bytes());
        wrapped_jsonl.push(b'\n');
    }
    let mut blobs: Vec<(String, Vec<u8>)> = Vec::new();
    for ev in &bundle.evidence {
        let ct = svc.store.read_blob("tenant-a", &ev.evidence_id).expect("blob");
        blobs.push((format!("blobs/{}.bin.enc", ev.evidence_id), ct));
    }
    let mut access_lines: Vec<String> = svc.store.load_access().expect("access").iter()
        .filter(|a| a.client_id == "tenant-a")
        .map(|a| serde_json::to_string(a).unwrap_or_default()).collect();
    for ev in &bundle.evidence {
        let rec = AccessRecord {
            client_id: "tenant-a".to_string(),
            evidence_id: ev.evidence_id.clone(),
            action: "export".into(),
            actor: "cli".into(),
            reason: "dossier test".into(),
            at_utc_ms: 1_700_000_000_000,
        };
        svc.store.append_access(&rec).expect("append access");
        access_lines.push(serde_json::to_string(&rec).unwrap_or_default());
    }
    let inputs = DossierInputs {
        bundle_json: bundle_to_json(&bundle).expect("bundle json"),
        chain_jsonl,
        blobs,
        wrapped_keys_jsonl: wrapped_jsonl,
        access_jsonl: access_lines.join("\n").into_bytes(),
        correlation_json: b"{\"corr\":true}".to_vec(),
    };
    let zip = build_dossier_zip(&inputs, &bundle, &svc.signer).expect("build dossier");
    let summary = verify_dossier_zip(&zip).expect("dossie integro verificado");
    assert!(summary.contains(forensic_ref), "resumo: {summary}");
    assert!(summary.contains("tenant-a"), "resumo: {summary}");


    // Tamper de 1 byte num blob dentro do ZIP => SHA-256 do manifesto falha.
    let entries = zip_read(&zip).expect("ler zip bom");
    let blob_entry = entries.iter().find(|(n, _)| n.starts_with("blobs/")).expect("blob no zip").clone();
    assert!(blob_entry.1.len() >= 16);
    let mut tampered = zip.clone();
    let needle: Vec<u8> = blob_entry.1[..16].to_vec();
    let pos = tampered.windows(16).position(|w| w == needle.as_slice()).expect("ciphertext no ZIP");
    tampered[pos] ^= 0xFF;
    let err = verify_dossier_zip(&tampered).err().expect("1 byte no blob detectado");
    // zip_read valida CRC32 antes do manifesto => CRC diverge (ou SHA-256
    // do manifesto diverge se o CRC for recalculado por repack — idem abaixo).
    assert!(err.to_string().contains("CRC32") || err.to_string().contains("sha256") || err.to_string().contains("SHA-256") || err.to_string().contains("divergiu"), "erro: {err}");

    // Tamper de 1 byte no manifesto assinado => assinatura/cruzamento falha.
    let mut tampered = zip.clone();
    let manifest = entries.iter().find(|(n, _)| n == "manifest.json").expect("manifesto").clone();
    let mneedle = manifest.1[..16].to_vec();
    let mpos = tampered.windows(16).position(|w| w == mneedle.as_slice()).expect("manifesto no ZIP");
    tampered[mpos + 8] ^= 0xFF;
    assert!(verify_dossier_zip(&tampered).is_err(), "1 byte no manifesto detectado");

    // Entrada extra nao-listada no manifesto => recusada.
    let mut with_extra = entries.clone();
    with_extra.push(("extra-evil.txt".into(), b"evil".to_vec()));
    let forged = zip_store(&with_extra);
    assert!(verify_dossier_zip(&forged).is_err(), "entrada extra recusada");
}


/// TSA real em loopback: recebe o TimeStampReq do nosso cliente, escreve-o
/// num ficheiro e corre `openssl ts -reply` a sério (cert EKU timeStamping).
/// Devolve (url, stop, dir_com_config). Skip silencioso se openssl faltar.
fn spawn_real_openssl_tsa() -> Option<(String, Arc<std::sync::atomic::AtomicBool>, std::path::PathBuf)> {
    use std::process::Command as Proc;
    if Proc::new("openssl").arg("version").output().map(|o| !o.status.success()).unwrap_or(true) {
        eprintln!("openssl ausente — teste TSA ignorado");
        return None;
    }
    let dir = tempfile::tempdir().expect("tsa dir").keep();
    let cnf = dir.join("tsa.cnf");
    std::fs::write(&cnf, "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=FCF Test TSA\nO=FCF Forensics Test\n[ext]\nbasicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,timeStamping\nsubjectKeyIdentifier=hash\n").expect("cnf");
    let st = Proc::new("openssl").args(["req", "-config"]).arg(&cnf)
        .args(["-x509", "-newkey", "rsa:2048", "-nodes", "-keyout"]).arg(dir.join("tsa.key"))
        .args(["-out"]).arg(dir.join("tsa.crt")).args(["-days", "3650", "-sha256"])
        .stderr(std::process::Stdio::null()).status().expect("openssl req");
    if !st.success() { eprintln!("openssl req falhou — TSA ignorado"); return None; }
    std::fs::write(dir.join("tsaserial"), "01\n").expect("serial");
    let reply_cnf = format!(
        "oid_section = new_oids\n[tsa]\ndefault_tsa = tsa_config1\n[tsa_config1]\ndir = {d}\nserial = $dir/tsaserial\nsigner_cert = $dir/tsa.crt\ncerts = $dir/tsa.crt\nsigner_key = $dir/tsa.key\nsigner_digest = sha256\ndefault_policy = 1.2.3.4.1\ndigests = sha256\naccuracy = secs:1\nordering = yes\ntsa_name = yes\ness_cert_id_chain = no\n",
        d = dir.display());
    std::fs::write(dir.join("tsa_reply.cnf"), reply_cnf).expect("reply cnf");
    let dir_h = dir.clone();
    let (url, stop) = spawn_http(move |_m, _p, body| {
        let q = dir_h.join("query.tsq");
        let r = dir_h.join("resp.tsr");
        let _ = std::fs::write(&q, body);
        let out = std::process::Command::new("openssl").args(["ts", "-reply", "-config"])
            .arg(dir_h.join("tsa_reply.cnf")).args(["-queryfile"]).arg(&q)
            .args(["-out"]).arg(&r).output();
        match out {
            Ok(o) if o.status.success() => (200u16, std::fs::read(&r).unwrap_or_default()),
            Ok(o) => (500u16, String::from_utf8_lossy(&o.stderr).into_owned().into_bytes()),
            Err(e) => (500u16, e.to_string().into_bytes()),
        }
    });
    Some((url, stop, dir))
}

#[test]
fn rfc3161_real_openssl_grant_and_one_byte_tamper() {
    let Some((url, stop, _dir)) = spawn_real_openssl_tsa() else { return; };
    let entry_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let token_b64 = tsa::timestamp_entry(entry_hash, Some(&url)).expect("TSA real concede");
    let info = verify_token(&token_b64, entry_hash).expect("token real verificado offline");
    assert!(info.granted);
    // genTime real do openssl: GeneralizedTime YYYYMMDDHHMMSSZ (15 chars).
    assert_eq!(info.gen_time.len(), 15, "genTime: {}", info.gen_time);
    assert!(info.gen_time.ends_with('Z') && info.gen_time[..14].chars().all(|c| c.is_ascii_digit()), "genTime: {}", info.gen_time);

    // Outro registo (entry_hash diferente) ⇒ imprint diverge ⇒ recusado.
    assert!(verify_token(&token_b64, &"f".repeat(64)).is_err(), "token de outro registo recusado");

    // Tamper de 1 byte no imprint dentro do token ⇒ verificação falha.
    // (o imprint é SHA-256(entry_hash) — único sítio que a verificação
    // offline sem cadeia X.509 deteta;limitação documentada em tsa.rs).
    let mut der = b64_decode(&token_b64);
    let mut h = [0u8; 32];
    use sha2::Digest as _;
    h.copy_from_slice(&sha2::Sha256::digest(entry_hash.as_bytes()));
    let pos = der.windows(32).position(|w| w == h.as_slice()).expect("imprint no token");
    der[pos] ^= 0xFF;
    let bad = b64(&der);
    assert!(verify_token(&bad, entry_hash).is_err(), "1 byte no imprint detectado");

    // E ao nível da cadeia: token presente mas adulterado invalida o registo.
    let s = signer();
    let item = sample_item("tenant-a", b"artefacto-tsa");
    let mut rec = fcf_forensics::chain::build_record(&item, 1, "");
    fcf_forensics::chain::sign_record(&mut rec, &s);
    rec.rfc3161_token = bad;
    let v = verify_chain(&[rec]);
    assert!(!v.valid && v.tampered_seq == Some(1), "cadeia com token adulterado: {:?}", v.detail);

    use std::sync::atomic::Ordering;
    stop.store(true, Ordering::SeqCst);
}


/// Servidor SNTP fake UDP: t2/t3 = agora + desvio_ms (simula relógio remoto).
fn spawn_fake_sntp(offset_ms: i64) -> String {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
    let addr = sock.local_addr().expect("addr udp");
    std::thread::spawn(move || {
        let mut buf = [0u8; 48];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf) else { break };
            if n < 48 { continue; }
            let now = fcf_forensics::timeync::now_utc_ms() + offset_ms;
            let mut resp = [0u8; 48];
            resp[0] = 0x24; // LI=0, VN=4, Mode=4 (server)
            resp[1] = 0;    // stratum
            resp[2] = 0xFA; // poll
            resp[3] = 0xFA; // precision
            let put = |dst: &mut [u8], ms: i64| {
                let unix = ms + 2_208_988_800_000;
                let secs = (unix / 1000) as u64;
                let frac = (((unix % 1000) as u64) * (1u64 << 32) / 1000) as u64;
                dst[0..4].copy_from_slice(&(secs as u32).to_be_bytes());
                dst[4..8].copy_from_slice(&(frac as u32).to_be_bytes());
            };
            // O cliente lê t2 em [32..40] e t3 em [40..48] — preencher ambos
            // (e o campo receive standard em [24..32]) com o mesmo instante.
            put(&mut resp[24..32], now);
            put(&mut resp[32..40], now);
            put(&mut resp[40..48], now);
            let _ = sock.send_to(&resp, peer);
        }
    });
    addr.to_string()
}

#[test]
fn sntp_active_drift_exceeded_refuses() {
    // Servidor "remoto" 1h à frente ⇒ offset medido ~+3_600_000ms ≫ limite.
    let server = spawn_fake_sntp(3_600_000);
    let measured = measure_ntp_offset_ms(&server).expect("SNTP fake responde");
    assert!(measured > 3_000_000, "offset ~1h medido: {measured}ms");
    let limit = max_drift_ms();
    assert!(measured.abs() > limit, "drift {measured}ms excede limite {limit}ms");
    let st = TimeSyncStatus::from_offset(&server, measured, limit);
    assert_eq!(st.source, TimeSource::DriftExceeded);
    assert!(!st.synchronized && st.drift_exceeded());
    assert!(st.detail.contains("INV-F2"), "detalhe: {}", st.detail);

    // Dentro do limite ⇒ sincronizado (sem falsos positivos).
    let ok = TimeSyncStatus::from_offset("fake:123", 120, limit);
    assert_eq!(ok.source, TimeSource::Ntp);
    assert!(ok.synchronized);

    // Servidor inexistente/timeout ⇒ None (nunca inventa) — cai p/ system.
    assert!(measure_ntp_offset_ms("127.0.0.1:1").is_none(), "sem servidor ⇒ não medido");
}


