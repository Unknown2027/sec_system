//! Etapa 5 — Testes de integridade forense (Block 8).
//!
//! Cobre: adulteração de 1 byte na cadeia (seq exato), bundle canary+C2
//! verificável, rejeição de proveniência ilícita/IDs em falta/sem BYOK,
//! WORM write-once, AAD/ciphertext adulterados, atribuição interna/externa
//! e extração OPSEC estática.

use fcf_forensics::attribution::{
    attribute_external, attribute_internal, classify_ip, ArpEntry, AttributionTables,
    ExternalAttribution, IamEntry, InternalAttribution, IpContext, PrefixInfo,
};
use fcf_forensics::bundle::{
    build_bundle, bundle_to_pdf, bundle_to_stix, verify_bundle, XaiExplanation,
};
use fcf_forensics::chain::{group_by_client, verify_chain};
use fcf_forensics::crypto::{sha256_hex, ChainSigner, EnvKeyProvider, KeyProvider};
use fcf_forensics::ingest::{IngestRequest, IngestService};
use fcf_forensics::model::{GoldenTrio, IngestProvenance};
use fcf_forensics::opsec::extract_opsec;
use std::collections::BTreeMap;
use std::path::PathBuf;

const CLIENT: &str = "tenant-a";
const DECISION: &str = "decision-1";
const INCIDENT: &str = "incident-1";
const FORENSIC_REF: &str = "forensic:11111111-2222-4333-8444-555555555555";
const TS_MS: &str = "1789545600000"; // 2026-09-16T07:20:00Z aprox.

fn kek(seed_byte: u8) -> [u8; 32] {
    [seed_byte; 32]
}

fn test_keys() -> Box<dyn KeyProvider> {
    let mut map = BTreeMap::new();
    map.insert(CLIENT.to_string(), (kek(0xA1), "test:tenant-a".to_string()));
    Box::new(EnvKeyProvider::from_map(map))
}

fn test_signer() -> ChainSigner {
    ChainSigner::from_seed(kek(0xB2))
}

fn service(dir: &std::path::Path) -> IngestService {
    IngestService {
        store: fcf_forensics::store::ForensicStore::open(dir).expect("store"),
        keys: test_keys(),
        signer: test_signer(),
    }
}

fn trio() -> GoldenTrio {
    GoldenTrio {
        src_ip: "100.64.12.34".to_string(), // CGNAT 100.64.0.0/10
        src_port: "54321".to_string(),
        timestamp_utc_ms: TS_MS.to_string(),
    }
}

fn request(artifact: Vec<u8>, kind: &str, provenance: &str) -> IngestRequest {
    let mut attributes = BTreeMap::new();
    attributes.insert("host".to_string(), "WS-VICTIM-01".to_string());
    IngestRequest {
        client_id: CLIENT.to_string(),
        decision_id: DECISION.to_string(),
        incident_id: INCIDENT.to_string(),
        forensic_ref: FORENSIC_REF.to_string(),
        kind_raw: kind.to_string(),
        provenance_raw: provenance.to_string(),
        artifact,
        target: "10.0.0.5".to_string(),
        golden_trio: trio(),
        evidence_hash_sha256: String::new(),
        simulation: false,
        attributes,
    }
}

fn empty_tables() -> AttributionTables {
    AttributionTables { arp: Vec::new(), iam: Vec::new(), prefixes: Vec::new() }
}

#[test]
fn chain_intact_then_one_byte_tamper_fails_at_exact_seq() {
    let dir = tempfile::tempdir().expect("tempdir");
    let svc = service(dir.path());
    for i in 0..3 {
        let item = svc.ingest(&request(format!("artefacto-{i}-canary-log").into_bytes(), "log", "deception")).expect("ingest");
        assert!(item.evidence_id.starts_with("evidence:"));
    }
    let all = svc.store.load_chain().expect("load chain");
    assert_eq!(all.len(), 3);
    let grouped = group_by_client(&all);
    let chain = grouped.get(CLIENT).expect("tenant chain");
    let verdict = verify_chain(chain);
    assert!(verdict.valid, "cadeia íntegra: {}", verdict.detail);
    assert_eq!(verdict.checked, 3);
    assert_eq!(verdict.tampered_seq, None);
    assert_eq!(verdict.head_hash, chain[2].entry_hash);

    // Adulteração de 1 byte no hash do registo do meio (seq=1).
    let mut tampered = chain.clone();
    let first = tampered[1].sha256_hex.chars().next().unwrap();
    let replacement = if first == '0' { '1' } else { '0' };
    tampered[1].sha256_hex = format!("{replacement}{}", &tampered[1].sha256_hex[1..]);
    let verdict = verify_chain(&tampered);
    assert!(!verdict.valid, "adulteração de 1 byte tem de falhar");
    assert_eq!(verdict.tampered_seq, Some(1));
    assert!(verdict.detail.contains("seq 1"), "detail: {}", verdict.detail);

    // Assinatura adulterada no seq=2 (hash íntegro).
    let mut tampered = chain.clone();
    tampered[2].signature_hex = "00".repeat(64);
    let verdict = verify_chain(&tampered);
    assert!(!verdict.valid);
    assert_eq!(verdict.tampered_seq, Some(2));

    // prev_hash adulterado no seq=2 quebra o encadeamento nesse seq.
    let mut tampered = chain.clone();
    tampered[2].prev_hash = "adulterado".to_string();
    let verdict = verify_chain(&tampered);
    assert!(!verdict.valid);
    assert_eq!(verdict.tampered_seq, Some(2));
}

#[test]
fn happy_path_roundtrip_preserves_artifact_and_hashes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let svc = service(dir.path());
    let artifact = b"canary touch: binario suspeito com beacon".to_vec();
    let item = svc.ingest(&request(artifact.clone(), "log", "deception")).expect("ingest canário");
    assert_eq!(item.sha256_hex, sha256_hex(&artifact));
    assert_eq!(item.size_bytes, artifact.len() as u64);
    assert_eq!(item.provenance, IngestProvenance::Deception);
    assert_eq!(item.encryption_key_id, "test:tenant-a");
    let plain = svc.retrieve_artifact(CLIENT, &item.evidence_id, "perito@org", "análise laboratorial").expect("descifra");
    assert_eq!(plain, artifact);
    let access = svc.store.load_access().expect("access");
    assert_eq!(access.len(), 1);
    assert_eq!(access[0].action, "decrypt");
    assert_eq!(access[0].actor, "perito@org");
}

#[test]
fn illicit_provenance_and_missing_ids_are_rejected_nothing_persisted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let svc = service(dir.path());

    let mut bad = request(b"artefacto".to_vec(), "log", "perimeter");
    bad.provenance_raw = "external".to_string();
    let err = svc.ingest(&bad).expect_err("proveniência externa recusada");
    assert!(err.to_string().contains("ilícita") || err.to_string().contains("recusada"), "erro: {err}");

    for value in ["hack_back", "invasao", "desconhecido-xyz"] {
        let r = request(b"artefacto".to_vec(), "log", value);
        assert!(svc.ingest(&r).is_err(), "proveniência {value} recusada");
    }

    for mutate in 0u8..3 {
        let mut r = request(b"artefacto".to_vec(), "log", "perimeter");
        match mutate {
            0 => r.client_id = String::new(),
            1 => r.decision_id = String::new(),
            _ => r.incident_id = String::new(),
        }
        let err = svc.ingest(&r).expect_err("ID obrigatório");
        assert!(err.to_string().contains("obrigat"), "erro: {err}");
    }

    let r = request(Vec::new(), "log", "perimeter");
    assert!(svc.ingest(&r).is_err(), "artefacto vazio recusado");
    let r = request(b"artefacto".to_vec(), "tipo_inventado", "perimeter");
    assert!(svc.ingest(&r).is_err(), "kind desconhecido recusado");

    // Fail-closed: nada persistido (sem items/chain/casos/chaves/blobs).
    assert!(svc.store.load_items().expect("items").is_empty());
    assert!(svc.store.load_chain().expect("chain").is_empty());
    assert!(svc.store.load_cases().expect("cases").is_empty());
    assert!(svc.store.load_wrapped_keys().expect("wrapped keys").is_empty());
    let blobs_dir: PathBuf = dir.path().join("blobs").join(CLIENT);
    let n_blobs = if blobs_dir.exists() { std::fs::read_dir(&blobs_dir).map(|d| d.count()).unwrap_or(0) } else { 0 };
    assert_eq!(n_blobs, 0);
}

#[test]
fn missing_byok_key_fails_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let svc = IngestService {
        store: fcf_forensics::store::ForensicStore::open(dir.path()).expect("store"),
        keys: Box::new(EnvKeyProvider::from_map(BTreeMap::new())),
        signer: test_signer(),
    };
    let err = svc.ingest(&request(b"artefacto".to_vec(), "log", "perimeter")).expect_err("sem BYOK tem de falhar");
    assert!(err.to_string().contains("BYOK"), "erro: {err}");
    assert!(svc.store.load_items().expect("items").is_empty());
    assert!(svc.store.load_chain().expect("chain").is_empty());
}

#[test]
fn worm_blob_rewrite_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let svc = service(dir.path());
    let item = svc.ingest(&request(b"original".to_vec(), "log", "perimeter")).expect("ingest");
    let err = svc.store.write_blob_once(CLIENT, &item.evidence_id, b"reescrito").expect_err("WORM: segunda escrita recusada");
    assert!(err.to_string().contains("WORM"), "erro: {err}");
    let plain = svc.retrieve_artifact(CLIENT, &item.evidence_id, "perito@org", "verificação").expect("blob original íntegro");
    assert_eq!(plain, b"original");
}

#[test]
fn tampered_ciphertext_and_aad_are_rejected_on_retrieve() {
    let dir = tempfile::tempdir().expect("tempdir");
    let svc = service(dir.path());
    let item = svc.ingest(&request(b"payload C2 pre-cifra".to_vec(), "quarantined_binary", "perimeter")).expect("ingest");

    // Ciphertext adulterado em disco → AEAD falha.
    let blob = svc.store.read_blob(CLIENT, &item.evidence_id).expect("blob");
    let mut bad = blob.clone();
    bad[0] ^= 0xFF;
    std::fs::write(svc.store.blob_path(CLIENT, &item.evidence_id), &bad).expect("adulterar blob");
    assert!(svc.retrieve_artifact(CLIENT, &item.evidence_id, "perito@org", "teste").is_err(), "ciphertext adulterado recusado");

    // Restaurar e adulterar o AAD via decision_id no items.jsonl.
    std::fs::write(svc.store.blob_path(CLIENT, &item.evidence_id), &blob).expect("restore");
    let items_path = dir.path().join("items.jsonl");
    let text = std::fs::read_to_string(&items_path).expect("items.jsonl");
    let tampered = text.replace(DECISION, "decision-adulterada");
    assert_ne!(tampered, text);
    std::fs::write(&items_path, tampered).expect("adulterar items.jsonl");
    assert!(svc.retrieve_artifact(CLIENT, &item.evidence_id, "perito@org", "teste").is_err(), "AAD adulterado recusado");
}

#[test]
fn canary_c2_case_produces_complete_verifiable_bundle() {
    let dir = tempfile::tempdir().expect("tempdir");
    let svc = service(dir.path());

    let mut canary_req = request(b"TOQUE CANARY: leitura de canary_file.docx por processo suspeito".to_vec(), "log", "deception");
    canary_req.attributes.insert("canary_id".to_string(), "canary-42".to_string());
    canary_req.attributes.insert("source".to_string(), "canary_file".to_string());
    let canary_item = svc.ingest(&canary_req).expect("item canário");

    let binary = b"MZ\x90\x00 C:\\builds\\implant.pdb en-US https://c2.evil.example/gate.php beacon SHA256:abcd1234 token 0x1111111111111111111111111111111111111111".to_vec();
    let bin_item = svc.ingest(&request(binary, "quarantined_binary", "perimeter")).expect("item binário");

    let cases = svc.store.load_cases().expect("cases");
    assert_eq!(cases.len(), 2);
    let case = cases.iter().find(|c| c.forensic_ref == FORENSIC_REF).expect("caso").clone();
    assert!(case.is_sealed());
    assert_eq!(case.golden_trio, trio());

    let items = svc.store.load_items().expect("items");
    let chain_all = svc.store.load_chain().expect("chain");
    let verdict = verify_chain(&group_by_client(&chain_all)[CLIENT]);
    assert!(verdict.valid, "cadeia: {}", verdict.detail);

    let xai = XaiExplanation {
        decision_id: DECISION.to_string(),
        approved: true,
        confidence: 0.97,
        rationale: "Toque em canary + beacon C2 observado no binário em quarentena.".to_string(),
        matched_rule_id: "canary-touch-critical".to_string(),
        decision_signature: "hmac256:deadbeef".to_string(),
        attack_stage: "command-and-control".to_string(),
        ttps: vec!["T1071.001".to_string(), "T1559".to_string()],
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
    let external = ExternalAttribution {
        golden_trio: trio(),
        dst_ip: "203.0.113.66".to_string(),
        dst_port: "443".to_string(),
        protocol: "tcp".to_string(),
        is_cgnat_range: true,
        asn: "AS12345 Exemplo ISP".to_string(),
        bgp_prefix: "100.64.0.0/10".to_string(),
        geo_approx: "desconhecido".to_string(),
        abuse_contact: "abuse@isp.example".to_string(),
        history_refs: vec!["fingerprint_attacker_infra:caso-7".to_string()],
        detail: "trio anti-CGNAT".to_string(),
    };

    let bundle = build_bundle(&case, &items, xai, internal, external, verdict.clone(), &svc.signer).expect("bundle completo");

    assert_eq!(bundle.golden_trio, "(100.64.12.34, 54321, 1789545600000)");
    assert_eq!(bundle.preservation_alert.src_ip, "100.64.12.34");
    assert_eq!(bundle.preservation_alert.src_port, "54321");
    assert_eq!(bundle.preservation_alert.timestamp_utc_ms, TS_MS);
    assert!(bundle.preservation_alert.text.contains("100.64.12.34") && bundle.preservation_alert.text.contains("54321"));
    assert_eq!(bundle.evidence.len(), 2);
    assert!(bundle.evidence.iter().any(|i| i.evidence_id == canary_item.evidence_id && i.sha256_hex.len() == 64));
    assert!(bundle.evidence.iter().any(|i| i.evidence_id == bin_item.evidence_id));
    assert!(bundle.timeline.iter().any(|e| e.canary_touch), "toque canary na timeline");
    assert!(bundle.chain_of_custody.valid);
    assert_eq!(bundle.schema, "FCF-EVIDENCE-BUNDLE/1.0");

    let (valid, detail) = verify_bundle(&bundle);
    assert!(valid, "verify positivo: {detail}");

    let stix = bundle_to_stix(&bundle);
    assert_eq!(stix["type"], "bundle");
    let objects = stix["objects"].as_array().expect("stix objects");
    assert!(objects.iter().any(|o| o["type"] == "file"));
    assert!(objects.iter().any(|o| o["type"] == "indicator"));
    let pdf = bundle_to_pdf(&bundle).expect("pdf");
    assert!(pdf.starts_with(b"%PDF"), "PDF gerado");

    let mut tampered = bundle.clone();
    tampered.target = "host-inocente".to_string();
    assert!(!verify_bundle(&tampered).0, "target adulterado detetado");

    let mut tampered = bundle.clone();
    tampered.evidence[0].sha256_hex = "0".repeat(64);
    assert!(!verify_bundle(&tampered).0, "hash de evidência adulterado detetado");

    let mut tampered = bundle;
    tampered.signer_public_key_hex = "00".repeat(32);
    assert!(!verify_bundle(&tampered).0, "chave pública adulterada detetada");
}

#[test]
fn bundle_refuses_incomplete_golden_trio() {
    let dir = tempfile::tempdir().expect("tempdir");
    let svc = service(dir.path());
    let mut req = request(b"artefacto".to_vec(), "log", "perimeter");
    req.golden_trio = GoldenTrio { src_ip: "203.0.113.9".to_string(), src_port: String::new(), timestamp_utc_ms: TS_MS.to_string() };
    svc.ingest(&req).expect("ingest sem trio completo é permitido no item");
    let case = svc.store.load_cases().expect("cases")[0].clone();
    let items = svc.store.load_items().expect("items");
    let external = attribute_external(&req.golden_trio, "198.51.100.2", "443", "tcp", Vec::new(), &empty_tables());
    let err = build_bundle(&case, &items, XaiExplanation::default(), InternalAttribution::default(), external, verify_chain(&[]), &svc.signer).expect_err("sem trio completo o alerta ISP é recusado");
    assert!(err.to_string().contains("trio"), "erro: {err}");
}

#[test]
fn attribution_internal_chain_and_external_longest_prefix() {
    let at_ms: i64 = TS_MS.parse().unwrap();
    let tables = AttributionTables {
        arp: vec![ArpEntry { ip: "10.0.0.5".to_string(), mac: "AA:BB:CC:DD:EE:FF".to_string(), hostname: "WS-VICTIM-01".to_string(), switch_port: "Gi1/0/12".to_string(), lease_start_ms: at_ms - 3_600_000, lease_end_ms: at_ms + 3_600_000 }],
        iam: vec![IamEntry { mac: "aa-bb-cc-dd-ee-ff".to_string(), hostname: "WS-VICTIM-01".to_string(), user_account: "utilizador@org".to_string(), session_start_ms: 0, session_end_ms: 0 }],
        prefixes: vec![
            PrefixInfo { prefix: "100.64.0.0/10".to_string(), asn: "AS12345 CGNAT ISP".to_string(), bgp_prefix: "100.64.0.0/10".to_string(), geo_approx: "-".to_string(), abuse_contact: "abuse@cgnat.example".to_string() },
            PrefixInfo { prefix: "100.64.12.0/24".to_string(), asn: "AS99999 Atacante".to_string(), bgp_prefix: "100.64.12.0/24".to_string(), geo_approx: "-".to_string(), abuse_contact: "abuse@atacante.example".to_string() },
        ],
    };
    let internal = attribute_internal("10.0.0.5", at_ms, &tables);
    assert_eq!(internal.mac, "AA:BB:CC:DD:EE:FF");
    assert_eq!(internal.hostname, "WS-VICTIM-01");
    assert_eq!(internal.user_account, "utilizador@org");
    assert!(internal.detail.contains("utilizador@org"));
    let miss = attribute_internal("10.0.0.5", at_ms + 86_400_000, &tables);
    assert!(miss.mac.is_empty(), "lease expirado: sem correlação inventada");
    let external = attribute_external(&trio(), "203.0.113.66", "443", "tcp", vec!["trace_c2_origin:caso-9".to_string()], &tables);
    assert!(external.is_cgnat_range, "100.64.12.34 é CGNAT");
    assert_eq!(external.asn, "AS99999 Atacante", "longest-prefix /24 ganha ao /10");
    assert_eq!(external.abuse_contact, "abuse@atacante.example");
    assert_eq!(external.history_refs.len(), 1);
    assert_eq!(external.golden_trio, trio());
    assert_eq!(classify_ip("10.1.2.3"), IpContext::PrivateLan);
    assert_eq!(classify_ip("172.20.0.1"), IpContext::PrivateLan);
    assert_eq!(classify_ip("100.100.1.1"), IpContext::CgnatShared);
    assert_eq!(classify_ip("100.128.1.1"), IpContext::PublicWan);
    assert_eq!(classify_ip("8.8.8.8"), IpContext::PublicWan);
    assert_eq!(classify_ip("não-é-ip"), IpContext::Unknown);
}

#[test]
fn opsec_extraction_is_static_and_finds_indicators() {
    // Carteira ETH construída programaticamente (0x + 40 hex = 42 chars exatos).
    let eth_wallet = format!("0x{}", "2".repeat(40));
    let mut binary: Vec<u8> = Vec::new();
    binary.extend_from_slice(b"MZ\x90\x00C:\\dev\\build\\agent.pdb\x00locale=pt-PT\x00https://198.51.100.23/gate.php\x00c2 beacon config\x00SHA256:abcdef0123\x00ssh-ed25519 AAAAC3NzaC1lZDI1NTkAAAAI\x00");
    binary.extend_from_slice(eth_wallet.as_bytes());
    binary.extend_from_slice(b"\x00fim");
    assert_eq!(eth_wallet.len(), 42);
    let f = extract_opsec(&binary);
    assert!(f.pdb_paths.iter().any(|p| p.contains(".pdb")), "pdb: {:?}", f.pdb_paths);
    assert!(f.c2_indicators.iter().any(|s| s.to_lowercase().contains("beacon") || s.to_lowercase().contains("gate")), "c2: {:?}", f.c2_indicators);
    assert!(f.urls.iter().any(|u| u.contains("198.51.100.23")), "urls: {:?}", f.urls);
    assert!(!f.ssh_fingerprints.is_empty(), "ssh: {:?}", f.ssh_fingerprints);
    assert!(!f.crypto_wallets.is_empty(), "wallets: {:?}", f.crypto_wallets);
    assert!(f.locale_hints.iter().any(|h| h == "pt-pt"), "locales: {:?}", f.locale_hints);
    assert!(!f.is_empty());
    let benign = extract_opsec(b"documento benigno sem indicadores suspeitos nenhum.");
    assert!(benign.is_empty(), "sem falsos positivos óbvios: {benign:?}");
}
