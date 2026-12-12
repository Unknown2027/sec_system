//! Persistência write-once (WORM) + ledgers JSONL append-only do serviço.
//!
//! Prompt 9: blobs também via **S3 Object Lock Compliance** (`BlobStore`
//! trait) quando `FCF_S3_BUCKET` definido — PUT com
//! `x-amz-object-lock-mode=COMPLIANCE` + `x-amz-object-lock-retain-until-date`
//! e HEAD anti-overwrite antes (MinIO/AWS compatível, SigV4 manual); sem S3,
//! mantém-se o local `create_new(true)` histórico.
//!
//! Layout em `FCF_FORENSICS_STORE` (defeito `forensics/store`):
//! ```text
//! store/
//!   blobs/<client_id>/<evidence_id>.bin.enc   (ciphertext AEAD, write-once)
//!   items.jsonl        (EvidenceItem selados — imutáveis)
//!   cases.jsonl        (ForensicCase abertos/selados)
//!   chain.jsonl        (ChainRecord encadeado por tenant)
//!   access.jsonl       (chain_of_custody_access)
//!   wrapped_keys.jsonl (DEK embrulhada por item — para descifra pericial)
//! ```
//! Escrita de blob: `create_new(true)` — segunda escrita do mesmo caminho
//! falha (WORM); o ledger é append-only com `sync_all` (durável).

use crate::chain::{AccessRecord, ChainRecord, GENESIS_PREV};
use crate::model::{EvidenceItem, ForensicCase};
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

pub const ITEMS_FILE: &str = "items.jsonl";
pub const CASES_FILE: &str = "cases.jsonl";
pub const CHAIN_FILE: &str = "chain.jsonl";
pub const ACCESS_FILE: &str = "access.jsonl";
pub const WRAPPED_KEYS_FILE: &str = "wrapped_keys.jsonl";
pub const BLOBS_DIR: &str = "blobs";

fn append_line(file: &mut File, value: &impl serde::Serialize) -> anyhow::Result<()> {
    let line = serde_json::to_string(value)?;
    writeln!(file, "{line}")?;
    file.sync_all()?;
    Ok(())
}

fn load_lines<T: serde::de::DeserializeOwned>(path: &Path) -> anyhow::Result<Vec<T>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = File::open(path)?;
    let mut out = Vec::new();
    for (i, line) in BufReader::new(file).lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<T>(&line) {
            Ok(v) => out.push(v),
            Err(e) => eprintln!("fcf-forensics: {}:{}: linha corrompida ignorada: {e}", path.display(), i + 1),
        }
    }
    Ok(out)
}

fn open_append(path: &Path) -> anyhow::Result<File> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    Ok(OpenOptions::new().create(true).append(true).open(path)?)
}

/// DEK embrulhada persistida por item (descifra pericial posterior).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct WrappedKey {
    pub evidence_id: String,
    pub client_id: String,
    pub wrapped_dek_hex: String,
    pub key_id: String,
}

/// Backend de blobs write-once (local ou S3 Object Lock — Prompt 9).
pub trait BlobStore: Send + Sync {
    fn write_once(&self, client_id: &str, evidence_id: &str, ciphertext: &[u8]) -> anyhow::Result<()>;
    fn read(&self, client_id: &str, evidence_id: &str) -> anyhow::Result<Vec<u8>>;
    fn describe(&self) -> String;
}

/// BlobStore local histórico (`create_new(true)`).
pub struct LocalBlobStore {
    pub root: PathBuf,
}

impl LocalBlobStore {
    pub fn blob_path(&self, client_id: &str, evidence_id: &str) -> PathBuf {
        self.root.join(BLOBS_DIR).join(client_id).join(format!("{evidence_id}.bin.enc"))
    }
}

impl BlobStore for LocalBlobStore {
    fn write_once(&self, client_id: &str, evidence_id: &str, ciphertext: &[u8]) -> anyhow::Result<()> {
        let path = self.blob_path(client_id, evidence_id);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut f = OpenOptions::new().write(true).create_new(true).open(&path)
            .map_err(|e| anyhow::anyhow!("WORM: escrita recusada em {}: {e}", path.display()))?;
        f.write_all(ciphertext)?;
        f.sync_all()?;
        Ok(())
    }

    fn read(&self, client_id: &str, evidence_id: &str) -> anyhow::Result<Vec<u8>> {
        Ok(std::fs::read(self.blob_path(client_id, evidence_id))?)
    }

    fn describe(&self) -> String {
        format!("local:{}", self.root.display())
    }
}

/// S3 Object Lock (Compliance) — AWS S3 e MinIO (path-style via endpoint).
/// Config por env: `FCF_S3_BUCKET`, `FCF_S3_ENDPOINT`, `FCF_S3_REGION`,
/// `FCF_S3_RETENTION_DAYS` (defeito 365); credenciais só de env AWS_*.
pub struct S3BlobStore {
    pub bucket: String,
    pub endpoint: String,
    pub region: String,
    pub retention_days: i64,
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
}

impl S3BlobStore {
    pub fn new(bucket: String, endpoint: String, region: String, retention_days: i64, access_key: String, secret_key: String, session_token: Option<String>) -> Self {
        Self { bucket, endpoint: endpoint.trim_end_matches('/').to_string(), region, retention_days, access_key, secret_key, session_token }
    }

    pub fn from_env() -> anyhow::Result<Self> {
        let bucket = std::env::var("FCF_S3_BUCKET").map_err(|_| anyhow::anyhow!("FCF_S3_BUCKET não definido"))?;
        let region = std::env::var("FCF_S3_REGION").or_else(|_| std::env::var("AWS_REGION")).unwrap_or_else(|_| "us-east-1".into());
        let endpoint = std::env::var("FCF_S3_ENDPOINT").unwrap_or_else(|_| format!("https://s3.{region}.amazonaws.com"));
        let retention_days = std::env::var("FCF_S3_RETENTION_DAYS").ok()
            .and_then(|v| v.trim().parse::<i64>().ok()).filter(|v| *v > 0).unwrap_or(365);
        let access_key = std::env::var("AWS_ACCESS_KEY_ID")
            .map_err(|_| anyhow::anyhow!("AWS_ACCESS_KEY_ID não definido (S3 só com credenciais de env)"))?;
        let secret_key = std::env::var("AWS_SECRET_ACCESS_KEY")
            .map_err(|_| anyhow::anyhow!("AWS_SECRET_ACCESS_KEY não definido (S3 só com credenciais de env)"))?;
        let session_token = std::env::var("AWS_SESSION_TOKEN").ok().filter(|v| !v.is_empty());
        Ok(Self::new(bucket, endpoint, region, retention_days, access_key, secret_key, session_token))
    }

    fn object_url(&self, client_id: &str, evidence_id: &str) -> String {
        format!("{}/{}/blobs/{}/{evidence_id}.bin.enc", self.endpoint, self.bucket, client_id)
    }

    fn retain_until(&self) -> String {
        let ms = crate::timeync::now_utc_ms() + self.retention_days.saturating_mul(86_400_000);
        crate::timeync::fmt_utc_ms(ms)
    }

    fn signed(&self, method: &str, url: &str, payload: &[u8], extra: &[(String, String)]) -> anyhow::Result<Vec<(String, String)>> {
        crate::enterprise::sigv4_headers(method, url, &self.region, "s3", &self.access_key, &self.secret_key, self.session_token.as_deref(), payload, extra)
    }
}

impl BlobStore for S3BlobStore {
    fn write_once(&self, client_id: &str, evidence_id: &str, ciphertext: &[u8]) -> anyhow::Result<()> {
        let url = self.object_url(client_id, evidence_id);
        let head_headers = self.signed("HEAD", &url, b"", &[])?;
        let (head_status, _) = crate::enterprise::request_json("HEAD", &url, &head_headers, None)?;
        if (200..300).contains(&head_status) {
            anyhow::bail!("WORM S3: objeto já existe em {url} (Object Lock preservado)");
        }
        let extra = vec![
            ("x-amz-object-lock-mode".to_string(), "COMPLIANCE".into()),
            ("x-amz-object-lock-retain-until-date".to_string(), self.retain_until()),
        ];
        let headers = self.signed("PUT", &url, ciphertext, &extra)?;
        let (status, resp) = crate::enterprise::request_json("PUT", &url, &headers, Some(ciphertext))?;
        crate::enterprise::expect_2xx(status, "S3 PutObject (Object Lock Compliance)", &resp)?;
        Ok(())
    }

    fn read(&self, client_id: &str, evidence_id: &str) -> anyhow::Result<Vec<u8>> {
        let url = self.object_url(client_id, evidence_id);
        let headers = self.signed("GET", &url, b"", &[])?;
        let (status, resp) = crate::enterprise::request_json("GET", &url, &headers, None)?;
        crate::enterprise::expect_2xx(status, "S3 GetObject", &resp)?;
        Ok(resp)
    }

    fn describe(&self) -> String {
        format!("s3:{} (Object Lock Compliance, retenção {}d)", self.bucket, self.retention_days)
    }
}

/// Backend por defeito: S3 se `FCF_S3_BUCKET` definido, senão local.
/// S3 configurado mas inválido ⇒ **fail-closed** (INV-F4): nunca
/// degradar silenciosamente para disco local — o operador tem de corrigir a
/// configuração em vez de a prova ficar em WORM local sem Object Lock.
pub fn blob_store_for(root: &Path) -> anyhow::Result<Box<dyn BlobStore>> {
    if std::env::var("FCF_S3_BUCKET").map(|v| !v.trim().is_empty()).unwrap_or(false) {
        let s3 = S3BlobStore::from_env().map_err(|e| {
            anyhow::anyhow!("S3 configurado (FCF_S3_BUCKET) mas inválido: {e} — a formação de prova recusada (fail-closed, INV-F4)")
        })?;
        return Ok(Box::new(s3));
    }
    Ok(Box::new(LocalBlobStore { root: root.to_path_buf() }))
}

/// Store do serviço forense (ficheiros + estado em memória dos casos).
pub struct ForensicStore {
    pub root: PathBuf,
    /// Backend de blobs (local `create_new` ou S3 Object Lock — Prompt 9).
    pub blobs: Box<dyn BlobStore>,
    items_file: Mutex<File>,
    cases_file: Mutex<File>,
    chain_file: Mutex<File>,
    access_file: Mutex<File>,
    keys_file: Mutex<File>,
    /// Cabeça atual da cadeia por tenant (último `entry_hash`).
    heads: Mutex<BTreeMap<String, String>>,
    /// Contagem de registos por tenant (próximo `seq`).
    counts: Mutex<BTreeMap<String, u64>>,
}

impl ForensicStore {
    /// Abre (ou cria) o store: carrega ledgers existentes e recomputa heads.
    pub fn open(root: impl AsRef<Path>) -> anyhow::Result<Self> {
        let root = root.as_ref().to_path_buf();
        std::fs::create_dir_all(root.join(BLOBS_DIR))?;
        let existing: Vec<ChainRecord> = load_lines(&root.join(CHAIN_FILE))?;
        let mut heads: BTreeMap<String, String> = BTreeMap::new();
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        for rec in &existing {
            heads.insert(rec.client_id.clone(), rec.entry_hash.clone());
            let c = counts.entry(rec.client_id.clone()).or_insert(0);
            *c = (*c).max(rec.seq + 1);
        }
        let blobs = blob_store_for(&root)?;
        Ok(Self {
            root: root.clone(),
            blobs,
            items_file: Mutex::new(open_append(&root.join(ITEMS_FILE))?),
            cases_file: Mutex::new(open_append(&root.join(CASES_FILE))?),
            chain_file: Mutex::new(open_append(&root.join(CHAIN_FILE))?),
            access_file: Mutex::new(open_append(&root.join(ACCESS_FILE))?),
            keys_file: Mutex::new(open_append(&root.join(WRAPPED_KEYS_FILE))?),
            heads: Mutex::new(heads),
            counts: Mutex::new(counts),
        })
    }

    pub fn blob_path(&self, client_id: &str, evidence_id: &str) -> PathBuf {
        self.root.join(BLOBS_DIR).join(client_id).join(format!("{evidence_id}.bin.enc"))
    }

    /// Escreve o blob cifrado write-once via backend (local ou S3 Object Lock).
    pub fn write_blob_once(&self, client_id: &str, evidence_id: &str, ciphertext: &[u8]) -> anyhow::Result<PathBuf> {
        self.blobs.write_once(client_id, evidence_id, ciphertext)?;
        Ok(self.blob_path(client_id, evidence_id))
    }

    pub fn read_blob(&self, client_id: &str, evidence_id: &str) -> anyhow::Result<Vec<u8>> {
        self.blobs.read(client_id, evidence_id)
    }

    pub fn append_item(&self, item: &EvidenceItem) -> anyhow::Result<()> {
        append_line(&mut self.items_file.lock(), item)
    }

    pub fn append_wrapped_key(&self, wk: &WrappedKey) -> anyhow::Result<()> {
        append_line(&mut self.keys_file.lock(), wk)
    }

    /// Próximo (seq, prev_hash) para o tenant — sob lock (encadeamento serial).
    pub fn next_link(&self, client_id: &str) -> (u64, String) {
        let counts = self.counts.lock();
        let seq = counts.get(client_id).copied().unwrap_or(0);
        let prev = self
            .heads
            .lock()
            .get(client_id)
            .cloned()
            .unwrap_or_else(|| GENESIS_PREV.to_string());
        (seq, prev)
    }

    /// Persiste o registo assinado e avança a cabeça do tenant.
    pub fn append_chain(&self, record: &ChainRecord) -> anyhow::Result<()> {
        append_line(&mut self.chain_file.lock(), record)?;
        self.heads
            .lock()
            .insert(record.client_id.clone(), record.entry_hash.clone());
        let mut counts = self.counts.lock();
        let c = counts.entry(record.client_id.clone()).or_insert(0);
        *c = (*c).max(record.seq + 1);
        Ok(())
    }

    pub fn append_access(&self, rec: &AccessRecord) -> anyhow::Result<()> {
        append_line(&mut self.access_file.lock(), rec)
    }

    pub fn append_case(&self, case: &ForensicCase) -> anyhow::Result<()> {
        append_line(&mut self.cases_file.lock(), case)
    }

    pub fn load_items(&self) -> anyhow::Result<Vec<EvidenceItem>> {
        load_lines(&self.root.join(ITEMS_FILE))
    }

    pub fn load_cases(&self) -> anyhow::Result<Vec<ForensicCase>> {
        load_lines(&self.root.join(CASES_FILE))
    }

    pub fn load_chain(&self) -> anyhow::Result<Vec<ChainRecord>> {
        load_lines(&self.root.join(CHAIN_FILE))
    }

    pub fn load_access(&self) -> anyhow::Result<Vec<AccessRecord>> {
        load_lines(&self.root.join(ACCESS_FILE))
    }

    pub fn load_wrapped_keys(&self) -> anyhow::Result<Vec<WrappedKey>> {
        load_lines(&self.root.join(WRAPPED_KEYS_FILE))
    }
}