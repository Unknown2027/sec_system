//! Persistência write-once (WORM) + ledgers JSONL append-only do serviço.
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

/// Store do serviço forense (ficheiros + estado em memória dos casos).
pub struct ForensicStore {
    pub root: PathBuf,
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
        Ok(Self {
            root: root.clone(),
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

    /// Escreve o blob cifrado write-once (`create_new`): segunda escrita falha.
    pub fn write_blob_once(&self, client_id: &str, evidence_id: &str, ciphertext: &[u8]) -> anyhow::Result<PathBuf> {
        let path = self.blob_path(client_id, evidence_id);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| anyhow::anyhow!("WORM: escrita recusada em {}: {e}", path.display()))?;
        f.write_all(ciphertext)?;
        f.sync_all()?;
        Ok(path)
    }

    pub fn read_blob(&self, client_id: &str, evidence_id: &str) -> anyhow::Result<Vec<u8>> {
        Ok(std::fs::read(self.blob_path(client_id, evidence_id))?)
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