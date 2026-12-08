//! Decisão de deteção e registo no audit-decision log.
//!
//! Toda decisão é registada antes de qualquer resposta (INV-2).

use crate::Decision as DecisionProto;
use crate::rules::DecisionOutcome;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use uuid::Uuid;

/// Ficheiro JSONL (append-only) do audit-decision log dentro de `audit.log_sink`.
pub const DECISIONS_FILE: &str = "decisions.jsonl";

/// Entrada do audit-decision log (append-only).
#[derive(Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub decision_id: String,
    pub event_id: String,
    pub client_id: String,
    pub approved: bool,
    pub reason: String,
    pub matched_rule_id: Option<String>,
    pub confidence: f32,
}

pub struct DecisionStore {
    entries: Mutex<HashMap<String, AuditEntry>>,
    log: Mutex<Vec<AuditEntry>>,
    /// Sink JSONL persistente (INV-2); `None` = só memória (testes unitários).
    sink: Option<Mutex<File>>,
}

impl Default for DecisionStore {
    fn default() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            log: Mutex::new(Vec::new()),
            sink: None,
        }
    }
}

/// Append de 1 linha JSONL + `sync_all` (durável antes de responder — INV-2).
pub(crate) fn append_jsonl_line(sink: &Mutex<File>, value: &impl Serialize) -> anyhow::Result<()> {
    let line = serde_json::to_string(value)?;
    let mut f = sink.lock();
    writeln!(f, "{line}")?;
    f.sync_all()?;
    Ok(())
}

/// Carrega registos JSONL (1/linha). Linhas vazias/corrompidas são ignoradas
/// com aviso (ex.: escrita interrompida por crash) — nunca inventa dados.
pub(crate) fn load_jsonl<T: serde::de::DeserializeOwned>(path: &Path) -> anyhow::Result<Vec<T>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for (i, line) in BufReader::new(File::open(path)?).lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<T>(&line) {
            Ok(v) => out.push(v),
            Err(e) => log::warn!("{}:{}: linha corrompida ignorada: {e}", path.display(), i + 1),
        }
    }
    Ok(out)
}

/// Abre (ou cria) sink append-only em `dir/nome` e devolve o writer.
pub(crate) fn open_append_file(dir: &Path, nome: &str) -> anyhow::Result<File> {
    std::fs::create_dir_all(dir)?;
    Ok(OpenOptions::new().create(true).append(true).open(dir.join(nome))?)
}

impl DecisionStore {
    /// Abre store persistente: carrega `dir/decisions.jsonl` e abre sink append-only.
    pub fn open(dir: impl AsRef<Path>) -> anyhow::Result<Self> {
        let dir = dir.as_ref();
        let entries_vec: Vec<AuditEntry> = load_jsonl(&dir.join(DECISIONS_FILE))?;
        let entries: HashMap<String, AuditEntry> =
            entries_vec.iter().cloned().map(|e| (e.decision_id.clone(), e)).collect();
        Ok(Self {
            log: Mutex::new(entries_vec),
            entries: Mutex::new(entries),
            sink: Some(Mutex::new(open_append_file(dir, DECISIONS_FILE)?)),
        })
    }

    /// Regista uma decisão no audit-decision log e devolve o ID.
    pub fn record(
        &self,
        event_id: &str,
        client_id: &str,
        outcome: &DecisionOutcome,
    ) -> String {
        let id = Uuid::new_v4().to_string();
        let entry = AuditEntry {
            decision_id: id.clone(),
            event_id: event_id.into(),
            client_id: client_id.into(),
            approved: outcome.approved,
            reason: outcome.reason.clone(),
            matched_rule_id: outcome.matched_rule_id.clone(),
            confidence: outcome.confidence,
        };
        // INV-2: persistir (sync) ANTES de responder. Falha de disco = fail-closed.
        if let Some(sink) = &self.sink {
            if let Err(e) = append_jsonl_line(sink, &entry) {
                panic!("falha ao persistir decisão {id} no audit log (INV-2): {e}");
            }
        }
        self.entries.lock().insert(id.clone(), entry.clone());
        self.log.lock().push(entry);
        id
    }

    pub fn list(&self) -> Vec<AuditEntry> {
        self.log.lock().clone()
    }

    pub fn get(&self, id: &str) -> Option<AuditEntry> {
        self.entries.lock().get(id).cloned()
    }
}

/// Converte o resultado da regra numa Decision protobuf, registando no log.
pub fn build_decision_proto(
    decision_id: &str,
    outcome: &DecisionOutcome,
    audit_log_ref: &str,
) -> DecisionProto {
    DecisionProto {
        decision_id: decision_id.into(),
        approved: outcome.approved,
        reason: outcome.reason.clone(),
        matched_rule_id: outcome.matched_rule_id.clone().unwrap_or_default(),
        confidence: outcome.confidence,
        audit_log_ref: audit_log_ref.into(),
        // Bloco 1: XAI/TTPs/assinatura/tenant. Sem motor ML ainda:
        // rationale espelha a reason; assinatura fica para a Camada 4
        // (/forensics, selagem criptográfica) — campo já no contrato.
        ttps: Vec::new(),
        rationale: outcome.reason.clone(),
        decision_signature: String::new(),
        client_id: String::new(),
        ..Default::default()
    }
}
