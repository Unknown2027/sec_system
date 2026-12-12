//! Etapa 2 — Ledger de Cadeia de Custódia (append-only, encadeamento
//! estilo Merkle) e `chain_of_custody_access`.
//!
//! Cada registo: `entry_hash = SHA256(prev_hash || canonical(record))` e
//! `signature = Ed25519(signing_key, entry_hash_bytes)`.
//! Campo opcional `rfc3161_token` para carimbo temporal externo (RFC 3161)
//! quando um TSA estiver configurado — vazio em dev, nunca inventado.
//! Qualquer alteração de 1 byte num registo/blob quebra a recomputação
//! (hash ou assinatura) e a verificação acusa adulteração com o seq exato.

use crate::crypto::{sha256_hex, ChainSigner};
use crate::model::EvidenceItem;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Registo do ledger (1 linha JSONL por item selado).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChainRecord {
    /// Sequência (0-based) dentro da cadeia do tenant.
    pub seq: u64,
    pub evidence_id: String,
    pub client_id: String,
    pub decision_id: String,
    pub incident_id: String,
    pub forensic_ref: String,
    pub sha256_hex: String,
    pub sha512_hex: String,
    /// Hash do registo anterior (vazio no génesis — `GENESIS_PREV`).
    pub prev_hash: String,
    /// `SHA256(prev_hash || canonical)` em hex.
    pub entry_hash: String,
    /// Assinatura Ed25519 (hex) sobre `entry_hash`.
    pub signature_hex: String,
    /// Chave pública do signatário (hex) — verificação independente.
    pub signer_public_key_hex: String,
    /// Carimbo temporal RFC 3161 (base64 DER) quando um TSA está configurado.
    #[serde(default)]
    pub rfc3161_token: String,
    pub ingested_at_utc_ms: i64,
    pub time_source: String,
}

impl ChainRecord {
    /// Forma canónica hasheada — campos ordenados, sem assinatura.
    pub fn canonical(&self) -> String {
        format!(
            "seq={}|evidence={}|client={}|decision={}|incident={}|forensic={}|sha256={}|sha512={}|prev={}|ts={}|src={}",
            self.seq,
            self.evidence_id,
            self.client_id,
            self.decision_id,
            self.incident_id,
            self.forensic_ref,
            self.sha256_hex,
            self.sha512_hex,
            self.prev_hash,
            self.ingested_at_utc_ms,
            self.time_source,
        )
    }

    /// Recomputa `entry_hash` (deteta adulteração de 1 byte).
    pub fn recompute_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.prev_hash.as_bytes());
        h.update(b"|");
        h.update(self.canonical().as_bytes());
        hex::encode(h.finalize())
    }

    fn recompute_hash_into(&mut self) {
        self.entry_hash = self.recompute_hash();
    }
}

/// Hash do registo génesis (cadeia vazia).
pub const GENESIS_PREV: &str = "fcf-forensics:genesis:v1";

/// Registo de acesso (`chain_of_custody_access`): toda a visualização,
/// descifra ou exportação é registada antes/depois de servir o artefacto.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccessRecord {
    pub client_id: String,
    pub evidence_id: String,
    /// `view` | `decrypt` | `export` | `verify`
    pub action: String,
    /// Identidade do operador (sub do JWT / `cli` / `system`).
    pub actor: String,
    /// Motivo declarado (obrigatório em export — auditoria).
    pub reason: String,
    pub at_utc_ms: i64,
}

/// Constrói (sem assinar) o registo para `item` na posição `seq`.
pub fn build_record(item: &EvidenceItem, seq: u64, prev_hash: &str) -> ChainRecord {
    ChainRecord {
        seq,
        evidence_id: item.evidence_id.clone(),
        client_id: item.client_id.clone(),
        decision_id: item.decision_id.clone(),
        incident_id: item.incident_id.clone(),
        forensic_ref: item.forensic_ref.clone(),
        sha256_hex: item.sha256_hex.clone(),
        sha512_hex: item.sha512_hex.clone(),
        prev_hash: prev_hash.to_string(),
        entry_hash: String::new(),
        signature_hex: String::new(),
        signer_public_key_hex: String::new(),
        rfc3161_token: String::new(),
        ingested_at_utc_ms: item.ingested_at_utc_ms,
        time_source: item.time_source.clone(),
    }
}

/// Assina `record` (preenche `entry_hash`, `signature_hex`, `signer_public_key_hex`).
pub fn sign_record(record: &mut ChainRecord, signer: &ChainSigner) {
    record.recompute_hash_into();
    record.signer_public_key_hex = signer.verifying_key_hex();
    record.signature_hex = signer.sign(record.entry_hash.as_bytes());
}

/// Hash de um artefacto bruto (256) — atalho usado pela ingestão/verificação.
pub fn artifact_sha256(data: &[u8]) -> String {
    sha256_hex(data)
}

/// Agrupa registos por tenant preservando a ordem do ledger global.
pub fn group_by_client(records: &[ChainRecord]) -> BTreeMap<String, Vec<ChainRecord>> {
    let mut out: BTreeMap<String, Vec<ChainRecord>> = BTreeMap::new();
    for r in records {
        out.entry(r.client_id.clone()).or_default().push(r.clone());
    }
    out
}

/// Resultado da verificação de uma cadeia (por tenant).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChainVerdict {
    pub client_id: String,
    pub valid: bool,
    pub checked: usize,
    /// Seq do primeiro registo adulterado (se algum).
    pub tampered_seq: Option<u64>,
    pub detail: String,
    /// Head hash da cadeia (último `entry_hash` verificado).
    pub head_hash: String,
}

/// Verifica a cadeia completa de um tenant: recomputa hashes, encadeamento
/// `prev_hash` e assinaturas Ed25519. Qualquer divergência ⇒ `valid=false`
/// com o `seq` exato (adulteração acusada).
pub fn verify_chain(records: &[ChainRecord]) -> ChainVerdict {
    let client_id = records.first().map(|r| r.client_id.clone()).unwrap_or_default();
    let mut prev = GENESIS_PREV.to_string();
    let mut checked = 0usize;
    for rec in records {
        checked += 1;
        if rec.prev_hash != prev {
            return ChainVerdict {
                client_id: rec.client_id.clone(),
                valid: false,
                checked,
                tampered_seq: Some(rec.seq),
                detail: format!(
                    "adulteração no seq {}: prev_hash diverge do head anterior ({prev})",
                    rec.seq
                ),
                head_hash: prev,
            };
        }
        let recomputed = rec.recompute_hash();
        if recomputed != rec.entry_hash {
            return ChainVerdict {
                client_id: rec.client_id.clone(),
                valid: false,
                checked,
                tampered_seq: Some(rec.seq),
                detail: format!(
                    "adulteração no seq {}: entry_hash não corresponde ao conteúdo recomputado",
                    rec.seq
                ),
                head_hash: prev,
            };
        }
        if !crate::crypto::verify_signature(
            &rec.signer_public_key_hex,
            rec.entry_hash.as_bytes(),
            &rec.signature_hex,
        ) {
            return ChainVerdict {
                client_id: rec.client_id.clone(),
                valid: false,
                checked,
                tampered_seq: Some(rec.seq),
                detail: format!(
                    "adulteração no seq {}: assinatura Ed25519 inválida",
                    rec.seq
                ),
                head_hash: prev,
            };
        }
        // Prompt 9: token RFC 3161 presente tem de verificar offline (imprint
        // = SHA-256(entry_hash)) — 1 byte adulterado no token quebra aqui.
        if !rec.rfc3161_token.trim().is_empty() {
            if let Err(e) = crate::tsa::verify_token(&rec.rfc3161_token, &rec.entry_hash) {
                return ChainVerdict {
                    client_id: rec.client_id.clone(),
                    valid: false,
                    checked,
                    tampered_seq: Some(rec.seq),
                    detail: format!("adulteração no seq {}: token RFC 3161 inválido: {e}", rec.seq),
                    head_hash: prev,
                };
            }
        }
        prev = rec.entry_hash.clone();
    }
    ChainVerdict {
        client_id,
        valid: true,
        checked,
        tampered_seq: None,
        detail: format!("cadeia íntegra sobre {checked} registo(s)"),
        head_hash: prev,
    }
}