//! Etapa 2 — Ingestão: validação legal → hashes no instante → cifra BYOK →
//! blob WORM → ledger encadeado assinado → caso. Zero alteração prévia do
//! artefacto bruto; qualquer falha aborta ANTES de persistir (fail-closed).

use crate::chain;
use crate::crypto::{self, ChainSigner, KeyProvider};
use crate::model::{validate_ingest, EvidenceItem, ForensicCase, GoldenTrio, InvariantViolation};
use crate::store::{ForensicStore, WrappedKey};
use crate::timeync::{self, TimeSyncStatus};
use std::collections::BTreeMap;

/// Pedido de ingestão (normalizado a partir de Kafka/ficheiro/agente).
#[derive(Clone, Debug)]
pub struct IngestRequest {
    pub client_id: String,
    pub decision_id: String,
    pub incident_id: String,
    pub forensic_ref: String,
    pub kind_raw: String,
    pub provenance_raw: String,
    /// Artefacto bruto (nunca alterado antes do hash).
    pub artifact: Vec<u8>,
    pub target: String,
    pub golden_trio: GoldenTrio,
    pub evidence_hash_sha256: String,
    pub simulation: bool,
    pub attributes: BTreeMap<String, String>,
}

/// Serviço de ingestão (partilha store + chaves + signatário).
pub struct IngestService {
    pub store: ForensicStore,
    pub keys: Box<dyn KeyProvider>,
    pub signer: ChainSigner,
}

impl IngestService {
    pub fn open(store_root: impl AsRef<std::path::Path>) -> anyhow::Result<Self> {
        Ok(Self {
            store: ForensicStore::open(store_root)?,
            keys: crypto::key_provider_from_env()?,
            signer: ChainSigner::from_env(),
        })
    }

    /// Ingere um artefacto: valida invariantes, hasheia, cifra, escreve WORM,
    /// regista no ledger e abre/actualiza o caso. Devolve o item selado.
    pub fn ingest(&self, req: &IngestRequest) -> anyhow::Result<EvidenceItem> {
        // 1) Invariantes legais (fail-closed antes de tocar no artefacto).
        let (provenance, kind) = validate_ingest(
            &req.client_id,
            &req.decision_id,
            &req.incident_id,
            &req.provenance_raw,
            &req.kind_raw,
        )
        .map_err(|e: InvariantViolation| anyhow::anyhow!("invariante legal violada: {e}"))?;
        if req.artifact.is_empty() {
            anyhow::bail!("artefacto vazio recusado");
        }
        if !self.keys.has_key(&req.client_id) {
            anyhow::bail!(
                "sem chave BYOK para o tenant '{}' (fail-closed, INV-F4)",
                req.client_id
            );
        }

        // 2) Hashes no instante da ingestão (artefacto bruto, sem alteração).
        let sha256 = crypto::sha256_hex(&req.artifact);
        let sha512 = crypto::sha512_hex(&req.artifact);
        // 2b) Certificação P5: hash externo declarado (agente/pipeline) tem
        // de conferir com o hash calculado — divergência = adulteração ou
        // artefacto trocado; recusar ANTES de persistir (fail-closed).
        let declared = req.evidence_hash_sha256.trim().to_ascii_lowercase();
        if !declared.is_empty() && declared != sha256 {
            anyhow::bail!(
                "invariante legal violada: evidence_hash_sha256 declarado diverge do artefacto (declarado {declared}, calculado {sha256}) — recusado"
            );
        }

        // 3) Identidade + carimbo temporal (UTC-ms + estado NTP, INV-F2).
        let evidence_id = format!("evidence:{}", uuid::Uuid::new_v4());
        let ts = timeync::now_utc_ms();
        let sync = TimeSyncStatus::now();
        // INV-F2 (Prompt 9): drift SNTP medido acima do limite invalida a
        // ingestão — relógio não-fiável não pode selar prova. Nada persistido.
        if sync.drift_exceeded() {
            anyhow::bail!(
                "invariante temporal violada (INV-F2): {} — ingestão recusada",
                sync.detail
            );
        }

        // 4) Cifra em repouso (envelope BYOK) — AAD vincula ao item.
        let aad = format!(
            "fcf-forensics|{}|{}|{}|{}",
            req.client_id, evidence_id, req.decision_id, req.incident_id
        );
        let sealed = crypto::seal_blob(self.keys.as_ref(), &req.client_id, &req.artifact, aad.as_bytes())?;

        // 5) Blob WORM (write-once) + DEK embrulhada persistida.
        self.store
            .write_blob_once(&req.client_id, &evidence_id, &sealed.ciphertext)?;
        self.store.append_wrapped_key(&WrappedKey {
            evidence_id: evidence_id.clone(),
            client_id: req.client_id.clone(),
            wrapped_dek_hex: sealed.wrapped_dek_hex.clone(),
            key_id: sealed.key_id.clone(),
        })?;

        // 6) Item canónico imutável.
        let item = EvidenceItem {
            evidence_id: evidence_id.clone(),
            client_id: req.client_id.clone(),
            decision_id: req.decision_id.clone(),
            incident_id: req.incident_id.clone(),
            forensic_ref: req.forensic_ref.clone(),
            kind,
            provenance,
            sha256_hex: sha256,
            sha512_hex: sha512,
            size_bytes: req.artifact.len() as u64,
            blob_path: format!("blobs/{}/{}.bin.enc", req.client_id, evidence_id),
            encryption_nonce_b64: sealed.nonce_b64,
            encryption_key_id: sealed.key_id,
            ingested_at_utc_ms: ts,
            time_source: sync.source.as_str().to_string(),
            ntp_synchronized: sync.synchronized,
            simulation: req.simulation,
            attributes: req.attributes.clone(),
        };
        self.store.append_item(&item)?;

        // 7) Ledger encadeado + assinado (Ed25519) + carimbo RFC 3161 quando
        // FCF_TSA_URL configurada (Prompt 9). Falha da TSA ⇒ fail-closed:
        // sem token verificável a prova não entra no ledger.
        let (seq, prev) = self.store.next_link(&req.client_id);
        let mut record = chain::build_record(&item, seq, &prev);
        chain::sign_record(&mut record, &self.signer);
        if !crate::tsa::tsa_url().is_empty() {
            record.rfc3161_token = crate::tsa::timestamp_entry(&record.entry_hash, None)
                .map_err(|e| anyhow::anyhow!("carimbo RFC 3161 falhou (TSA configurada): {e}"))?;
        }
        self.store.append_chain(&record)?;

        // 8) Caso forense (abre com este item selado).
        let case = ForensicCase {
            forensic_ref: req.forensic_ref.clone(),
            client_id: req.client_id.clone(),
            decision_id: req.decision_id.clone(),
            incident_id: req.incident_id.clone(),
            target: req.target.clone(),
            golden_trio: req.golden_trio.clone(),
            evidence_hash_sha256: req.evidence_hash_sha256.clone(),
            simulation: req.simulation,
            evidence_ids: vec![evidence_id],
            opened_at_utc_ms: ts,
            closed_at_utc_ms: 0,
        };
        self.store.append_case(&case)?;

        Ok(item)
    }

    /// Descifra e verifica um artefacto (uso pericial — regista acesso).
    pub fn retrieve_artifact(
        &self,
        client_id: &str,
        evidence_id: &str,
        actor: &str,
        reason: &str,
    ) -> anyhow::Result<Vec<u8>> {
        let items = self.store.load_items()?;
        let item = items
            .iter()
            .find(|i| i.evidence_id == evidence_id && i.client_id == client_id)
            .ok_or_else(|| anyhow::anyhow!("evidência '{evidence_id}' não encontrada para o tenant"))?;
        let keys = self.store.load_wrapped_keys()?;
        let wk = keys
            .iter()
            .find(|k| k.evidence_id == evidence_id && k.client_id == client_id)
            .ok_or_else(|| anyhow::anyhow!("chave embrulhada não encontrada"))?;
        let ciphertext = self.store.read_blob(client_id, evidence_id)?;
        let aad = format!(
            "fcf-forensics|{}|{}|{}|{}",
            item.client_id, item.evidence_id, item.decision_id, item.incident_id
        );
        // Regista o acesso ANTES de servir (cadeia de custódia — INV-F3).
        self.store.append_access(&chain::AccessRecord {
            client_id: client_id.to_string(),
            evidence_id: evidence_id.to_string(),
            action: "decrypt".into(),
            actor: actor.to_string(),
            reason: reason.to_string(),
            at_utc_ms: timeync::now_utc_ms(),
        })?;
        let plain = crypto::open_blob(
            self.keys.as_ref(),
            client_id,
            &item.encryption_nonce_b64,
            &wk.wrapped_dek_hex,
            &ciphertext,
            aad.as_bytes(),
        )?;
        // Integridade: o plaintext tem de corresponder aos hashes selados.
        if crypto::sha256_hex(&plain) != item.sha256_hex {
            anyhow::bail!("adulteração detetada: SHA-256 do artefacto diverge do selado");
        }
        Ok(plain)
    }
}