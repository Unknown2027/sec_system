//! Etapa 1 — Modelo canónico e invariantes legais (INV-F1..F4).
//!
//! `EvidenceItem` e `ForensicCase` isolados por `client_id` e vinculados
//! obrigatoriamente a `decision_id` e `incident_id`. Invariantes rígidos:
//!  - **INV-F1 (imutabilidade):** após a ingestão, um item nunca é alterado —
//!    o modelo não expõe mutação; qualquer correção é um novo item ligado.
//!  - **INV-F2 (tempo):** todo o registo carrega `ingested_at_utc_ms` +
//!    estado de sincronismo NTP (ver `timeync`).
//!  - **INV-F3 (encadeamento):** cada registo referencia o hash do anterior
//!    e a sua assinatura Ed25519 (ver `chain`).
//!  - **Proibição de invasão ilícita:** `IngestProvenance` codifica o canal
//!    legítimo de recolha — o serviço **só ingere** evidência recolhida no
//!    perímetro do cliente, em Deception, Threat Intel em allowlist ou
//!    Active Response com token legal válido. Nunca recolhe externamente
//!    nem obtém identidade civil por invasão.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Canal legítimo de recolha da evidência (gate legal na ingestão).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngestProvenance {
    /// Recolhido dentro do perímetro do cliente (agente/sensor interno).
    Perimeter,
    /// Recolhido em infra de Deception (canary/honeypot/tarpit) do cliente.
    Deception,
    /// Threat Intel de fonte em allowlist (feed/opsec autorizada).
    ThreatIntelAllowlist,
    /// Recolhido por Active Response com token legal válido (Gate Jurídico).
    ActiveResponseLegal,
}

impl IngestProvenance {
    pub fn as_str(&self) -> &'static str {
        match self {
            IngestProvenance::Perimeter => "perimeter",
            IngestProvenance::Deception => "deception",
            IngestProvenance::ThreatIntelAllowlist => "threat_intel_allowlist",
            IngestProvenance::ActiveResponseLegal => "active_response_legal",
        }
    }

    /// Parse tolerante a partir do fio (Kafka/JSONL): desconhecido ⇒ `None`
    /// (a ingestão recusa — fail-closed, nunca assume um canal legítimo).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "perimeter" => Some(IngestProvenance::Perimeter),
            "deception" => Some(IngestProvenance::Deception),
            "threat_intel_allowlist" => Some(IngestProvenance::ThreatIntelAllowlist),
            "active_response_legal" => Some(IngestProvenance::ActiveResponseLegal),
            _ => None,
        }
    }
}

/// Tipo de artefacto de evidência.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// Snapshot de memória/processo capturado no endpoint.
    MemorySnapshot,
    /// Log (canary/tarpit, sistema, aplicação) recolhido legitimamente.
    Log,
    /// PCAP/metadados de rede (opt-in de telemetria).
    NetworkCapture,
    /// Binário/documento em quarentena.
    QuarantinedBinary,
    /// Metadados de decisão/incidente (sem blob).
    DecisionMetadata,
}

impl EvidenceKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EvidenceKind::MemorySnapshot => "memory_snapshot",
            EvidenceKind::Log => "log",
            EvidenceKind::NetworkCapture => "network_capture",
            EvidenceKind::QuarantinedBinary => "quarantined_binary",
            EvidenceKind::DecisionMetadata => "decision_metadata",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "memory_snapshot" => Some(EvidenceKind::MemorySnapshot),
            "log" => Some(EvidenceKind::Log),
            "network_capture" => Some(EvidenceKind::NetworkCapture),
            "quarantined_binary" => Some(EvidenceKind::QuarantinedBinary),
            "decision_metadata" => Some(EvidenceKind::DecisionMetadata),
            _ => None,
        }
    }
}

/// Trio de Ouro anti-CGNAT: `(src_ip, src_port, timestamp_utc_ms)`.
/// Obrigatório para qualquer pedido de preservação ao ISP — sem trio
/// completo, a Etapa 4 recusa gerar o alerta (nunca inventa campos).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenTrio {
    pub src_ip: String,
    pub src_port: String,
    pub timestamp_utc_ms: String,
}

impl GoldenTrio {
    pub fn is_complete(&self) -> bool {
        !self.src_ip.trim().is_empty()
            && !self.src_port.trim().is_empty()
            && self.timestamp_utc_ms.trim().parse::<i64>().map(|v| v > 0).unwrap_or(false)
    }

    /// Formato canónico `(src_ip, src_port, timestamp_utc_ms)`.
    pub fn as_canonical(&self) -> String {
        format!(
            "({}, {}, {})",
            self.src_ip.trim(),
            self.src_port.trim(),
            self.timestamp_utc_ms.trim()
        )
    }
}

/// Item de evidência selado na ingestão (imutável — INV-F1).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvidenceItem {
    /// `evidence:<uuid>` — identidade global do item.
    pub evidence_id: String,
    /// Tenant (isolamento estrito por `client_id`).
    pub client_id: String,
    /// Decisão do Core à qual a evidência está vinculada (obrigatório).
    pub decision_id: String,
    /// Incidente correlacionado (obrigatório).
    pub incident_id: String,
    /// Referência forense do pedido (`forensic:<uuid>`, do Core/pipeline).
    pub forensic_ref: String,
    pub kind: EvidenceKind,
    pub provenance: IngestProvenance,
    /// Hashes do artefacto bruto no instante da ingestão (zero alteração prévia).
    pub sha256_hex: String,
    pub sha512_hex: String,
    /// Tamanho do artefacto bruto em bytes.
    pub size_bytes: u64,
    /// Chave do blob WORM (`<client_id>/<evidence_id>.bin.enc`).
    pub blob_path: String,
    /// IV/nonce da cifra em repouso (base64) — envelope BYOK.
    pub encryption_nonce_b64: String,
    /// ID da chave do cliente que cifrou (BYOK/KMS `key_id`).
    pub encryption_key_id: String,
    /// Instante UTC (epoch-ms) da ingestão.
    pub ingested_at_utc_ms: i64,
    /// Fonte do carimbo temporal: `ntp` | `system_unverified` | `external`.
    pub time_source: String,
    /// Sincronismo NTP confirmado no instante (INV-F2).
    pub ntp_synchronized: bool,
    /// Origem em simulação/`dry_run` (marcação explícita no bundle — Etapa 4).
    #[serde(default)]
    pub simulation: bool,
    /// Atributos livres de proveniência (host, canary_id, descrição…).
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

/// Caso forense: agrupamento de itens por (tenant, decisão, incidente).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ForensicCase {
    pub forensic_ref: String,
    pub client_id: String,
    pub decision_id: String,
    pub incident_id: String,
    /// Alvo da contenção/captura (host/endpoint).
    pub target: String,
    /// Trio anti-CGNAT quando presente na decisão/evento.
    pub golden_trio: GoldenTrio,
    /// Hash de evidência declarado pelo Core (quando presente nos params).
    pub evidence_hash_sha256: String,
    pub simulation: bool,
    /// IDs dos itens selados pertencentes ao caso.
    pub evidence_ids: Vec<String>,
    /// Timestamps de abertura/encerramento (epoch-ms, 0 = aberto).
    pub opened_at_utc_ms: i64,
    pub closed_at_utc_ms: i64,
}

impl ForensicCase {
    /// Um caso está selado quando tem pelo menos um item de evidência.
    pub fn is_sealed(&self) -> bool {
        !self.evidence_ids.is_empty()
    }
}

/// Violação de invariante legal na ingestão (fail-closed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InvariantViolation {
    MissingClientId,
    MissingDecisionId,
    MissingIncidentId,
    UnknownProvenance(String),
    UnknownKind(String),
    /// Canal de recolha não reconhecido como legítimo — recusado sempre.
    IllicitProvenance(String),
    EmptyArtifact,
}

impl std::fmt::Display for InvariantViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InvariantViolation::MissingClientId => write!(f, "client_id obrigatório (isolamento por tenant)"),
            InvariantViolation::MissingDecisionId => write!(f, "decision_id obrigatório (vínculo à decisão)"),
            InvariantViolation::MissingIncidentId => write!(f, "incident_id obrigatório (vínculo ao incidente)"),
            InvariantViolation::UnknownProvenance(s) => write!(f, "proveniência desconhecida: '{s}'"),
            InvariantViolation::UnknownKind(s) => write!(f, "tipo de evidência desconhecido: '{s}'"),
            InvariantViolation::IllicitProvenance(s) => write!(f, "proveniência ilícita recusada (recolha externa proibida): '{s}'"),
            InvariantViolation::EmptyArtifact => write!(f, "artefacto vazio"),
        }
    }
}

/// Valida os invariantes estruturais de um pedido de ingestão.
/// Chamado ANTES de qualquer hash/cifra/ledger (fail-closed).
pub fn validate_ingest(
    client_id: &str,
    decision_id: &str,
    incident_id: &str,
    provenance_raw: &str,
    kind_raw: &str,
) -> Result<(IngestProvenance, EvidenceKind), InvariantViolation> {
    if client_id.trim().is_empty() {
        return Err(InvariantViolation::MissingClientId);
    }
    if decision_id.trim().is_empty() {
        return Err(InvariantViolation::MissingDecisionId);
    }
    if incident_id.trim().is_empty() {
        return Err(InvariantViolation::MissingIncidentId);
    }
    // Qualquer canal que não seja um dos 4 legítimos é recusado na fronteira:
    // é esta a proibição estrita de invasão ilícita externa para obter
    // identidade civil (o serviço nunca recolhe fora do perímetro).
    let provenance = IngestProvenance::parse(provenance_raw).ok_or_else(|| {
        if matches!(
            provenance_raw.trim(),
            "external" | "internet" | "invasao" | "hack_back" | "illicit"
        ) {
            InvariantViolation::IllicitProvenance(provenance_raw.to_string())
        } else {
            InvariantViolation::UnknownProvenance(provenance_raw.to_string())
        }
    })?;
    let kind = EvidenceKind::parse(kind_raw)
        .ok_or_else(|| InvariantViolation::UnknownKind(kind_raw.to_string()))?;
    Ok((provenance, kind))
}