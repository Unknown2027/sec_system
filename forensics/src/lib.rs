//! fcf-forensics — Perícia Digital, Atribuição e Cadeia de Custódia (Camada 4, Passo 8).
//!
//! Responsabilidade: selagem criptográfica de evidências (SHA-256/512 no
//! instante da ingestão), cifra em repouso com envelope BYOK, ledger de
//! cadeia de custódia append-only encadeado e assinado (Ed25519), blobs
//! write-once (WORM), atribuição técnica interna/externa, extrator OPSEC
//! estático e gerador de Evidence Bundle (alerta ISP + dossier JSON/STIX 2.1/PDF).

pub mod attribution;
pub mod bundle;
pub mod chain;
pub mod crypto;
pub mod http_ingest; // Prompt 5: servidor HTTP de ingestão (agente → /forensics)
pub mod enterprise; // Prompt 9: clientes HTTP partilhados (Vault/KMS/TSA/S3)
pub mod obs; // Prompt 11: métricas Prometheus + tracing OTLP
pub mod ingest;
pub mod model;
pub mod opsec;
pub mod store;
pub mod timeync;
pub mod tsa; // Prompt 9: cliente RFC 3161 (TSA via FCF_TSA_URL)
