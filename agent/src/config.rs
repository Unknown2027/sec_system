//! Configuração do agente e mapeamento das feature flags globais.

use serde::Deserialize;
use std::fs;
use std::path::Path;
use fcf_core::config::Config as CoreConfig;

#[derive(Debug, Clone, Deserialize)]
pub struct AgentConfig {
    pub agent_id: String,
    pub client_id: String,
    pub consent_ref: String,
    pub core_endpoint: String,
    pub poll_interval_secs: u64,
    /// Caminhos de ficheiros/diretórios observados pelo sensor de ficheiros.
    /// Vazio = sensor de ficheiros inativo.
    #[serde(default)]
    pub watch_paths: Vec<String>,
    /// Ficheiros-isca (Cyber Deception). Vazio = sem canários (INV-5).
    #[serde(default)]
    pub canary_files: Vec<String>,
    /// Portas armadilhadas/tarpit. Vazio = sem tarpit (INV-5).
    #[serde(default)]
    pub tarpit_ports: Vec<u16>,
    /// Atuadores nascem em dry-run; só `false` explícito permite execução.
    /// É o trava-mestra LOCAL: mesmo com ordem `dry_run == false` do Core
    /// (auto_contain), `true` mantém tudo em registo. Requer também
    /// `core_endpoint` alcançável e assinatura válida (fail-closed).
    #[serde(default = "default_true")]
    pub actuators_dry_run: bool,
    /// Prompt 5: whitelists essenciais preservadas por `isolate_interface`
    /// (canal do Control Plane/Core, DNS/DHCP). Vazio = só loopback+link-local.
    #[serde(default)]
    pub isolate_whitelist: Vec<String>,
    /// Prompt 5: diretório de quarentena de processos (0600, hash SHA-256).
    #[serde(default = "default_quarantine_dir")]
    pub quarantine_dir: String,
    /// Prompt 5: endpoint HTTP de ingestão de snapshots forenses
    /// (ex.: `http://forensics:8080/ingest` ou `https://…:8799/ingest`).
    /// Vazio = artefacto só em spool local (`quarantine_dir/../forensic_spool`),
    /// nunca descartado em silêncio.
    #[serde(default)]
    pub forensics_endpoint: String,
    /// Prompt 5: timeout do upload forense (segundos; 0 = sem timeout extra).
    #[serde(default)]
    pub forensics_timeout_secs: u64,
    /// Prompt 5: proveniência legal declarada no upload HTTP
    /// (`perimeter` | `deception` | `threat_intel_allowlist` |
    /// `active_response_legal`). Vazio = `perimeter` (recolha no cliente).
    #[serde(default)]
    pub forensics_provenance: String,
    /// Prompt 6: diretório do spool persistente (ring buffer) de telemetria.
    #[serde(default = "default_spool_dir")]
    pub spool_dir: String,
    /// Prompt 6: limite de bytes do spool (0 = ilimitado).
    #[serde(default)]
    pub spool_max_bytes: u64,
    /// Prompt 5 (fecho): ficheiro de estado durável do ledger do atuador
    /// (entradas + reversores + action_ids já executados, para dedup
    /// idempotente após restart/replay do Core). Vazio = derivado de
    /// `spool_dir` (`actuator_ledger.json`).
    #[serde(default)]
    pub ledger_state_path: String,
    /// Prompt 5 (fecho): outbox persistente de uploads forenses pendentes
    /// (retry com backoff). Vazio = derivado de `spool_dir`
    /// (`forensic_outbox.json`).
    #[serde(default)]
    pub forensics_outbox_path: String,
    pub feature_flags: CoreConfig,
}

fn default_true() -> bool { true }

fn default_quarantine_dir() -> String {
    "/var/lib/fcf/quarantine".into()
}

fn default_spool_dir() -> String {
    "/var/lib/fcf/spool".into()
}

impl AgentConfig {
    pub fn from_file<P: AsRef<Path>>(path: P) -> anyhow::Result<Self> {
        let contents = fs::read_to_string(path)?;
        let cfg: AgentConfig = serde_yaml::from_str(&contents)?;
        Ok(cfg)
    }
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            agent_id: "agent-default-01".into(),
            client_id: "client-default".into(),
            consent_ref: "null".into(),
            // O servidor gRPC do core escuta em [::1]:50051 (ver core/src/grpc_server.rs).
            core_endpoint: "http://[::1]:50051".into(),
            poll_interval_secs: 10,
            watch_paths: vec![std::env::temp_dir().to_string_lossy().into_owned()],
            canary_files: Vec::new(),
            tarpit_ports: Vec::new(),
            actuators_dry_run: true,
            isolate_whitelist: Vec::new(),
            quarantine_dir: default_quarantine_dir(),
            forensics_endpoint: String::new(),
            forensics_timeout_secs: 10,
            forensics_provenance: String::new(),
            spool_dir: default_spool_dir(),
            spool_max_bytes: 0,
            ledger_state_path: String::new(),
            forensics_outbox_path: String::new(),
            feature_flags: CoreConfig::default(),
        }
    }
}
