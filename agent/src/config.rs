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
    #[serde(default = "default_true")]
    pub actuators_dry_run: bool,
    pub feature_flags: CoreConfig,
}

fn default_true() -> bool { true }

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
            feature_flags: CoreConfig::default(),
        }
    }
}
