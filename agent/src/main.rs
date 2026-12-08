//! Ponto de entrada do agente FCF (fcf-agent).
//!
//! Recolhe telemetria do endpoint e envia eventos normalizados para o core
//! via gRPC (ou em modo log-only/dry-run se o core não estiver disponível).
//!
//! Uso:
//!   fcf-agent [CONFIG_PATH]

use fcf_agent::config::AgentConfig;
use fcf_agent::sensors::EndpointSensorEngine;
use fcf_agent::sender::EventSender;
use fcf_agent::AgentState;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

    // Carrega configuração (ou usa defaults).
    let config_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "config/agent.yaml".into());
    let cfg = match AgentConfig::from_file(&config_path) {
        Ok(c) => {
            log::info!("config carregada de {}", config_path);
            c
        }
        Err(e) => {
            log::warn!("config não carregada ({}), usando defaults", e);
            AgentConfig::default()
        }
    };

    // Estado do agente (consentimento é opt-in explícito; validação centralizada).
    let consent_granted = fcf_agent::consent_ref_is_valid(&cfg.consent_ref);
    let state = AgentState::new(cfg.clone(), cfg.client_id.clone(), consent_granted);

    // Inicializa sensores e sender.
    let mut engine = EndpointSensorEngine::new(state);
    let mut sender = EventSender::new(cfg.core_endpoint.clone()).await?;

    log::info!(
        "fcf-agent iniciado: agent_id={}, client_id={}, endpoint={}",
        cfg.agent_id, cfg.client_id, cfg.core_endpoint
    );

    // Recolhe e envia telemetria de sistema (processos, rede, ficheiros) num loop simples.
    // (Num cenário real, seria um loop contínuo com intervalo configurável.)
    let events = engine.collect_all();
    for event in &events {
        sender.send(event).await?;
    }

    log::info!(
        "ciclo de recolha concluído: {} eventos processados",
        events.len()
    );

    // Se o intervalo de poll estiver definido, mantém o agente em execução.
    if cfg.poll_interval_secs > 0 {
        let interval = tokio::time::Duration::from_secs(cfg.poll_interval_secs);
        loop {
            tokio::time::sleep(interval).await;
            let new_events = engine.collect_all();
            for event in &new_events {
                sender.send(event).await?;
            }
            log::debug!("ciclo: {} eventos", new_events.len());
        }
    }

    Ok(())
}