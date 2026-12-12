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

    // Prompt 11: observabilidade do agente (std-only).
    fcf_agent::obs::init_start_time();
    fcf_agent::obs::start_metrics_server("fcf-agent");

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

    // Prompt 3/5: executor de atuadores (verificador HMAC real do Core +
    // executores Linux reais quando a trava local permite) + loop de
    // sincronização de política/heartbeat em tarefa separada.
    // O sender dedicado ao loop é criado aqui para não competir pelo
    // mesmo cliente com o loop de recolha (cada um tem a sua ligação).
    let executor = std::sync::Arc::new(parking_lot::Mutex::new(
        fcf_agent::sync::make_executor(state.clone()),
    ));
    let sync_sender = match EventSender::with_spool(cfg.core_endpoint.clone(), std::path::PathBuf::from(&cfg.spool_dir), cfg.spool_max_bytes).await {
        Ok(s) => s,
        Err(e) => {
            log::warn!("sync loop indisponível ({}); agente sem sincronização dinâmica", e);
            // Fallback YAML: sem tarefa de sincronização.
            let mut engine = EndpointSensorEngine::new(state);
            let mut sender = EventSender::with_spool(cfg.core_endpoint.clone(), std::path::PathBuf::from(&cfg.spool_dir), cfg.spool_max_bytes).await?;
            let events = engine.collect_all();
            for event in &events {
                sender.send(event).await?;
            }
            return Ok(());
        }
    };
    let sync_interval = std::time::Duration::from_secs(if cfg.poll_interval_secs > 0 {
        cfg.poll_interval_secs
    } else {
        30
    });
    tokio::spawn(fcf_agent::sync::run_sync_loop(
        sync_sender,
        state.clone(),
        std::sync::Arc::clone(&executor),
        sync_interval,
    ));
    log::info!(
        "sincronização dinâmica ativa (register + heartbeat a cada {:?})",
        sync_interval
    );

    // Inicializa sensores e sender.
    let mut engine = EndpointSensorEngine::new(state);
    let mut sender = EventSender::with_spool(cfg.core_endpoint.clone(), std::path::PathBuf::from(&cfg.spool_dir), cfg.spool_max_bytes).await?;
    let _ = sender.flush_spool().await; // replay do que ficou no spool (Prompt 6)

    log::info!(
        "fcf-agent iniciado: agent_id={}, client_id={}, endpoint={}",
        cfg.agent_id, cfg.client_id, cfg.core_endpoint
    );

    // Recolhe e envia telemetria de sistema (processos, rede, ficheiros) num loop simples.
    // (Num cenário real, seria um loop contínuo com intervalo configurável.)
    fcf_agent::obs::COLLECT_CYCLES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let obs_start = std::time::Instant::now();
    let events = engine.collect_all();
    for event in &events {
        match sender.send(event).await {
            Ok(()) => {
                fcf_agent::obs::EVENTS_SENT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            Err(e) => {
                fcf_agent::obs::EVENTS_FAILED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Err(e);
            }
        }
    }
    fcf_agent::obs::observe_send(obs_start, false);
    fcf_agent::obs::emit_span("agent.collect_and_send", obs_start, "fcf-agent");

    log::info!(
        "ciclo de recolha concluído: {} eventos processados",
        events.len()
    );

    // Se o intervalo de poll estiver definido, mantém o agente em execução.
    if cfg.poll_interval_secs > 0 {
        let interval = tokio::time::Duration::from_secs(cfg.poll_interval_secs);
        loop {
            tokio::time::sleep(interval).await;
            // Prompt 6: drain periódico do spool — eventos de ciclos offline
            // anteriores são reenviados assim que a ligação volta, não apenas
            // no arranque.
            let drained = sender.flush_spool().await;
            if drained > 0 {
                log::info!("spool: {drained} evento(s) reenviados");
            }
            let new_events = engine.collect_all();
            for event in &new_events {
                sender.send(event).await?;
            }
            log::debug!("ciclo: {} eventos", new_events.len());
        }
    }

    Ok(())
}