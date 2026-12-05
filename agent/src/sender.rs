//! Módulo de envio de eventos normalizados para o core / pipeline.
//!
//! Envia eventos via gRPC (tonic) quando o cliente está disponível, ou via
//! log estruturado em modo dry-run/local.

use fcf_core::NormalizedEvent;
use fcf_core::core_decision_service_client::CoreDecisionServiceClient;
use log::{info, warn};
use tonic::transport::Channel;

pub struct EventSender {
    endpoint: String,
    client: Option<CoreDecisionServiceClient<Channel>>,
}

impl EventSender {
    /// Cria um novo sender. Se conseguir ligar ao core via gRPC, prepara o
    /// cliente tonic; caso contrário, opera em modo log-only (dry-run).
    pub async fn new(endpoint: String) -> anyhow::Result<Self> {
        match CoreDecisionServiceClient::connect(endpoint.clone()).await {
            Ok(client) => {
                info!("ligado ao core via gRPC em {}", endpoint);
                Ok(Self {
                    endpoint,
                    client: Some(client),
                })
            }
            Err(e) => {
                warn!(
                    "não foi possível ligar ao core via gRPC ({}), modo log-only",
                    e
                );
                Ok(Self {
                    endpoint,
                    client: None,
                })
            }
        }
    }

    /// Envia o evento normalizado para o core via gRPC (HandleNormalizedEvent).
    /// Sem conexão ativa, apenas regista localmente (dry-run).
    pub async fn send(&mut self, event: &NormalizedEvent) -> anyhow::Result<()> {
        info!(
            "ENVIANDO EVENTO [client={}, id={}, kind={}, severity={}] para {}",
            event.client_id, event.event_id, event.kind, event.severity, self.endpoint
        );

        if let Some(ref mut client) = self.client {
            match client.handle_normalized_event(event.clone()).await {
                Ok(response) => {
                    let decision = response.into_inner();
                    info!(
                        "decisão recebida do core: approved={}, confidence={:.2}",
                        decision.approved,
                        decision.confidence,
                    );
                }
                Err(e) => {
                    warn!("erro ao enviar evento via gRPC: {}", e);
                }
            }
        }

        Ok(())
    }
}
