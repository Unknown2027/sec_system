//! Módulo de envio de eventos normalizados para o core / pipeline.

use fcf_core::prost::fcf::core::v1::NormalizedEvent;
use log::{info, error};

pub struct EventSender {
    endpoint: String,
}

impl EventSender {
    pub fn new(endpoint: String) -> Self {
        Self { endpoint }
    }

    /// Envia o evento normalizado para o core ou pipeline de ingestão.
    /// Em ambiente de teste/local, faz log estruturado e simula POST HTTP gRPC/REST.
    pub async fn send(&self, event: &NormalizedEvent) -> anyhow::Result<()> {
        info!(
            "ENVIANDO EVENTO [client={}, id={}, kind={}, severity={}] para {}",
            event.client_id, event.event_id, event.kind, event.severity, self.endpoint
        );
        
        // Exemplo de integração REST com o core/pipeline (quando ativo)
        // let client = reqwest::Client::new();
        // let _res = client.post(format!("{}/api/v1/events", self.endpoint))
        //     .json(event)
        //     .send()
        //     .await?;

        Ok(())
    }
}
