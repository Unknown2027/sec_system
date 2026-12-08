//! Módulo de envio de eventos normalizados para o core / pipeline.
//!
//! Envia eventos via gRPC (tonic) quando o cliente está disponível, ou via
//! log estruturado em modo dry-run/local.

use fcf_core::NormalizedEvent;
use fcf_core::core_decision_service_client::CoreDecisionServiceClient;
use log::{info, warn};
use tonic::transport::{Channel, ClientTlsConfig, Endpoint, Identity};
use tonic::Request;

pub struct EventSender {
    endpoint: String,
    client: Option<CoreDecisionServiceClient<Channel>>,
    /// Token Bearer (env `FCF_AUTH_TOKEN`); `None` = sem autenticação (dev).
    auth_token: Option<String>,
}

fn env_non_empty(name: &str) -> Option<String> {
    match std::env::var(name) {
        Ok(v) if !v.trim().is_empty() => Some(v.trim().to_string()),
        _ => None,
    }
}

/// TLS do cliente a partir do ambiente (Tarefa 7.1):
/// `FCF_GRPC_TLS_CA` (CA do Core), `FCF_GRPC_TLS_CERT`/`FCF_GRPC_TLS_KEY` (mTLS).
/// Sem variáveis ⇒ `Ok(None)` (transporte claro, apenas dev/local).
/// Configuração parcial/ilegível é erro (fail-closed: nunca cair para claro).
fn client_tls_from_env() -> anyhow::Result<Option<ClientTlsConfig>> {
    let (cert, key) = (env_non_empty("FCF_GRPC_TLS_CERT"), env_non_empty("FCF_GRPC_TLS_KEY"));
    let ca = env_non_empty("FCF_GRPC_TLS_CA");
    if cert.is_none() && key.is_none() && ca.is_none() {
        return Ok(None);
    }
    if cert.is_some() != key.is_some() {
        anyhow::bail!("mTLS exige FCF_GRPC_TLS_CERT e FCF_GRPC_TLS_KEY em conjunto");
    }
    let mut tls = ClientTlsConfig::new();
    if let Some((c, k)) = cert.zip(key) {
        let cert_pem = std::fs::read_to_string(&c)
            .map_err(|e| anyhow::anyhow!("FCF_GRPC_TLS_CERT ilegível ({c}): {e}"))?;
        let key_pem = std::fs::read_to_string(&k)
            .map_err(|e| anyhow::anyhow!("FCF_GRPC_TLS_KEY ilegível ({k}): {e}"))?;
        tls = tls.identity(Identity::from_pem(cert_pem, key_pem));
    }
    if let Some(ca_path) = ca {
        let ca_pem = std::fs::read_to_string(&ca_path)
            .map_err(|e| anyhow::anyhow!("FCF_GRPC_TLS_CA ilegível ({ca_path}): {e}"))?;
        tls = tls.ca_certificate(tonic::transport::Certificate::from_pem(ca_pem));
    }
    Ok(Some(tls))
}

impl EventSender {
    /// Cria um novo sender. Se conseguir ligar ao core via gRPC, prepara o
    /// cliente tonic; caso contrário, opera em modo log-only (dry-run).
    pub async fn new(endpoint: String) -> anyhow::Result<Self> {
        let auth_token = env_non_empty("FCF_AUTH_TOKEN");
        if auth_token.is_none() {
            warn!("FCF_AUTH_TOKEN não definida: pedidos sem autenticação (apenas dev/local)");
        }
        // TLS mal configurado = erro fatal aqui (fail-closed): propagar.
        let tls = client_tls_from_env()?;
        let mut ep = Endpoint::from_shared(endpoint.clone())?;
        if let Some(tls_cfg) = tls {
            ep = ep.tls_config(tls_cfg)?;
        }
        let client = match ep.connect().await {
            Ok(channel) => {
                info!("ligado ao core via gRPC em {}", endpoint);
                Some(CoreDecisionServiceClient::new(channel))
            }
            Err(e) => {
                warn!(
                    "não foi possível ligar ao core via gRPC ({}), modo log-only",
                    e
                );
                None
            }
        };
        Ok(Self { endpoint, client, auth_token })
    }

    /// Envia o evento normalizado para o core via gRPC (HandleNormalizedEvent).
    /// Sem conexão ativa, apenas regista localmente (dry-run).
    pub async fn send(&mut self, event: &NormalizedEvent) -> anyhow::Result<()> {
        info!(
            "ENVIANDO EVENTO [client={}, id={}, kind={}, severity={}] para {}",
            event.client_id, event.event_id, event.kind, event.severity, self.endpoint
        );

        if let Some(ref mut client) = self.client {
            let mut req = Request::new(event.clone());
            if let Some(token) = &self.auth_token {
                if let Ok(value) = format!("Bearer {token}").parse() {
                    req.metadata_mut().insert("authorization", value);
                }
            }
            match client.handle_normalized_event(req).await {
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
