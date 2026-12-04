//! Ficheiro de código gerado por `protoc` a partir de proto/core.proto.
//!
//! Implementação manual (espelho) dos tipos de mensagem para permitir a
//! compilação do esqueleto sem `tonic-build`. Quando `protoc`+`tonic/build`
//! estiver configurado, este ficheiro será substituído pelo output real.

pub mod fcf {
    pub mod core {
        pub mod v1 {
            use serde::{Deserialize, Serialize};

            /// Tipo de evento normalizado enviado ao Core.
            #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
            pub struct NormalizedEvent {
                pub event_id: String,
                pub client_id: String,
                pub kind: String,
                pub source: String,
                pub severity: i32,
                pub attributes: std::collections::HashMap<String, String>,
                pub payload: String,
            }

            impl Default for NormalizedEvent {
                fn default() -> Self {
                    Self {
                        event_id: String::new(),
                        client_id: String::new(),
                        kind: String::new(),
                        source: String::new(),
                        severity: 0,
                        attributes: std::collections::HashMap::new(),
                        payload: String::new(),
                    }
                }
            }

            /// Severidade do evento.
            #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
            pub enum Severity {
                SeverityInfo = 0,
                SeverityWarning = 1,
                SeverityCritical = 2,
            }

            /// Decisão emitida pelo motor de regras.
            #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
            pub struct Decision {
                pub decision_id: String,
                pub approved: bool,
                pub reason: String,
                pub matched_rule_id: String,
                pub confidence: f32,
                pub audit_log_ref: String,
            }

            impl Default for Decision {
                fn default() -> Self {
                    Self {
                        decision_id: String::new(),
                        approved: false,
                        reason: String::new(),
                        matched_rule_id: String::new(),
                        confidence: 0.0,
                        audit_log_ref: String::new(),
                    }
                }
            }

            /// Pedido de ação de contenção.
            #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
            pub struct ContainmentActionRequest {
                pub decision_id: String,
                pub action_type: String,
                pub target: String,
                pub params: std::collections::HashMap<String, String>,
            }

            /// Resultado do planeamento da ação de contenção (dry-run).
            #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
            pub struct ActionPlanResult {
                pub action_id: String,
                pub status: String,
                pub decision_log_ref: String,
                pub reversible: bool,
                pub reversibility_plan: String,
            }

            impl Default for ContainmentActionRequest {
                fn default() -> Self {
                    Self {
                        decision_id: String::new(),
                        action_type: String::new(),
                        target: String::new(),
                        params: std::collections::HashMap::new(),
                    }
                }
            }

            impl Default for ActionPlanResult {
                fn default() -> Self {
                    Self {
                        action_id: String::new(),
                        status: String::new(),
                        decision_log_ref: String::new(),
                        reversible: false,
                        reversibility_plan: String::new(),
                    }
                }
            }

            // ----- gRPC service trait (placeholder para o servidor tonic) -----

            pub mod core_decision_service_server {
                use super::{ActionPlanResult, ContainmentActionRequest, Decision, NormalizedEvent};
                use ::tonic::async_trait;

                #[async_trait]
                pub trait CoreDecisionService: Send + Sync + 'static {
                    async fn handle_normalized_event(
                        &self,
                        request: tonic::Request<NormalizedEvent>,
                    ) -> Result<tonic::Response<Decision>, tonic::Status>;

                    async fn request_containment_action(
                        &self,
                        request: tonic::Request<ContainmentActionRequest>,
                    ) -> Result<tonic::Response<ActionPlanResult>, tonic::Status>;
                }

                pub struct CoreDecisionServiceServer<T> {
                    inner: std::sync::Arc<T>,
                }

                impl<T: CoreDecisionService> CoreDecisionServiceServer<T> {
                    pub fn new(inner: T) -> Self {
                        Self {
                            inner: std::sync::Arc::new(inner),
                        }
                    }
                }

                impl<T: CoreDecisionService> Clone for CoreDecisionServiceServer<T> {
                    fn clone(&self) -> Self {
                        Self {
                            inner: std::sync::Arc::clone(&self.inner),
                        }
                    }
                }
            }
        }
    }
}

// Quando o código gerado pelo `protoc` estiver presente, remova as declarações
// acima e descomente o seguinte:
// include!(concat!(env!("OUT_DIR"), "/fcf.core.v1.rs"));

