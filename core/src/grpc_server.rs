//! Servidor gRPC real (tonic) para o Core de Deteção e Resposta.
//!
//! Liga o trait `CoreDecisionService` (definido em src/prost.rs) à lógica
//! de negócio: motor de regras + audit-decision log + ação de contenção dry-run.
//!
//! Nota: este módulo requer o runtime `tokio` (já adicionado ao Cargo.toml).

use crate::action::ContainmentActionService;
use crate::decision::{build_decision_proto, DecisionStore};
use crate::core_decision_service_server::{
    CoreDecisionService, CoreDecisionServiceServer,
};
use crate::{ActionPlanResult, ContainmentActionRequest, Decision, NormalizedEvent};
use crate::rules::RuleEngine;
use std::sync::Arc;
use tonic::{async_trait, Code, Request, Response, Status};

/// Implementação do serviço gRPC `CoreDecisionService`.
pub struct CoreDecisionServiceImpl {
    /// Store de decisões (audit-decision log + ID management).
    pub decisions: Arc<DecisionStore>,
    /// Motor de regras (placeholder + scoring de confiança).
    pub rules: Arc<RuleEngine>,
    /// Serviço de ação de contenção (modo dry-run).
    pub actions: Arc<ContainmentActionService>,
}

impl CoreDecisionServiceImpl {
    /// Constrói uma nova instância do serviço.
    pub fn new(
        decisions: Arc<DecisionStore>,
        rules: Arc<RuleEngine>,
        actions: Arc<ContainmentActionService>,
    ) -> Self {
        Self { decisions, rules, actions }
    }
}

/// Implementação do trait gRPC `CoreDecisionService`.
///
/// Os dois RPCs expostos:
/// - `HandleNormalizedEvent` → avaliar evento → registrar decisão → devolver Decision proto.
/// - `RequestContainmentAction` → validar decisão aprovada → registrar ação dry-run → devolver ActionPlanResult.
#[async_trait]
impl CoreDecisionService for CoreDecisionServiceImpl {
    async fn handle_normalized_event(
        &self,
        request: Request<NormalizedEvent>,
    ) -> Result<Response<Decision>, Status> {
        let event = request.into_inner();

        // Aplica política de gating (UEBA/DLP desativadas por defeito).
        let cfg = crate::config::Config::default();
        if event.kind == "ueba_signal" && !cfg.ueba_enabled() {
            return Err(Status::new(
                Code::FailedPrecondition,
                String::from("monitoramento UEBA está desativado (opt-in)"),
            ));
        }
        if event.kind == "dlp_violation" && !cfg.dlp_enabled() {
            return Err(Status::new(
                Code::FailedPrecondition,
                String::from("monitoramento DLP está desativado (opt-in)"),
            ));
        }

        // Motor de regras + score de confiança.
        let outcome = self.rules.evaluate(&event);

        // Regista decisão no audit-decision log (INV-2).
        let decision_id = self.decisions.record(&event.event_id, &event.client_id, &outcome);

        // Converte para protobuf de decisão.
        let decision = build_decision_proto(
            &decision_id,
            &outcome,
            &format!("audit:{}", decision_id),
        );

        Ok(Response::new(decision))
    }

    async fn request_containment_action(
        &self,
        request: Request<ContainmentActionRequest>,
    ) -> Result<Response<ActionPlanResult>, Status> {
        let req = request.into_inner();

        // A decisão deve existir e ser aprovada.
        let _decision = match self.decisions.get(&req.decision_id) {
            Some(d) if d.approved => d,
            _ => {
                return Ok(Response::new(ActionPlanResult {
                    action_id: String::new(),
                    status: "dry_run_recorded".into(),
                    decision_log_ref: format!("decision:{}", req.decision_id),
                    reversible: false,
                    reversibility_plan: format!(
                        "decisão '{}' não existe ou não foi aprovada",
                        req.decision_id
                    ),
                }))
            }
        };

        // Delegar ao ContainmentActionService (dry-run).
        let result = self.actions.request(&req).map_err(|e| {
            Status::internal(format!("erro ao registar ação: {e}"))
        })?;

        Ok(Response::new(result))
    }
}

/// Arranca o servidor gRPC (tonic) em 127.0.0.1:50051.
///
/// Esta função bloqueia indefinidamente enquanto o servidor estiver em execução.
pub async fn serve(
    decisions: Arc<DecisionStore>,
    rules: Arc<RuleEngine>,
    actions: Arc<ContainmentActionService>,
) -> anyhow::Result<()> {
    let addr = "[::1]:50051".parse().expect("endereço gRPC inválido");
    let svc = CoreDecisionServiceServer::new(CoreDecisionServiceImpl::new(
        decisions, rules, actions,
    ));

    log::info!("servidor gRPC do Core a ouvir em {addr}");
    tonic::transport::Server::builder()
        .add_service(svc)
        .serve(addr)
        .await?;
    Ok(())
}