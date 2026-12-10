//! Servidor gRPC real (tonic) para o Core de Deteção e Resposta.
//!
//! Liga o trait `CoreDecisionService` (definido em src/prost.rs) à lógica
//! de negócio: motor de regras + audit-decision log + ação de contenção dry-run.
//!
//! Nota: este módulo requer o runtime `tokio` (já adicionado ao Cargo.toml).

use crate::action::ContainmentActionService;
use crate::config::Config;
use crate::decision::{build_decision_proto_signed, DecisionStore};
use crate::rules::{DecisionOutcome, DeterministicScorer, RuleEngine, ThreatScorer};
use crate::signing::DecisionSigner;
use crate::core_decision_service_server::{
    CoreDecisionService, CoreDecisionServiceServer,
};
use crate::{ActionPlanResult, ContainmentActionRequest, Decision, NormalizedEvent, RollbackRequest, RollbackResult};
use std::sync::Arc;
use tonic::transport::ServerTlsConfig;
use tonic::{async_trait, Code, Request, Response, Status};

/// Implementação do serviço gRPC `CoreDecisionService`.
pub struct CoreDecisionServiceImpl {
    /// Store de decisões (audit-decision log + ID management).
    pub decisions: Arc<DecisionStore>,
    /// Motor de regras (placeholder + scoring de confiança).
    pub rules: Arc<RuleEngine>,
    /// Serviço de ação de contenção (modo dry-run).
    pub actions: Arc<ContainmentActionService>,
    /// Configuração partilhada (feature flags e gating).
    pub cfg: Arc<Config>,
    /// Scorer de ameaça (trait — ONNX no Passo 5; determinístico por agora).
    pub scorer: Arc<dyn ThreatScorer>,
    /// Assinador HMAC de decisões (chave via env `FCF_DECISION_HMAC_KEY`).
    pub signer: DecisionSigner,
}

impl CoreDecisionServiceImpl {
    /// Constrói uma nova instância do serviço (scorer determinístico + signer de env).
    pub fn new(
        decisions: Arc<DecisionStore>,
        rules: Arc<RuleEngine>,
        actions: Arc<ContainmentActionService>,
        cfg: Arc<Config>,
    ) -> Self {
        Self::with_scorer(decisions, rules, actions, cfg, Arc::new(DeterministicScorer::default()), DecisionSigner::from_env())
    }

    /// Como `new`, com scorer/assinador injetados (testes, futuro ONNX).
    pub fn with_scorer(
        decisions: Arc<DecisionStore>,
        rules: Arc<RuleEngine>,
        actions: Arc<ContainmentActionService>,
        cfg: Arc<Config>,
        scorer: Arc<dyn ThreatScorer>,
        signer: DecisionSigner,
    ) -> Self {
        Self { decisions, rules, actions, cfg, scorer, signer }
    }

    /// Regista uma recusa por opt-in no audit-decision log (INV-2) e devolve
    /// o `Status::failed_precondition` correspondente.
    fn reject_opt_in(&self, event: &NormalizedEvent, kind_label: &str, flag_label: &str) -> Status {
        let reason = format!("monitoramento {flag_label} está desativado (opt-in)");
        let outcome = DecisionOutcome {
            approved: false,
            reason: reason.clone(),
            matched_rule_id: None,
            confidence: 0.0,
            ..Default::default()
        };
        let decision_id = self
            .decisions
            .record(&event.event_id, &event.client_id, &outcome);
        log::warn!(
            "evento '{kind_label}' rejeitado por opt-in (decision_id={decision_id}, \
             event_id={}, client_id={})",
            event.event_id,
            event.client_id
        );
        Status::new(Code::FailedPrecondition, reason)
    }

    /// Gate de monitorização de utilizadores/rede (INV-1/INV-5).
    ///
    /// Bloqueia ambos os nomes UEBA (`ueba_signal` e o `ueba_behavioral_event`
    /// emitido pelo agente Rust), `dlp_violation` e `network_traffic` quando a
    /// flag respetiva está desativada. Antes de recusar, regista a decisão de
    /// recusa no `DecisionStore` (`approved=false`, `confidence=0.0`), para
    /// cumprir INV-2 (auditoria antes de qualquer resposta).
    fn ensure_monitoring_allowed(&self, event: &NormalizedEvent) -> Result<(), Status> {
        // Req. 1: opt-in **e** consentimento válido (enabled + consent_record_ref).
        let gate = |flag: &crate::config::UserMonitoringFlags, label: &str| -> Result<(), Status> {
            if !flag.enabled {
                return Err(self.reject_opt_in(event, &event.kind.clone(), label));
            }
            if !self.cfg.consent_valid_for(flag) {
                let reason = format!("monitoramento {label} sem consent_record_ref válido");
                let outcome = DecisionOutcome {
                    approved: false,
                    reason: reason.clone(),
                    matched_rule_id: None,
                    confidence: 0.0,
                    ..Default::default()
                };
                let decision_id = self.decisions.record(&event.event_id, &event.client_id, &outcome);
                log::warn!(
                    "evento '{}' rejeitado: consentimento ausente/inválido (decision_id={decision_id}, client_id={})",
                    event.kind, event.client_id
                );
                return Err(Status::new(Code::FailedPrecondition, reason));
            }
            Ok(())
        };
        match event.kind.as_str() {
            "ueba_signal" | "ueba_behavioral_event" => gate(&self.cfg.monitoring.ueba, "UEBA"),
            "dlp_violation" => gate(&self.cfg.monitoring.dlp, "DLP"),
            "network_traffic" => gate(&self.cfg.monitoring.network_traffic, "tráfego de rede"),
            _ => Ok(()),
        }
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

        // Multitenancy (Tarefa 7.2): client_id nunca pode vir vazio. A recusa
        // é auditada ANTES do erro (INV-2) com client_id="" registado tal qual.
        if event.client_id.trim().is_empty() {
            let reason = "client_id não pode estar vazio";
            let outcome = DecisionOutcome {
                approved: false,
                reason: reason.into(),
                matched_rule_id: None,
                confidence: 0.0,
                ..Default::default()
            };
            let decision_id = self.decisions.record(&event.event_id, &event.client_id, &outcome);
            log::warn!(
                "evento rejeitado: client_id vazio (decision_id={decision_id}, event_id={})",
                event.event_id
            );
            return Err(Status::invalid_argument(reason));
        }

        // Aplica política de gating (UEBA/DLP/rede desativadas por defeito;
        // desde o Passo 2 exige também consent_record_ref válido — Req. 1).
        self.ensure_monitoring_allowed(&event)?;

        // Scoring via trait (fallback determinístico; ONNX no Passo 5).
        let base = self.rules.evaluate(&event);
        let assessment = self.scorer.assess(&event);
        let outcome = DecisionOutcome {
            ttps: assessment.ttps,
            attack_stage: assessment.attack_stage,
            rationale: assessment.rationale,
            ..base
        };

        // Assina ANTES de registar: a assinatura vincula id+tenant+evento e
        // fica durável no JSONL desde o primeiro write (Req. 3, INV-2).
        let decision_id = uuid::Uuid::new_v4().to_string();
        let signature = self
            .signer
            .sign_decision(&decision_id, &event.client_id, &event.event_id)
            .unwrap_or_default();
        self.decisions.record_with_id(
            &decision_id,
            &event.event_id,
            &event.client_id,
            &outcome,
            &signature,
        );

        let decision = build_decision_proto_signed(
            &decision_id,
            &outcome,
            &format!("audit:{decision_id}"),
            &event.client_id,
            &signature,
        );

        Ok(Response::new(decision))
    }

    async fn request_containment_action(
        &self,
        request: Request<ContainmentActionRequest>,
    ) -> Result<Response<ActionPlanResult>, Status> {
        let req = request.into_inner();

        // A decisão deve existir, estar aprovada e ter tenant (Tarefa 7.2).
        let _decision = match self.decisions.get(&req.decision_id) {
            Some(d) if d.approved && !d.client_id.trim().is_empty() => d,
            _ => {
                let cid = self
                    .decisions
                    .get(&req.decision_id)
                    .map(|d| d.client_id)
                    .unwrap_or_default();
                return Ok(Response::new(ActionPlanResult {
                    action_id: String::new(),
                    status: "rejected".into(),
                    decision_log_ref: format!("decision:{}", req.decision_id),
                    reversible: false,
                    reversibility_plan: format!(
                        "decisão '{}' não existe ou não foi aprovada",
                        req.decision_id
                    ),
                    client_id: cid,
                    ..Default::default()
                }));
            }
        };

        // Delegar ao ContainmentActionService (dry-run).
        let result = self.actions.request(&req).map_err(|e| {
            Status::internal(format!("erro ao registar ação: {e}"))
        })?;

        Ok(Response::new(result))
    }

    async fn rollback_action(
        &self,
        request: Request<RollbackRequest>,
    ) -> Result<Response<RollbackResult>, Status> {
        let req = request.into_inner();
        let result = self.actions.rollback(&req).map_err(|e| {
            Status::internal(format!("erro ao registar rollback: {e}"))
        })?;
        Ok(Response::new(result))
    }
}

/// Token Bearer esperado, lido de `FCF_AUTH_TOKEN` (trim; vazio = sem auth).
pub fn auth_token_from_env() -> Option<String> {
    match std::env::var("FCF_AUTH_TOKEN") {
        Ok(v) if !v.trim().is_empty() => Some(v.trim().to_string()),
        _ => None,
    }
}

/// Comparação em tempo (aproximadamente) constante — não vazar prefixos.
fn token_matches(expected: &str, provided: &str) -> bool {
    let (a, b) = (expected.as_bytes(), provided.as_bytes());
    let mut diff = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().max(b.len()) {
        let x = if i < a.len() { a[i] } else { 0 };
        let y = if i < b.len() { b[i] } else { 0 };
        diff |= x ^ y;
    }
    diff == 0
}

/// Interceptor de autenticação Bearer (metadata `authorization`).
/// Sem `FCF_AUTH_TOKEN` configurada (`None`): sem autenticação (dev/local explícito).
/// `Clone` porque `InterceptedService` exige `F: Clone` (tonic 0.11).
#[derive(Clone)]
pub struct AuthInterceptor {
    expected: Option<String>,
}

impl AuthInterceptor {
    pub fn new(expected: Option<String>) -> Self {
        Self { expected }
    }
}

impl tonic::service::Interceptor for AuthInterceptor {
    fn call(&mut self, req: Request<()>) -> Result<Request<()>, Status> {
        if let Some(expected) = &self.expected {
            let provided = req
                .metadata()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer "))
                .unwrap_or("");
            if !token_matches(expected, provided) {
                return Err(Status::unauthenticated("token Bearer em falta ou inválido"));
            }
        }
        Ok(req)
    }
}

/// Devolve um interceptor `Clone` pronto para `with_interceptor`.
pub fn auth_interceptor(expected: Option<String>) -> AuthInterceptor {
    AuthInterceptor::new(expected)
}

fn env_non_empty(name: &str) -> Option<String> {
    match std::env::var(name) {
        Ok(v) if !v.trim().is_empty() => Some(v.trim().to_string()),
        _ => None,
    }
}

/// TLS do servidor a partir de `FCF_GRPC_TLS_CERT`/`FCF_GRPC_TLS_KEY`
/// (+ `FCF_GRPC_TLS_CA` para exigir certificado de cliente — mTLS).
/// Sem cert/key definidos ⇒ `Ok(None)` (transporte claro, apenas dev).
pub fn server_tls_from_env() -> anyhow::Result<Option<ServerTlsConfig>> {
    let (cert, key) = (env_non_empty("FCF_GRPC_TLS_CERT"), env_non_empty("FCF_GRPC_TLS_KEY"));
    match (cert, key) {
        (None, None) => Ok(None),
        (Some(c), Some(k)) => {
            let cert_pem = std::fs::read_to_string(&c)
                .map_err(|e| anyhow::anyhow!("FCF_GRPC_TLS_CERT ilegível ({c}): {e}"))?;
            let key_pem = std::fs::read_to_string(&k)
                .map_err(|e| anyhow::anyhow!("FCF_GRPC_TLS_KEY ilegível ({k}): {e}"))?;
            let mut tls = ServerTlsConfig::new().identity(
                tonic::transport::Identity::from_pem(cert_pem, key_pem),
            );
            if let Some(ca) = env_non_empty("FCF_GRPC_TLS_CA") {
                let ca_pem = std::fs::read_to_string(&ca)
                    .map_err(|e| anyhow::anyhow!("FCF_GRPC_TLS_CA ilegível ({ca}): {e}"))?;
                tls = tls.client_ca_root(tonic::transport::Certificate::from_pem(ca_pem));
            }
            Ok(Some(tls))
        }
        _ => Err(anyhow::anyhow!(
            "TLS exige FCF_GRPC_TLS_CERT e FCF_GRPC_TLS_KEY em conjunto"
        )),
    }
}

/// Endereço de bind do servidor gRPC.
///
/// Lê `FCF_CORE_BIND_ADDR` do ambiente (ex.: `0.0.0.0:50051` ou `[::1]:50051`)
/// e usa `127.0.0.1:50051` como fallback seguro. Evitar apenas `[::1]` porque
/// falha em ambientes/containers sem IPv6.
pub fn bind_addr_from_env() -> String {
    match std::env::var("FCF_CORE_BIND_ADDR") {
        Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => "127.0.0.1:50051".to_string(),
    }
}

/// Arranca o servidor gRPC (tonic).
///
/// O endereço de bind vem de `FCF_CORE_BIND_ADDR` (fallback `127.0.0.1:50051`).
/// Esta função bloqueia indefinidamente enquanto o servidor estiver em execução.
pub async fn serve(
    decisions: Arc<DecisionStore>,
    rules: Arc<RuleEngine>,
    actions: Arc<ContainmentActionService>,
    cfg: Arc<Config>,
) -> anyhow::Result<()> {
    let bind = bind_addr_from_env();
    let addr = bind
        .parse::<std::net::SocketAddr>()
        .map_err(|e| anyhow::anyhow!("FCF_CORE_BIND_ADDR inválido '{}': {e}", bind))?;
    let token = auth_token_from_env();
    if token.is_none() {
        // Fail-closed fora de loopback: bind não-local sem Bearer = recusar
        // servir (loopback é o único modo dev/local explícito).
        if !addr.ip().is_loopback() {
            anyhow::bail!(
                "FCF_AUTH_TOKEN obrigatória para bind não-loopback ({addr}); \
                 defina FCF_AUTH_TOKEN ou use um bind loopback (dev)"
            );
        }
        log::warn!("FCF_AUTH_TOKEN não definida: gRPC sem autenticação (apenas dev/local loopback)");
    }
    // Passo 5: scorer ML opt-in (threat_scoring.enabled); sem artefactos o
    // fallback determinístico é usado — serve() continua a funcionar.
    let scorer = crate::ml_scorer::scorer_from_config(cfg.threat_scoring.enabled);
    let signer = crate::signing::DecisionSigner::from_env();
    let svc = CoreDecisionServiceServer::with_interceptor(
        CoreDecisionServiceImpl { decisions, rules, actions, cfg, scorer, signer },
        auth_interceptor(token),
    );

    let mut builder = tonic::transport::Server::builder();
    if let Some(tls) = server_tls_from_env()? {
        log::info!("TLS ativado (FCF_GRPC_TLS_CERT/FCF_GRPC_TLS_KEY)");
        builder = builder.tls_config(tls)?;
    }

    log::info!("servidor gRPC do Core a ouvir em {addr}");
    builder.add_service(svc).serve(addr).await?;
    Ok(())
}