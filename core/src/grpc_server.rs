//! Servidor gRPC real (tonic) para o Core de Deteção e Resposta.
//!
//! Liga o trait `CoreDecisionService` (definido em src/prost.rs) à lógica
//! de negócio: motor de regras + audit-decision log + ação de contenção dry-run.
//!
//! Nota: este módulo requer o runtime `tokio` (já adicionado ao Cargo.toml).

use crate::action::ContainmentActionService;
use crate::config::Config;
use crate::decision::{build_decision_proto_signed, DecisionStore};
use crate::policy_store::{policy_to_stored, now_ms as policy_now_ms, PolicyStore};
use crate::rules::{DecisionOutcome, DeterministicScorer, RuleEngine, ThreatScorer};
use crate::signing::DecisionSigner;
use crate::core_decision_service_server::{
    CoreDecisionService, CoreDecisionServiceServer,
};
use crate::{
    AgentHeartbeatRequest, AgentInfo, AgentSyncResponse, ActionPlanResult,
    ContainmentActionRequest, Decision, ListAgentsRequest, ListAgentsResponse,
    NormalizedEvent, RegisterAgentRequest, RollbackRequest, RollbackResult,
    SyncTenantPolicyRequest, SyncTenantPolicyResponse,
};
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
    /// Políticas dinâmicas por tenant + registro de agentes (Prompt 3).
    /// `None` = sem sincronização (compat: testes antigos; gate usa só YAML).
    pub policies: Option<Arc<PolicyStore>>,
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
        Self { decisions, rules, actions, cfg, scorer, signer, policies: None }
    }

    /// Builder (Prompt 3): anexa o `PolicyStore` de políticas dinâmicas.
    pub fn with_policies(mut self, policies: Arc<PolicyStore>) -> Self {
        self.policies = Some(policies);
        self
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
        // Prompt 3: política dinâmica por tenant tem precedência sobre o YAML
        // global quando existe snapshot sincronizado (INV-1 mantido: sem
        // opt-in+consentimento válido, recusa auditada).
        let dynamic = self
            .policies
            .as_ref()
            .and_then(|p| p.policy_stored(&event.client_id));
        let dyn_optin = |module: &str| -> Option<(bool, bool)> {
            let d = dynamic.as_ref()?;
            let o = d.optins.get(module)?;
            let consent = {
                let t = o.consent_record_ref.trim();
                !t.is_empty() && !t.eq_ignore_ascii_case("null")
            };
            Some((o.enabled, consent))
        };

        // Req. 1: opt-in **e** consentimento válido (enabled + consent_record_ref).
        let gate = |flag: &crate::config::UserMonitoringFlags,
                    dyn_flag: Option<(bool, bool)>,
                    label: &str|
         -> Result<(), Status> {
            // (enabled, consent_ok) efetivo: dinâmico > YAML.
            let (enabled, consent_ok) = match dyn_flag {
                Some((e, c)) => (e, c),
                None => (flag.enabled, self.cfg.consent_valid_for(flag)),
            };
            if !enabled {
                return Err(self.reject_opt_in(event, &event.kind.clone(), label));
            }
            if !consent_ok {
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
            "ueba_signal" | "ueba_behavioral_event" => {
                gate(&self.cfg.monitoring.ueba, dyn_optin("ueba"), "UEBA")
            }
            "dlp_violation" => gate(&self.cfg.monitoring.dlp, dyn_optin("dlp"), "DLP"),
            "network_traffic" => {
                gate(&self.cfg.monitoring.network_traffic, dyn_optin("network_traffic"), "tráfego de rede")
            }
            _ => Ok(()),
        }
    }

/// Implementação do trait gRPC `CoreDecisionService` (tratamento de eventos,
/// ações de contenção, sincronização de política e heartbeat de agentes).
    /// (Prompt 3) Regista/atualiza um agente e devolve política vigente do
    /// tenant + comandos pendentes assinados (dry-run a executar pelo agente).
    /// `status_hint` = `"registered"` (register) ou `"ok"` (heartbeat).
    fn sync_agent(&self, agent: AgentInfo, status_hint: &str) -> Result<AgentSyncResponse, Status> {
        let Some(store) = &self.policies else {
            return Err(Status::unavailable("policy store não configurado no Core"));
        };
        if agent.agent_id.trim().is_empty() {
            return Err(Status::invalid_argument("agent_id não pode estar vazio"));
        }
        let tenant = agent.client_id.clone();
        let mut info = agent;
        info.client_id = tenant.clone();
        if info.status.trim().is_empty() {
            info.status = "online".to_string();
        }
        let record = store
            .register_agent(&info)
            .map_err(|e| Status::internal(format!("erro ao registar agente: {e}")))?;
        let policy = store.policy(&tenant).unwrap_or_default();
        // Espelha no AgentInfo devolvido a revisão aplicada (inventory).
        let synced_agent = AgentInfo {
            agent_id: record.agent_id,
            client_id: record.client_id,
            os: record.os,
            version: record.version,
            status: record.status,
            sensors: record.sensors,
            last_seen_ms: record.last_seen_ms,
            registered_at_ms: record.registered_at_ms,
            policy_revision: record.policy_revision.max(policy.revision),
        };
        let commands = store.drain_commands(&tenant);
        let server_time_ms = policy_now_ms();
        Ok(AgentSyncResponse {
            status: if status_hint == "registered" {
                "registered".to_string()
            } else {
                "ok".to_string()
            },
            agent: Some(synced_agent),
            policy: Some(policy),
            pending_commands: commands,
            server_time_ms,
        })
    }

    // Prompt 11: corpos *_inner chamados pelos wrappers do trait.
    async fn handle_normalized_event_inner(
        &self,
        request: Request<NormalizedEvent>,
    ) -> Result<Response<Decision>, Status> {
        let event = request.into_inner();

        crate::obs::EVENTS_TOTAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        // Multitenancy (Tarefa 7.2): client_id nunca pode vir vazio. A recusa
        // é auditada ANTES do erro (INV-2) com client_id="" registado tal qual.
        if event.client_id.trim().is_empty() {
            crate::obs::EVENTS_REJECTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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

    async fn request_containment_action_inner(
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

    async fn rollback_action_inner(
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

#[async_trait]
impl CoreDecisionService for CoreDecisionServiceImpl {
    async fn handle_normalized_event(
        &self,
        request: Request<NormalizedEvent>,
    ) -> Result<Response<Decision>, Status> {
        let __obs_start = std::time::Instant::now();
        let __res = self.handle_normalized_event_inner(request).await;
        crate::obs::observe_grpc(__obs_start, __res.is_err());
        crate::obs::emit_span("core.handle_normalized_event", __obs_start, "fcf-core");
        __res
    }


    async fn request_containment_action(
        &self,
        request: Request<ContainmentActionRequest>,
    ) -> Result<Response<ActionPlanResult>, Status> {
        let __obs_start = std::time::Instant::now();
        let __res = self.request_containment_action_inner(request).await;
        crate::obs::observe_grpc(__obs_start, __res.is_err());
        crate::obs::emit_span("core.request_containment_action", __obs_start, "fcf-core");
        // Prompt 11: contar ações executadas (status approved/done no plano).
        if let Ok(resp) = &__res {
            let st = resp.get_ref().status.as_str();
            if st.eq_ignore_ascii_case("approved") || st.eq_ignore_ascii_case("executed") || st.eq_ignore_ascii_case("done") {
                crate::obs::ACTIONS_EXECUTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        __res
    }


    async fn rollback_action(
        &self,
        request: Request<RollbackRequest>,
    ) -> Result<Response<RollbackResult>, Status> {
        let __obs_start = std::time::Instant::now();
        let __res = self.rollback_action_inner(request).await;
        crate::obs::observe_grpc(__obs_start, __res.is_err());
        crate::obs::emit_span("core.rollback_action", __obs_start, "fcf-core");
        if __res.is_ok() {
            crate::obs::ACTIONS_REVERTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        __res
    }


    // --- Prompt 3: sincronização de políticas + registro de agentes ----------

    async fn sync_tenant_policy(
        &self,
        request: Request<SyncTenantPolicyRequest>,
    ) -> Result<Response<SyncTenantPolicyResponse>, Status> {
        let req = request.into_inner();
        let Some(policy) = req.policy else {
            return Err(Status::invalid_argument("policy ausente"));
        };
        if policy.client_id.trim().is_empty() {
            return Err(Status::invalid_argument("client_id não pode estar vazio"));
        }
        let Some(store) = &self.policies else {
            return Err(Status::unavailable("policy store não configurado no Core"));
        };
        let source = if req.source.trim().is_empty() {
            "api:sync".to_string()
        } else {
            req.source.clone()
        };
        let outcome = store
            .sync_policy(policy_to_stored(&policy), &source)
            .map_err(|e| Status::internal(format!("erro ao sincronizar política: {e}")))?;
        if outcome.status == "synced" {
            // Mantém o ContainmentActionService alinhado com o snapshot.
            self.actions.set_policy_store(Arc::clone(store));
        }
        Ok(Response::new(SyncTenantPolicyResponse {
            status: outcome.status.to_string(),
            revision: outcome.revision,
            detail: outcome.detail,
        }))
    }

    async fn register_agent(
        &self,
        request: Request<RegisterAgentRequest>,
    ) -> Result<Response<AgentSyncResponse>, Status> {
        let req = request.into_inner();
        let Some(agent) = req.agent else {
            return Err(Status::invalid_argument("agent ausente"));
        };
        Ok(Response::new(self.sync_agent(agent, "registered")?))
    }

    async fn agent_heartbeat(
        &self,
        request: Request<AgentHeartbeatRequest>,
    ) -> Result<Response<AgentSyncResponse>, Status> {
        let req = request.into_inner();
        let Some(agent) = req.agent else {
            return Err(Status::invalid_argument("agent ausente"));
        };
        Ok(Response::new(self.sync_agent(agent, "ok")?))
    }

    async fn list_agents(
        &self,
        request: Request<ListAgentsRequest>,
    ) -> Result<Response<ListAgentsResponse>, Status> {
        let req = request.into_inner();
        let Some(store) = &self.policies else {
            return Err(Status::unavailable("policy store não configurado no Core"));
        };
        Ok(Response::new(ListAgentsResponse {
            agents: store.list_agents(&req.client_id),
        }))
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
    // Prompt 11: /metrics (FCF_METRICS_ADDR) + timestamp de arranque.
    crate::obs::init_start_time();
    crate::obs::start_metrics_server("fcf-core");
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
    // Prompt 3: políticas dinâmicas por tenant + registro de agentes,
    // persistidas no mesmo sink de auditoria (INV-2). Injetadas no handler
    // E no ContainmentActionService (que as consulta em request()).
    // Falha de abertura = erro fatal (sem sink ⇒ sem durabilidade ⇒ fail-closed).
    let policies = Arc::new(
        crate::policy_store::PolicyStore::open(&cfg.audit.log_sink)
            .map_err(|e| anyhow::anyhow!("policy store indisponível: {e}"))?,
    );
    actions.set_policy_store(Arc::clone(&policies));
    let impl_svc = CoreDecisionServiceImpl {
        decisions,
        rules,
        actions,
        cfg,
        scorer,
        signer,
        policies: Some(policies),
    };
    // Prompt 7: hot-reload das regras a partir de FCF_RULES_PATH (polling).
    // O watcher atua sobre a MESMA Arc usada pelo serviço; inválido ⇒ mantém
    // o conjunto anterior (fail-safe, log warn). Intervalo via env (s, def 10).
    let _rules_watch = {
        let secs: u64 = std::env::var("FCF_RULES_RELOAD_SECS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(10);
        Arc::clone(&impl_svc.rules).watch_file(std::time::Duration::from_secs(secs.max(1)))
    };
    if _rules_watch.is_some() {
        log::info!("hot-reload de regras ativo (FCF_RULES_PATH)");
    }
    let svc = CoreDecisionServiceServer::with_interceptor(impl_svc, auth_interceptor(token));

    let mut builder = tonic::transport::Server::builder();
    if let Some(tls) = server_tls_from_env()? {
        log::info!("TLS ativado (FCF_GRPC_TLS_CERT/FCF_GRPC_TLS_KEY)");
        builder = builder.tls_config(tls)?;
    }

    log::info!("servidor gRPC do Core a ouvir em {addr}");
    builder.add_service(svc).serve(addr).await?;
    Ok(())
}
