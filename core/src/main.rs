//! Ponto de entrada do serviço Core (Deteção e Resposta).
//!
//! Este binary demonstra a lógica central do serviço:
//!   - carregar config (flags) de config/feature_flags.yaml
//!   - receber um evento normalizado (equivalente ao rpc HandleNormalizedEvent)
//!   - aplicar motor de regras + score de confiança
//!   - registrar a decisão no audit-decision log
//!   - requerer uma ação de contenção (equivalente ao rpc RequestContainmentAction)
//!     em modo dry-run
//!
//! Após o caso de teste, arranca um servidor gRPC (tonic).
//! O endereço de bind vem de `FCF_CORE_BIND_ADDR` (fallback `127.0.0.1:50051`).

use fcf_core::{
    config::Config,
    decision::{DecisionStore, build_decision_proto},
    rules::RuleEngine,
    action::ContainmentActionService,
    grpc_server,
    NormalizedEvent, ContainmentActionRequest,
};
use std::sync::Arc;
use tokio::runtime::Runtime;

fn main() {
    env_logger::init();

    // Carrega flags compartilhadas (monitoramento vem false por defeito).
    let cfg = match Config::from_file("config/feature_flags.yaml") {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("aviso: config não carregada ({}), usando defaults", e);
            Arc::new(Config::default())
        }
    };

    // Persistência append-only (INV-2): sem sink não há auditoria durável → não arranca.
    let decisions = match DecisionStore::open(&cfg.audit.log_sink) {
        Ok(d) => Arc::new(d),
        Err(e) => {
            eprintln!("erro fatal: audit log não disponível em '{}': {e}", cfg.audit.log_sink);
            std::process::exit(1);
        }
    };
    let rules = Arc::new(RuleEngine::default());
    // Passo 2: o serviço de ações recebe a Config real (gates de contenção /
    // deception / triplo fail-closed) e o assinador HMAC de env.
    let actions = match ContainmentActionService::open_with_config(
        Arc::clone(&decisions),
        &cfg.audit.log_sink,
        Arc::clone(&cfg),
        fcf_core::signing::DecisionSigner::from_env(),
    ) {
        Ok(a) => Arc::new(a),
        Err(e) => {
            eprintln!("erro fatal: ações não persistíveis: {e}");
            std::process::exit(1);
        }
    };

    // --- Caso de teste: evento de exemplo (simula entrada via gRPC) ---
    let event = NormalizedEvent {
        event_id: "evt-001".into(),
        client_id: "client-01".into(),
        kind: "anomaly".into(),
        source: "agent-01".into(),
        severity: 2, // CRITICAL
        attributes: std::collections::HashMap::new(),
        payload: "{\"foo\": \"bar\"}".into(),
        ..Default::default()
    };

    // Regra de segurança: se monitorização de utilizadores estiver opt-in
    // desativada, eventos de ueba/dlp/rede não são processados.
    // Cobre ambos os nomes UEBA (`ueba_signal` legado e `ueba_behavioral_event`
    // emitido pelo agente Rust em agent/src/sensors.rs).
    match event.kind.as_str() {
        "ueba_signal" | "ueba_behavioral_event" if !cfg.ueba_enabled() => {
            eprintln!("monitoramento UEBA está desativado (opt-in)");
            return;
        }
        "dlp_violation" if !cfg.dlp_enabled() => {
            eprintln!("monitoramento DLP está desativado (opt-in)");
            return;
        }
        "network_traffic" if !cfg.network_traffic_enabled() => {
            eprintln!("monitoramento de rede está desativado (opt-in)");
            return;
        }
        _ => {}
    }

    // Motor de regras + scorer (Passo 5: ML opt-in via threat_scoring.enabled;
    // sem a flag ou sem artefactos, determinístico — nunca bloqueia o arranque).
    let scorer = fcf_core::ml_scorer::scorer_from_config(cfg.threat_scoring.enabled);
    let assessment = scorer.assess(&event);
    let base = rules.evaluate(&event);
    let outcome = fcf_core::rules::DecisionOutcome {
        ttps: assessment.ttps.clone(),
        attack_stage: assessment.attack_stage.clone(),
        rationale: assessment.rationale.clone(),
        ..base.clone()
    };

    // Regista decisão no audit-decision log (INV-2).
    let decision_id = decisions.record(&event.event_id, &event.client_id, &outcome);

    let decision = build_decision_proto(
        &decision_id,
        &outcome,
        &format!("audit:{}", decision_id),
    );

    println!("Decisão registrada:");
    println!("  decision_id={}", decision.decision_id);
    println!("  approved={}", decision.approved);
    println!("  reason={}", decision.reason);
    println!("  confidence={:.2}", decision.confidence);
    println!("  audit_log_ref={}", decision.audit_log_ref);

    // --- Requer ação de contenção (dry-run) ---
    // Só é possível se a decisão foi aprovada.
    if decision.approved {
        let req = ContainmentActionRequest {
            decision_id: decision_id.clone(),
            action_type: "block_host".into(),
            target: "10.0.0.1".into(),
            params: std::collections::HashMap::new(),
            ..Default::default()
        };
        match actions.request(&req) {
            Ok(result) => {
                println!("Ação de contenção (dry-run):");
                println!("  action_id={}", result.action_id);
                println!("  status={}", result.status);
                println!("  reversible={}", result.reversible);
                println!("  reversibility_plan={}", result.reversibility_plan);
            }
            Err(e) => {
                eprintln!("erro ao registar ação de contenção: {}", e);
            }
        }
    } else {
        println!("Decisão não aprovada: sem ação de contenção solicitada.");
    }

    // Lista as decisões registradas (audit).
    let decisions_list = decisions.list();
    println!("\nDecisões auditadas ({}):", decisions_list.len());
    for d in decisions_list {
        println!("  decision_id={} event_id={} approved={} confidence={:.2}",
            d.decision_id, d.event_id, d.approved, d.confidence);
    }

    // --- Arranca o servidor gRPC real (tonic) ---
    // Bind configurável via FCF_CORE_BIND_ADDR (fallback 127.0.0.1:50051).
    // Passa a Config já carregada para o serviço (sem defaults hardcoded no handler).
    println!(
        "\n--- A iniciar servidor gRPC (tonic) em {} ---",
        grpc_server::bind_addr_from_env()
    );
    let rt = Runtime::new().expect("falha ao criar runtime tokio");
    let decisions_srv = Arc::clone(&decisions);
    let rules_srv = Arc::clone(&rules);
    let actions_srv = Arc::clone(&actions);
    let cfg_srv = Arc::clone(&cfg);
    rt.block_on(async move {
        if let Err(e) = grpc_server::serve(decisions_srv, rules_srv, actions_srv, cfg_srv).await {
            eprintln!("servidor gRPC encerrado: {}", e);
        }
    });
}
