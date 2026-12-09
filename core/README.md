# /core — Núcleo de Domínio (Rust)

**Responsabilidade:**
- Definição do **modelo de eventos canónico** (`NormalizedEvent`, gerado por `proto/core.proto` via `tonic-build`) e do contrato de dados entre componentes.
- Implementação do **motor de regras** (`RuleEngine`) que avalia decisões e emite *decisions*.
- **Gating** de todas as funcionalidades através das feature flags (`config/feature_flags.yaml`).
- Registro obrigatório de **audit-decision log** antes de qualquer ação (INV-2).
- Manutenção do **ledger de reversibilidade** (plano de rollback para respostas automáticas) (INV-3).

**Invariantes (ARCHITECTURE.md §5):**
- INV-1: Nenhum sensor de monitorização de utilizadores arranca sem flag `true` + registro de consentimento.
- INV-2: Decisão registrada no `core/decision_log` antes da execução.
- INV-3: Plano de reversão válido no *ledger*.
- INV-4: Ações fora do perímetro exigem token de autorização legal.
- INV-5: Feature flags são a única forma de ligar/desligar monitorização; valores predefinidos nunca ativam monitorização.

## Arquivos principais

- `core/src/lib.rs` — ponto de entrada do serviço Core (gRPC + dry-run).
- `core/src/config.rs` — Config (feature flags).
- `core/src/decision.rs` — `DecisionStore` + `record(...)` (audit-decision log).
- Persistência append-only (JSONL, `sync_all`) em `audit.log_sink` (`decisions.jsonl` + `actions.jsonl`), carregada no arranque via `DecisionStore::open` / `ContainmentActionService::open`; `Default` mantém memória (testes).
- `core/src/action.rs` — `ContainmentActionService` (dry-run actions).
- `core/src/rules.rs` — `RuleEngine` (placeholder, substitui ML em `/ml`) e `ThreatScorer`/`DeterministicScorer` (TTPs/estágio/`rationale`, fallback determinístico; ONNX no Passo 5).
- `core/src/signing.rs` — `DecisionSigner` (HMAC-SHA256 via `FCF_DECISION_HMAC_KEY`) para assinar/verificar `decision_id`.
- `core/src/action.rs` — níveis de escalada (defensivo/deception/contra-ofensiva), triplo fail-closed do `hack_back`, token legal HMAC, ledger de reversibilidade (`actions.jsonl`/`rejections.jsonl`/`rollbacks.jsonl`/`forensic_requests.jsonl`) e kill-switch/rollback por ação, decisão ou caso.
- `Cargo.toml`, `build.rs` — build com `tonic-build` (gRPC proto).

## Como funciona uma decisão

```rust
use fcf_core::{
    config::Config,
    decision::{DecisionStore, build_decision_proto},
    rules::RuleEngine,
    action::ContainmentActionService,
    grpc_server,
    NormalizedEvent,
    ContainmentActionRequest,
};
use std::sync::Arc;

fn main() -> anyhow::Result<()> {
    let cfg = match Config::from_file("config/feature_flags.yaml") {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("aviso: config não carregada ({}), usando defaults", e);
            Arc::new(Config::default())
        }
    };

    let decisions = Arc::new(DecisionStore::default());
    let rules   = Arc::new(RuleEngine::default());
    let actions = Arc::new(ContainmentActionService::new(Arc::clone(&decisions)));

    // --- Teste ---
    let event = NormalizedEvent {
        event_id: "evt-001".into(),
        client_id: "client-01".into(),
        kind: "anomaly".into(),
        source: "agent-01".into(),
        severity: 2,
        attributes: std::collections::HashMap::new(),
        payload: "{\"foo\": \"bar\"}".into(),
    };

    let outcome = rules.evaluate(&event);
    let decision_id = decisions.record(&event.event_id, &event.client_id, &outcome);
    let decision = build_decision_proto(
        &decision_id,
        &outcome,
        &format!("audit:{}/core/decision_log", decision_id),
    );

    println!("Decisão registrada:");
    println!("  decision_id={}", decision.decision_id);
    println!("  approved={}", decision.approved);
    println!("  reason={}", decision.reason);
    println!("  confidence={:.2}", decision.confidence);
    println!("  audit_log_ref={}", decision.audit_log_ref);

    // Containment action (dry-run)
    if decision.approved {
        let req = ContainmentActionRequest {
            decision_id: decision_id.clone(),
            action_type: "block_host".into(),
            target: "10.0.0.1".into(),
            params: std::collections::HashMap::new(),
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
                eprintln!("erro ao registrar ação: {}", e);
            }
        }
    } else {
        println!("Decisão não aprovada: sem ação de contenção solicitada.");
    }

    // List decisions (audit)
    let decisions_list = decisions.list();
    println!("\nDecisões auditadas ({}):", decisions_list.len());
    for d in decisions_list {
        println!(
            "  decision_id={} event_id={} approved={} confidence={:.2}",
            d.decision_id, d.event_id, d.approved, d.confidence
        );
    }
}
```

Todas as funções acima são testadas e cobertas por contratos.
