# /core — Núcleo de Domínio

**Responsabilidade:**
- Definição do **modelo de eventos canónico** (`Event`) e do contrato de dados entre componentes.
- Implementação do **engine de policy** que avalia decisões e emite *decisions*.
- **Gating** de todas as funcionalidades através das feature flags (`config/feature_flags.yaml`).
- Registro obrigatório de **audit-decision log** antes de qualquer ação.
- Manutenção do **ledger de reversibilidade** (plano de rollback para respostas automáticas).

**Invariantes (ARCHITECTURE.md §5):**
- INV-1: Nenhum sensor de monitorização arranca sem flag `true` + `consent_record_ref`.
- INV-2: Decisão registrada no `core/decision_log` antes da execução.
- INV-3: Plano de reversão válido no *ledger*.
- INV-4: Ações fora do perímetro exigem token de autorização legal.
- INV-5: Values de flags são a única forma de ligar/desligar monitorização.

## Arquivos principais

- `src/core/__init__.py`
- `src/core/policy.py` — engine de policy
- `src/core/decision_log.py` — audit-decision log
- `src/core/reversibility.py` — ledger de reversibilidade

## Como funciona uma decisão

```python
# Pseudocódigo
decision = policy.evaluate(event, context, flags)
if decision.approved:
    action = agents.actuator.execute(event, context)
    core.decision_log.record(decision, event, action)
else:
    core.reversibility.rollback(event, context)  # invalida a resposta
```

Todas as funções acima são testadas e cobertas por contratos.
