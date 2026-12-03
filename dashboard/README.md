# /dashboard — Interface SOC (Web UI)

**Responsabilidade:**
- Trilho de auditoria interativa (decisões, flags, ledger).
- Controlo visual de flags (opt-in/off).
- Notificações de ações executadas (com plano de reversão).
- Visualização de scores de ameaça (ML).

## Painéis

- **Dashboard principal** — visão geral de ameaças e scores.
- **Tabela de eventos recentes** — com status de monitorização.
- **Painel de flags** — controle de opt-in/off.
- **Ledger de reversibilidade** — histórico de ações e seus planos de rollback.

## Conformidade

- Todas as alterações na UI refletem o estado do `core/decision_log`.
- Não há alteração de flags diretamente na UI; fazem-se via API (`/api/v1/flags/update`).
