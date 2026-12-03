# FCF — Arquitetura

Este documento descreve a visão sistémica, o fluxo de dados e as fronteiras de confiança do FCF.
Os detalhes de cada componente estão nos `README.md` respetivos.

## 1. Visão geral

O FCF é composto por um **control plane** (`/api` + `/dashboard`) e um **data plane**
(`/agents` → `/pipeline` → `/ml`), assentes num **núcleo de domínio** (`/core`) partilhado.

```
            ┌──────────────────────────────────────────────────────────┐
            │                     CONTROL PLANE                          │
            │   /dashboard  ───▶  /api  ───▶  /core (flags, policy)      │
            └───────────────┬───────────────────────┬───────────────────┘
                            │                        │
                   (config/features)          (audit + rollback)
                            │                        │
  ┌─────────────────────────▼────────────────────────▼───────────────────┐
  │                            DATA PLANE                                  │
  │  /agents ──▶ /pipeline (ingest→normalize→enrich) ──▶ /ml ──▶ /core     │
  │  (sensores)            (stream)                     (score)  (decisão) │
  └───────────────────────────────────────────────────────────────────────┘
```

## 2. Fluxo de dados (alto nível)

1. **Recolha** — `/agents` recolhem telemetria do perímetro do cliente. Sensores de
   **monitorização de utilizadores** só são instanciados se a flag correspondente estiver `true`.
2. **Ingestão** — `/pipeline` valida e normaliza para o **modelo de evento canónico** (definido em
   `/core`).
3. **Enriquecimento** — correlação, contexto de ativo, reputação (fontes externas com *allowlist*).
4. **Análise** — `/ml` produz *scores* de anomalia/ameaça **explicáveis**.
5. **Decisão** — `/core` avalia a `policy` e emite uma **decisão** que é **sempre registada** no
   *audit-decision log* antes de qualquer resposta.
6. **Resposta** — `/agents` (atuadores) executam a ação. Cada ação tem um **plano de reversão**
   inscrito no *ledger* de reversibilidade.

## 3. Fronteiras de confiança

- **Perímetro do cliente** — alvo legítimo de defesa. Ações de contenção no interior do perímetro
  requerem autorização padrão do operador/cliente.
- **Fora do perímetro** — qualquer acesso/modificação/interferência ("hack back") exige
  **autorização legal explícita** (§4).
- **Fontes externas** — acesso apenas a destinos em *allowlist* e com registo de decisão.

## 4. Responsabilidade e limites do "hack back"

A capacidade de atuar **fora do perímetro do cliente** (identificar/perseguir o atacante) é a
funcionalidade de maior risco legal. O FCF aplica defesa em profundidade:

- `active_response.hack_back.enabled` **desligado por predefinição** em [`config/`](./config).
- Exige `require_legal_authorization: true` + `scope_allowlist` não vazio.
- Cada execução exige um **token de autorização assinado** ligado a um caso e a um âmbito
  (alvos, técnicas permitidas, janela temporal, jurisdição).
- Sem token válido, o subsistema **recusa** e regista a recusa (log de decisão).
- Toda a ação é **reversível** e inscrita no *ledger* (ver `/core`).
- Nota: a legalidade do *hack back* varia por jurisdição; o FCF assume que o operador obteve
  parecer jurídico. O software **não substitui** essa autorização.

## 5. Invariantes do sistema

- **INV-1** — Nenhum sensor de monitorização de utilizadores arranca sem flag `true` + registo de
  consentimento.
- **INV-2** — Nenhuma resposta automática é executada sem uma entrada prévia no *audit-decision log*.
- **INV-3** — Toda a resposta tem um plano de reversão válido registado no *ledger*.
- **INV-4** — Ações fora do perímetro exigem token de autorização legal válido.
- **INV-5** — As *feature flags* são a única forma de ligar/desligar monitorização; valores
  predefinidos nunca ativam monitorização.

Estes invariantes são aplicados no `/core` e cobertos por testes de contrato nos componentes.
