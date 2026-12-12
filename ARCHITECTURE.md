# FCF — Arquitetura

Este documento descreve a visão sistémica, o fluxo de dados e as fronteiras de confiança do FCF.
Os detalhes de cada componente estão nos `README.md` respetivos.

## 0. Mapa do monorepo e as quatro camadas de atuação

| Componente | Responsabilidade |
|---|---|
| [`/core`](./core) | Núcleo: contrato (`proto/core.proto`), regras, audit-decision log, gating por flags, ledger de reversibilidade. |
| [`/agent`](./agent) | Agente Rust no endpoint (telemetria + atuadores). `/agents` é apenas um marcador histórico. |
| [`/pipeline`](./pipeline) | Ingestão Kafka → validação/normalização → enriquecimento → streaming (`/ml`, `/core`). |
| [`/ml`](./ml) | Scoring de ameaça/UEBA explicável (opt-in). |
| [`/api`](./api) | Control plane REST/gRPC: auth, flags, auditoria. |
| [`/dashboard`](./dashboard) | UI SOC: trilho de auditoria, flags, reversibilidade. |
| [`/forensics`](./forensics) | **Camada 4** — selagem criptográfica, cadeia de custódia, correlação, dossier judicial. |
| [`/infra`](./infra) | IaC (Docker/K8s/Terraform/CI). |
| [`/config`](./config) | Feature flags partilhadas (única fonte de verdade). |

**Quatro camadas claras de atuação** (dentro → fora do perímetro):

- **Camada 1 — Defesa e Contenção no Perímetro:** bloqueio (`block_host`), isolamento de endpoint
  (`isolate_endpoint`), quarentena e captura forense (`capture_forensic_snapshot`). Dentro do
  perímetro do cliente; sempre com decisão auditada (INV-2) e plano de reversão (INV-3).
- **Camada 2 — Cyber Deception (Defesa Ativa Interna):** honeypots, canary tokens/files, portas
  armadilhadas e tarpits **dentro** da rede para atrair, atrasar e identificar atacantes com sinal
  de alta fidelidade (`canary_id` no evento). Gated por `deception.*` (opt-in, desligado por defeito).
- **Camada 3 — Contra-Ofensiva Controlada ("hack_back", fora do perímetro):** rastreamento da
  infraestrutura atacante (`fingerprint_attacker_infra`, `trace_c2_origin`, `active_countermeasure`).
  **Desligada por defeito** (`active_response.hack_back.enabled: false`) e protegida por
  `require_legal_authorization`, `scope_allowlist`, token assinado (`legal_authorization_token`),
  aprovação *human-in-the-loop* (4 olhos em ações críticas), audit-decision log prévio e plano de
  reversibilidade imediata (`rollback_plan`). **Separação por edição (Prompt 12):** só
  `enterprise_defense`/`authorized_gov` a expõem; a edição comercial padrão `standard_b2b`
  recusa sempre (API + Core verificam; build B2B pode omitir a feature `hack-back`).
- **Camada 4 — Perícia Digital, Atribuição e Cadeia de Custódia (`/forensics`):** selagem
  criptográfica (SHA-256/512 + *ledger* encadeado + WORM/BYOK), correlação interna
  (MAC/ARP/DHCP/IAM) e externa (trio anti-CGNAT `src_ip + src_port + timestamp_utc_ms`, ASN/abuse,
  análise estática de artefactos OPSEC) para geração de **Dossier Judicial** e responsabilização
  criminal dentro da lei.

## 1. Visão geral

O FCF é composto por um **control plane** (`/api` + `/dashboard`) e um **data plane**
(`/agent` → `/pipeline` → `/ml`), assentes num **núcleo de domínio** (`/core`) partilhado.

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
  │  /agent  ──▶ /pipeline (ingest→normalize→enrich) ──▶ /ml ──▶ /core     │
  │  (sensores)            (stream)                     (score)  (decisão) │
  └───────────────────────────────────────────────────────────────────────┘
```

## 2. Fluxo de dados (alto nível)

1. **Recolha** — `/agent` recolhe telemetria do perímetro do cliente. Sensores de
   **monitorização de utilizadores** só são instanciados se a flag correspondente estiver `true`.
2. **Ingestão** — `/pipeline` valida e normaliza para o **modelo de evento canónico** (definido em
   `/core`).
3. **Enriquecimento** — correlação, contexto de ativo, reputação (fontes externas com *allowlist*).
4. **Análise** — `/ml` produz *scores* de anomalia/ameaça **explicáveis**.
5. **Decisão** — `/core` avalia a `policy` e emite uma **decisão** que é **sempre registada** no
   *audit-decision log* antes de qualquer resposta.
6. **Resposta** — `/agent` (atuadores) executa a ação. Cada ação tem um **plano de reversão**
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
- **Edição (Prompt 12):** `edition: standard_b2b|enterprise_defense|authorized_gov` em
  `feature_flags.yaml` e no registo do tenant. Só as duas últimas autorizam a Camada 3;
  `standard_b2b` (omissão comercial) recusa na API e no Core, mesmo com token válido.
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

### Invariantes forenses (Camada 4 — `/forensics`)

## 6. Tenancy comercial, licenciamento e compliance (Prompt 12)

- **Onboarding:** `POST /api/v1/tenants` (admin+MFA do operador, opt-in
  `FCF_TENANT_PROVISIONING_ENABLED=1`) ou `infra/scripts/fcf-provision-tenant.sh`
  cria o tenant em política `observe`, com KMS dedicada, admin inicial e plano;
  o Dashboard (*Onboarding Comercial*) guia os 4 passos até ao primeiro agente.
- **Planos/quotas/módulos:** `tenant_plans` (migração 000002) guarda
  `max_active_agents`, retenções e módulos (`core_defense`, `deception`,
  `ml_scoring`, `forensics_pro`); a API faz gate por módulo quando o plano é
  enforced (registado ou licença configurada). Licenças **Ed25519 offline**
  (`FCF_LICENSE_ED25519_SEED` emite, `FCF_LICENSE_PUBLIC_KEY_HEX` verifica)
  suportam on-premise sem phone-home.
- **Relatório executivo:** `GET /api/v1/reports/executive` (JSON/HTML)
  agrega incidentes bloqueados, cobertura vs quota, consentimentos
  LGPD/GDPR, integridade da cadeia e SLA/MTTR — sem fabricar dados: fontes
  indisponíveis são marcadas.
- **Documentação operacional:** [`DEPLOYMENT.md`](./DEPLOYMENT.md) e
  [`SECURITY.md`](./SECURITY.md) (ameaças, RACI, Go-Live, limitações assumidas).

- **INV-F1 (Imutabilidade):** evidência selada é **append-only/WORM** — nunca editável nem apagável
  pela aplicação; cada registo referencia o hash do anterior (*ledger* encadeado, SHA-256/512).
- **INV-F2 (Sincronismo UTC/NTP):** todos os timestamps são UTC epoch-ms (`timestamp_utc_ms`);
  relógios fora de sincronismo (NTP) invalidam a cadeia de custódia e são registados.
- **INV-F3 (Seriação):** a ordem do *ledger* é monotónica e verificável — qualquer lacuna ou
  reordenação é detetável por recomputação dos hashes.
- **INV-F4 (Segredo externo):** chaves de selagem residem fora da aplicação (BYOK/KMS); o software
  nunca contém material de assinatura de produção.
