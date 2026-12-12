# FCF — Feitiço Contra o Feiticeiro

Plataforma de **defesa cibernética autónoma, modular e multi-cliente (SaaS)**, concebida para se
integrar como **módulo adicional** em infraestruturas de TI já existentes.

> Este repositório é um **monorepo**. Cada componente vive numa pasta de topo com o seu próprio
> `README.md` que descreve responsabilidades, fronteiras e contratos. Ver
> [`ARCHITECTURE.md`](./ARCHITECTURE.md) para a visão sistémica e fluxo de dados.

---

## ⚠️ Restrições fundamentais (aplicam-se a TODO o código)

1. **Monitorização de utilizadores é opt-in.**
   Qualquer funcionalidade de monitorização de utilizadores (UEBA, DLP, análise comportamental,
   etc.) **nasce DESATIVADA por predefinição**. Só é ativada com uma *flag de configuração
   explícita* e um registo de consentimento associado. A fonte de verdade destas flags está em
   [`config/`](./config).

2. **Auditabilidade total das decisões.**
   O código registra **log de decisão** (o *porquê* de cada ação automática), não apenas erros.
   Toda a resposta automática é **auditável e reversível** — ver o *ledger* de reversibilidade no
   [`core/`](./core).

3. **Resposta ativa ("hack back") é gated — e separada por edição.**
   Ações que tocam sistemas **fora do perímetro do cliente** ficam atrás de uma autorização
   legal/jurídica explícita (token assinado + *allowlist* de âmbito). Sem essa autorização o
   subsistema recusa a ação e regista a recusa. A **edição comercial padrão B2B**
   (`standard_b2b`) **não expõe nem permite ativar** a Camada 3 — só
   `enterprise_defense`/`authorized_gov` (com parecer jurídico) a habilitam.
   Ver [`ARCHITECTURE.md`](./ARCHITECTURE.md#responsabilidade-e-limites-do-hack-back) e
   [`SECURITY.md`](./SECURITY.md).

---

## 🗂️ Layout do monorepo

| Componente | Responsabilidade |
|------------|------------------|
| [`/core`](./core) | Núcleo de domínio: modelo de eventos, *feature-flag gate*, *policy engine*, **audit-decision log**, *ledger* de reversibilidade. |
| [`/agent`](./agent) | Agente Rust (leve e multiplataforma) que recolhe telemetria do endpoint e envia eventos normalizados ao Core via gRPC. Sensores UEBA/DLP são opt-in (INV-1). |
| [`/pipeline`](./pipeline) | Ingestão → normalização → enriquecimento → *streaming* de eventos. |
| [`/ml`](./ml) | Deteção de anomalias, scoring de ameaça e modelos UEBA (opt-in), com explicabilidade. |
| [`/api`](./api) | *Control plane* REST/gRPC: autenticação, autorização, gestão de flags, auditoria. |
| [`/dashboard`](./dashboard) | Interface SOC: trilho de auditoria, gestão de flags, controlo de reversibilidade. |
| [`/forensics`](./forensics) | Perícia digital e cadeia de custódia (Camada 4): selagem SHA-256/ledger encadeado, correlação anti-CGNAT, Dossier Judicial. |
| [`/infra`](./infra) | IaC: Docker, Kubernetes/Helm, Terraform, segredos, CI/CD. |

As quatro camadas de atuação (contenção no perímetro, deception interna, contra-ofensiva
controlada e perícia) estão definidas em [`ARCHITECTURE.md`](./ARCHITECTURE.md#-mapa-do-monorepo-e-as-quatro-camadas-de-atuação).

O diretório [`config/`](./config) contém o *schema* e os valores predefinidos das *feature flags*
partilhadas por todos os componentes.

---

## 🚀 Quickstart (placeholder — preenchido nos passos seguintes)

```bash
# 1. Copiar a configuração de exemplo (monitorização vem DESLIGADA)
cp config/feature_flags.yaml config/feature_flags.local.yaml

# 2. (a implementar) Arrancar o stack de desenvolvimento
# docker compose -f infra/docker/docker-compose.yml up

---

## 🏢 Operação comercial B2B (Prompt 12)

- **Onboarding de tenant** — `POST /api/v1/tenants` (admin+MFA, opt-in
  `FCF_TENANT_PROVISIONING_ENABLED=1`) ou CLI
  `infra/scripts/fcf-provision-tenant.sh`: novo `client_id` nasce em política
  `observe` (INV-1/INV-5), com referência KMS dedicada, utilizador `admin`
  inicial e guia no Dashboard (*Onboarding Comercial*) que gera o comando do
  primeiro `fcf-agent`.
- **Licenciamento/planos/quotas** — `standard`/`pro`/`enterprise` (agentes,
  retenções, módulos *Core Defense/Deception/ML Scoring/Forensics Pro*) com
  gates na API e verificação **offline Ed25519** para on-premise
  (`FCF_LICENSE_PUBLIC_KEY_HEX`).
- **Relatório Executivo &amp; Compliance** — Dashboard (*Relatório Executivo*):
  incidentes bloqueados, cobertura de ativos, consentimentos LGPD/GDPR,
  integridade da cadeia de custódia e SLA/MTTR; exportável HTML/PDF.
- **Docs de go-live**: [`DEPLOYMENT.md`](./DEPLOYMENT.md) (modelos SaaS/on-prem,
  quotas, checklist) e [`SECURITY.md`](./SECURITY.md) (modelo de ameaças,
  matriz de responsabilidades RACI, separação jurídica por edição).

```

---

## 🤝 Contribuir

Ver [`CONTRIBUTING.md`](./CONTRIBUTING.md). Regra de ouro: **nenhum PR que ative monitorização por
predefinição será aceite.**
