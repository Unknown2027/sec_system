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

3. **Resposta ativa ("hack back") é gated.**
   Ações que tocam sistemas **fora do perímetro do cliente** ficam atrás de uma autorização
   legal/jurídica explícita (token assinado + *allowlist* de âmbito). Sem essa autorização o
   subsistema recusa a ação e regista a recusa. Ver [`ARCHITECTURE.md`](./ARCHITECTURE.md#responsabilidade-e-limites-do-hack-back).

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
```

---

## 🤝 Contribuir

Ver [`CONTRIBUTING.md`](./CONTRIBUTING.md). Regra de ouro: **nenhum PR que ative monitorização por
predefinição será aceite.**
