# FCF — Deployment &amp; Operação Comercial (SaaS / On-Premise licenciado)

Guia de deploy, onboarding de clientes e operação do FCF em modo comercial
multi-tenant (Prompt 12). Para o modelo de ameaças e responsabilidades ver
[`SECURITY.md`](./SECURITY.md); para a visão sistémica ver
[`ARCHITECTURE.md`](./ARCHITECTURE.md).

## 1. Modelos de entrega

| Modelo | Quem opera | Licença | Camada 3 |
|---|---|---|---|
| **SaaS multi-tenant** | fornecedor | plano por tenant na BD (`tenant_plans`), gates na API | apenas `enterprise_defense`/`authorized_gov` |
| **On-Premise licenciado** | cliente (infra própria) | token Ed25519 offline (`FCF_LICENSE_PUBLIC_KEY_HEX` verifica; sem rede) | idem, por edição do tenant |

A **edição comercial por omissão é `standard_b2b`**: a Camada 3
(contra-ofensiva externa / "hack back") **não é exposta** — a API recusa
emitir tokens legais e despachar ações Camada 3 (403 auditado) e o Core
volta a verificar (`hack_back_allowed_by_edition`). Builds B2B podem
excluir a Camada 3 da compilação: `cargo build --no-default-features
--features ml-onnx` (sem a feature `hack-back`).

## 2. Pré-requisitos por ambiente

- Segredos **só por ambiente** (nunca no repo): `FCF_JWT_SECRET` (ou OIDC/JWKS),
  `FCF_LEGAL_ED25519_SEED`, `FCF_DECISION_HMAC_KEY`, `FCF_DATABASE_URL`
  (obrigatória em produção), `FCF_AUTH_TOKEN`, `FCF_FORENSICS_BYOK_KEY`,
  `FCF_INTEGRATIONS_KEY`, POSTGRES/Kafka/MinIO (ver `infra/README.md`).
- Prompt 12: `FCF_TENANT_PROVISIONING_ENABLED=1` (onboarding via API),
  `FCF_LICENSE_ED25519_SEED` (emitir licenças) e/ou
  `FCF_LICENSE_PUBLIC_KEY_HEX` (verificar licenças offline, on-premise).
- TLS: `infra/scripts/gen-tls.sh` (CA + mTLS Kafka/Core) e reverse-proxy
  Caddy/Traefik (Prompt 11).

## 3. Arranque (Compose, dev→staging)

```bash
export POSTGRES_PASSWORD=... KAFKA_PASSWORD=... FCF_JWT_SECRET=... \
       FCF_LEGAL_ED25519_SEED=... FCF_DECISION_HMAC_KEY=... \
       FCF_FORENSICS_BYOK_KEY=... FCF_AUTH_TOKEN=... \
       FCF_FORENSICS_AUTH_TOKEN=... MINIO_ROOT_PASSWORD=... \
       FCF_TENANT_PROVISIONING_ENABLED=1 FCF_LICENSE_ED25519_SEED=...
infra/scripts/gen-tls.sh
docker compose -f infra/docker-compose.prod.yml up -d --build
```

Serviços: Caddy (TLS), dashboard, api, core, pipeline, forensics, Kafka
(SASL_SSL+mTLS), PostgreSQL, MinIO (Object Lock), otel-collector,
prometheus. Kubernetes/Terraform: ver `infra/README.md` (Helm

## 4. Onboarding de um cliente (passo-a-passo)

1. **Operador SaaS** (admin+MFA do tenant operador) provisiona o cliente —
   pelo Dashboard (*Onboarding Comercial*) ou pela CLI:

   ```bash
   FCF_API_URL=https://fcf.example.com FCF_OPERATOR_TOKEN=<jwt-admin-mfa> \
     infra/scripts/fcf-provision-tenant.sh \
     --client-id acme-corp --name "ACME Lda" --plan pro \
     --edition standard_b2b --admin-subject ciso@acme
   ```

   O tenant nasce com: postura **`observe`** (INV-1/INV-5 — nunca executa),
   referência KMS dedicada `alias/fcf/<client_id>/kms` (nunca material de
   chave), utilizador `admin` inicial (MFA) e plano escolhido.

2. **Cliente** entra no Dashboard com o admin inicial (conclui MFA no IdP),
   revê Postura &amp; Opt-in (jurisdição, ativos protegidos) — tudo opt-in.
3. **Primeiro agente**: copiar o comando gerado (Dashboard passo 4 ou saída
   da CLI), gerar `config/agent.yaml` com o `client_id`, instalar e confirmar
   telemetria em *Agentes*. Só depois rever a postura (observe→dry_run→auto_contain).
4. **Licença (on-premise)**: o fornecedor emite
   `POST /api/v1/tenants/{client_id}/license` (Ed25519, TTL configurável);
   o cliente verifica **offline** com a chave pública do fornecedor
   (`FCF_LICENSE_PUBLIC_KEY_HEX`). Licença inválida/expirada ⇒ gates de
   módulo recusam (fail-closed quando enforced).

### Planos e quotas (catálogo)

| Plano | Agentes ativos | Retenção auditoria | Retenção forensics | Módulos |
|---|---|---|---|---|
| `standard` | 25 | 365 d | 90 d | Core Defense |
| `pro` | 100 | 730 d | 180 d | + Deception, ML Scoring |
| `enterprise` | 1000 | 2555 d (7 anos) | 365 d | + Forensics Pro |

Quotas gravadas em `tenant_plans` (migração `000002`). Gates enforced na API:
`deception` (canaries/tarpits), `ml_scoring` (score ignorado sem módulo),
`forensics_pro` (export/dossier). Tenants legados sem registo/plano mantêm o
comportamento histórico (não-enforced) até serem provisionados — ver
`SECURITY.md` (limitação assumida).

## 5. Operação contínua

- **Observabilidade** (Prompt 11): `/metrics` Prometheus, logs JSON,
  spans OTLP/HTTP em todos os serviços; healthchecks Docker/K8s.
- **Relatório Executivo &amp; Compliance** (Dashboard → *Relatório Executivo*):
  incidentes contidos/resolvidos, MTTR, cobertura de agentes vs quota,
  consentimentos LGPD/GDPR, integridade da cadeia de custódia, SLA. Exporta
  HTML (`GET /api/v1/reports/executive?format=html`) e PDF via impressão.
- **Kill-switch**: revoga tokens legais + RollbackAction no Core (auditado).
- **Retenção**: aplicar as políticas do plano (auditoria/forensics) via
  jobs externos sobre PostgreSQL/MinIO Object Lock — o enforcement de
  *purga* é responsabilidade do operador (ver matriz em `SECURITY.md`).

## 6. Checklist de Go-Live (por cliente)

- [ ] Segredos gerados fora do repo; `FCF_ENV=production` (BD obrigatória, HS256 dev desligado)
- [ ] Provisionamento (`FCF_TENANT_PROVISIONING_ENABLED`) e chaves de licença definidos
- [ ] TLS/mTLS gerados (`gen-tls.sh`) e validados (Kafka SASL_SSL, Core TLS)
- [ ] Tenant criado em `observe`; admin inicial com MFA concluído no IdP
- [ ] Ativos críticos marcados como protegidos; jurisdição escolhida (LGPD/GDPR/NIS2)
- [ ] Opt-ins (UEBA/DLP/rede) com consentimento registado — ou desligados
- [ ] Primeiro agente a reportar; inventário em *Agentes* dentro da quota
- [ ] Cadeia de custódia verificada (`/forensics/verify-chain` válido)
- [ ] Relatório executivo gerado e revisto; alertas SIEM testados
- [ ] Backups PG + MinIO Object Lock testados; runbook de kill-switch conhecido

## 7. Troubleshooting mínimo

| Sintoma | Causa provável | Ação |
|---|---|---|
| `403 provisionamento desativado` | `FCF_TENANT_PROVISIONING_ENABLED` | definir `=1` e reiniciar a API |
| `403 módulo … não habilitado` | plano sem o módulo | `PUT /tenants/{id}/plan` ou emitir nova licença |
| `403 edição … não expõe a Camada 3` | tenant `standard_b2b` | esperado; Camada 3 só com parecer jurídico + edição própria |
| Agente não aparece | Core sem registo / client_id divergente | confirmar `config/agent.yaml` e `GET /agents` |

`infra/helm/fcf`, módulos `infra/terraform`).
