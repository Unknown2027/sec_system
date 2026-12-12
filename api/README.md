# /api — Control Plane (Passo 6)

REST (Go stdlib) sobre `fcf-core` gRPC e JSONL forenses do Core.
**Zero segredos hardcoded** — tudo via ambiente; sem configuração, falha fechado.

## Arranque

```bash
export FCF_JWT_SECRET=...            # HS256 dos JWT de acesso (IdP)
export FCF_LEGAL_ED25519_SEED=<hex32> # chave de emissão dos tokens legais
export FCF_DECISION_HMAC_KEY=...     # mesma chave do Core (token per-ação)
export CORE_GRPC_ADDR=127.0.0.1:50051 # opcional; vazio = fail-closed
export FCF_FORENSICS_STORE=forensics/store # store Rust fcf-forensics (Passo 8; preferido)
export FCF_FORENSICS_DIR=core/decision_log # JSONL do Core (fallback; também deteta o store Rust)
export FCF_API_ADDR=:8086
go run ./cmd/fcf-api
```

## Persistência PostgreSQL (multi-tenancy)

Sem `FCF_DATABASE_URL`, a API usa `MemoryStore` (dev/testes). Em produção
(`FCF_ENV=production`) a ausência de `FCF_DATABASE_URL` é **fatal**
(fail-closed: nunca estado volátil em produção). Com a URL definida,
`PostgresStore` (pgx/v5) aplica as migrações versionadas de
`api/migrations/` (formato `golang-migrate`, `schema_migrations`,
idempotente, advisory lock) e persiste todas as tabelas
(`tenants, users, postures, optins, protected_assets, canaries, approvals,
legal_tokens, pending_actions, incidents, audit_log, agents`).
Queries 100% parametrizadas; `audit_log` é append-only (trigger +
`REVOKE`), encadeado por SHA-256 **por tenant** sob
`pg_advisory_xact_lock`. Serviço Postgres (com healthcheck) em
`infra/kafka/docker-compose.yml`: `docker compose up -d postgres`.
`users`/`incidents`/`agents` têm schema provisionado mas ainda sem
endpoints (contrato HTTP atual inalterado).

## Endpoints

| Método | Path | Papéis | Notas |
|---|---|---|---|
| GET/PUT | `/api/v1/posture` | qualquer / `admin,soc_analyst` | `observe|dry_run|auto_contain` |
| GET/PUT | `/api/v1/optins[/{ueba,dlp,network_traffic}]` | qualquer / `admin,soc_analyst` | `enabled` exige `consent_record_ref` válido (INV-1) |
| GET | `/api/v1/flags/feature_flags` | qualquer | snapshot compatível com `config/feature_flags.schema.json` |
| GET/POST/DELETE | `/api/v1/protected-assets` | qualquer / `admin` | ativos críticos imunes a contenção |
| GET/POST/DELETE | `/api/v1/canaries[/{id}]` | qualquer / `admin,soc_analyst` | honeypots/canaries ativos |
| POST | `/api/v1/policy/evaluate` | `soc_analyst,incident_responder,admin` | regras declarativas + TTL; `observe` não executa |
| POST | `/api/v1/approvals` | `soc_analyst,legal_approver` | **regra de 4 olhos** (2 sujeitos distintos) |
| POST | `/api/v1/legal/tokens` | `legal_approver,admin` | token Ed25519: caso, janela, jurisdição, técnicas, `scope_allowlist` CIDR |
| POST | `/api/v1/actions` | `incident_responder,soc_analyst,admin` | Gate Jurídico p/ contra-ofensiva; despacha ao Core (`auto_contain`) |
| POST | `/api/v1/kill-switch` | `admin,incident_responder,legal_approver` | revoga token(s) + `RollbackAction` no Core |
| GET | `/api/v1/forensics/cases` | `forensic_investigator` ou `admin`+MFA | por `client_id` |
| GET | `/api/v1/forensics/verify-chain` | idem | `VerifyChainOfCustody` local sobre os JSONL |
| POST | `/api/v1/forensics/export` | idem | Evidence Bundle selado; exige `reason` (auditoria) |
| GET | `/api/v1/audit` | `admin,forensic_investigator` | log encadeado por hash do tenant |

Isolamento estrito: todo o acesso é derivado do `client_id` do JWT;
qualquer `client_id` divergente no pedido é recusado (403) e auditado.

## Segurança

- JWT HS256 verificado com tempo constante (algoritmo fixo, sem `none`);
  sem `FCF_JWT_SECRET` tudo rejeita. RBAC exato por papel, sem herança.
- Token legal: Ed25519 (`FCF_LEGAL_ED25519_SEED`); a API deriva o token
  per-ação HMAC que o Core valida (`legal|case|action|target|exp`, chave
  `FCF_DECISION_HMAC_KEY`) — interop verificada contra `core/src/action.rs`.
- `/forensics` (Passo 8) já tem serviço executável Rust (`fcf-forensics`): a API lê
  preferencialmente o seu store (`FCF_FORENSICS_STORE` — `cases.jsonl`/`items.jsonl`/
  `chain.jsonl`), mapeando para os DTOs existentes (campos novos opcionais:
  `incident_id`, `evidence_ids`, `provenance`, `kind`, `simulation`, `evidence_hash_sha512`;
  na cadeia: `source`, `head_hash`, `tampered_seq`) e verificando a cadeia byte-a-byte como
  o Rust (prev_hash desde o génesis, `SHA256(prev||"|"||canonical)` e Ed25519 — adulteração
  acusada com o `seq` exato). Sem store Rust, faz fallback transparente para
  `forensic_requests.jsonl`/`actions.jsonl` do audit sink do Core. Sempre filtrado pelo
  tenant do chamador.

## Testes

```bash
go test ./...   # isolamento, ativo protegido, 4-olhos+token, kill-switch, RBAC forense, store Rust (precedência/fallback/cadeia@seq)
# Integração PostgreSQL (opcional):
FCF_TEST_DATABASE_URL='postgres://fcf:fcf-dev-password@localhost:5432/fcf?sslmode=disable' go test ./internal/store/ -run TestPostgres -v
```
