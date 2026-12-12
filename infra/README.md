# /infra — Infraestrutura (IaC)

**Responsabilidade:**
- Definir ambientes (dev, staging, prod) via Terraform/HCL.
- Docker Compose para desenvolvimento local.
- Helm charts para Kubernetes.
- Secrets management (Vault/secrets).
- CI/CD pipelines (GitHub Actions).

## Prompt 11 — Infraestrutura de Produção, Segurança de Borda, Observabilidade e CI/CD

### Estrutura

```
infra/
├── docker-compose.prod.yml       # stack completa (Kafka, PG, MinIO, serviços)
├── docker/
│   ├── api.Dockerfile            # Go → distroless non-root
│   ├── core.Dockerfile           # Rust → distroless
│   ├── pipeline.Dockerfile       # Go → distroless
│   ├── forensics.Dockerfile      # Rust → distroless (serve-http)
│   ├── dashboard.Dockerfile      # Node build → nginx non-root
│   ├── nginx/dashboard.conf      # CSP, HSTS, X-Content-Type-Options
│   ├── caddy/Caddyfile           # TLS via Caddy (ACME)
│   ├── kafka/                    # client.properties + jaas.conf (SASL_SSL)
│   ├── otelcol/config.yaml       # OpenTelemetry collector
│   └── prometheus/prometheus.yml # scrape de /metrics
├── helm/fcf/                     # Helm chart (values-dev/staging/prod)
├── terraform/                    # módulos VPC/EKS/Postgres/WORM/Secrets
├── scripts/
│   ├── gen-tls.sh                # CA + certs mTLS (Kafka/Core)
│   ├── init-topics.sh            # tópicos Kafka
│   └── init-minio-worm.sh        # bucket WORM/Object Lock
└── kafka/, packaging/            # (pré-existentes)
```

### Deploy rápido (Compose)

```bash
# 1) segredos obrigatórios (fail-closed em :? )
export POSTGRES_PASSWORD=... KAFKA_PASSWORD=... \
       FCF_JWT_SECRET=... FCF_LEGAL_ED25519_SEED=... \
       FCF_DECISION_HMAC_KEY=... FCF_FORENSICS_BYOK_KEY=... \
       FCF_AUTH_TOKEN=... FCF_FORENSICS_AUTH_TOKEN=... \
       KAFKA_KEYSTORE_PASSWORD=... KAFKA_TRUSTSTORE_PASSWORD=... \
       MINIO_ROOT_PASSWORD=...

# 2) TLS local (CA + keystore Kafka mTLS)
infra/scripts/gen-tls.sh

# 3) stack
docker compose -f infra/docker-compose.prod.yml up -d --build
```

Serviços: `reverse-proxy` (Caddy TLS), `dashboard` (nginx), `api` (Go),
`core` (Rust gRPC), `pipeline` (Go/Kafka), `forensics` (Rust serve-http),
`kafka` (SASL_SSL SCRAM-SHA-512 + mTLS), `postgres`, `minio` (Object Lock
GOVERNANCE), `otel-collector`, `prometheus`, `kafka-init`, `minio-init`.

### Observabilidade (req. 4)

Todos os serviços expõem `/metrics` Prometheus e logs JSON estruturados
(`FCF_LOG_FORMAT=json`), com spans OTLP/HTTP best-effort
(`FCF_OTEL_ENABLED=true`, endpoint `otel-collector:4318`):

| Serviço   | Porta métricas | Métricas principais |
|-----------|---------------|---------------------|
| api       | 9090          | http/grpc latência, ações, rollbacks, erros de assinatura |
| core      | 9090          | eventos, ações executadas/revertidas, grpc latência |
| pipeline  | 9090          | eventos recebidos/encaminhados, lag Kafka por tópico, publish |
| agent     | 9092          | eventos enviados, ciclos de recolha, spool pendente |
| forensics | 9091          | ingestões, rejeições, bundles, erros de assinatura |

### Helm (infra/helm/fcf/)

```bash
helm upgrade --install fcf infra/helm/fcf \
  -f infra/helm/fcf/values-dev.yaml \
  --namespace fcf --create-namespace
```

Parametrizado por ambiente via `values.yaml` / `values-dev.yaml`.

### Terraform (infra/terraform/)

Módulos em `modules/` (`vpc`, `eks`, `postgres`, `worm`, `secrets`),
eparametrizados por `environments/{dev,staging,prod}.tfvars.

```bash
cd infra/terraform
terraform init
terraform plan -var-file=environments/prod.tfvars
terraform apply -var-file=environments/prod.tfvars
```

### CI/CD (.github/workflows/ci.yml)

Jobs: Rust (`cargo clippy` + `cargo test`), Go (`go vet` + `go test -race`),
Python (`pytest`), Dashboard (`npm run lint && npm test && npm run build`),
scans (`cargo audit`, `govulncheck`, `npm audit`, `trivy`), E2E
(`tests/e2e/sim_lab_e2e.py`) e build smoke das 5 imagens.

## Arquivos principais

- `terraform/main.tf`
- `docker-compose.yml`
- `helm/` (charts: api, agents, ml, pipeline, core)

## Exemplos de uso

```bash
# Local
cd infra
docker compose up -d

# Prod
terraform init && terraform apply -var="image.tag=v1.0"
```

Todos os segredos devem residir em variáveis de ambiente ou secret managers, nunca no repo (veja `.gitignore`).
