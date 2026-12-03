# /infra — Infraestrutura (IaC)

**Responsabilidade:**
- Definir ambientes (dev, staging, prod) via Terraform/HCL.
- Docker Compose para desenvolvimento local.
- Helm charts para Kubernetes.
- Secrets management (Vault/secrets).
- CI/CD pipelines (GitHub Actions).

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
