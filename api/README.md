# /api — Control Plane REST/gRPC

**Responsabilidade:**
- Autenticação, autorização e gestão das feature flags.
- API pública para clientes (dashboard, agentes, pipelines).
- Auditoria de chamadas (request/response logs).

## Endpoints (exemplo)

| Método | Path | Função |
|--------|------|--------|
| POST | `/api/v1/flags/update` | Alterar flags (inclui `hack_back` com token) |
| GET  | `/api/v1/flags/status` | Estado atual das flags |
| POST | `/api/v1/decisions` | Registrar decisão (audit) |
| DELETE | `/api/v1/ledger/<id>` | Revogar reversibilidade de uma resposta |

## Segurança

- Tokens OAuth2/JWT com scopes limitados.
- `hack_back` exige `token_required: true` + `require_legal_authorization: true` + `scope_allowlist`.
- Todas as requisições são logradas (request/response) e armazenadas no *audit* sink do núcleo.

## Integração

O control plane é consumido por `/dashboard` e `/agents`. Qualquer mudança de flag deve passar por um PR que atualiza o schema e o YAML.
