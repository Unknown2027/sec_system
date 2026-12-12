#!/usr/bin/env bash
# fcf-provision-tenant.sh — CLI de provisionamento de tenant (Prompt 12).
#
# Cria um tenant comercial via POST /api/v1/tenants (admin+MFA do tenant
# operador; requer FCF_TENANT_PROVISIONING_ENABLED=1 na API) e imprime o
# comando de instalação do primeiro fcf-agent. Segredos só via ambiente.
#
# Uso:
#   FCF_API_URL=https://fcf.example.com FCF_OPERATOR_TOKEN=<jwt-admin-mfa> \
#     infra/scripts/fcf-provision-tenant.sh --client-id acme-corp --plan pro
set -euo pipefail

API_URL="${FCF_API_URL:-http://127.0.0.1:8086}"
TOKEN="${FCF_OPERATOR_TOKEN:-}"
CLIENT_ID="" NAME="" PLAN="standard" EDITION="standard_b2b" ADMIN_SUBJECT="admin"
CORE_ENDPOINT="${FCF_CORE_ENDPOINT:-127.0.0.1:50051}"

while [ $# -gt 0 ]; do
  case "$1" in
    --client-id) CLIENT_ID="$2"; shift 2;;
    --name) NAME="$2"; shift 2;;
    --plan) PLAN="$2"; shift 2;;
    --edition) EDITION="$2"; shift 2;;
    --admin-subject) ADMIN_SUBJECT="$2"; shift 2;;
    --core-endpoint) CORE_ENDPOINT="$2"; shift 2;;
    -h|--help) sed -n '2,12p' "$0"; exit 0;;
    *) echo "opção desconhecida: $1" >&2; exit 2;;
  esac
done

[ -n "$CLIENT_ID" ] || { echo "erro: --client-id obrigatório" >&2; exit 2; }
[ -n "$TOKEN" ] || { echo "erro: FCF_OPERATOR_TOKEN (JWT admin+MFA) obrigatório" >&2; exit 2; }

command -v curl >/dev/null || { echo "erro: curl necessário" >&2; exit 2; }
command -v python3 >/dev/null || { echo "erro: python3 necessário (JSON)" >&2; exit 2; }

PAYLOAD=$(python3 -c '
import json,sys
print(json.dumps({
  "client_id": sys.argv[1], "name": sys.argv[2], "plan_code": sys.argv[3],
  "edition": sys.argv[4], "admin_subject": sys.argv[5], "core_endpoint": sys.argv[6],
}))' "$CLIENT_ID" "$NAME" "$PLAN" "$EDITION" "$ADMIN_SUBJECT" "$CORE_ENDPOINT")

echo ">> POST ${API_URL}/api/v1/tenants (client_id=${CLIENT_ID} plan=${PLAN} edition=${EDITION})"
RESP=$(curl -sS -X POST "${API_URL}/api/v1/tenants" \
  -H "Authorization: Bearer ${TOKEN}" -H "Content-Type: application/json" \
  -d "$PAYLOAD")
echo "$RESP" | python3 -c '
import json,sys
d=json.load(sys.stdin)
if "error" in d:
    print("erro da API:", d["error"], file=sys.stderr); sys.exit(1)
t=d.get("tenant",{})
print(f"tenant={t.get(\"client_id\")} kms_ref={t.get(\"kms_ref\")} edition={t.get(\"edition\")}")
print("automation_level:", d.get("automation_level"))
print("--- comando do primeiro agente ---")
print(d.get("install_command",""))
for s in d.get("next_steps",[]):
    print(" -", s)
'
