#!/usr/bin/env bash
# gen-tls.sh — gera CA + certificados mTLS para Kafka (SASL_SSL), Core gRPC
# e reverse-proxy (Caddy). Idempotente: rerun regera apenas se faltar ficheiro
# (usar --force para regenerar tudo).
#
# Uso:
#   infra/scripts/gen-tls.sh [--force]
#
# Saída (infra/docker/tls/, gitignored via *.pem/*.p12 no .dockerignore):
#   ca.crt/ca.key, kafka.p12 (keystore), kafka-truststore.p12,
#   core-tls.crt/core-tls.key, ca.crt (partilhado pipeline/api/agent)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${ROOT}/infra/docker/tls"
mkdir -p "${OUT}"

FORCE=0
[ "${1:-}" = "--force" ] && FORCE=1

gen() { # gen <ficheiro> <comando...>
  local f="$1"; shift
  if [ -e "${OUT}/${f}" ] && [ "${FORCE}" -ne 1 ]; then return 0; fi
  echo ">> ${f}"
  "$@"
}

# CA raiz (se não existir)
if [ ! -f "${OUT}/ca.key" ] || [ "${FORCE}" -eq 1 ]; then
  openssl req -x509 -newkey rsa:4096 -nodes \
    -keyout "${OUT}/ca.key" -out "${OUT}/ca.crt" -days 3650 \
    -subj "/CN=FCF Local CA/O=FCF" 2>/dev/null
fi

# --- Kafka broker (SAN: kafka) ---
gen kafka.key openssl req -newkey rsa:2048 -nodes \
  -keyout "${OUT}/kafka.key" -subj "/CN=kafka" 2>/dev/null
gen kafka.crt openssl x509 -req -in <(openssl req -new -key "${OUT}/kafka.key" -subj "/CN=kafka" 2>/dev/null) \
  -CA "${OUT}/ca.crt" -CAkey "${OUT}/ca.key" -CAcreateserial \
  -days 825 -sha256 -out "${OUT}/kafka.crt" \
  -extfile <(printf "subjectAltName=DNS:kafka,DNS:localhost,IP:127.0.0.1\n") 2>/dev/null

# keystore PKCS12 para o broker (password via env ou default dev)
KAFKA_KS_PWD="${KAFKA_KEYSTORE_PASSWORD:-fcf-dev-keystore}"
gen keystore.p12 openssl pkcs12 -export \
  -in "${OUT}/kafka.crt" -inkey "${OUT}/kafka.key" \
  -name kafka -out "${OUT}/keystore.p12" -passout "pass:${KAFKA_KS_PWD}" 2>/dev/null
gen truststore.p12 openssl pkcs12 -export \
  -in "${OUT}/ca.crt" -name ca -out "${OUT}/truststore.p12" \
  -passout "pass:${KAFKA_KS_PWD}" 2>/dev/null

# --- Core gRPC (SAN: core) ---
gen core.key openssl req -newkey rsa:2048 -nodes \
  -keyout "${OUT}/core.key" -subj "/CN=core" 2>/dev/null
gen core.crt openssl x509 -req -in <(openssl req -new -key "${OUT}/core.key" -subj "/CN=core" 2>/dev/null) \
  -CA "${OUT}/ca.crt" -CAkey "${OUT}/ca.key" -CAcreateserial \
  -days 825 -sha256 -out "${OUT}/core.crt" \
  -extfile <(printf "subjectAltName=DNS:core,DNS:localhost,IP:127.0.0.1\n") 2>/dev/null

echo "TLS gerado em ${OUT} (CA: ca.crt). Em produção usar CA interna/PKI do ambiente."
ls -1 "${OUT}"
