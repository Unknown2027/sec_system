#!/usr/bin/env bash
# Verificação de integridade do binário + update assinado (Prompt 6, Req. 4).
#
# Uso:
#   ./verify-integrity.sh <binário> <SHA256SUMS> [chave-pública-ed25519	pubkey.pem]
#   ./verify-integrity.sh --generate <binário> <saída-SHA256SUMS>
#
# Gates:
#   1. SHA-256 confere com o ficheiro SHA256SUMS distribuído (integridade).
#   2. Se `openssl` e a chave pública estiverem presentes, verifica a
#      assinatura Ed25519 do SHA256SUMS (autenticidade do update).
#   3. Em qualquer falha: exit != 0 (o serviço/systemd ExecStartPre aborta).
set -euo pipefail

die() { echo "verify-integrity: ERRO: $*" >&2; exit 1; }

if [[ "${1:-}" == "--generate" ]]; then
  BIN="${2:?binário}" ; OUT="${3:?saída SHA256SUMS}"
  [[ -f "$BIN" ]] || die "binário não existe: $BIN"
  ( cd "$(dirname "$BIN")" && sha256sum "$(basename "$BIN")" > "$OUT" )
  echo "SHA256SUMS gerado: $OUT"
  cat "$OUT"
  exit 0
fi

BIN="${1:?binário}"; SUMS="${2:?SHA256SUMS}"; PUBKEY="${3:-}"
[[ -f "$BIN" ]]  || die "binário não existe: $BIN"
[[ -f "$SUMS" ]] || die "SHA256SUMS não existe: $SUMS"

# 1) Integridade (SHA-256) — resolve caminhos relativos ao diretório do sums.
SUMS_DIR="$(cd "$(dirname "$SUMS")" && pwd)"
BIN_DIR="$(cd "$(dirname "$BIN")" && pwd)"
if [[ "$BIN_DIR" != "$SUMS_DIR" ]]; then
  # Sums referencia o binário pelo nome-base: verifica a partir do dir do binário.
  if ! ( cd "$BIN_DIR" && sha256sum -c "$SUMS" >/dev/null 2>&1 ); then
    die "integridade FALHOU (SHA-256 não confere) — update rejeitado"
  fi
else
  if ! ( cd "$SUMS_DIR" && sha256sum -c "$(basename "$SUMS")" >/dev/null 2>&1 ); then
    die "integridade FALHOU (SHA-256 não confere) — update rejeitado"
  fi
fi

# 2) Autenticidade (assinatura Ed25519 do SHA256SUMS), quando configurada.
SIG="$SUMS.sig"
if [[ -n "$PUBKEY" && -f "$PUBKEY" && -f "$SIG" ]]; then
  command -v openssl >/dev/null 2>&1 || die "openssl necessário para verificar assinatura"
  if openssl pkeyutl -verify -pubin -inkey "$PUBKEY" -rawin \
       -in "$SUMS" -sigfile "$SIG" >/dev/null 2>&1; then
    echo "assinatura Ed25519 válida (SHA256SUMS autêntico)"
  else
    die "assinatura Ed25519 INVÁLIDA — update rejeitado"
  fi
elif [[ -n "$PUBKEY" ]]; then
  echo "aviso: chave pública ou .sig ausente; só a integridade SHA-256 foi verificada" >&2
fi

echo "OK: $BIN íntegro"
