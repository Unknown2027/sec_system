#!/usr/bin/env bash
# init-minio-worm.sh — cria bucket WORM/Object-Lock para forensics no MinIO.
# Corre como serviço `minio-init` no compose prod (imagem minio/mc).
# Object Lock GOVERNANCE por omissão (FCF_FORENSICS_OBJECT_LOCK).
set -euo pipefail

ALIAS="${MINIO_ALIAS:-fcfminio}"
ENDPOINT="${MINIO_ENDPOINT:-http://minio:9000}"
ACCESS_KEY="${MINIO_ROOT_USER:?MINIO_ROOT_USER obrigatório}"
SECRET_KEY="${MINIO_ROOT_PASSWORD:?MINIO_ROOT_PASSWORD obrigatório}"
BUCKET="${FCF_FORENSICS_S3_BUCKET:-fcf-forensics-worm}"
MODE="${FCF_FORENSICS_OBJECT_LOCK:-GOVERNANCE}"
RETENTION_DAYS="${FCF_FORENSICS_S3_RETENTION_DAYS:-2555}"  # ~7 anos

mc alias set "${ALIAS}" "${ENDPOINT}" "${ACCESS_KEY}" "${SECRET_KEY}"

if ! mc ls "${ALIAS}/${BUCKET}" >/dev/null 2>&1; then
  echo ">> criar bucket ${BUCKET} com Object Lock (${MODE})"
  mc mb --with-lock "${ALIAS}/${BUCKET}"
else
  echo ">> bucket ${BUCKET} já existe; a garantir Object Lock"
  # habilitar lock num bucket existente (idempotente no MinIO)
  mc retention set "${ALIAS}/${BUCKET}" --default "${MODE}" "${RETENTION_DAYS}d" || true
fi

# política de retenção por omissão no bucket
mc retention set "${ALIAS}/${BUCKET}" --default "${MODE}" "${RETENTION_DAYS}d" || \
  echo "aviso: retenção por omissão não aplicada (bucket pode já estar bloqueado)"

echo "bucket WORM pronto: ${ALIAS}/${BUCKET} (lock=${MODE})"
