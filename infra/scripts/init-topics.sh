#!/usr/bin/env bash
# init-topics.sh — cria os tópicos FCF no broker (idempotente).
# Corre como serviço `kafka-init` no compose prod. Requer kafka CLI.
set -euo pipefail

BOOTSTRAP="${KAFKA_BOOTSTRAP:-kafka:9094}"
PARTITIONS="${KAFKA_PARTITIONS:-6}"
REPLICAS="${KAFKA_REPLICATION_FACTOR:-1}"

# config de cliente SASL_SSL (montada em /etc/kafka/client.properties)
CLIENT_CONFIG="${KAFKA_CLIENT_CONFIG:-/etc/kafka/client.properties}"

for topic in telemetry.raw telemetry.correlated decisions forensics.artifacts; do
  echo ">> tópico ${topic} (partitions=${PARTITIONS} replicas=${REPLICAS})"
  kafka-topics.sh --bootstrap-server "${BOOTSTRAP}" \
    --command-config "${CLIENT_CONFIG}" \
    --create --if-not-exists \
    --topic "${topic}" \
    --partitions "${PARTITIONS}" \
    --replication-factor "${REPLICAS}"
done

echo "tópicos prontos."
