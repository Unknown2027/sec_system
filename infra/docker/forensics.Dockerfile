# ============================================================
# FCF Forensics — multi-stage: rust builder → distroless non-root
# Contexto de build: raiz do repo (paths forensics/...)
# Arranque em produção: `serve-http` (HTTP de ingestão + /metrics).
# ============================================================
FROM rust:1.85-alpine AS builder

RUN apk add --no-cache musl-dev build-base

WORKDIR /src

COPY forensics/Cargo.toml forensics/Cargo.lock* ./
COPY forensics/src ./src

# feature `kafka` só quando librdkafka-dev estiver disponível no builder
ARG FCF_FORENSICS_KAFKA=
RUN if [ -n "$FCF_FORENSICS_KAFKA" ]; then \
      apk add --no-cache librdkafka-dev pkgconf; \
      cargo build --release --features kafka --bin fcf-forensics; \
    else \
      cargo build --release --bin fcf-forensics; \
    fi \
 && strip target/release/fcf-forensics \
 && cp target/release/fcf-forensics /fcf-forensics

FROM gcr.io/distroless/static:nonroot

COPY --from=builder /fcf-forensics /usr/local/bin/fcf-forensics

USER nonroot:nonroot

EXPOSE 9091
EXPOSE 8087

ENV FCF_FORENSICS_HTTP_BIND=0.0.0.0:8087 \
    FCF_METRICS_ADDR=:9091 \
    FCF_LOG_FORMAT=json \
    RUST_LOG=info

ENTRYPOINT ["/usr/local/bin/fcf-forensics"]
CMD ["serve-http"]