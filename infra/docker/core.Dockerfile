# ============================================================
# FCF Core — multi-stage: rust builder → distroless non-root
# Contexto de build: raiz do repo (paths core/...)
# ============================================================
FROM rust:1.85-alpine AS builder

# tonic-build/protoc precisam de protoc no builder
RUN apk add --no-cache protoc protobuf-dev musl-dev build-base

WORKDIR /src

COPY core/Cargo.toml core/Cargo.lock* ./
COPY core/build.rs ./
COPY core/proto ./proto
COPY core/config ./config

# Camadas de deps em cache: compila um stub só com deps via cargo fetch
RUN mkdir -p src && echo 'fn main(){}' > src/main.rs \
 && echo '' > src/lib.rs \
 && cargo build --release --offline 2>/dev/null || cargo fetch

COPY core/src ./src
COPY core/decision_log ./decision_log 2>/dev/null || true
COPY core/tests ./tests 2>/dev/null || true

RUN CGO_ENABLED=0 cargo build --release --bin fcf-core \
 && strip target/release/fcf-core \
 && cp target/release/fcf-core /fcf-core

FROM gcr.io/distroless/static:nonroot

COPY --from=builder /fcf-core /usr/local/bin/fcf-core
COPY --from=builder /src/config /etc/fcf/core-config

USER nonroot:nonroot

EXPOSE 50051
EXPOSE 9090

ENV FCF_CORE_BIND_ADDR=0.0.0.0:50051 \
    FCF_METRICS_ADDR=:9090 \
    FCF_LOG_FORMAT=json \
    RUST_LOG=info

ENTRYPOINT ["/usr/local/bin/fcf-core"]