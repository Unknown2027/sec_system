# ============================================================
# FCF Pipeline — multi-stage: go builder → distroless non-root
# Contexto de build: raiz do repo (go.mod em pipeline/kafka)
# ============================================================
FROM golang:1.25-alpine AS builder

WORKDIR /src

COPY pipeline/kafka/go.mod pipeline/kafka/go.sum ./
RUN go mod download

COPY pipeline/kafka/ ./

RUN CGO_ENABLED=0 GOFLAGS=-mod=readonly GOOS=linux GOARCH=amd64 \
    go build -ldflags="-s -w" -o /fcf-pipeline .

FROM gcr.io/distroless/static:nonroot

COPY --from=builder /fcf-pipeline /usr/local/bin/fcf-pipeline
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

USER nonroot:nonroot

EXPOSE 9090

ENV FCF_METRICS_ADDR=:9090 \
    FCF_LOG_FORMAT=json

ENTRYPOINT ["/usr/local/bin/fcf-pipeline"]