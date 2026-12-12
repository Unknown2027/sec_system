# ============================================================
# FCF API — multi-stage: builder → distroless non-root
# Contexto de build: raiz do repo (paths api/...)
# ============================================================
FROM golang:1.25-alpine AS builder

WORKDIR /src

COPY api/go.mod api/go.sum ./
RUN go mod download

COPY api/migrations ./migrations
COPY api/cmd ./cmd
COPY api/internal ./internal

ARG IMAGE_TAG=latest
RUN CGO_ENABLED=0 GOFLAGS=-mod=readonly GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w -X main.Version=${IMAGE_TAG}" -o /fcf-api ./cmd/fcf-api

FROM gcr.io/distroless/static:nonroot

COPY --from=builder /fcf-api /usr/local/bin/fcf-api
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

USER nonroot:nonroot

EXPOSE 8086
EXPOSE 9090

ENV FCF_ENV=production \
    FCF_METRICS_ADDR=:9090 \
    FCF_LOG_FORMAT=json \
    FCF_OTEL_ENABLED=true

ENTRYPOINT ["/usr/local/bin/fcf-api"]