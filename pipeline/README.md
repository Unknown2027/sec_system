# /pipeline — Pipeline de Dados

**Responsabilidade:**
- Ingestão de eventos brutos do perímetro do cliente.
- Normalização e enriquecimento (contextos, reputação, alvos).
- Streaming para `/ml` e `/core`.

## Fluxo (Passo 4)

```
telemetry.raw → validar (allowlist kind/severity/client_id) → encaminhar ao Core (gRPC TLS/mTLS + Bearer)
             → correlação temporal por (client_id, host/src_ip) → telemetry.correlated (incident_id)
decisions (Core) → decisions (auditoria/ML/forensics: decision_id, score, rationale XAI)
forensic_ref presente → forensics.artifacts (registo da decisão associada)
```

## Tópicos Kafka (KRaft, `infra/kafka/docker-compose.yml`)

| Tópico | Conteúdo |
|---|---|
| `telemetry.raw` | eventos brutos dos agentes (JSON, schema estrito) |
| `telemetry.correlated` | cadeias multi-etapa (`CorrelatedIncident` + `incident_id`) |
| `decisions` | decisões do Core para auditoria/ML/`/forensics` |
| `forensics.artifacts` | registo da decisão quando o evento traz `forensic_ref` (publicado por `PublishForensic`; sem ref = no-op) |

```bash
cd infra/kafka && docker compose up -d   # broker KRaft + init-topics (4 tópicos)
cd pipeline/kafka && go run .            # consome telemetry.raw, publica correlated/decisions
```

## Correlação e Threat Intel

- **Kill chain** (`correlator.go`): estágios recon → brute-force → lateral →
  canary → C2 beaconing → exfiltração, em janela temporal (`FCF_CORRELATION_WINDOW_SECS`, default 900s) por `(client_id, host/src_ip)`. Ao atingir ≥3 estágios emite `incident_id`.
- **Threat Intel** (`threatintel.go`): **só** fontes em `FCF_THREAT_INTEL_ALLOWLIST` (hosts CSV) são consultadas — reputação, ASN, prefixo BGP, geo, `abuse@`/CERT. Fora da allowlist = nunca consultado (fail-closed).

## Etapas

1. **Validar** — verificar formato, origem e permissões do evento.
2. **Normalizar** — mapear campos para o modelo de evento canónico (`core/event`).
3. **Enriquecer** — adicionar contexto (IP, geolocalização, reputação do alvo) e filtrar se flags estiverem ativas.
4. **Stream** — publicar para `/ml` (anomalia) e `/core` (decisão).

## Interação com flags

- Se `monitoring.*.enabled == false`, o evento **não entra** no pipeline (filtrado no ingestor).
- Se `behavioral_analysis.enabled == true`, o evento passa para `/ml` para scoring.
- Sempre que um evento chega ao pipeline, o `core` registra a entrada no *audit-decision log*.
