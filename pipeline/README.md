# /pipeline — Pipeline de Dados

**Responsabilidade:**
- Ingestão de eventos brutos do perímetro do cliente.
- Normalização e enriquecimento (contextos, reputação, alvos).
- Streaming para `/ml` e `/core`.

## Fluxo

```
bruto → validar → normalizar → enriquecer → stream (Kafka/Kinesis)
```

## Etapas

1. **Validar** — verificar formato, origem e permissões do evento.
2. **Normalizar** — mapear campos para o modelo de evento canónico (`core/event`).
3. **Enriquecer** — adicionar contexto (IP, geolocalização, reputação do alvo) e filtrar se flags estiverem ativas.
4. **Stream** — publicar para `/ml` (anomalia) e `/core` (decisão).

## Interação com flags

- Se `monitoring.*.enabled == false`, o evento **não entra** no pipeline (filtrado no ingestor).
- Se `behavioral_analysis.enabled == true`, o evento passa para `/ml` para scoring.
- Sempre que um evento chega ao pipeline, o `core` registra a entrada no *audit-decision log*.
