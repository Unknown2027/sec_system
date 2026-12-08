# /agent — Agente/Sensores de Endpoint (Rust)
> **Nota:** esta pasta (`/agents`) é um marcador histórico. A implementação real vive em
> [`/agent`](../agent/README.md); este ficheiro espelha a sua documentação por compatibilidade.


Agente **leve e multiplataforma** (Linux/Windows/macOS) que recolhe eventos de
sistema e os envia ao Core via o **schema normalizado do Passo 2**
(`fcf_core::NormalizedEvent` = tonic RHOType.of`).

## Sensores

| Sensor | Método | Evento (`kind`) | Gating |
|--------|--------|-----------------|--------|
| Processos | `collect_system_telemetry()` | `process_anomaly` + `endpoint_heartbeat` | — |
| Rede | `collect_network_telemetry()` | `network_traffic` (rx/tx por interface) | flag `monitoring.network_traffic` (opt-in) |
| Ficheiros | `collect_file_telemetry()` | `file_change` (`created`/`modified`) | `watch_paths` configurados |
| UEBA | `collect_ueba_telemetry()` | `ueba_behavioral_event` | flag `monitoring.ueba` **e** consentimento (INV-1) |

`collect_all()` agrega processos + rede + ficheiros num único ciclo.

## Envio para o Core

- Cliente gRPC `tonic` (`CoreDecisionServiceClient::handle_normalized_event`).
- Sem ligação ao Core, o agente opera em **log-only (dry-run)** — nunca falha o ciclo.
- Endpoint predefinido: `http://[::1]:50051` (ver `core/src/grpc_server.rs`).

## Executar

```bash
cd agent
cp config/agent.yaml config/agent.local.yaml   # monitorização fica DESLIGADA
cargo run -- config/agent.local.yaml
```

## Build / testes

```bash
cd agent
cargo build
cargo test
```

## Estrutura

```
src/config.rs   # AgentConfig (agent_id, client_id, consent_ref, core_endpoint,
                #             poll_interval_secs, watch_paths, feature_flags)
src/lib.rs      # AgentState + can_monitor_ueba()/can_monitor_dlp() (gates INV-1)
src/sensors.rs  # EndpointSensorEngine + FileSensor (polling leve com std::fs)
src/sender.rs   # EventSender (gRPC tonic + fallback log-only)
src/main.rs     # loop de recolha/envio
tests/          # testes de contrato (incl. opt-in UEBA/rede e sensor de ficheiros)
```

## Invariantes

- **INV-1**: sem flag `true` + consentimento, nenhum sensor de utilizador recolhe.
- **INV-5**: todas as flags de monitorização nascem `false` em `config/agent.yaml`.

## Multiplataforma

`sysinfo` + `std::fs` cobrem Linux/Windows/macOS sem runtime externo. O binário
não tem dependências de runtime pesadas (apenas tokio/tonic para gRPC).
