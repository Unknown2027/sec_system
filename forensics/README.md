# /forensics — Perícia Digital, Atribuição e Cadeia de Custódia (Camada 4)

**Responsabilidade:**
- **Selagem criptográfica** de evidências e decisões: SHA-256/512 + *ledger* encadeado +
  armazenamento WORM/BYOK (chaves fora da aplicação, INV-F4).
- **Cadeia de custódia** verificável: cada registo referencia o hash do anterior (INV-F1/F3);
  timestamps UTC epoch-ms com sincronismo NTP (INV-F2).
- **Correlação interna:** MAC/ARP/DHCP/IAM para ligar eventos a dispositivos/utilizadores do cliente.
- **Correlação externa:** trio anti-CGNAT `src_ip + src_port + timestamp_utc_ms`, ASN/abuse,
  análise estática de artefactos OPSEC.
- **Dossier Judicial:** pacote de evidências seladas para responsabilização criminal dentro da lei.

## Contratos consumidos

- Eventos normalizados com campos de rede/perícia (`src_ip`, `src_port`, `timestamp_utc_ms`,
  `mac_address`, `evidence_hash_sha256`) — ver [`core/proto/core.proto`](../core/proto/core.proto).
- Decisões com `decision_signature` e `rationale` (XAI) — a assinatura é produzida na selagem (aqui).

## Estado

Serviço implementado (Passo 8 — Block 8, Etapas 1–5), sem alterar INV-1 a INV-5:

- **Modelo/invariantes** (`src/model.rs`): `EvidenceItem`/`ForensicCase` isolados por
  `client_id` e vinculados a `decision_id`+`incident_id`; proveniência limitada a
  `perimeter`/`deception`/`threat_intel_allowlist`/`active_response_legal` — qualquer outro
  canal (recolha externa ilícita) é recusado na ingestão, fail-closed.
- **Selagem + ledger** (`src/crypto.rs`, `src/chain.rs`, `src/store.rs`): SHA-256/512 no
  instante da ingestão; envelope encryption ChaCha20-Poly1305 (DEK por artefacto embrulhada
  pela KEK BYOK do tenant — `FCF_FORENSICS_BYOK_<CLIENT_ID>` ou `FCF_FORENSICS_BYOK_KEY`;
  sem chave, recusa); blobs WORM `create_new`; ledger append-only por tenant
  `entry_hash = SHA256(prev_hash || canonical)` assinado Ed25519
  (`FCF_FORENSICS_ED25519_SEED`), génesis `fcf-forensics:genesis:v1`; verificação acusa o
  `seq` exato da adulteração. RFC 3161 opcional (vazio em dev, nunca inventado).
- **Atribuição** (`src/attribution.rs`): correlação interna IP→MAC→Host→Conta (ARP/DHCP/IAM
  locais do operador, janela de lease/sessão) e externa com Trio anti-CGNAT
  (100.64.0.0/10), longest-prefix ASN/BGP/geo/abuse. Sem chamadas externas não autorizadas.
- **OPSEC** (`src/opsec.rs`): análise estática (ASCII/UTF-16LE) de PDB, locales, C2, SSH,
  URLs e carteiras — nunca executa o artefacto.
- **Bundle** (`src/bundle.rs`, `FCF-EVIDENCE-BUNDLE/1.0`): alerta de preservação ISP, timeline
  (toque em canary), XAI da decisão, hashes, veredito da cadeia, JSON + STIX 2.1 + PDF com
  hash/assinatura impressos (o PDF **não** é PAdES — a verificação independente é sobre o
  JSON). Marcação explícita de simulação/`dry_run`.

CLI (`src/main.rs`): `serve --file <jsonl>` (tail) ou `--kafka` (feature `kafka`, requer
`librdkafka`), `ingest-file`, `verify-chain`, `bundle <forensic_ref>`, `verify <bundle.json>`.
Store em `FCF_FORENSICS_STORE` (defeito `forensics/store`).

```bash
export FCF_FORENSICS_BYOK_KEY=<hex32>        # dev single-tenant (ou FCF_FORENSICS_BYOK_<CLIENT_ID>)
export FCF_FORENSICS_ED25519_SEED=<hex32>    # assinatura do ledger/bundle
cargo run -- ingest-file decisions.jsonl --store forensics/store
cargo run -- verify-chain --store forensics/store
cargo run -- bundle <forensic_ref> --store forensics/store --out ./out
cargo run -- verify ./out/<ref>.bundle.json
cargo test    # Etapa 5: integridade (adulteração@seq, bundle, WORM, AAD, BYOK, ilícito)
```

A API Go (`/api`) lê este store preferencialmente (`FCF_FORENSICS_STORE`), mapeando para os
DTOs existentes, com fallback transparente para o JSONL do Core (`FCF_FORENSICS_DIR`).
