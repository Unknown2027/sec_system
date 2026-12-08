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

Passo 1 — apenas contrato e documentação. Implementação (selagem, ledger encadeado, gerador de
dossiers) nos passos seguintes, sem alterar INV-1 a INV-5.
