# FCF — Segurança, Ameaças e Responsabilidades (Prompt 12)

Modelo de ameaças, matriz de responsabilidades e garantias de segurança do
FCF em operação comercial (SaaS ou On-Premise licenciado). Ver também
[`ARCHITECTURE.md`](./ARCHITECTURE.md) (invariantes INV-1..INV-5, INV-F1..F4)
e [`DEPLOYMENT.md`](./DEPLOYMENT.md) (checklist de Go-Live).

## 1. Princípios (invariantes)

- **INV-1/INV-5** Monitorização de utilizadores **opt-in** (UEBA/DLP/rede):
  desligada por defeito; `enabled=true` exige `consent_record_ref` válido —
  no agente, no Core, na API e na BD (CHECK). Tenant novo nasce `observe`.
- **INV-2** Toda a decisão/resposta automática é auditada **antes** de
  executar (audit-decision log encadeado por hash, por tenant).
- **INV-3** Toda a ação tem plano de reversão no ledger (TTL + rollback +
  kill-switch).
- **INV-4** Ações **fora do perímetro** (Camada 3) exigem token legal
  Ed25519 válido + aprovação 4-olhos + `scope_allowlist` — **e** edição
  `enterprise_defense`/`authorized_gov`.
- **INV-F1..F4** Evidência forense append-only/WORM, UTC/NTP, seriação
  monotónica, segredos fora da app (BYOK/KMS).

## 2. Separação jurídica da Camada 3 (edições)

| Edição | Quem | Camada 3 ("hack back") |
|---|---|---|
| `standard_b2b` (omissão) | cliente comercial B2B | **Não exposta**: API recusa tokens legais e ações Camada 3 (403 auditado); Core recusa (`hack_back_allowed_by_edition=false`); build pode omitir a feature `hack-back` |
| `enterprise_defense` | empresa com parecer jurídico | Disponível com Gate Jurídico completo (4 olhos, token, allowlist, reversível) |
| `authorized_gov` | entidades governamentais autorizadas | Idem, âmbito de missão pública documentado |

A legalidade de qualquer ação fora do perímetro é **jurisdicional**: o
software não substitui parecer jurídico nem autorização judicial. Clientes
`standard_b2b` nunca devem tentar ativar a Camada 3 por configuração — o
sistema recusa em duas camadas (API + Core) e regista a tentativa.

## 3. Modelo de ameaças (resumo)

| Ameaça | Superfície | Mitigação |
|---|---|---|
| Atacante externo (scan/exploit/C2) | perímetro do cliente | Camada 1 (contenção reversível) + Camada 2 (deception) + Camada 4 (custódia) |
| Insider / ex-funcionário | endpoints monitorizados | opt-in com consentimento; sem consentimento não há sensor (INV-1) |
| Tenant malicioso (SaaS) | API multi-tenant | isolamento por `client_id` do JWT em todos os handlers; cross-tenant = 403 auditado; testes de isolamento |
| Operador comprometido | control plane | RBAC exato (sem herança), MFA em endpoints sensíveis, 4-olhos, rate-limit, auditoria encadeada |
| Falsificação de licença | on-premise | Ed25519 offline; chave privada só do fornecedor (`FCF_LICENSE_ED25519_SEED`); verificação fail-closed |
| Adulteração de evidência | forensics | SHA-256/512 + ledger encadeado + WORM/Object Lock + BYOK/KMS; verificação byte-a-byte |
| SSRF via integrações | conectores SIEM/SOAR | validação de URL (HTTPS, sem userinfo), bloqueio de IPs privados/metadata, dialer seguro anti-rebinding |
| Exfiltração de segredos | configs/logs | segredos só por ambiente/KMS; segredos de conectores cifrados em repouso e nunca devolvidos |
| Relógio manipulado | cadeia de custódia | UTC ms + deteção de drift NTP (INV-F2) |

## 4. Matriz de responsabilidades

| Área | Fornecedor (FCF) | Cliente / Operador |
|---|---|---|
| Código, invariantes INV-1..5/F1..4, patches de segurança | ✅ | — |
| Emissão de licenças Ed25519 e gestão de planos/quotas | ✅ (SaaS) / entrega de token (on-prem) | guarda a licença; renova antes de expirar |
| Segredos de produção (BD, JWT/OIDC, chaves) | gera o runbook | ✅ provisiona, roda e protege (KMS/Vault) |
| IdP/SSO e MFA dos utilizadores | integra (OIDC/JWKS) | ✅ define política de identidades |
| Consentimentos LGPD/GDPR dos colaboradores | mecanismo opt-in + registo | ✅ decide, documenta e responde legalmente |
| Ativos protegidos e jurisdição | mecanismo | ✅ marca DCs/gateways críticos |
| Parecer jurídico p/ Camada 3 (enterprise/gov) | gate técnico | ✅ obtém e mantém autorização |
| Backups, retenção/purga por plano, restore | (SaaS: ✅) / runbook (on-prem) | on-premise: ✅ |
| Resposta a incidentes nos endpoints | telemetria/decisão auditada | ✅ triagem SOC e ações humanas |
| Quota de agentes (enforcement duro no registo) | modelo + relatório | ver limitações abaixo |

## 5. Limitações assumidas (transparência comercial)

1. **Quota de agentes**: o limite (`max_active_agents`) é modelado, exposto e
   reportado (plano + relatório executivo), mas o enforcement duro no
   `RegisterAgent` do Core é roadmap — hoje o controlo é de visibilidade/auditoria.
2. **Tenants legados implícitos** (sem registo de tenant/plano, criados pelo
   JWT): gates de módulo/edição só são enforced quando existe plano registado
   ou chave de licenciamento configurada — retrocompatibilidade deliberada;
   provisionar todos os clientes pelo onboarding fecha a lacuna.
3. **Purga por retenção**: as políticas (dias) são configuradas por plano;
   a execução de purga é job do operador sobre PG/MinIO (não apaga audit
   append-only nem evidência WORM antes do prazo legal).
4. **Lint do Dashboard**: erros pré-existentes de regras React Compiler em
   código de cena/voz (Prompts 10/13) não bloqueiam o build (`tsc`+Vite) nem
   os testes; correção é trabalho separado.

## 6. Resposta a incidentes (operacional)

1. Detetar via Dashboard/SIEM; confirmar no trilha de auditoria (INV-2).
2. Conter (Camada 1) com reversão disponível; preservar evidência (Camada 4:
   selar + verificar cadeia; exportar dossier com motivo registado).
3. Se houver risco legal (Camada 3): **kill-switch** imediato (revoga tokens
   + rollback) e escalar ao jurídico — nunca improvisar contra-ofensiva.
4. Comunicar ao cliente com o Relatório Executivo (incidentes, MTTR,
   integridade) — sem dados fabricados: falhas de fonte são marcadas.
