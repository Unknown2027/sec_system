# FCF Dashboard — Centro de Comando SOC

SPA React 19 + TypeScript estrito + Vite 8 + Tailwind CSS 4 que consome **apenas**
o Control Plane Go (`/api/v1`, `:8086`). Não fala com o `fcf-core` diretamente.

- **REAL**: dados vêm da API; toda a autorização vive no servidor (RBAC por papel,
  Gate Jurídico para contra-ofensiva, isolamento por `client_id` do JWT). A UI nunca
  mostra dados fabricados em modo REAL.
- **SIMULAÇÃO** (`dry_run` visual): entra sem API nem JWT e exercita os fluxos
  (timeline, XAI, ledger, forensics) com dados sintéticos de `src/sim/simData.ts` —
  cada ecrã mostra a etiqueta `SIMULAÇÃO · dry_run` e nada é enviado à rede.

## Arranque

```bash
npm install
npm run dev        # http://localhost:5173 (proxy /api → 127.0.0.1:8086)
```

Em dev, o browser fala com `/api` na mesma origem (sem CORS); o proxy lê
`VITE_API_PROXY_TARGET` (defeito `http://127.0.0.1:8086`). Em produção,
`VITE_API_BASE_URL` aponta diretamente para a API (que serve com CORS).

Arrancar a API (secrets só via ambiente; sem `FCF_JWT_SECRET` tudo rejeita):

```bash
cd ../api
export FCF_JWT_SECRET=...             # HS256 dos JWT de acesso (IdP)
export FCF_LEGAL_ED25519_SEED=<hex32> # chave de emissão dos tokens legais
export FCF_DECISION_HMAC_KEY=...      # mesma chave do Core (token per-ação)
export CORE_GRPC_ADDR=127.0.0.1:50051 # opcional; vazio = fail-closed
export FCF_FORENSICS_DIR=core/decision_log
export FCF_API_ADDR=:8086
go run ./cmd/fcf-api
```

## Login

Autenticação **SSO/OIDC**: em produção o access token do IdP (RS256/EdDSA,
verificado via JWKS no servidor) é trocado uma única vez por
`POST /api/v1/auth/session`, que emite cookie `HttpOnly; Secure; SameSite=Strict`
+ token CSRF (header `X-CSRF-Token`). **Nada é guardado em `localStorage`**
(apenas o modo real/simulação). O fallback “access token colado” existe só
para dev (HS256 da API apenas com `FCF_ALLOW_HS256_DEV=1`, proibido em
produção). Configure `VITE_SSO_URL` para mostrar o botão SSO. Para exercitar
a UI sem backend, use **«Entrar em modo SIMULAÇÃO»**.

## Os 5 ecrãs

| Ecrã | O que faz |
|---|---|
| **Postura & Onboarding** | jurisdição, ativos protegidos (imunes a contenção), nível de automação (`observe`/`dry_run`/`auto_contain`) |
| **Opt-in & Deception** | módulos `ueba`/`dlp`/`network_traffic` (INV-1: ativar exige registo de consentimento) + canaries/tarpits |
| **Consola Tática** | incidentes com timeline kill-chain, avaliação de política (XAI: `ml_score>0.85 && canary_touch`) e trilha de auditoria |
| **Contra-Ofensiva & Ledger** | aprovação dupla (4 olhos) → token legal Ed25519 → despacho; ledger de ações pendentes com TTL, reversão e kill-switch |
| **Perícia & Atribuição** | casos forenses, verificação da cadeia de custódia, trio anti-CGNAT `(src_ip, src_port, timestamp_utc_ms)`, alerta ao ISP e bundle de evidência |

## Scripts

```bash
npm run dev     # desenvolvimento (HMR)
npm run build   # typecheck estrito (tsc -b) + build de produção → dist/
npm run lint    # ESLint (react-hooks/react-refresh)
npm test        # Vitest + Testing Library (17 testes)
```

## Estrutura

```
src/
  api/        client.ts (fetch + JWT) · types.ts (espelho dos DTOs Go)
  components/ Layout, Login, ui.tsx (primitivos), sections.ts
  features/   posture/ deception/ tactical/ counter/ forensics/
  lib/        domain.ts (regras puras) · format.ts (cx/fmtMs/fmtAgo)
  session/    sessionContext.ts (contexto+hook) · SessionContext.tsx (provider)
  sim/        simData.ts (dados sintéticos de SIMULAÇÃO)
```

## Notas de segurança

- O browser limita-se a **apresentar**; qualquer bypass é recusado e auditado pela API.
- Em modo REAL, um `client_id` divergente do JWT é rejeitado (403) pelo servidor.
- Os dados de `sim/` são sintéticos, marcados «SIMULAÇÃO» e nunca saem do browser.
- Verificação local da API: `cd ../api && GOPROXY=off go test ./...`.
