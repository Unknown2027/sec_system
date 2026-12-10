# /ml — Machine Learning (Passo 5)

**Responsabilidade:**
- Pipeline completo de dados sintéticos → treino → avaliação → exportação ONNX.
- Dois modelos complementares com **explicabilidade (XAI)** consumida pelo Core Rust.
- Todos os modelos são **opt-in** (`threat_scoring.enabled` no Core).

**Contrato de features:** `schemas/feature_contract.json` — 42 features derivadas de
`fcf.core.v1.NormalizedEvent` + correlação do Passo 4 (ordem estável entre Python e Rust).

## Pipeline

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python src/generate_dataset.py --n 4000 --seed 42   # data/dataset.jsonl
.venv/bin/python src/train.py                                # artifacts/metrics.json + models.pkl
.venv/bin/python src/export_onnx.py                          # artifacts/*.onnx + onnx_parity.json
.venv/bin/python src/export_coefficients.py                  # artifacts/coefficients.json
.venv/bin/python -m pytest tests/ -q                         # 7 testes
```

## Modelos

| Modelo | Descrição | Exportado |
|--------|-----------|-----------|
| Modelo 1a | Isolation Forest (anomalia não-supervisionada, só benigno) | Python apenas |
| Modelo 1b | LogReg multinomial → estágio/TTPs MITRE | `attack_stage.onnx` |
| Modelo 2 | LogReg binário → score 0.0–1.0 + nível de resposta | `threat_scorer.onnx` |

Níveis de resposta: `observe`, `deception_tarpit`, `contain_perimeter`,
`escalate_authorized_active_response` (regra score+estágio+canary, partilhada com o Core).

## Integração no Core (Rust)

- `core/src/ml_scorer.rs`: extração idêntica ao Python + `MlThreatScorer` na trait `ThreatScorer`.
- **ONNX real** com `--features ml-onnx` (tract-onnx) quando `artifacts/*.onnx` existem.
- **Fallback determinístico**: reconstrução logística de `coefficients.json`; sem artefactos ⇒ regras.
- O `rationale` XAI (top features + contribuições logit) é gravado no audit-decision log.

## Regras

- Sem `threat_scoring.enabled == true`, nenhum modelo é carregado nem predições geradas.
- O dataset sintético é balanceado e reproduzível (seed); **não** usar em produção sem dados reais.
- Paridade ONNX exigida < 1e-5 (`artifacts/onnx_parity.json`) antes de promover artefactos.
- Todas as inferências são auditáveis (rationale no `core/decision_log`).
