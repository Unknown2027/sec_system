# /ml — Machine Learning

**Responsabilidade:**
- Treina e serve modelos de detecção de anomalias/ameaça (UEBA).
- Produz **scores de ameaça** com explicabilidade.
- Todos os modelos são **opt-in** (flag `threat_scoring.enabled`).

## Modelos

| Modelo | Descrição |
|--------|-----------|
| `model_ueba_v1` | Detecção de comportamento anómalo de utilizadores. |
| `model_threat_score` | Scoring global de ameaça (score 0–100). |

## Execução

```python
# Predict via API
prediction = http.post("/api/ml/predict", json={"event": event})
# response: {"score": 87, "rationale": "...", "confidence": 0.92}
```

A resposta inclui `rationale` extraído do modelo, que é registrado no `core/decision_log`.

## Regras

- Sem `threat_scoring.enabled == true`, nenhum modelo é carregado nem predições geradas.
- Modelos só podem ser atualizados após aprovação do operador (via `core/decision_log`).
- Todas as inferências são auditáveis e reversíveis (ledger).
