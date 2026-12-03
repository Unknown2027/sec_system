# /agents — Sensores e Atuadores por Cliente

**Responsabilidade:**
- Instala e executa **sensores** (UEBA, DLP, telemetria) conforme consentimento.
- Dispara **atuadores** de resposta quando uma decisão é aprovada.
- Cada sensor tem um *flag* opt-in no `feature_flags.yaml`.
- Toda ação tem um **plan de reversão** inscrito no *ledger*.

## Estrutura típica

```
src/agents/sensors/   # sensores (ex.: sensor_ueba.py)
src/agents/actuators/ # atuadores (ex.: executor_hack_back.py)
```

## Sensores (exemplo: sensor Ueba)

```python
# sensor_ueba.py
from core import Event, DecisionLog
import behavioral_model  # carregado apenas se threat_scoring... (não, é ML)

class UebaSensor:
    def __init__(self, client_id, consent_id):
        self.client_id = client_id
        self.consent_id = consent_id
        if not self._check_opt_in():
            return  # sensor não roda

    @property
    def enabled(self):
        return monitoring.uba.enabled and bool(self.consent_id != "null")
```

**Regra:** O sensor só instancia-se se `monitoring.uba.enabled == true` **E** se houver um `consent_record_ref` válido.
Se nenhum dos dois estiveres, o sensor não é criado — o subsistema simplesmente não recebe dados.

## Atuadores

Quando `policy.approve(event)`, o actuador recebe o evento e o contexto e pode:
- Bloquear um serviço externo.
- Executar um comando de *hack back* (requer token legal + allowlist).

Todo actuador devolve um objeto com `action` e `reversible: true`.

## Invariante

Sem flag `true` + consentimento, o sensor não roda e nenhuma telemetria é enviada.
