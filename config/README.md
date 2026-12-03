# config/ — Configuração Compartilhada

Este diretório contém o *schema* JSON e o arquivo YAML de valores de exemplo para as **feature flags** do FCF.

## Onde vivem as flags

Todas as flags usadas pelos componentes estão definidas aqui. Qualquer componente lê este YAML (ou o schema) para decidir se deve instalar sensores,
atuar ou ativar modelos.

## Restrição fundamental

- **Monitorização de utilizadores (UEBA, DLP, etc.) está DESLIGADA por predefinição.**
  Os valores de exemplo mostram `enabled: false` para cada sensor de monitorização.
- Para ligar qualquer funcionalidade, crie/atualize o arquivo com `enabled: true` **e**
  adicione um `consent_record_ref` válido no `audit` section.
- Nunca altere valores de forma que ative monitorização sem o consentimento explícito do cliente.

## Exemplo de uso

```bash
cp config/feature_flags.local.yaml config/feature_flags.local.yaml   # backup
# Ativar UEBA apenas após consentimento do cliente:
sed -i 's/enabled: false/true/' config/feature_flags.local.yaml
# Registrar consentimento:
echo "consent_id: fc-2026-001" > config/consent_records.txt
```

## Schema

Use `config/feature_flags.schema.json` como validação para PRs que modificam flags.

---

*Documento de configuração central do FCF. Único ponto de verdade para as flags.*
