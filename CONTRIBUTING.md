# Contribuir para o FCF

## Regras de ouro

1. **Monitorização é opt-in.** É proibido qualquer PR que ative monitorização de utilizadores por
   predefinição. As flags em [`config/feature_flags.yaml`](./config/feature_flags.yaml) têm de
   manter `enabled: false` nos valores de exemplo.
2. **Auditabilidade.** Todo o novo código de decisão/resposta tem de emitir *log de decisão*
   (o *porquê*), não apenas erros. Seguir o formato do `core` (ver `core/README.md`).
3. **Reversibilidade.** Toda a ação automática tem de registar um plano de reversão válido.
4. **Sem segredos no repo.** Usar *secret managers* / variáveis de ambiente (ver `/infra`).

## Fluxo de trabalho

```bash
git checkout -b feat/<componente>-<descricao-curta>
# ... alterações ...
# (a implementar) make lint && make test
```

- Um componente por PR sempre que possível.
- Atualizar o `README.md` do componente afetado e, se relevante, este documento e o
  `ARCHITECTURE.md`.

## Convenções

- Idioma de documentação: **Português (pt-PT)**; identificadores de código em inglês.
- Estrutura interna de cada componente: `src/`, `tests/`, `README.md`.
- *Commits* no formato Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`...).
