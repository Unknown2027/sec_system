// Package migrations embelezar as migrações SQL versionadas (formato
// golang-migrate: NNNNNN_nome.up.sql / .down.sql) e aplica-as na abertura
// do PostgresStore, sem depender de CLI externo (migrate/goose).
package migrations

import (
	"context"
	"embed"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed *.sql
var FS embed.FS

type Migration struct {
	Version int
	Name    string
	Up      string
	Down    string
}

// All lê e ordena as migrações embutidas por versão.
func All() ([]Migration, error) {
	entries, err := FS.ReadDir(".")
	if err != nil {
		return nil, err
	}
	byVer := map[int]*Migration{}
	for _, e := range entries {
		n := e.Name()
		var kind string
		switch {
		case strings.HasSuffix(n, ".up.sql"):
			kind = "up"
		case strings.HasSuffix(n, ".down.sql"):
			kind = "down"
		default:
			continue
		}
		verStr, _, _ := strings.Cut(n, "_")
		ver, err := strconv.Atoi(verStr)
		if err != nil {
			return nil, fmt.Errorf("migração %q: versão inválida: %w", n, err)
		}
		b, err := FS.ReadFile(n)
		if err != nil {
			return nil, err
		}
		m := byVer[ver]
		if m == nil {
			m = &Migration{Version: ver}
			byVer[ver] = m
		}
		if kind == "up" {
			m.Up = string(b)
			m.Name = strings.TrimSuffix(strings.TrimPrefix(n, verStr+"_"), ".up.sql")
		} else {
			m.Down = string(b)
		}
	}
	out := make([]Migration, 0, len(byVer))
	for _, m := range byVer {
		if m.Up == "" {
			return nil, fmt.Errorf("migração %d sem ficheiro .up.sql", m.Version)
		}
		out = append(out, *m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out, nil
}

// EnsureSchema aplica migrações pendentes (tabela schema_migrations) numa
// única transação+advisory-lock: idempotente e seguro com N réplicas.
func EnsureSchema(ctx context.Context, pool *pgxpool.Pool) error {
	migs, err := All()
	if err != nil {
		return err
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin migrations: %w", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(727272)`); err != nil {
		return fmt.Errorf("advisory lock migrations: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version BIGINT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)`); err != nil {
		return fmt.Errorf("schema_migrations: %w", err)
	}
	for _, m := range migs {
		var exists bool
		if err := tx.QueryRow(ctx,
			`SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version=$1)`, m.Version,
		).Scan(&exists); err != nil {
			return fmt.Errorf("verificar migração %d: %w", m.Version, err)
		}
		if exists {
			continue
		}
		if _, err := tx.Exec(ctx, m.Up); err != nil {
			return fmt.Errorf("aplicar migração %d (%s): %w", m.Version, m.Name, err)
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO schema_migrations(version) VALUES ($1)`, m.Version,
		); err != nil {
			return fmt.Errorf("registar migração %d: %w", m.Version, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit migrations: %w", err)
	}
	return nil
}
