package store

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
)

const connectorCols = `id,client_id,name,kind,enabled,url,format,min_severity,events,headers,secret_enc,smtp_host,smtp_port,smtp_from,smtp_to,smtp_user,smtp_pass_enc,sync_level,created_at_ms,updated_at_ms`

func scanConnectorRow(row pgx.Row) (*Connector, bool, error) {
	var c Connector
	var headers []byte
	err := row.Scan(&c.ID, &c.ClientID, &c.Name, &c.Kind, &c.Enabled, &c.URL, &c.Format,
		&c.MinSev, &c.Events, &headers, &c.SecretEnc, &c.SMTPHost, &c.SMTPPort,
		&c.SMTPFrom, &c.SMTPTo, &c.SMTPUser, &c.SMTPPass, &c.SyncLevel, &c.CreatedMs, &c.UpdatedMs)
	if isNotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if len(headers) > 0 {
		_ = json.Unmarshal(headers, &c.Headers)
	}
	return &c, true, nil
}

func (s *PostgresStore) PutConnector(ctx context.Context, c *Connector) (*Connector, error) {
	cp := cloneConnector(c)
	if cp.CreatedMs == 0 {
		cp.CreatedMs = nowMs()
	}
	cp.UpdatedMs = nowMs()
	headers, _ := json.Marshal(nonNilHeaders(cp.Headers))
	var out *Connector
	err := withTx(ctx, s, cp.ClientID, func(tx pgx.Tx) error {
		got, found, err := scanConnectorRow(tx.QueryRow(ctx, `
			INSERT INTO connectors(`+connectorCols+`)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
			ON CONFLICT (client_id,id) DO UPDATE SET name=EXCLUDED.name,kind=EXCLUDED.kind,
			enabled=EXCLUDED.enabled,url=EXCLUDED.url,format=EXCLUDED.format,
			min_severity=EXCLUDED.min_severity,events=EXCLUDED.events,headers=EXCLUDED.headers,
			secret_enc=EXCLUDED.secret_enc,smtp_host=EXCLUDED.smtp_host,smtp_port=EXCLUDED.smtp_port,
			smtp_from=EXCLUDED.smtp_from,smtp_to=EXCLUDED.smtp_to,smtp_user=EXCLUDED.smtp_user,
			smtp_pass_enc=EXCLUDED.smtp_pass_enc,sync_level=EXCLUDED.sync_level,updated_at_ms=EXCLUDED.updated_at_ms
			RETURNING `+connectorCols,
			cp.ID, cp.ClientID, cp.Name, cp.Kind, cp.Enabled, cp.URL, cp.Format, cp.MinSev,
			nonNilStrings(cp.Events), headers, cp.SecretEnc, cp.SMTPHost, cp.SMTPPort, cp.SMTPFrom,
			nonNilStrings(cp.SMTPTo), cp.SMTPUser, cp.SMTPPass, cp.SyncLevel, cp.CreatedMs, cp.UpdatedMs))
		if err != nil {
			return err
		}
		if found {
			out = got
		}
		return nil
	})
	return out, err
}

func nonNilHeaders(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}
func (s *PostgresStore) Connectors(ctx context.Context, clientID string) ([]*Connector, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+connectorCols+` FROM connectors WHERE client_id=$1 ORDER BY created_at_ms, id`, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Connector{}
	for rows.Next() {
		c, found, err := scanConnectorRow(rows)
		if err != nil {
			return nil, err
		}
		if found {
			out = append(out, c)
		}
	}
	return out, rows.Err()
}

func (s *PostgresStore) ConnectorByID(ctx context.Context, clientID, id string) (*Connector, bool, error) {
	return scanConnectorRow(s.pool.QueryRow(ctx, `SELECT `+connectorCols+` FROM connectors WHERE client_id=$1 AND id=$2`, clientID, id))
}

func (s *PostgresStore) DeleteConnector(ctx context.Context, clientID, id string) (bool, error) {
	var n int64
	err := withTx(ctx, s, clientID, func(tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `DELETE FROM connectors WHERE client_id=$1 AND id=$2`, clientID, id)
		if err != nil {
			return err
		}
		n = ct.RowsAffected()
		return nil
	})
	return n > 0, err
}

const deliveryCols = `id,client_id,connector_id,event_type,status,attempts,http_status,error,next_retry_ms,created_at_ms,updated_at_ms`

func scanDeliveryRow(row pgx.Row) (*Delivery, bool, error) {
	var d Delivery
	err := row.Scan(&d.ID, &d.ClientID, &d.ConnectorID, &d.EventType, &d.Status, &d.Attempts,
		&d.HTTPStatus, &d.Error, &d.NextRetryMs, &d.CreatedMs, &d.UpdatedMs)
	if isNotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return &d, true, nil
}

func (s *PostgresStore) PutDelivery(ctx context.Context, d *Delivery) (*Delivery, error) {
	cp := cloneDelivery(d)
	if cp.CreatedMs == 0 {
		cp.CreatedMs = nowMs()
	}
	cp.UpdatedMs = nowMs()
	var out *Delivery
	err := withTx(ctx, s, cp.ClientID, func(tx pgx.Tx) error {
		got, found, err := scanDeliveryRow(tx.QueryRow(ctx, `
			INSERT INTO deliveries(`+deliveryCols+`)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
			ON CONFLICT (id) DO UPDATE SET status=EXCLUDED.status,attempts=EXCLUDED.attempts,
			http_status=EXCLUDED.http_status,error=EXCLUDED.error,next_retry_ms=EXCLUDED.next_retry_ms,
			updated_at_ms=EXCLUDED.updated_at_ms
			RETURNING `+deliveryCols,
			cp.ID, cp.ClientID, cp.ConnectorID, cp.EventType, cp.Status, cp.Attempts,
			cp.HTTPStatus, cp.Error, cp.NextRetryMs, cp.CreatedMs, cp.UpdatedMs))
		if err != nil {
			return err
		}
		if found {
			out = got
		}
		return nil
	})
	return out, err
}

func (s *PostgresStore) Deliveries(ctx context.Context, clientID, connectorID string, limit int) ([]*Delivery, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `SELECT `+deliveryCols+` FROM deliveries
		WHERE client_id=$1 AND ($2='' OR connector_id=$2)
		ORDER BY created_at_ms DESC, id DESC LIMIT $3`, clientID, connectorID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Delivery{}
	for rows.Next() {
		d, found, err := scanDeliveryRow(rows)
		if err != nil {
			return nil, err
		}
		if found {
			out = append(out, d)
		}
	}
	return out, rows.Err()
}

func (s *PostgresStore) UpdateDelivery(ctx context.Context, d *Delivery) error {
	_, err := s.PutDelivery(ctx, d)
	return err
}

func (s *PostgresStore) DeadLetters(ctx context.Context, clientID string) ([]*Delivery, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+deliveryCols+` FROM deliveries
		WHERE client_id=$1 AND status='dead_letter' ORDER BY created_at_ms DESC`, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Delivery{}
	for rows.Next() {
		d, found, err := scanDeliveryRow(rows)
		if err != nil {
			return nil, err
		}
		if found {
			out = append(out, d)
		}
	}
	return out, rows.Err()
}
