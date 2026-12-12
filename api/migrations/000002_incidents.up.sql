-- Prompt 4: incidentes correlacionados completos (feed real).
-- Substitui a tabela mínima de 000001 (sem uso em código até aqui).
DROP TABLE IF EXISTS incidents;

CREATE TABLE incidents (
    client_id       TEXT NOT NULL REFERENCES tenants(client_id) ON DELETE CASCADE,
    id              TEXT NOT NULL,
    title           TEXT NOT NULL DEFAULT '',
    severity        INTEGER NOT NULL DEFAULT 0,
    severity_label  TEXT NOT NULL DEFAULT 'INFO',
    attack_stage    TEXT NOT NULL DEFAULT '',
    stages          TEXT[] NOT NULL DEFAULT '{}',
    ttps            TEXT[] NOT NULL DEFAULT '{}',
    ml_score        REAL NOT NULL DEFAULT 0,
    rationale       TEXT NOT NULL DEFAULT '',
    matched_rule_id TEXT NOT NULL DEFAULT '',
    approved        BOOLEAN NOT NULL DEFAULT false,
    status          TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open','investigating','contained','resolved','false_positive')),
    host            TEXT NOT NULL DEFAULT '',
    source_ip       TEXT NOT NULL DEFAULT '',
    event_ids       TEXT[] NOT NULL DEFAULT '{}',
    decision_ids    TEXT[] NOT NULL DEFAULT '{}',
    decision_id     TEXT NOT NULL DEFAULT '',
    forensic_ref    TEXT NOT NULL DEFAULT '',
    first_seen_ms   BIGINT NOT NULL DEFAULT 0,
    last_seen_ms    BIGINT NOT NULL DEFAULT 0,
    created_at_ms   BIGINT NOT NULL DEFAULT 0,
    updated_at_ms   BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (client_id, id)
);
CREATE INDEX incidents_client_lastseen_idx ON incidents (client_id, last_seen_ms DESC);
CREATE INDEX incidents_client_status_idx ON incidents (client_id, status);
CREATE INDEX incidents_client_severity_idx ON incidents (client_id, severity);
