-- Prompt 7: Threat Intelligence agregada nos incidentes.
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS ti_score REAL NOT NULL DEFAULT 0;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS ti_tags TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS ti_indicators TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS ti_reputation TEXT NOT NULL DEFAULT '';
