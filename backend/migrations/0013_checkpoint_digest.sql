-- Incremental checkpoint digest over live items plus an opaque client-generated
-- MAC stored by the server. `checkpoint_digest` is NULL on existing accounts
-- until the startup backfill computes a baseline (P0-7).

ALTER TABLE accounts
    ADD COLUMN IF NOT EXISTS checkpoint_digest BYTEA
        CHECK (checkpoint_digest IS NULL OR octet_length(checkpoint_digest) = 16),
    ADD COLUMN IF NOT EXISTS checkpoint_mac TEXT,
    ADD COLUMN IF NOT EXISTS checkpoint_mac_seq BIGINT,
    ADD COLUMN IF NOT EXISTS checkpoint_mac_digest TEXT;

ALTER TABLE sync_sessions
    ADD COLUMN IF NOT EXISTS checkpoint_digest BYTEA;
