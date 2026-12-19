ALTER TABLE pairing_challenges
    ADD COLUMN IF NOT EXISTS invite_id UUID,
    ADD COLUMN IF NOT EXISTS device_ed25519_pub BYTEA CHECK (device_ed25519_pub IS NULL OR octet_length(device_ed25519_pub) = 32),
    ADD COLUMN IF NOT EXISTS device_x25519_pub BYTEA CHECK (device_x25519_pub IS NULL OR octet_length(device_x25519_pub) = 32);

CREATE INDEX IF NOT EXISTS pairing_challenges_invite_idx
    ON pairing_challenges (target_account_id, invite_id, created_at DESC)
    WHERE status = 'pending' AND invite_id IS NOT NULL;
