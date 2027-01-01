-- The new device's proof that it saw the invite QR (an HMAC over its keys
-- with the QR's secret). Opaque to the server: stored and returned to the
-- inviting device, which checks it.
ALTER TABLE pairing_challenges
    ADD COLUMN IF NOT EXISTS invite_proof BYTEA
        CHECK (invite_proof IS NULL OR octet_length(invite_proof) = 32);
