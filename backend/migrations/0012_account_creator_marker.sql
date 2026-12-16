-- Persist the account creator device explicitly instead of deriving it from
-- MIN(devices.created_at). This keeps creator attribution stable if timestamps
-- are ever normalized or rows are repaired.

ALTER TABLE accounts
    ADD COLUMN IF NOT EXISTS creator_device_id UUID;

UPDATE accounts a
SET creator_device_id = d.device_id
FROM (
    SELECT DISTINCT ON (account_id) account_id, device_id
    FROM devices
    ORDER BY account_id, created_at ASC, device_id ASC
) d
WHERE a.account_id = d.account_id
  AND a.creator_device_id IS NULL;

CREATE INDEX IF NOT EXISTS accounts_creator_device_id_idx
    ON accounts (creator_device_id)
    WHERE creator_device_id IS NOT NULL;
