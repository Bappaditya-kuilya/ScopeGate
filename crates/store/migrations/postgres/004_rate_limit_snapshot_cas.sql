-- CAS write-counter column for rate-limit snapshot concurrent writes.
-- Existing rows start at version 1; each successful CAS bumps version + 1.
-- save_rate_limit_snapshot_cas only writes when the current column version
-- matches the expected version the caller last read (lost-update detection).
ALTER TABLE rate_limit_snapshots ADD COLUMN version INTEGER NOT NULL DEFAULT 1;
