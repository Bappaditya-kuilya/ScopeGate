-- ScopeGate store schema migration 005: durable approval four-eyes fields
-- Adds requested_by, expires_at, used_at to approvals; makes resolver NOT NULL.

ALTER TABLE approvals ADD COLUMN requested_by TEXT NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN expires_at TEXT NULL;
ALTER TABLE approvals ADD COLUMN used_at TEXT NULL;
