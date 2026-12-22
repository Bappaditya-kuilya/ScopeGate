-- ScopeGate store migration 006: keyed audit signatures
-- Adds a signature column to audit_events so keyed (HMAC-SHA256) audit entries
-- can be stored and verified durably.
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS signature BYTEA NULL;
