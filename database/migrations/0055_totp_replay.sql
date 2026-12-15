-- 0055_totp_replay (3.109.2)
--
-- Two-factor codes could be reused within their validity window (the 30-second step plus one step either side).
-- users.totp_last_counter records the time step of the last accepted code; a code is accepted only for a later step,
-- checked and recorded in one UPDATE so two concurrent logins cannot both use it. NULL: no code accepted yet.
-- Idempotent: safe to re-run.

ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_last_counter BIGINT NULL DEFAULT NULL;
