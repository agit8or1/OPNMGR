-- 0037_agent_auth_secure_default (3.85.0)
--
-- require_signed becomes the default, and a weaker agent authentication mode
-- only takes effect when an administrator has acknowledged it.
--
--   * agent_auth_mode_ack records who chose a mode weaker than require_signed,
--     when, and for which mode. inc/agent_auth_policy.php ignores a weaker mode
--     whose acknowledgement is missing or names a different mode, and enforces
--     require_signed instead. A missing, empty or unknown agent_auth_mode also
--     resolves to require_signed (it used to resolve to compatibility).
--   * Existing installations keep the mode they stored. An installation that
--     stored compatibility or prefer_signed gets an acknowledgement marked
--     source=upgrade, so upgrading changes no firewall's connectivity; the
--     interface shows a warning until an administrator moves to require_signed.
--   * An installation with no stored mode gets require_signed.
--   * Per-firewall, time-limited legacy exemptions let a fleet move to
--     require_signed while named laggards keep checking in.
--   * Pending credentials support key rotation without an outage: the agent is
--     handed the new pair, both pairs are accepted until it uses the new one,
--     then the old pair stops working.
--
-- Idempotent: safe to re-run. Never weakens a stored value.

ALTER TABLE firewalls
    ADD COLUMN IF NOT EXISTS agent_auth_legacy_until DATETIME NULL DEFAULT NULL
        COMMENT 'Unsigned agent requests accepted for this firewall until this time, whatever the fleet mode',
    ADD COLUMN IF NOT EXISTS agent_auth_legacy_reason VARCHAR(255) NULL DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS agent_auth_legacy_set_by VARCHAR(100) NULL DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS agent_api_key_pending TEXT NULL DEFAULT NULL
        COMMENT 'Rotated bearer credential awaiting adoption (encrypted at rest)',
    ADD COLUMN IF NOT EXISTS agent_api_secret_pending TEXT NULL DEFAULT NULL
        COMMENT 'Rotated signing secret awaiting adoption (encrypted at rest)',
    ADD COLUMN IF NOT EXISTS agent_credentials_rotation_requested_at DATETIME NULL DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS agent_credentials_rotated_at DATETIME NULL DEFAULT NULL;

-- Acknowledge a weaker mode an installation already stored (upgrade path).
INSERT IGNORE INTO settings (`name`, `value`)
SELECT 'agent_auth_mode_ack',
       CONCAT('{"mode":"', `value`, '","source":"upgrade","by":"migration 0037","at":"',
              DATE_FORMAT(NOW(), '%Y-%m-%d %H:%i:%s'),
              '","reason":"Mode stored before 3.85.0; preserved so existing agents keep checking in"}')
  FROM settings
 WHERE `name` = 'agent_auth_mode' AND `value` IN ('compatibility', 'prefer_signed');

-- No stored mode: the secure default.
INSERT IGNORE INTO settings (`name`, `value`) VALUES ('agent_auth_mode', 'require_signed');
