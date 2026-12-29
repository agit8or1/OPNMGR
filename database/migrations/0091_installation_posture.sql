-- 0091_installation_posture (Security Center > Installation, docs/SECURITY_CENTER.md)
--
-- Exceptions to the installation posture checks (inc/security/installation_posture.php, security_installation.php):
-- an administrator accepts one check's finding for one scope with a reason, an owner and an expiry date. Rows are
-- never deleted: withdrawing one sets revoked_at / revoked_by / revoke_reason, and an expired row simply stops
-- suppressing the finding. Separate from the firewall exceptions (policy_exceptions, exposure_accepted_risks):
-- these are about this OPNManager installation, not a managed firewall, and only administrators see them.
--   check_id     the check (e.g. exposure.public_api), matching installation_posture_catalog()
--   scope        what the exception covers within that check; 'installation' for the whole installation
--   owner        the staff account responsible for the accepted risk (a username, chosen from the users list)
--   expires_at   required; the page refuses more than 365 days ahead
-- The cached posture result lives in the settings row installation_posture_cache (no row = not computed yet).
-- Idempotent: safe to re-run. No behaviour changes until an administrator adds an exception.

CREATE TABLE IF NOT EXISTS installation_posture_exceptions (
    id            INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    check_id      VARCHAR(64) NOT NULL,
    scope         VARCHAR(64) NOT NULL DEFAULT 'installation',
    reason        VARCHAR(500) NOT NULL,
    owner         VARCHAR(64) NOT NULL,
    expires_at    DATETIME NOT NULL,
    created_by    VARCHAR(64) NOT NULL,
    created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at    DATETIME NULL DEFAULT NULL,
    revoked_by    VARCHAR(64) NULL DEFAULT NULL,
    revoke_reason VARCHAR(255) NULL DEFAULT NULL,
    KEY idx_ipe_check (check_id, scope),
    KEY idx_ipe_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
