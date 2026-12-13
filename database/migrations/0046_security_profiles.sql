-- 0046_security_profiles (3.97.0)
--
-- Security Center: security profiles. A profile is a named, versioned selection of protections from the protection
-- catalog (inc/security/protections.php): Monitor only, Standard, Enhanced (recommended), Strict, plus custom ones.
--
-- Each published profile revision compiles into a revision of the profile's own policy template
-- (policy_templates.managed_by = 'security_profile'), so assignment (customer / site / firewall), per-firewall
-- overrides (policy exceptions with reason, owner and expiry), customer and firewall values (policy variables),
-- compliance, ringed deployment, automatic rollback and history all come from the policy pipeline.
--
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS security_profiles (
    id            INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    name          VARCHAR(64) NOT NULL,
    description   VARCHAR(500) NULL,
    builtin       VARCHAR(16) NULL COMMENT 'monitor | standard | enhanced | strict for the shipped profiles; NULL for custom ones',
    template_id   INT NULL COMMENT 'The policy template this profile compiles into',
    is_retired    TINYINT(1) NOT NULL DEFAULT 0,
    created_by    VARCHAR(64) NULL,
    created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at    TIMESTAMP NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_name (name),
    UNIQUE KEY uniq_builtin (builtin)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS security_profile_revisions (
    id                   INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    profile_id           INT NOT NULL,
    revision             INT NOT NULL,
    status               ENUM('draft','published','retired') NOT NULL DEFAULT 'draft',
    settings             TEXT NOT NULL COMMENT 'JSON {protection_key: {enabled, mode, mandatory}}',
    notes                VARCHAR(500) NULL,
    template_revision_id INT NULL COMMENT 'The compiled policy template revision (published together)',
    created_by           VARCHAR(64) NULL,
    created_at           TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    published_by         VARCHAR(64) NULL,
    published_at         DATETIME NULL,
    UNIQUE KEY uniq_rev (profile_id, revision),
    KEY idx_status (profile_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
