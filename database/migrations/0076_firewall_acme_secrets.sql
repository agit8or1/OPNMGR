-- 0076_firewall_acme_secrets (cert.firewall_acme)
--
-- Firewall certificates through the OPNsense ACME client plugin: DNS-01 validation needs the DNS provider's API
-- credentials on the firewall. They are typed by the operator, stored here encrypted (opnmgr_encrypt, one JSON object
-- per row) and never written into a policy revision: the revision names a row here and the SHA-256 of its encrypted
-- value, and the planner reads and decrypts it while rendering the configuration. They are never shown again.
--
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS firewall_acme_secrets (
    id           INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    firewall_id  INT NOT NULL,
    provider     VARCHAR(32) NOT NULL COMMENT 'DNS provider id, for example cloudflare',
    secret_enc   TEXT NOT NULL COMMENT 'Encrypted JSON of the provider credentials',
    created_by   VARCHAR(64) NULL,
    created_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_fw_acme_secret_fw (firewall_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
