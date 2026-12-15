-- 0064_vpn_hand_made_secrets (vpn.hand_made_other)
--
-- VPN Manager: editing IPsec tunnels that were made by hand on a firewall can rotate the tunnel's pre-shared key. The
-- new key is typed by the operator (the other side has to be given the same key) and is never written into a policy
-- revision: the revision names a row here and the SHA-256 of its encrypted value, and the planner reads and decrypts
-- it while rendering the configuration. The key is stored encrypted (opnmgr_encrypt) and is never shown again.
--
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS vpn_hand_made_secrets (
    id           INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    firewall_id  INT NOT NULL,
    tunnel_ref   VARCHAR(80) NOT NULL COMMENT 'Swanctl connection uuid or legacy ikeid:N',
    secret_enc   TEXT NOT NULL COMMENT 'Encrypted pre-shared key',
    created_by   VARCHAR(64) NULL,
    created_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_vpn_hm_secret_fw (firewall_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
