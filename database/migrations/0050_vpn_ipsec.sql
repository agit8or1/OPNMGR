-- 0050_vpn_ipsec (3.102.0)
--
-- VPN Manager: IPsec site-to-site links (IKEv2, pre-shared key), between two managed OPNsense firewalls or between
-- one managed firewall and a device outside OPNManager (a cloud gateway, a partner's router).
--
-- A link is one policy template (managed_by = 'vpn_ipsec'). Between two managed firewalls it deploys to both with
-- coordination 'all_or_nothing' (both apply, both are verified, the tunnel must report up on both, or both roll back);
-- to an outside device it deploys to the managed side only, and the other side's settings are shown once.
--
-- The pre-shared key is stored encrypted (opnmgr_encrypt): it is written into the firewall configuration.
--
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS vpn_ipsec_links (
    id               INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    template_id      INT NULL,
    name             VARCHAR(64) NOT NULL COMMENT 'Connection description on the firewall(s)',
    mode             ENUM('managed','external') NOT NULL DEFAULT 'managed',
    a_firewall_id    INT NOT NULL,
    a_endpoint       VARCHAR(255) NOT NULL COMMENT 'Public address or DNS name of side A; also its IKE identity',
    a_wan_interface  VARCHAR(32) NOT NULL DEFAULT 'wan',
    a_networks       TEXT NOT NULL COMMENT 'JSON: networks behind side A',
    b_firewall_id    INT NULL COMMENT 'NULL for a device outside OPNManager',
    b_endpoint       VARCHAR(255) NOT NULL,
    b_wan_interface  VARCHAR(32) NULL,
    b_networks       TEXT NOT NULL,
    b_label          VARCHAR(128) NULL COMMENT 'Name of the outside device',
    ike_proposal     VARCHAR(64) NOT NULL DEFAULT 'aes256gcm16-sha256-x25519',
    esp_proposal     VARCHAR(64) NOT NULL DEFAULT 'aes256gcm16-x25519',
    psk_enc          TEXT NOT NULL,
    status           ENUM('active','removed') NOT NULL DEFAULT 'active',
    created_by       VARCHAR(64) NULL,
    created_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at       TIMESTAMP NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
    KEY idx_a (a_firewall_id, status),
    KEY idx_b (b_firewall_id, status),
    KEY idx_template (template_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
