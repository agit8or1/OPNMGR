-- 0059_vpn_ipsec_remote_access
--
-- VPN Manager: IPsec remote access (road warrior / mobile clients) on one OPNsense firewall. IKEv2, the firewall
-- proves itself with a certificate, each person signs in with a user name and password (EAP-MSCHAPv2), and gets an
-- address from a virtual pool. Works with the IKEv2 clients built into Windows, macOS, iOS and Android (strongSwan).
--
-- One server per firewall, one policy template (managed_by = 'vpn_ipsec_ra') deployed to that firewall only.
--
-- The CA's private key never leaves OPNManager; the server key and every user's password are written into the
-- firewall configuration, so they are stored encrypted (opnmgr_encrypt), never in clear. A password is shown once.
--
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS vpn_ipsec_ra_servers (
    id               INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    firewall_id      INT NOT NULL,
    template_id      INT NULL,
    name             VARCHAR(64) NOT NULL COMMENT 'Connection description on the firewall',
    endpoint_host    VARCHAR(255) NOT NULL COMMENT 'Address or DNS name clients connect to; the server identity and certificate name',
    wan_interface    VARCHAR(32) NOT NULL DEFAULT 'wan',
    pool_cidr        VARCHAR(43) NOT NULL COMMENT 'Virtual address pool for clients',
    peer_dns         VARCHAR(255) NULL COMMENT 'Comma-separated DNS servers pushed to clients',
    access_mode      ENUM('split','full') NOT NULL DEFAULT 'split',
    local_networks   TEXT NOT NULL COMMENT 'JSON: networks clients reach (split tunnel); empty for full tunnel',
    ike_proposal     VARCHAR(64) NOT NULL,
    esp_proposal     VARCHAR(64) NOT NULL,
    ca_cert          TEXT NOT NULL,
    ca_key_enc       TEXT NOT NULL,
    server_cert      TEXT NOT NULL,
    server_key_enc   TEXT NOT NULL,
    status           ENUM('active','removed') NOT NULL DEFAULT 'active',
    created_by       VARCHAR(64) NULL,
    created_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at       TIMESTAMP NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
    KEY idx_fw (firewall_id, status),
    KEY idx_template (template_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS vpn_ipsec_ra_users (
    id               INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    server_id        INT NOT NULL,
    username         VARCHAR(64) NOT NULL COMMENT 'EAP identity',
    owner            VARCHAR(128) NULL,
    password_enc     TEXT NOT NULL,
    status           ENUM('active','removed') NOT NULL DEFAULT 'active',
    created_by       VARCHAR(64) NULL,
    created_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    removed_at       TIMESTAMP NULL DEFAULT NULL,
    removed_by       VARCHAR(64) NULL,
    KEY idx_server (server_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
