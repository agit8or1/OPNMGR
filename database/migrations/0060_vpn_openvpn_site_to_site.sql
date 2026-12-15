-- 0060_vpn_openvpn_site_to_site
--
-- VPN Manager: OpenVPN site-to-site links between two managed OPNsense firewalls (side A runs the OpenVPN server
-- instance, side B the client instance), or from one managed firewall (the server) to a device outside OPNManager
-- (the client, whose settings and profile are shown once).
--
-- A link is one policy template (managed_by = 'vpn_openvpn_s2s'). Between two managed firewalls it deploys to both with
-- coordination 'all_or_nothing' and a link check (the OpenVPN connection must be reported up on both, or both roll
-- back); to an outside device it deploys to the managed side only.
--
-- Each link has its own certificate authority. The CA's private key and every other private key are stored encrypted
-- (opnmgr_encrypt). The client's private key is stored only for a managed side B, which needs it written to its
-- configuration; for an outside device it exists only in the profile shown once.
--
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS vpn_ovpn_links (
    id               INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    template_id      INT NULL,
    name             VARCHAR(64) NOT NULL COMMENT 'Instance description on the firewall(s)',
    mode             ENUM('managed','external') NOT NULL DEFAULT 'managed',
    a_firewall_id    INT NOT NULL COMMENT 'The server side',
    a_endpoint       VARCHAR(255) NOT NULL COMMENT 'Public address or DNS name the client connects to',
    a_wan_interface  VARCHAR(32) NOT NULL DEFAULT 'wan',
    a_networks       TEXT NOT NULL COMMENT 'JSON: networks behind side A',
    b_firewall_id    INT NULL COMMENT 'The client side; NULL for a device outside OPNManager',
    b_networks       TEXT NOT NULL COMMENT 'JSON: networks behind side B',
    b_label          VARCHAR(128) NULL COMMENT 'Name of the outside device',
    listen_port      INT NOT NULL,
    tunnel_cidr      VARCHAR(43) NOT NULL COMMENT 'The /30 transfer network',
    ca_cert          TEXT NOT NULL COMMENT 'PEM',
    ca_key_enc       TEXT NOT NULL COMMENT 'Encrypted PEM; never written to a firewall',
    server_cert      TEXT NOT NULL COMMENT 'PEM',
    server_key_enc   TEXT NOT NULL,
    client_cn        VARCHAR(80) NOT NULL,
    client_cert      TEXT NOT NULL COMMENT 'PEM',
    client_key_enc   TEXT NULL COMMENT 'Encrypted PEM; NULL for an outside device (shown once, never stored)',
    tls_key_enc      TEXT NOT NULL COMMENT 'Encrypted OpenVPN static key (tls-crypt)',
    status           ENUM('active','removed') NOT NULL DEFAULT 'active',
    created_by       VARCHAR(64) NULL,
    created_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at       TIMESTAMP NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
    KEY idx_a (a_firewall_id, status),
    KEY idx_b (b_firewall_id, status),
    KEY idx_template (template_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
