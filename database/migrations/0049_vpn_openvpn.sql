-- 0049_vpn_openvpn (3.101.0)
--
-- VPN Manager: OpenVPN remote access, configured from a firewall's VPN tab alongside WireGuard.
--
-- One server per firewall: an OPNsense OpenVPN instance (role server, tun, subnet topology), its own certificate
-- authority, a server certificate and a tls-crypt key, all written by the policy pipeline. Clients authenticate with a
-- certificate signed by the server's CA (and, optionally, a user name and password checked by an authentication server
-- configured on the firewall, such as LDAP, RADIUS or the local database with TOTP).
--
-- Secrets: the CA's private key never leaves OPNManager (it signs client certificates here); the server's private key
-- and the tls-crypt key are written into the firewall's configuration, so they are stored encrypted (opnmgr_encrypt).
-- A client's private key exists only in the .ovpn profile returned once when the client is added or reissued.
-- Revocation: a revoked client's certificate name gets an OpenVPN client-specific override with "block", which the
-- server enforces with "disable"; certificates also carry the client's expiry date, so expiry is enforced natively.
--
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS vpn_ovpn_servers (
    id               INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    firewall_id      INT NOT NULL,
    template_id      INT NULL,
    name             VARCHAR(64) NOT NULL,
    protocol         ENUM('udp','tcp') NOT NULL DEFAULT 'udp',
    listen_port      INT NOT NULL,
    tunnel_cidr      VARCHAR(43) NOT NULL,
    endpoint_host    VARCHAR(255) NOT NULL,
    peer_dns         VARCHAR(255) NULL,
    dns_domain       VARCHAR(255) NULL,
    access_mode      ENUM('split','full') NOT NULL DEFAULT 'split',
    allowed_networks TEXT NOT NULL COMMENT 'JSON list of networks clients may reach (split tunnel)',
    wan_interface    VARCHAR(32) NOT NULL DEFAULT 'wan',
    auth_servers     VARCHAR(255) NULL COMMENT 'Comma-separated authentication server names on the firewall; empty = certificate only',
    ca_cert          TEXT NOT NULL COMMENT 'PEM',
    ca_key_enc       TEXT NOT NULL COMMENT 'Encrypted PEM; never written to a firewall',
    ca_serial        BIGINT NOT NULL DEFAULT 1,
    server_cert      TEXT NOT NULL COMMENT 'PEM',
    server_key_enc   TEXT NOT NULL,
    tls_key_enc      TEXT NOT NULL COMMENT 'Encrypted OpenVPN static key (tls-crypt)',
    status           ENUM('active','removed') NOT NULL DEFAULT 'active',
    created_by       VARCHAR(64) NULL,
    created_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at       TIMESTAMP NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
    KEY idx_fw (firewall_id, status),
    KEY idx_template (template_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS vpn_ovpn_clients (
    id              INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    server_id       INT NOT NULL,
    name            VARCHAR(64) NOT NULL,
    owner           VARCHAR(128) NULL,
    common_name     VARCHAR(80) NOT NULL COMMENT 'Certificate CN; changes on every reissue so the old certificate can be blocked',
    cert_serial     VARCHAR(40) NOT NULL,
    cert_pem        TEXT NOT NULL COMMENT 'Public certificate only',
    expires_at      DATETIME NULL COMMENT 'The certificate is not valid after this; NULL = the default lifetime',
    status          ENUM('active','revoked','superseded') NOT NULL DEFAULT 'active',
    key_version     INT NOT NULL DEFAULT 1,
    created_by      VARCHAR(64) NULL,
    created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at      DATETIME NULL,
    revoked_by      VARCHAR(64) NULL,
    KEY idx_server (server_id, status),
    UNIQUE KEY uq_cn (server_id, common_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
