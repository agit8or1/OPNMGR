-- 0044_vpn_remote_access (3.95.0)
--
-- VPN Manager, increment 1: WireGuard remote access configured from each firewall's VPN tab.
--
-- One managed remote-access server per firewall, deployed through the policy pipeline: each change is a revision of a
-- per-firewall template (policy_templates.managed_by = 'vpn_remote_access'), planned, approved and applied with the
-- same backup, lock and automatic rollback as any template.
--
-- Key handling:
--   - the server's private key and each peer's preshared key are stored encrypted (opnmgr_encrypt), because they
--     must be written into the firewall's configuration;
--   - a client's private key is generated, shown once in the client configuration and QR code, and never stored;
--   - public keys are stored in clear (they are public, and match telemetry to peers).
--
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS vpn_wg_servers (
    id                INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    firewall_id       INT NOT NULL,
    template_id       INT NULL COMMENT 'The per-firewall policy template that carries this server',
    name              VARCHAR(64) NOT NULL,
    listen_port       INT NOT NULL,
    tunnel_cidr       VARCHAR(43) NOT NULL COMMENT 'Client address pool, e.g. 10.66.0.0/24; the server takes the first host',
    endpoint_host     VARCHAR(255) NOT NULL COMMENT 'What clients connect to: the WAN address or a DNS name',
    peer_dns          VARCHAR(255) NULL COMMENT 'DNS servers handed to clients (comma separated)',
    access_mode       ENUM('full','split') NOT NULL DEFAULT 'split' COMMENT 'full: all client traffic; split: allowed_networks only',
    allowed_networks  TEXT NULL COMMENT 'JSON list of networks clients may reach (split tunnel)',
    wan_interface     VARCHAR(32) NOT NULL DEFAULT 'wan',
    keepalive         INT NOT NULL DEFAULT 25,
    public_key        VARCHAR(64) NOT NULL,
    private_key_enc   TEXT NOT NULL COMMENT 'opnmgr_encrypt(base64 private key)',
    status            ENUM('active','removed') NOT NULL DEFAULT 'active',
    created_by        VARCHAR(64) NULL,
    created_at        TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at        TIMESTAMP NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_fw (firewall_id),
    KEY idx_template (template_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS vpn_wg_peers (
    id            INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    server_id     INT NOT NULL,
    name          VARCHAR(64) NOT NULL COMMENT 'Shown on the firewall (letters, digits, . _ - and spaces)',
    owner         VARCHAR(128) NULL COMMENT 'Who the client belongs to (free text, never sent to the firewall)',
    tunnel_ip     VARCHAR(45) NOT NULL,
    public_key    VARCHAR(64) NOT NULL,
    psk_enc       TEXT NOT NULL COMMENT 'opnmgr_encrypt(base64 preshared key)',
    status        ENUM('active','revoked') NOT NULL DEFAULT 'active',
    key_version   INT NOT NULL DEFAULT 1 COMMENT 'Incremented on every rotation',
    created_by    VARCHAR(64) NULL,
    created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    rotated_at    TIMESTAMP NULL DEFAULT NULL,
    revoked_at    TIMESTAMP NULL DEFAULT NULL,
    revoked_by    VARCHAR(64) NULL,
    KEY idx_server (server_id, status),
    KEY idx_server_ip (server_id, tunnel_ip)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

ALTER TABLE policy_templates
    ADD COLUMN IF NOT EXISTS managed_by VARCHAR(32) NULL COMMENT 'Set when a feature owns the template (vpn_remote_access); the generic editor is read-only for it';
