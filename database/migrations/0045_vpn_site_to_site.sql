-- 0045_vpn_site_to_site (3.96.0)
--
-- VPN Manager, increment 2: WireGuard site-to-site links between two managed OPNsense firewalls ("Connect two
-- locations"), and coordinated deployments in the policy pipeline.
--
-- A link is one policy template (managed_by = 'vpn_site_to_site') deployed to both firewalls in one deployment with
-- coordination = 'all_or_nothing': both sides apply, both are verified by read-back, the tunnel must show a fresh
-- handshake on both sides, and only then are both confirmed; any failure or timeout rolls both back.
--
-- Keys: each side's private key and the shared preshared key are stored encrypted (opnmgr_encrypt), because they are
-- written into the firewalls' configurations. Public keys are stored in clear.
--
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS vpn_wg_links (
    id               INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    template_id      INT NULL,
    name             VARCHAR(64) NOT NULL COMMENT 'Instance name on both firewalls',
    tunnel_cidr      VARCHAR(43) NOT NULL COMMENT 'A /30 transfer network: side A takes the first host, side B the second',
    keepalive        INT NOT NULL DEFAULT 25,
    a_firewall_id    INT NOT NULL,
    a_port           INT NOT NULL,
    a_endpoint       VARCHAR(255) NOT NULL,
    a_wan_interface  VARCHAR(32) NOT NULL DEFAULT 'wan',
    a_networks       TEXT NOT NULL COMMENT 'JSON: networks behind side A that side B reaches',
    a_public_key     VARCHAR(64) NOT NULL,
    a_private_key_enc TEXT NOT NULL,
    b_firewall_id    INT NOT NULL,
    b_port           INT NOT NULL,
    b_endpoint       VARCHAR(255) NOT NULL,
    b_wan_interface  VARCHAR(32) NOT NULL DEFAULT 'wan',
    b_networks       TEXT NOT NULL,
    b_public_key     VARCHAR(64) NOT NULL,
    b_private_key_enc TEXT NOT NULL,
    psk_enc          TEXT NOT NULL,
    status           ENUM('active','removed') NOT NULL DEFAULT 'active',
    created_by       VARCHAR(64) NULL,
    created_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at       TIMESTAMP NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
    KEY idx_a (a_firewall_id, status),
    KEY idx_b (b_firewall_id, status),
    KEY idx_template (template_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

ALTER TABLE policy_deployments
    ADD COLUMN IF NOT EXISTS coordination ENUM('sequential','all_or_nothing') NOT NULL DEFAULT 'sequential'
        COMMENT 'all_or_nothing: targets apply together, are confirmed together after link_check, and roll back together',
    ADD COLUMN IF NOT EXISTS link_check TEXT NULL
        COMMENT 'JSON [{firewall_id, peer_public_key}]: a fresh WireGuard handshake required on each before confirming';

ALTER TABLE policy_deployment_targets
    MODIFY COLUMN status ENUM('planned','blocked','stale','approved','pre_backup','applying','verifying','awaiting_peers','confirming',
                              'succeeded','failed','rolled_back','held','skipped','cancelled') NOT NULL DEFAULT 'planned';
