-- m0nitor connector (roadmap integ.m0nitor). m0nitor is a self-hosted traffic and security monitor; its generic webhook
-- notification channel (JSON body, X-Netmon-Signature: sha256=<HMAC-SHA256(secret, body)>) posts findings to
-- api/m0nitor_inbound.php. The destination itself is an ordinary integration_destinations row of type 'm0nitor'
-- (base URL in config_json, the HMAC secret in secrets_enc). See docs/M0NITOR.md.

ALTER TABLE integration_destinations
    MODIFY COLUMN type ENUM('email','webhook','slack','teams','ticket_webhook','agit8or_connect','m0nitor') NOT NULL;

-- Which managed firewall a m0nitor destination's findings belong to. Nothing is attached to a firewall without a row
-- here: match_values lists the m0nitor asset values (device ids, addresses, CIDRs) that mean this firewall; the
-- firewall's own hostname and addresses always match once the row exists. site_id is m0nitor's site id, used only for
-- the deep link from the firewall page.
CREATE TABLE IF NOT EXISTS m0nitor_firewall_links (
    id             INT(11) NOT NULL AUTO_INCREMENT,
    destination_id INT(11) NOT NULL,
    firewall_id    INT(11) NOT NULL,
    site_id        VARCHAR(64) NULL COMMENT 'm0nitor site id, for the deep link (/netmon/?site=<id>)',
    match_values   TEXT NULL COMMENT 'one m0nitor asset value or CIDR per line',
    created_by     VARCHAR(64) NULL,
    created_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uniq_dest_fw (destination_id, firewall_id),
    KEY idx_firewall (firewall_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- One row per m0nitor finding id per destination. Permanent (not pruned with the two-day nonce store) so a replayed
-- or re-sent finding never reopens an incident that was already resolved, and so the recovery message, which carries
-- only the finding id, finds the incident it closes.
CREATE TABLE IF NOT EXISTS m0nitor_findings (
    id                BIGINT(20) NOT NULL AUTO_INCREMENT,
    destination_id    INT(11) NOT NULL,
    finding_id        BIGINT(20) NOT NULL COMMENT 'm0nitor alert id',
    firewall_id       INT(11) NULL,
    customer_id       INT(11) NULL,
    incident_id       BIGINT(20) NULL,
    state             ENUM('open','resolved','unmatched','muted') NOT NULL,
    rule              VARCHAR(64) NULL,
    asset             VARCHAR(191) NULL,
    severity          VARCHAR(16) NULL COMMENT 'as m0nitor sent it',
    confidence        VARCHAR(16) NULL,
    title             VARCHAR(255) NOT NULL,
    link              VARCHAR(512) NULL,
    match_reason      VARCHAR(191) NULL,
    first_received_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_received_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    resolved_at       TIMESTAMP NULL DEFAULT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uniq_dest_finding (destination_id, finding_id),
    KEY idx_firewall (firewall_id),
    KEY idx_dest_received (destination_id, last_received_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
