-- 0098_circuits_lifecycle (circuit inventory, ISP dashboard and dispute reports; firewall lifecycle and capacity,
-- docs/CIRCUITS.md and docs/LIFECYCLE_CAPACITY.md)
--
-- circuits         one WAN circuit bought from a provider for one customer (optionally one site). Plan speeds, cost,
--                  contract and SLA terms are what staff enter from the contract; nothing is fetched from a provider.
--                  test_* columns are the bandwidth-test policy: consent, local schedule window (site time zone),
--                  concurrency limit and monthly data budget. Without consent no speed test is queued for a firewall
--                  linked to the circuit (inc/circuits/test_gate.php, enforced inside speedtest_queue()).
--                  outage_* columns hold the incident state machine (inc/circuits/incidents.php) so a reconnect inside
--                  the hold-down keeps one incident instead of opening a new one.
-- circuit_links    which firewall WAN interface / gateway carries the circuit (an HA pair has two links).
-- circuit_test_log every bandwidth-test decision for a linked firewall, allowed or refused, with its reason.
-- circuit_reports  ISP dispute reports kept as evidence: files are written by report_store_file() (SHA-256 checked on
--                  every download); the snapshot hash covers the numbers the files were made from.
-- firewall_wan_ip_events  public WAN address changes seen at check-in (from 3.151.0; earlier changes were not kept).
-- firewall_lifecycle      model / serial and capacity limits entered by staff (state table, VPN tunnels).
-- lifecycle_dates         support, licence, warranty, firmware and hardware end-of-life dates per firewall, each with
--                         its source, the date the source was checked, and a manual override flag.
-- lifecycle_catalog       end-of-life entries staff record from a vendor document (source + date), applied to every
--                         firewall that matches. Nothing is looked up online.
-- Idempotent: safe to re-run. Nothing changes until staff create a circuit or a lifecycle entry.

CREATE TABLE IF NOT EXISTS circuits (
    id                   INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    customer_id          INT NOT NULL,
    site_id              INT NULL DEFAULT NULL,
    name                 VARCHAR(120) NOT NULL,
    provider             VARCHAR(120) NOT NULL,
    account_ref          VARCHAR(120) NULL DEFAULT NULL COMMENT 'Provider account or circuit reference (not a credential)',
    contact_name         VARCHAR(120) NULL DEFAULT NULL,
    contact_phone        VARCHAR(50) NULL DEFAULT NULL,
    contact_email        VARCHAR(190) NULL DEFAULT NULL,
    plan_down_mbps       INT NULL DEFAULT NULL,
    plan_up_mbps         INT NULL DEFAULT NULL,
    monthly_cost         DECIMAL(12,2) NULL DEFAULT NULL,
    currency             CHAR(3) NULL DEFAULT NULL,
    contract_start       DATE NULL DEFAULT NULL,
    contract_end         DATE NULL DEFAULT NULL,
    sla_availability_pct DECIMAL(7,4) NULL DEFAULT NULL COMMENT 'Contracted availability, e.g. 99.9000; NULL = no SLA recorded',
    sla_window           ENUM('month','quarter','year') NOT NULL DEFAULT 'month',
    sla_min_outage_minutes INT NOT NULL DEFAULT 0 COMMENT 'Outages shorter than this are excluded by the contract',
    sla_exclusions       TEXT NULL DEFAULT NULL COMMENT 'Contract exclusion wording, printed in dispute reports',
    test_consent         TINYINT(1) NOT NULL DEFAULT 0 COMMENT 'Customer agreed to bandwidth tests on this circuit',
    test_window_start    TIME NULL DEFAULT NULL COMMENT 'Local (site time zone) start of the allowed test window',
    test_window_end      TIME NULL DEFAULT NULL,
    test_window_days     VARCHAR(32) NULL DEFAULT NULL COMMENT 'Comma-separated day numbers, 0=Sunday; NULL = every day',
    test_max_concurrent  TINYINT NOT NULL DEFAULT 1 COMMENT 'Speed tests in flight at once across this circuit''s firewalls',
    test_budget_mb       INT NOT NULL DEFAULT 0 COMMENT 'Monthly data budget for tests in MB; 0 = no tests',
    is_active            TINYINT(1) NOT NULL DEFAULT 1,
    notes                TEXT NULL DEFAULT NULL,
    outage_down_since    DATETIME NULL DEFAULT NULL COMMENT 'Probable carrier failure first seen (incident state)',
    outage_clear_since   DATETIME NULL DEFAULT NULL COMMENT 'Recovered at; the incident resolves after the hold-down',
    outage_flaps         INT NOT NULL DEFAULT 0 COMMENT 'Reconnects inside the hold-down of the current outage',
    created_by           VARCHAR(64) NULL DEFAULT NULL,
    created_at           TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at           TIMESTAMP NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
    KEY idx_circuit_customer (customer_id),
    KEY idx_circuit_site (site_id),
    KEY idx_circuit_provider (provider)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS circuit_links (
    id             INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    circuit_id     INT NOT NULL,
    firewall_id    INT NOT NULL,
    wan_interface  VARCHAR(64) NULL DEFAULT NULL,
    gateway_name   VARCHAR(64) NULL DEFAULT NULL COMMENT 'firewall_gateways.name; carrier failures need it',
    role           ENUM('primary','backup') NOT NULL DEFAULT 'primary',
    created_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_circuit_link (circuit_id, firewall_id),
    KEY idx_link_firewall (firewall_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS circuit_test_log (
    id            BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    circuit_id    INT NOT NULL,
    firewall_id   INT NOT NULL,
    verdict       ENUM('allowed','refused') NOT NULL,
    reason        VARCHAR(255) NOT NULL,
    estimated_mb  DECIMAL(12,2) NULL DEFAULT NULL,
    used_mb       DECIMAL(12,2) NULL DEFAULT NULL COMMENT 'Budget used this local month before the decision',
    decided_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_ctl_circuit (circuit_id, decided_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS circuit_reports (
    id              BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    circuit_id      INT NOT NULL,
    customer_id     INT NOT NULL,
    timezone        VARCHAR(64) NOT NULL,
    period_start    INT UNSIGNED NOT NULL,
    period_end      INT UNSIGNED NOT NULL,
    html_path       VARCHAR(512) NOT NULL,
    html_sha256     CHAR(64) NOT NULL,
    csv_path        VARCHAR(512) NOT NULL,
    csv_sha256      CHAR(64) NOT NULL,
    snapshot_sha256 CHAR(64) NOT NULL,
    breach          TINYINT(1) NULL DEFAULT NULL COMMENT '1 breach, 0 met, NULL no SLA or not measurable',
    generated_by    VARCHAR(64) NULL DEFAULT NULL,
    generated_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_cr_circuit (circuit_id, generated_at),
    KEY idx_cr_customer (customer_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS firewall_wan_ip_events (
    id           BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    firewall_id  INT NOT NULL,
    old_ip       VARCHAR(45) NULL DEFAULT NULL,
    new_ip       VARCHAR(45) NOT NULL,
    observed_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_wanip_fw (firewall_id, observed_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS firewall_lifecycle (
    firewall_id        INT NOT NULL PRIMARY KEY,
    vendor             VARCHAR(80) NULL DEFAULT NULL,
    model              VARCHAR(120) NULL DEFAULT NULL,
    serial_ref         VARCHAR(120) NULL DEFAULT NULL,
    state_table_max    INT NULL DEFAULT NULL COMMENT 'Configured pf state limit, for the state table forecast',
    vpn_tunnel_max     INT NULL DEFAULT NULL COMMENT 'Tunnels the hardware or licence is sized for',
    notes              TEXT NULL DEFAULT NULL,
    updated_by         VARCHAR(64) NULL DEFAULT NULL,
    updated_at         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS lifecycle_dates (
    id           INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    firewall_id  INT NOT NULL,
    kind         ENUM('support','license','warranty','firmware_eol','hardware_eol') NOT NULL,
    ends_on      DATE NOT NULL,
    source_ref   VARCHAR(255) NOT NULL COMMENT 'Where the date comes from: contract, invoice, vendor document title or URL',
    source_date  DATE NOT NULL COMMENT 'When that source was checked',
    is_override  TINYINT(1) NOT NULL DEFAULT 0 COMMENT 'Manual override: wins over a catalog entry',
    note         VARCHAR(255) NULL DEFAULT NULL,
    updated_by   VARCHAR(64) NULL DEFAULT NULL,
    updated_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_lifecycle_kind (firewall_id, kind),
    KEY idx_lifecycle_ends (ends_on)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS lifecycle_catalog (
    id               INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    kind             ENUM('firmware_eol','hardware_eol') NOT NULL,
    platform_family  VARCHAR(16) NULL DEFAULT NULL COMMENT 'opnsense | pfsense; firmware entries',
    version_prefix   VARCHAR(32) NULL DEFAULT NULL COMMENT 'Firmware series, e.g. 25.1 (matches 25.1 and 25.1.x)',
    model            VARCHAR(120) NULL DEFAULT NULL COMMENT 'Hardware model; hardware entries',
    ends_on          DATE NOT NULL,
    source_ref       VARCHAR(255) NOT NULL,
    source_date      DATE NOT NULL,
    entered_by       VARCHAR(64) NULL DEFAULT NULL,
    created_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_lc_kind (kind)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
