-- 0041_security_reputation (3.89.0)
--
-- Security Center, part 2: IP reputation enforcement through policy templates (component type ip_reputation).
-- Firewalls fetch their composed list from api/security_rep_list.php; each fetch is recorded as evidence that the
-- data reached the firewall. A built-in feed whose terms do not clearly allow re-serving it to firewalls can be
-- delivered only after an administrator confirms redistribution for that feed (recorded).
--
-- Idempotent: safe to re-run.

ALTER TABLE security_feed_providers
    ADD COLUMN IF NOT EXISTS redistribution_confirmed_by VARCHAR(100) NULL COMMENT 'Administrator who confirmed the terms allow re-serving this feed to firewalls',
    ADD COLUMN IF NOT EXISTS redistribution_confirmed_at DATETIME NULL;

CREATE TABLE IF NOT EXISTS security_rep_fetches (
    firewall_id    INT NOT NULL,
    template_id    INT NOT NULL,
    component_key  VARCHAR(48) NOT NULL,
    fetched_at     DATETIME NOT NULL,
    entry_count    INT NOT NULL DEFAULT 0,
    sha256         CHAR(64) NOT NULL,
    remote_ip      VARCHAR(45) NOT NULL DEFAULT '',
    fetch_count    INT NOT NULL DEFAULT 0,
    PRIMARY KEY (firewall_id, template_id, component_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
