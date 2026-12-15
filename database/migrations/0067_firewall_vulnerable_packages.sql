-- 0067_firewall_vulnerable_packages (roadmap secmon.firewall_cve)
--
-- Installed packages with published advisories, from agent 1.9.4: `pkg audit -F -q --raw=json` (FreeBSD VuXML, the
-- same database OPNsense's own firmware "security audit" uses), refreshed at most every six hours together with the
-- package-update check.
--   firewall_vulnerable_packages   one row per (package, advisory); replaced as a whole on every reported audit
--   firewalls.vulns_checked_at     when the last audit ran; NULL = never reported (agent older than 1.9.4)
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS firewall_vulnerable_packages (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    firewall_id   INT NOT NULL,
    package       VARCHAR(80) NOT NULL,
    version       VARCHAR(60) NOT NULL DEFAULT '',
    advisory_key  VARCHAR(64) NOT NULL,
    advisory_id   VARCHAR(64) NULL,
    description   VARCHAR(300) NOT NULL DEFAULT '',
    cves          VARCHAR(600) NOT NULL DEFAULT '',
    url           VARCHAR(300) NULL,
    affected      VARCHAR(300) NOT NULL DEFAULT '',
    first_seen_at DATETIME NOT NULL,
    checked_at    DATETIME NOT NULL,
    UNIQUE KEY uq_fw_pkg_adv (firewall_id, package, advisory_key),
    CONSTRAINT fk_vuln_pkgs_fw FOREIGN KEY (firewall_id) REFERENCES firewalls(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE firewalls ADD COLUMN IF NOT EXISTS vulns_checked_at DATETIME NULL DEFAULT NULL;
