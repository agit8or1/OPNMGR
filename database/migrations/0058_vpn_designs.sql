-- 0058_vpn_designs (3.114.0)
--
-- Saved VPN designer designs (roadmap vpn.designer): the design inputs (type, firewalls, hubs, pairs, spoke-to-spoke)
-- and the diagram layout the operator arranged, so a design can be reopened, previewed again and extended. Nothing in a
-- saved design is applied; creating links still goes through the normal site-to-site service.
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS vpn_designs (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    name        VARCHAR(100) NOT NULL,
    design      TEXT NOT NULL,
    layout      TEXT NULL,
    created_by  VARCHAR(64) NOT NULL DEFAULT '',
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_vpn_design_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
