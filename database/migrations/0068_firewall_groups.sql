-- 0068_firewall_groups (roadmap fleet.groups)
--
-- Named, many-to-many groups of firewalls, for filtering the fleet list and the dashboard and for targeting bulk
-- operations (inc/firewall_groups.php, firewall_groups.php).
--   firewall_groups          one row per group. customer_id set = a customer group: every member must belong to that
--                            customer. customer_id NULL = a fleet-wide group, visible only to users without a customer
--                            scope. Names are unique per customer (the unique key) and among fleet-wide groups
--                            (checked by fg_save(), since a unique key ignores NULL).
--   firewall_group_members   one row per (group, firewall)
-- A scoped user sees a group only when its customer is in their scope and every member firewall is too (see SECURITY.md,
-- Customer scope). Deleting a firewall removes its memberships. Deleting a customer turns its groups fleet-wide, which
-- narrows who can see them and never widens it.
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS firewall_groups (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    name            VARCHAR(100) NOT NULL,
    description     VARCHAR(255) NOT NULL DEFAULT '',
    customer_id     INT NULL DEFAULT NULL COMMENT 'Customer group when set (members must belong to it), fleet-wide group when NULL',
    created_by      INT NULL DEFAULT NULL,
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_fw_group_name (customer_id, name),
    KEY idx_fw_group_customer (customer_id),
    CONSTRAINT fk_fw_group_customer FOREIGN KEY (customer_id) REFERENCES customers(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS firewall_group_members (
    group_id     INT NOT NULL,
    firewall_id  INT NOT NULL,
    added_by     INT NULL DEFAULT NULL,
    added_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (group_id, firewall_id),
    KEY idx_fw_group_member_fw (firewall_id),
    CONSTRAINT fk_fw_group_member_group FOREIGN KEY (group_id) REFERENCES firewall_groups(id) ON DELETE CASCADE,
    CONSTRAINT fk_fw_group_member_fw FOREIGN KEY (firewall_id) REFERENCES firewalls(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
