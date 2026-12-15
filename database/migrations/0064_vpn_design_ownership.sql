-- 0064_vpn_design_ownership (3.119.0, security audit 2026-12-15)
--
-- Saved VPN designs (0058) had no owner and no customer: every user with vpn.view listed every design (names, firewall
-- ids, layout), anyone with vpn.configure could overwrite one by reusing its globally unique name or delete any by id.
-- Designs now belong to a customer set (scope_key: sorted customer ids of every referenced firewall, "u" for a firewall
-- with no customer) and an owner, with an explicit visibility; names are unique per customer set.
--
-- Existing designs: owner from created_by where that user still exists; visibility 'private' (only the owner and
-- administrators), so the migration never widens access. The customer set is derived from the design's nodes where
-- every node still exists; otherwise scope_key stays 'u' (unrestricted users only). At read time every referenced
-- firewall is re-checked against the reader's scope anyway (inc/vpn/designer.php vpn_design_can_read).
-- Idempotent: safe to re-run.

ALTER TABLE vpn_designs ADD COLUMN IF NOT EXISTS owner_user_id INT NULL DEFAULT NULL AFTER created_by;
ALTER TABLE vpn_designs ADD COLUMN IF NOT EXISTS customer_id INT NULL DEFAULT NULL COMMENT 'Set when the design covers exactly one customer' AFTER owner_user_id;
ALTER TABLE vpn_designs ADD COLUMN IF NOT EXISTS scope_key VARCHAR(191) NOT NULL DEFAULT 'u' COMMENT 'Sorted customer ids of the referenced firewalls, u = a firewall without customer' AFTER customer_id;
ALTER TABLE vpn_designs ADD COLUMN IF NOT EXISTS visibility ENUM('private','customer_read','customer_edit') NOT NULL DEFAULT 'private' AFTER scope_key;

UPDATE vpn_designs d JOIN users u ON u.username COLLATE utf8mb4_unicode_ci = d.created_by SET d.owner_user_id = u.id WHERE d.owner_user_id IS NULL;

-- Legacy rows (scope_key still the default 'u' and no customer): derive the customer set from the nodes when every
-- node exists. GROUP_CONCAT over the distinct customer ids, 'u' appended when a node has no customer.
UPDATE vpn_designs d
   SET d.scope_key = (
         SELECT CONCAT_WS(',', NULLIF(GROUP_CONCAT(DISTINCT f.customer_id ORDER BY f.customer_id SEPARATOR ','), ''),
                               IF(SUM(f.customer_id IS NULL) > 0, 'u', NULL))
           FROM firewalls f
          WHERE JSON_CONTAINS(JSON_EXTRACT(d.design, '$.nodes'), CAST(f.id AS CHAR)))
 WHERE d.scope_key = 'u' AND d.customer_id IS NULL
   AND JSON_LENGTH(JSON_EXTRACT(d.design, '$.nodes')) > 0
   AND JSON_LENGTH(JSON_EXTRACT(d.design, '$.nodes')) = (
         SELECT COUNT(*) FROM firewalls f WHERE JSON_CONTAINS(JSON_EXTRACT(d.design, '$.nodes'), CAST(f.id AS CHAR)));

UPDATE vpn_designs SET customer_id = CAST(scope_key AS UNSIGNED) WHERE customer_id IS NULL AND scope_key REGEXP '^[0-9]+$';

ALTER TABLE vpn_designs DROP INDEX IF EXISTS uq_vpn_design_name;
ALTER TABLE vpn_designs ADD UNIQUE INDEX IF NOT EXISTS uq_vpn_design_scope_name (scope_key, name);
ALTER TABLE vpn_designs ADD INDEX IF NOT EXISTS idx_vpn_design_customer (customer_id);
