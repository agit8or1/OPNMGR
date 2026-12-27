-- ---------------------------------------------------------------------------
-- 0089_customer_logins
--
-- Customer logins (roadmap msp.tenant_logins, docs/CUSTOMER_PORTAL.md).
--
-- A narrow, read-only customer portal: an account with role 'customer' belongs
-- to exactly one customer (users.customer_id) and can open only the portal
-- pages (inc/customer_portal.php); every staff page, API and AJAX endpoint
-- refuses it. The role holds no capability in inc/permissions.php.
--
-- Customer logins are off unless an administrator turns them on: the settings
-- row customer_logins_enabled is not seeded, and no row means off.
--
-- A report is shown in the portal only after staff publish it there
-- (reports.portal_published_at).
-- ---------------------------------------------------------------------------

ALTER TABLE users
    MODIFY COLUMN role ENUM('admin','technician','readonly','customer') NOT NULL DEFAULT 'technician'
    COMMENT 'admin (full), technician (operations), readonly (view only): MSP staff. customer: one customer''s portal only';

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS customer_id INT(11) NULL DEFAULT NULL
    COMMENT 'The one customer a customer-role account belongs to; NULL for staff (a customer account without one cannot sign in)';

ALTER TABLE users
    ADD INDEX IF NOT EXISTS idx_users_customer (customer_id);

ALTER TABLE reports
    ADD COLUMN IF NOT EXISTS portal_published_at TIMESTAMP NULL DEFAULT NULL
    COMMENT 'When staff published this report to the customer portal; NULL = not shown to customer logins';

ALTER TABLE reports
    ADD INDEX IF NOT EXISTS idx_reports_portal (customer_id, portal_published_at);
