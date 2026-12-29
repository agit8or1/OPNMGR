-- ---------------------------------------------------------------------------
-- 0092_retire_customer_portal
--
-- OPNManager is staff-only (owner decision, 3.150.0; docs/CUSTOMER_PORTAL.md).
-- The read-only customer portal of 3.149.0 (migration 0089) is removed with no
-- option to turn it back on. This migration retires what it left behind; the
-- code refuses any non-staff role at every sign-in path on its own
-- (inc/staff_roles.php), so nothing here is the only lock.
--
--   * customer-role users: disabled (is_active = 0) and every session revoked
--     (session_version + 1). The rows stay: audit history refers to them and
--     users.customer_id keeps which customer they belonged to. Their role stays
--     'customer', a retired role that can never sign in or be edited into staff.
--   * their API tokens: revoked (revoked_at). Their single sign-on links:
--     removed (none could be made, but a hand-made one must not survive).
--   * reports published to the portal: reports.portal_published_at cleared.
--     The column is kept (always NULL from now on) so that rolling back to
--     3.149.x code still runs; which report was published, and since when, is
--     kept in audit_log (action report.portal_retired).
--   * settings customer_logins_enabled / customer_logins_require_mfa: deleted.
--     3.149.x treats a missing customer_logins_enabled row as off.
--
-- Every change is recorded in audit_log first (actor 'system'), then applied.
-- Idempotent: each audit insert selects only rows the following statement still
-- changes, so a second run records and changes nothing.
--
-- Browser sessions live in PHP's session files, which a migration cannot reach:
-- an old customer session ends on its next request (auth_staff_session_guard in
-- inc/bootstrap.php re-reads the role from the database).
--
-- Read-only preview of what this changes: php scripts/retire_customer_portal.php --dry-run
-- ---------------------------------------------------------------------------

INSERT INTO audit_log (actor_type, action, object_type, object_id, user_id, username, customer_id, success, message)
SELECT 'system', 'account.retired', 'user', CAST(u.id AS CHAR), u.id, u.username, u.customer_id, 1,
       'Customer portal account disabled and its sessions revoked: OPNManager is staff-only (3.150.0, migration 0092)'
  FROM users u
 WHERE u.role = 'customer' AND u.is_active = 1;

UPDATE users
   SET is_active = 0, session_version = session_version + 1
 WHERE role = 'customer' AND is_active = 1;

INSERT INTO audit_log (actor_type, action, object_type, object_id, user_id, username, customer_id, success, message)
SELECT 'system', 'api_token.revoke', 'api_token', CAST(t.id AS CHAR), u.id, u.username, u.customer_id, 1,
       'API token of a retired customer portal account revoked (3.150.0, migration 0092)'
  FROM api_tokens t JOIN users u ON u.id = t.user_id
 WHERE u.role = 'customer' AND t.revoked_at IS NULL;

UPDATE api_tokens t JOIN users u ON u.id = t.user_id
   SET t.revoked_at = NOW()
 WHERE u.role = 'customer' AND t.revoked_at IS NULL;

INSERT INTO audit_log (actor_type, action, object_type, object_id, user_id, username, customer_id, success, message, metadata)
SELECT 'system', 'auth.sso.unlink', 'user', CAST(u.id AS CHAR), u.id, u.username, u.customer_id, 1,
       'Single sign-on link of a retired customer portal account removed (3.150.0, migration 0092)',
       JSON_OBJECT('method', i.method, 'provider', LEFT(i.provider, 255))
  FROM sso_identities i JOIN users u ON u.id = i.user_id
 WHERE u.role = 'customer';

DELETE i FROM sso_identities i JOIN users u ON u.id = i.user_id
 WHERE u.role = 'customer';

INSERT INTO audit_log (actor_type, action, object_type, object_id, user_id, username, customer_id, success, message, metadata)
SELECT 'system', 'auth.sso.unlink', 'user', CAST(u.id AS CHAR), u.id, u.username, u.customer_id, 1,
       'OpenID Connect link of a retired customer portal account removed (3.150.0, migration 0092)',
       JSON_OBJECT('method', 'oidc', 'provider', LEFT(u.oidc_issuer, 255))
  FROM users u
 WHERE u.role = 'customer' AND u.oidc_link_key IS NOT NULL;

UPDATE users
   SET oidc_issuer = NULL, oidc_subject = NULL, oidc_link_key = NULL, oidc_linked_at = NULL
 WHERE role = 'customer' AND oidc_link_key IS NOT NULL;

INSERT INTO audit_log (actor_type, action, object_type, object_id, customer_id, success, message, metadata)
SELECT 'system', 'report.portal_retired', 'report', CAST(r.id AS CHAR), r.customer_id, 1,
       'Report withdrawn from the retired customer portal (3.150.0, migration 0092)',
       JSON_OBJECT('portal_published_at', DATE_FORMAT(r.portal_published_at, '%Y-%m-%d %H:%i:%s'))
  FROM reports r
 WHERE r.portal_published_at IS NOT NULL;

UPDATE reports SET portal_published_at = NULL WHERE portal_published_at IS NOT NULL;

INSERT INTO audit_log (actor_type, action, object_type, object_id, success, message, metadata)
SELECT 'system', 'settings.retired', 'setting', s.`name`, 1,
       'Customer portal setting removed: OPNManager is staff-only (3.150.0, migration 0092)',
       JSON_OBJECT('value', LEFT(s.`value`, 16))
  FROM settings s
 WHERE s.`name` IN ('customer_logins_enabled', 'customer_logins_require_mfa');

DELETE FROM settings WHERE `name` IN ('customer_logins_enabled', 'customer_logins_require_mfa');

ALTER TABLE users
    MODIFY COLUMN role ENUM('admin','technician','readonly','customer') NOT NULL DEFAULT 'technician'
    COMMENT 'admin (full), technician (operations), readonly (view only): MSP staff, the only roles that sign in. customer: retired in 3.150.0 (old portal accounts, cannot sign in)';

ALTER TABLE users
    MODIFY COLUMN customer_id INT(11) NULL DEFAULT NULL
    COMMENT 'Retired 3.150.0: the customer an old customer portal account belonged to (history only); NULL for staff';

ALTER TABLE reports
    MODIFY COLUMN portal_published_at TIMESTAMP NULL DEFAULT NULL
    COMMENT 'Retired 3.150.0 (customer portal removed): always NULL; kept so a rollback to 3.149.x still runs';
