# Customer portal (retired)

OPNManager is a **staff-only** tool. Customers are organisational groupings for staff; they have no logins.

The optional read-only customer portal shipped in 3.149.0 (roadmap `msp.tenant_logins`, migration 0089) was removed in
**3.150.0** by owner decision. There is no setting, role or page to turn it back on.

## What was removed

- The portal pages `portal/*.php`. Each file is now a stub that loads nothing, reads no session and answers `404 Not found`,
  so an upgrade that copies files over an older installation without deleting anything cannot leave a portal page
  runnable (see [Upgrades that do not delete files](#upgrades-that-do-not-delete-files)).
- `inc/customer_portal.php` and its guard in `inc/bootstrap.php`, `inc/portal/`, `inc/reports/portal.php`, the portal
  stylesheet.
- On `users.php`: the customer logins card (`customer_logins_enabled`, `customer_logins_require_mfa`) and the form that
  created customer accounts. On `customer_report.php`: the *Customer portal* publish/withdraw card.
- The redirects to `/portal/` after sign-in (`login.php`, `verify2fa.php`).

Kept: the customers table and every customer assignment, staff customer scope (`inc/scope.php`), report generation and
staff delivery (downloads, e-mail, share links), the ClientSt0r / Agit8or Connect integration, and the audit log.

## Retired identities are refused everywhere

Role `customer` is a **retired role** (`OPNMGR_RETIRED_ROLES` in `inc/staff_roles.php`). Only `admin`, `technician` and
`readonly` can sign in. An account with a retired or unknown role:

- is refused at password sign-in, at the second factor, by OpenID Connect, LDAP and SAML (never signed in, linked by
  e-mail, auto-provisioned or changed by role sync, and its e-mail address is never linked to or provisioned as a staff
  account) and by the public API (its tokens are refused), with the same answer as a wrong password or an unknown
  account;
- loses any open session on its next request: `inc/bootstrap.php` re-reads the role from the database before any page
  runs (`auth_staff_session_guard()`), so a session cookie from 3.149.x carries nothing;
- holds no capability (`current_role()` is `null`, `can()` is false) and no customer scope;
- cannot be edited into a staff role or enabled on the Users page. Give that person a new staff account if needed.

Each refusal is audited as `authz.retired_identity_denied`.

## Upgrade effect (migration 0092)

`database/migrations/0092_retire_customer_portal.sql`, applied by `php scripts/migrate.php`:

| What | Change |
|------|--------|
| Users with role `customer` | Disabled (`is_active = 0`) and every session revoked. The rows are kept (audit history, `users.customer_id`). |
| Their API tokens | Revoked. |
| Their single sign-on links | Removed. |
| `reports.portal_published_at` | Cleared. The column is kept (always NULL) so a rollback still runs; the old value is in the audit entry. |
| Settings `customer_logins_enabled`, `customer_logins_require_mfa` | Deleted. |

Every change is recorded in the audit log first (`account.retired`, `api_token.revoke`, `auth.sso.unlink`,
`report.portal_retired`, `settings.retired`). The migration is idempotent.

Preview it, read-only, before or after upgrading:

```bash
php scripts/retire_customer_portal.php --dry-run          # add --json for machine-readable output
```

Browser sessions are PHP session files that a migration cannot reach; they end on their next request as described above.

## Upgrades that do not delete files

`scripts/deploy.sh` and the System Update page (`opnmgr-update-wrapper sync`) use `rsync --delete`, so removed files
disappear. An installation upgraded by copying a release over the old tree keeps stale files: the `portal/*.php` stubs
overwrite the old pages, and the stale `inc/portal/*.php`, `inc/customer_portal.php` and `inc/reports/portal.php` are
loaded by nothing (and `/inc/` is denied by the shipped web server hardening). Delete them by hand if they remain.

## Rolling back

Rolling back to 3.149.x restores the portal code. Keep the effects of migration 0092 (do not restore a database dump
from before it): the customer accounts stay disabled and the `customer_logins_enabled` row stays absent, and 3.149.x
treats a missing row as *customer logins off*, so its portal stays closed after a rollback. Do not turn customer logins
back on.

Tests: `tests/customer_portal_retired_test.php` (CI).
