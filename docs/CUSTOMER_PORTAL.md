# Customer portal (customer logins)

Roadmap item `msp.tenant_logins`. A narrow, read-only view for an MSP's customers: each customer account sees its own
firewalls' status, their open alerts and the reports staff chose to publish to it. It is deliberately small so the same
view can later be served by Clientst0r instead of by OPNManager.

**Off by default.** Customer accounts cannot sign in until an administrator turns customer logins on (Users >
Customer logins). The setting is `customer_logins_enabled`; no settings row, or any value but `1`, is off.

## What a customer sees

| Page | Shows |
|---|---|
| `portal/index.php` | Overview: count of firewalls, how many are not checking in, updates available, open alerts; the firewall list (name, site, online / late / offline, last check-in, OS version, update state); the five most severe open alerts; the latest published reports |
| `portal/firewall.php?id=N` | One of its firewalls: status, last check-in, site, platform and version, agent version, update state, last update check, its open alerts |
| `portal/alerts.php` | Every open or acknowledged incident of its firewalls: severity, title, firewall, "Open" or "Being handled", first and last seen |
| `portal/reports.php`, `portal/report.php?id=N` | Reports staff published to its portal: preview (the stored, hash-verified HTML in a sandboxed frame), HTML, CSV and, when produced, PDF downloads |
| `portal/account.php` | User name, customer, last sign-in; change password (current password required, at least 12 characters; other sessions end); turn two-factor sign-in on (QR rendered on this server) or off |

Online / late / offline use the staff dashboard's thresholds: a check-in within 5 minutes is online, within a day late,
older offline.

## What a customer never sees

No configuration, backups or restores; no SSH, tunnels, web GUI launch or proxy; no commands, diagnostics or updates
(nothing is ever queued); no keys, secrets or tokens; no IP address at all (not the firewall's, not this server's);
no alert detail or metadata (they can hold addresses), no owner or who acknowledged; no staff names, audit log,
settings or other customers. Reports that staff have not published, and fleet reports, are never shown.

## Isolation design

Deny by default, in layers:

1. **Central guard.** `inc/bootstrap.php` calls `customer_portal_guard()` (`inc/customer_portal.php`) on every request,
   after the session is re-validated against the database. A customer session that asks for any script outside
   `CUSTOMER_PORTAL_PAGES` (the portal pages, `login.php`, `logout.php`, `verify2fa.php`, `branding_logo.php`) gets 403
   before the script's own code runs: JSON for `/api/` and `/ajax/` callers, a short page otherwise. Every refusal is
   audited (`authz.customer_denied`, with the customer). No existing page had to change. The running script is taken
   from `SCRIPT_FILENAME` and must agree with `SCRIPT_NAME`, so a path suffix (`/dashboard.php/portal/index.php`) or a
   rewritten URL cannot make a staff script look like a portal page; anything unresolvable is refused.
2. **No capability.** `customer` is not a staff role (`OPNMGR_ROLES`), so staff forms cannot assign it (`sanitize_role`)
   and cannot turn it into a staff role. `current_role()` reports it as `customer`, the permission matrix lists it
   nowhere, so `can()` is false for every capability and `isAdmin()` is false. `scope_customer_ids()` limits it to its
   one customer (never "all", which is what no scope rows means for staff).
3. **Bound queries.** The portal reads only through `inc/portal/data.php`; every query binds the account's customer id.
   Another customer's firewall or report id answers the same 404 as an id that does not exist (audited as
   `authz.scope_denied`).
4. **Sign-in rules.** A customer account signs in only while customer logins are on, it is active, and its customer
   (`users.customer_id`) exists and is active. The same check runs on every request (`auth_sync_session()`), so
   turning customer logins off, disabling the account or deactivating the customer ends open sessions on their next
   request. Sign-ins and refusals are audited as `customer.sign_in` with the customer.
5. **No API.** A customer account cannot create a public API token (`papi_token_create()` refuses it; `profile.php` is
   closed to it), and a token that exists for one (planted by hand) is refused with 401, never mapped to a staff role.

Scripts that never load `inc/bootstrap.php` (agent, enrolment, share-link and token endpoints, `api/v1/`) start no
session or discard it, so a customer's session cookie carries nothing there. `tests/customer_portal_test.php` lists
each one and checks it stays sessionless.

## Two-factor sign-in

Required for customer accounts unless an administrator turns that off (`customer_logins_require_mfa`; no row =
required). An account without a second factor is sent to `portal/account.php?required=1` and nothing else opens until it
enrols. While required, a customer cannot remove its second factor. Codes are single use, as for staff.

## Administration

* **Users > Customer logins**: the two switches (administrators, `settings.manage`; audited as settings changes) and
  *Add customer account* (`user.manage`): pick the customer, user name, a password of at least 12 characters. Disable,
  enable and delete use the existing per-user actions. Editing a customer account keeps it a customer account.
* **Reports > a report > Customer portal**: *Publish to customer portal* / *Withdraw from portal* (`report.deliver`,
  administrators, as for share links). Only a report that belongs to one customer can be published
  (`reports.portal_published_at`; audited as `report.portal_publish` / `report.portal_withdraw`). Customer views are
  audited as `report.portal_view`.

Migration `0089_customer_logins.sql` adds the `customer` role value, `users.customer_id` and
`reports.portal_published_at`.

## Limits

* One customer per account; a customer with several companies needs several accounts.
* Read-only: customers cannot acknowledge alerts, request changes or download configuration.
* Alerts show the incident title only; some titles name a firewall or gateway.
* No self-service password reset: staff reset a customer's password on the Users page.
* No single sign-on for customer accounts: single sign-on refuses a customer account (it is never linked by e-mail,
  never auto-provisioned, and role sync can never turn it into a staff account). When staff local sign-in is turned
  off for single sign-on, customer accounts still sign in with their password.
* Not validated on a production installation yet; covered by `tests/customer_portal_test.php` in CI.
