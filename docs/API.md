# Public REST API (v1)

A small, **read-only** REST API for scripts, dashboards and monitoring systems. Everything else under `api/` is
internal: session-gated AJAX for the web interface and signed endpoints for firewall agents. Those are not stable and
must not be called from outside.

**Status:** new in 3.122.0 and off by default. `tests/public_api_test.php` runs the real front controller in CI;
the API has not been used on a production installation yet, and the clean-URL nginx snippet is not installed anywhere
(roadmap `api.public`: substantial, integration-tested, not validated).

The machine-readable description is [docs/api/openapi.yaml](api/openapi.yaml) (OpenAPI 3.1).
`tests/public_api_test.php` fails when it and the implemented routes differ.

## Turning it on

The API is **off** on a new installation and answers `503 api_disabled` until an administrator turns it on:
**Profile → All API Tokens → Public API turned on** (needs `settings.manage`). The same form sets the per-token rate
limit (default 120 requests per minute). Both changes are audited as `settings.change`.

## Tokens

Each user creates their own tokens on **Profile → API Tokens**:

- a name, an expiry (30 days, 90 days, 1 year or never) and the scope `read` (the only scope in v1);
- creating a token asks for the account password again and, when two-factor authentication is set up, a current code
  (a code is accepted once);
- the token is shown **once**, on the page that created it. OPNManager stores only its SHA-256 and its first 12
  characters (to recognise it in lists). A lost token cannot be recovered: revoke it and create another;
- tokens look like `opnm_` followed by 43 base64url characters (256 random bits);
- at most 25 active tokens per user.

Users see and revoke their own tokens. Administrators (`user.manage`) see every user's tokens on the same page and can
revoke any of them. The list shows when and from which address each token was last used.

**A token acts as its user, as the user is now.** Every request reads the user's account state, role and customer
access from the database:

- a deactivated user's tokens stop working on the next request (and work again if the account is reactivated);
- a role change or a change of customer access applies on the next request;
- a deleted user's tokens are deleted with the account.

Changing the password does not revoke tokens; revoke them explicitly when that is the intent.

Audit log entries: `api_token.create` (also failed confirmations), `api_token.revoke`, and `api.auth_failed` for every
refused request with the reason (no token, malformed header, unknown, expired, revoked, inactive user). Tokens are never
written to the audit log. Successful requests are not audited individually; the token's last use is recorded instead.

## Making requests

Send the token in the `Authorization` header. Nothing else is accepted: no query-string token, no other header, and
**no session cookie** — a browser that is signed in to OPNManager has no authority on these routes, so they need no
CSRF protection.

```sh
curl -H "Authorization: Bearer $OPNMGR_TOKEN" "https://opnmanager.example.test/api/v1/?route=/firewalls&limit=50"
```

### URL forms

| Form | Needs |
|---|---|
| `/api/v1/?route=/firewalls/12/health` | nothing: works with the stock nginx configuration (`location /` serves the directory index) |
| `/api/v1/index.php?route=/firewalls/12/health` | nothing |
| `/api/v1/firewalls/12/health` | [`deploy/nginx-opnmgr-api.conf`](../deploy/nginx-opnmgr-api.conf) included in the TLS server block, then `nginx -t && systemctl reload nginx` |

The clean form is what `openapi.yaml` describes (`servers`). Without the snippet nginx's `location /` rewrites
`/api/v1/firewalls` to the dashboard's `index.php`, so use the `?route=` form until it is installed. Other query
parameters go next to `route` (`?route=/alerts&severity=critical`).

## Routes

All routes are `GET`. Any other method answers `405` with `Allow: GET`.

| Route | Capability | Returns |
|---|---|---|
| `/me` | (any token) | the token's user, role, capabilities, token name, scopes and expiry, and customer scope (`null` = unrestricted) |
| `/firewalls` | `firewall.view` | firewalls in the user's customer scope, ordered by hostname; paginated |
| `/firewalls/{id}` | `firewall.view` | one firewall |
| `/firewalls/{id}/health` | `health.view` | the health score and grade with its breakdown, issues and details, and the gateway, VPN tunnel, CARP, service and certificate status the agent last reported |
| `/firewalls/{id}/vulnerabilities` | `firewall.view` | the agent's `pkg audit` result: whether and when it reported, counts, and each vulnerable package with its advisories and CVEs |
| `/alerts` | `alert.view` | alert incidents in the user's customer scope, most severe first; filters `status` (`open`, `acknowledged`, `resolved`; default open and acknowledged), `severity`, `firewall_id`; paginated |

Capabilities are those of `inc/permissions.php`; every role holds the four above today, so in v1 the role matters
through customer scope. The token also needs the `read` scope (`403 insufficient_scope` otherwise).

### What is never returned

Every object is built from an explicit list of fields, so nothing is returned because a column exists. Never in any
response: passwords or their hashes, MFA secrets, API tokens or their hashes, agent API keys and signing secrets, SSH
keys, hardware ids, VPN keys, pre-shared keys, peers and endpoints, the alert incident `metadata`, and — in v1 — the
firewalls' network addresses (WAN/LAN/management IPs, gateway and CARP addresses). A final pass drops any field whose
name says it is secret and masks any value that looks like key material (the rules of `inc/config_secrets.php`).

## Responses

Success: `{"data": ...}`; lists add `"pagination": {"limit", "offset", "total", "next_offset"}`. `next_offset` is `null`
on the last page. Timestamps are ISO 8601 in the server's time zone.

Errors always have the same shape:

```json
{"error": {"code": "not_found", "message": "Not found"}}
```

| Status | `code` | When |
|---|---|---|
| 400 | `invalid_parameter` | a query parameter is out of range |
| 401 | `unauthorized` | no token, a malformed header, or an unknown, expired or revoked token, or a deactivated user. The body is identical in every case; the reason is in the audit log. `WWW-Authenticate: Bearer realm="opnmanager"` |
| 403 | `insufficient_scope` / `forbidden` | the token lacks `read` / the role lacks the route's capability |
| 404 | `not_found` | unknown route, or an object that does not exist **or is outside the user's customer scope** — byte-identical, so ids cannot be probed |
| 405 | `method_not_allowed` | not `GET` |
| 429 | `rate_limited` | too many requests (`Retry-After`) |
| 503 | `api_disabled` | the API is turned off |

## Pagination

`limit` 1–200 (default 50) and `offset` 0–100000 (default 0); anything else is a `400`. `/alerts` reads through the
same function as the Alerts page, which returns at most 500 incidents, so there `offset + limit` may not exceed 500 and
`total` is `null`.

## Rate limits

- Per token: `api_rate_limit_per_minute` requests per one-minute window (default 120, 10–10000). Responses carry
  `X-RateLimit-Limit` and `X-RateLimit-Remaining`.
- Per source address: 20 failed authentications per minute. Further attempts get `429` and are not audited one by one,
  so a flood cannot fill the audit log. Valid tokens from that address are not affected.

Counters live in `api_rate_limits` (migration 0071) and are pruned as they age.

## Not in v1

Writes of any kind, customers and sites, backups, commands, configuration, network addresses, webhooks, token
scopes beyond `read`, and per-token restrictions narrower than the user (a token is exactly as powerful as its user's
read access). The roadmap item is `api.public`.

## Implementation

| | |
|---|---|
| `api/v1/index.php` | front controller; loads the agent bootstrap, which starts no session |
| `inc/public_api.php` | tokens, authentication, rate limits, routes and output (reuses `inc/scope.php`, `inc/permissions.php`, `inc/health.php`, `inc/firewall_health.php`, `inc/firewall_vulns.php`, `inc/alerting.php`) |
| `profile.php` | token management |
| `database/migrations/0071_api_tokens.sql` | `api_tokens`, `api_rate_limits` |
| `deploy/nginx-opnmgr-api.conf` | optional clean URLs |
| `tests/public_api_test.php` | integration suite (CI: Security regression tests) |
