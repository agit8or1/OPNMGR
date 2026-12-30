# Public REST API (v1)

A REST API for scripts, dashboards, monitoring and ticketing systems: read access to the fleet, and a small set of
writes (acknowledge and resolve incidents, request a configuration backup, queue the agent actions the web interface
offers). Everything else under `api/` is internal: session-gated AJAX for the web interface and signed endpoints for
firewall agents. Those are not stable and must not be called from outside.

**Status:** new in 3.122.0 and off by default. `tests/public_api_test.php` runs the real front controller in CI;
the API has not been used on a production installation yet, and the clean-URL nginx snippet is not installed anywhere
(roadmap `api.public`: substantial, integration-tested, not validated).

The machine-readable description is [docs/api/openapi.yaml](api/openapi.yaml) (OpenAPI 3.1).
`tests/public_api_test.php` fails when its operations (method and path) and the implemented routes differ.

## Turning it on

The API is **off** on a new installation and answers `503 api_disabled` until an administrator turns it on:
**Profile → All API Tokens → Public API turned on** (needs `settings.manage`). The same form sets the per-token rate
limit (default 120 requests per minute). Both changes are audited as `settings.change`. The write limit
(`api_write_rate_limit_per_minute`, default 30, 1–1000) is a setting without a form field in this version.

## Tokens

Each user creates their own tokens on **Profile → API Tokens**:

- a name, an expiry (30 days, 90 days, 1 year or never) and the access: **Read only** (scope `read`) or **Read and
  write** (scopes `read,write`). Tokens created before write access existed keep `read`;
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

- a role change or a change of customer access applies on the next request;
- **a write token never adds to the role.** A read-only user's write token can write nothing (`403 forbidden`); a
  technician's can do what a technician can do on the web, and no more;
- a deleted user's tokens are deleted with the account.

**Revocation.** These revoke every token of the account, for good (`api_token.revoke_all` in the audit log, with the
count and the reason):

- changing the password on the Profile page or on the Users page;
- an administrator setting a new password for the user (Users → Edit);
- deactivating the account. Reactivating it does **not** bring the tokens back; the user creates new ones.

A token whose user is inactive is refused even if it was never revoked (an account deactivated outside the Users page).

Audit log entries: `api_token.create` (also failed confirmations), `api_token.revoke`, `api_token.revoke_all`,
`api.auth_failed` for every refused request with the reason (no token, malformed header, unknown, expired, revoked,
inactive user), and `api.write` for every write request (below). Tokens are never written to the audit log. Successful
reads are not audited individually; the token's last use is recorded instead.

## Making requests

Send the token in the `Authorization` header. Nothing else is accepted: no query-string token, no other header, and
**no session cookie** — a browser that is signed in to OPNManager has no authority on these routes, so they need no
CSRF protection (and accept no CSRF token in its place).

```sh
curl -H "Authorization: Bearer $OPNMGR_TOKEN" "https://opnmanager.example.test/api/v1/?route=/firewalls&limit=50"

curl -X POST -H "Authorization: Bearer $OPNMGR_TOKEN" -H "Content-Type: application/json" \
     -H "Idempotency-Key: ticket-4711-ack" -d '{"note":"Investigating in ticket 4711"}' \
     "https://opnmanager.example.test/api/v1/?route=/alerts/42/acknowledge"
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

`GET` routes need the token's `read` scope, `POST` routes its `write` scope (`403 insufficient_scope` otherwise), and
every route the capability in the table (`403 forbidden` otherwise; capabilities are those of `inc/permissions.php`).
A method a path does not take answers `405` with `Allow`.

### Reading

| Route | Capability | Returns |
|---|---|---|
| `GET /me` | (any token) | the token's user, role, capabilities, token name, scopes and expiry, rate limits, and customer scope (`null` = unrestricted) |
| `GET /firewalls` | `firewall.view` | firewalls in the user's customer scope, ordered by hostname; paginated |
| `GET /firewalls/{id}` | `firewall.view` | one firewall |
| `GET /firewalls/{id}/health` | `health.view` | the health score and grade with its breakdown, issues and details, and the gateway, VPN tunnel, CARP, service and certificate status the agent last reported |
| `GET /firewalls/{id}/vulnerabilities` | `firewall.view` | the agent's `pkg audit` result: whether and when it reported, counts, and each vulnerable package with its advisories and CVEs; since 3.131.0 also `known_exploited_count`, `max_epss` and, per advisory, `exploitation` (CISA KEV membership, date added and ransomware use, FIRST EPSS score and percentile per CVE; `null` where there is no data) |
| `GET /alerts` | `alert.view` | alert incidents in the user's customer scope, most severe first; filters `status` (`open`, `acknowledged`, `resolved`; default open and acknowledged), `severity`, `firewall_id`, `customer_id`; paginated with the real total |
| `GET /alerts/{id}` | `alert.view` | one incident, in any status |
| `GET /customers` | `customer.view` | customers in the user's scope, by name: name, code, active, time zone, tags, site and firewall counts; paginated |
| `GET /customers/{id}` | `customer.view` | one customer |
| `GET /sites` | `site.view` | sites of those customers; filter `customer_id`; paginated |
| `GET /sites/{id}` | `site.view` | one site |
| `GET /backups` | `backup.view` | configuration backups of firewalls in scope, newest first — **metadata only**: type, description, state (`pending` until the agent uploads, `stored`, `failed`), times, size, SHA-256, validation; filter `firewall_id`; paginated |
| `GET /backups/{id}` | `backup.view` | one backup's metadata |
| `GET /backups/{id}/download` | `backup.download` | **the file itself** (`application/xml`): the firewall's whole `config.xml`, secrets included. The same checks as the Backups page's download (capability, customer scope) and the same `backup.download` audit entry. `404` when the backup has no file |
| `GET /commands` | `command.view` | command history of firewalls in scope, newest first: action, description, parameters, risk, status, times, who queued it, whether a result exists; filters `firewall_id`, `status`; paginated |
| `GET /commands/{id}` | `command.view` | one command |
| `GET /actions` | `command.view` | the agent actions the API can queue, with each one's risk, the capability it needs and whether the user holds it, and its parameters; plus the service allow-list |
| `GET /capabilities` | `platform.view` | the capability matrix (`docs/CAPABILITY_MATRIX.md`): every action graded per target (OPNsense, pfSense CE, pfSense Plus) with implementation, evidence, evidence date and source, required permission and write policy; filters `target`, `family`, `level`, `evidence`, `implementation`. Repository evidence, the same for every caller; the run-time gates still decide each command |

Customers and sites are the organisational record: contact person, e-mail, phone, addresses and notes are not returned.
Commands never carry their shell text or their output (they can hold addresses and configuration excerpts); a raw shell
command shows neither description nor parameters.

### Writing

| Route | Capability | Does |
|---|---|---|
| `POST /alerts/{id}/acknowledge` | `alert.acknowledge` | acknowledges an open incident (it stays open and stops notifying), with an optional `note` (≤ 255 characters). Already acknowledged: `200` with `"changed": false`. Resolved: `409 invalid_state` |
| `POST /alerts/{id}/resolve` | `alert.manage` | resolves an open or acknowledged incident with an optional `note`, through the same function as an automatic resolution (timeline, integration event, `alert.resolved` audit entry, attributed to the user). Already resolved: `200` with `"changed": false`. If the condition is still true, the next evaluation opens a new incident |
| `POST /firewalls/{id}/backups` | `backup.create` | requests a configuration backup exactly as the Backups page does: a pending backup row and the agent's upload command through `queue_firewall_command()`. Optional `description`. `202` with the backup and the command |
| `POST /firewalls/{id}/actions` | `command.diagnostic`, and the action's risk capability | queues one agent action from `GET /actions`: `{"action": "service_restart", "parameters": {"service": "unbound"}}`. The catalogue, validation and capabilities are those of the web interface (`api/queue_action.php`): LOW risk needs `command.diagnostic`, MEDIUM `command.operational`, HIGH and CRITICAL `command.privileged` (administrators). `202` with the command |

What writes **cannot** do, by design: run raw shell; queue a manager-internal action (`agent_action_is_internal()`, for
example the SSH key installation — answered exactly like an unknown action, and audited); queue `retrieve_config` by
name (use the backups route); change firewall rules, aliases or any other firewall policy (that stays in the policy
pipeline and its approval steps in the web interface); restore or delete backups; manage users, customers, sites or
settings.

#### Rules for every write

- `POST` with `Content-Type: application/json` (a `charset` parameter is fine), else `415 unsupported_media_type`.
- The body is a JSON object of at most 8192 bytes (`413 payload_too_large`); an empty body counts as `{}`. Unknown
  fields, wrong types and over-long values are refused (`400 invalid_body`), never ignored or truncated.
- The order of checks: token `write` scope, the route's capability, the write rate limit, media type and size, the
  body, the object and the user's customer scope (`404`, byte-identical to a missing object), the action's own
  capability, then the idempotency key. Nothing is done until all have passed.
- **`Idempotency-Key`** (optional, 8–100 characters of `A-Z a-z 0-9 _ . : -`): the first request with a key is carried
  out and its response stored for 24 hours, per token. The same key with the same method, path and body gets that
  response again, with `Idempotent-Replayed: true`, without doing anything. The same key with a different request:
  `422 idempotency_key_reused`. While the first request is still running: `409 idempotency_in_progress`. A replay is
  answered only after every check above has passed again, so a role or scope change applies to replays too. A `5xx`
  response is not stored, so the client can retry. Acknowledge and resolve are also naturally idempotent (`changed`).
- Rate limit: `api_write_rate_limit_per_minute` writes per token per minute (default 30), counted in addition to the
  request limit; `429` with `Retry-After` beyond it.
- Every write request after authentication is audited as `api.write`, success or not (except `429`s, so a flood cannot
  fill the audit log): the method and path, the route, the HTTP status and error code, the token's id (`api_access_id`), the idempotency
  key and whether it was a replay. The operation itself writes its usual entry too (`alert.acknowledged`,
  `alert.resolved`, `command.action`, `backup.download`), and refusals of an action write `command.action` or
  `authz.denied` failures as the web interface does.

### What is never returned

Every object is built from an explicit list of fields, so nothing is returned because a column exists. Never in any
response: passwords or their hashes, MFA secrets, API tokens or their hashes, agent API keys and signing secrets, SSH
keys, hardware ids, VPN keys, pre-shared keys, peers and endpoints, the alert incident `metadata`, customer and site
contact details, addresses and notes, backup storage paths, command text and command output, and the firewalls'
network addresses (WAN/LAN/management IPs, gateway and CARP addresses). The one exception is deliberate and separately
gated: `GET /backups/{id}/download` returns the configuration file itself. A final pass drops any field whose name says
it is secret and masks any value that looks like key material (the rules of `inc/config_secrets.php`).

## Responses

Success: `{"data": ...}`; lists add `"pagination": {"limit", "offset", "total", "next_offset"}`; acknowledge and resolve
add `"changed"`. `next_offset` is `null` on the last page. Timestamps are ISO 8601 in the server's time zone.

Errors always have the same shape:

```json
{"error": {"code": "not_found", "message": "Not found"}}
```

| Status | `code` | When |
|---|---|---|
| 400 | `invalid_parameter` / `invalid_body` | a query parameter or the Idempotency-Key is malformed / the body is not acceptable |
| 401 | `unauthorized` | no token, a malformed header, or an unknown, expired or revoked token, or a deactivated user. The body is identical in every case; the reason is in the audit log. `WWW-Authenticate: Bearer realm="opnmanager"` |
| 403 | `insufficient_scope` / `forbidden` | the token lacks `read` or `write` / the role lacks the route's or the action's capability |
| 404 | `not_found` | unknown route, or an object that does not exist **or is outside the user's customer scope** — byte-identical, so ids cannot be probed |
| 405 | `method_not_allowed` | the path does not take this method (`Allow` lists those it does) |
| 409 | `invalid_state` / `not_queued` / `idempotency_in_progress` | the incident is resolved / the firewall's platform refused the command, with the reason / the key's first request is still running |
| 413 | `payload_too_large` | a write body over 8192 bytes |
| 415 | `unsupported_media_type` | a write not sent as `application/json` |
| 422 | `idempotency_key_reused` | the key was used for a different request |
| 429 | `rate_limited` | too many requests or writes (`Retry-After`) |
| 503 | `api_disabled` | the API is turned off |

## Pagination

`limit` 1–200 (default 50) and `offset` 0–100000 (default 0); anything else is a `400`. Every list reports `total`, the
number of matching objects in the user's scope. `/alerts` pages through `alert_incident_page()` and
`alert_incident_count()` (`inc/alerting.php`), which share their filter and scope with the Alerts page, so the total and
the pages always agree and there is no 500-incident window.

## Rate limits

- Per token: `api_rate_limit_per_minute` requests per one-minute window (default 120, 10–10000). Responses carry
  `X-RateLimit-Limit` and `X-RateLimit-Remaining`.
- Per token, writes: `api_write_rate_limit_per_minute` (default 30, 1–1000), in addition.
- Per source address: 20 failed authentications per minute. Further attempts get `429` and are not audited one by one,
  so a flood cannot fill the audit log. Valid tokens from that address are not affected.

Counters live in `api_rate_limits` (migration 0071) and are pruned as they age.

## Not in v1

Configuration contents other than the gated backup download, network addresses, command output, webhooks, writes
beyond those above (in particular anything that changes firewall policy, users, customers, sites or settings), and
per-token restrictions narrower than the user (a token is exactly as powerful as its user, limited further only to
reading when it lacks `write`). The roadmap item is `api.public`.

## Implementation

| | |
|---|---|
| `api/v1/index.php` | front controller; loads the agent bootstrap, which starts no session; reads a write's body (at most 8193 bytes) |
| `inc/public_api.php` | tokens, authentication, rate limits, routes, writes, idempotency and output (reuses `inc/scope.php`, `inc/permissions.php`, `inc/health.php`, `inc/firewall_health.php`, `inc/firewall_vulns.php`, `inc/alerting.php`, `inc/agent_commands.php`, `inc/backup_storage.php`) |
| `profile.php`, `users.php` | token management; revocation on a password change or deactivation |
| `database/migrations/0071_api_tokens.sql` | `api_tokens`, `api_rate_limits` |
| `database/migrations/0074_api_write.sql` | `api_idempotency_keys`; `api_tokens.scopes` read or read,write |
| `deploy/nginx-opnmgr-api.conf` | optional clean URLs |
| `tests/public_api_test.php` | integration suite (CI: Security regression tests) |
