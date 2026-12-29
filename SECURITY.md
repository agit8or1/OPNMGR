# Security

## Reporting a vulnerability

Please report security issues through
[GitHub Private Vulnerability Reporting](https://github.com/agit8or1/OPNMGR/security/advisories/new)
rather than opening a public issue. If you cannot use GitHub, email
[agit8or@gmail.com](mailto:agit8or@gmail.com) instead; this is also the address automated
scanners report to.

Include the affected version, what an attacker gains, and the smallest set of steps that
reproduces it. You will get an acknowledgement within a few days.

### Confidential triage

A report stays private while it is investigated: it is discussed in the private advisory (or by e-mail), not in public
issues, pull requests, commit messages or the changelog, whose wording for security fixes stays neutral
([AGENTS.md](AGENTS.md)). Reported concerns are investigated and prioritised by severity, exposure and potential
impact. Internal remediation targets: actively exploited issues are triaged immediately; critical within 48 hours, high
within 7 days, medium within 30 days and low within 90 days. These are targets from
[docs/ENGINEERING_STANDARDS.md](docs/ENGINEERING_STANDARDS.md), not guarantees.

### Coordinated disclosure

A confirmed issue is fixed in a new release first. The advisory is then published on
[GitHub security advisories](https://github.com/agit8or1/OPNMGR/security/advisories) with the affected and fixed
versions. Please keep details private until the advisory is published.

### Fixed versions

Each published advisory names the first fixed version. At the time of writing (2026-12-29):

| Advisory | Affected | Fixed in |
|---|---|---|
| [GHSA-8x7v-vwpx-3wr7](https://github.com/agit8or1/OPNMGR/security/advisories/GHSA-8x7v-vwpx-3wr7) | 3.9.3 and earlier | 3.10.0 |
| [GHSA-r7xj-q84q-rpwc](https://github.com/agit8or1/OPNMGR/security/advisories/GHSA-r7xj-q84q-rpwc) | 3.80.0 and earlier | 3.80.1 |
| [GHSA-4vv2-h48x-6f47](https://github.com/agit8or1/OPNMGR/security/advisories/GHSA-4vv2-h48x-6f47) | 3.80.2 and earlier | 3.80.3 |
| [GHSA-ggq9-rr3q-qxw9](https://github.com/agit8or1/OPNMGR/security/advisories/GHSA-ggq9-rr3q-qxw9) | 3.80.0 to 3.118.x | 3.119.0 |

The advisories page is the current list.

## Supported versions

Security fixes are made on `main` and shipped in the next release; they are not backported. Only the newest release
(the one marked *Latest* on [GitHub Releases](https://github.com/agit8or1/OPNMGR/releases), the version in
[VERSION](VERSION) on `main`) is supported for security fixes. Run it, or upgrade to it before reporting a problem in
an older version.

| Component | Supported |
|---|---|
| OPNManager server | The newest release only |
| OPNsense agent (`os-opnmanager-agent`) and pfSense agent | The versions attached to the newest release; older agents keep checking in (minimum 1.3.0, not enforced) but get fixes only by updating |
| Anything older | Not supported; upgrade |

### Support lifecycle

There is no long-term-support line and no published release cadence: OPNManager is actively developed and every
release supersedes the previous one. Commercial support is offered separately (see the README); it does not change
which versions receive fixes.

### Upgrading to a fixed version

Follow [docs/UPGRADING.md](docs/UPGRADING.md): pull or install the new release, run the migrations, and read the
version-specific steps for every release you skip. Agents are updated from the manager; how an agent update is trusted
and promoted is in [docs/UPDATE_TRUST.md](docs/UPDATE_TRUST.md).

### Following security updates

- Watch the repository for **Releases** and **Security advisories** (GitHub: Watch > Custom).
- [CHANGELOG.md](CHANGELOG.md) records every version.
- Operator hardening steps: [docs/HARDENING.md](docs/HARDENING.md). How the parts trust each other:
  [docs/SECURITY_ARCHITECTURE.md](docs/SECURITY_ARCHITECTURE.md). Which public security statements are backed by what
  evidence: [docs/SECURITY_CLAIMS.md](docs/SECURITY_CLAIMS.md).

## Security & Code Quality

Every push and pull request runs automated tests, static and security code analysis, dependency vulnerability checks,
a review of dependency changes on pull requests, and secret scanning; the whole pipeline runs again every week. Changes
reach `main` through pull requests that must pass the required CI checks; the repository does not require an approving
human review, and AI-assisted review is used alongside the automated analysis. No independent third-party security
assessment of OPNManager is known. No software can be guaranteed free of vulnerabilities; the practices are described
in the [README](README.md#security--code-quality) and the standard every change follows is
[docs/ENGINEERING_STANDARDS.md](docs/ENGINEERING_STANDARDS.md).

---

## Threat model

OPNManager is self-hosted software that an MSP runs on its own server to manage the
OPNsense (and, not yet validated on real hardware, pfSense) firewalls of the customers it supports. It holds credentials for, and can execute
commands on, every firewall in the fleet. Two consequences shape the design:

1. **The management server is the highest-value target on the network.** Compromising it
   yields root on every managed firewall. The application therefore assumes its own
   endpoints will be probed and its database may be read.
2. **Agents run as root on customer firewalls.** Anything the server tells an agent to do
   is executed with full privileges, so every server-to-agent instruction path is treated
   as a code-execution channel and authenticated accordingly.

OPNManager is for authorized MSP staff and the system integrations an administrator configures. Customers are
organisational records: they have no accounts and no login. (Releases 3.149.0 and 3.149.1 shipped an optional,
off-by-default read-only customer portal; it is retired in the next release.) Customer scopes for staff (below) limit
what a staff user sees and does; they are not tenant isolation. There is no reseller tier, downstream tenant or
per-firewall licensing.

---

## Agent authentication

Agent requests carry up to three credentials, checked in one place
(`inc/agent_auth.php`, `authenticateAgentRequest()`), which every agent-facing endpoint
calls instead of comparing credentials itself.

| | Credential | What it is | Protects against |
|---|---|---|---|
| 1 | `hardware_id` | Device fingerprint: md5 of hostid, SMBIOS UUID or WAN MAC | Nothing on its own — it is an **identifier, not a secret**. Anyone who can observe the firewall's MAC can derive it. |
| 2 | `api_key` | 256-bit server-issued bearer secret, encrypted at rest | Impersonation by anyone who merely knows the device |
| 3 | HMAC-SHA256 signature | Per-request signature over method, path, timestamp, nonce and SHA-256 of the body | Replay, and theft of the bearer token |

### Signature format

```
X-OPNMGR-Timestamp: <unix seconds>
X-OPNMGR-Nonce:     <8-128 chars, [A-Za-z0-9_-]>
X-OPNMGR-Signature: <hex HMAC-SHA256>
```

The signed string is newline-separated:

```
METHOD \n PATH \n TIMESTAMP \n NONCE \n sha256hex(raw body)
```

keyed with the firewall's `agent_api_secret`. The server rejects a stale timestamp
(default window 300s, configurable), a reused nonce, or a signature that does not verify.
Comparison is constant-time. **A signature that is present but invalid is always fatal**,
in every mode — downgrading to unsigned on a bad signature would make signing pointless.

### Upgrade path — why an installed fleet does not break

Requiring new credentials from agents that do not have them yet would take a fleet
offline. The upgrade is instead per-firewall and self-closing:

1. A firewall with no `api_key` has one generated and returned in its check-in response.
   Until the agent presents it, `hardware_id` alone still authenticates — exactly the
   pre-upgrade behaviour, so there is no regression and no flag day.
2. The first time the agent presents the correct key, `api_key_confirmed` is set.
   **From that moment authentication fails closed for that firewall**: the key is
   mandatory and a downgrade attempt is rejected.
3. The same ratchet applies to signatures via `agent_signing_supported`.

The bootstrap window is the weak point. Since 3.80.1 it is bounded in two ways:

- **Claiming an unbound firewall needs a fresh enrolment token.** A firewall row with no
  `hardware_id` can be bound by an agent's check-in only within
  `agent_claim_window_hours` (default 24) of a single-use enrolment token being redeemed
  *for that firewall*. Before, any caller who guessed a (sequential) firewall id could
  bind it and be handed its api_key and signing secret. Setting the window to 0 restores
  trust-on-first-use for firewalls added by hand.
- **Unadopted credentials are re-sent only within the same window** after issue. An old
  agent that never presents its key still authenticates on `hardware_id`, but stops being
  handed the secret.

Since 3.85.0 the window is closed by default: under `require_signed` an unsigned
request is accepted only as an enrolment check-in inside the enrolment window, and that
response carries nothing but the agent's credentials.

Inside the window the hardware id alone still named the device entitled to the credentials,
and it is not a secret. Agent 1.9.5 closes that for its own enrolments: the plugin creates a
random enrolment proof, registers only its SHA-256 with the token (migration 0069), and sends
the proof with its check-ins until it holds its key. While the key is unconfirmed, a request
that does not present the key must present the proof, in every mode. Tokens redeemed by
agents 1.9.4 and older and by the pfSense agent 1.0.x carry no proof and keep the rule above. The full workflow is in
[docs/AGENT_AUTH_MIGRATION.md](docs/AGENT_AUTH_MIGRATION.md).

### Modes

`agent_auth_mode` is changed on **Settings → Agent authentication** (`security.manage`)
or with `scripts/agent_auth_status.php --set-mode`, never by a generic settings write.

| Mode | Behaviour |
|---|---|
| `require_signed` | Required from every agent. **Default since 3.85.0**, and the mode enforced whenever the setting is missing, empty, unknown, unacknowledged or unreadable. |
| `prefer_signed` | Required once an agent has proven it can sign. Legacy: needs an administrator acknowledgement. |
| `compatibility` | Signatures verified when present, never required. Legacy: needs an administrator acknowledgement. |

A weaker mode takes effect only together with `agent_auth_mode_ack`, which records the
mode, the administrator, the time and a reason (at least ten characters). Migration 0037
writes one marked `source: upgrade` for a weaker mode an installation stored before
3.85.0, so an upgrade does not cut off any firewall. While a weaker mode is in force,
every page shows a red security warning.

Additional controls:

- **Legacy exemptions**: per firewall, 1–30 days, reason required, audited. An exempt
  firewall may authenticate unsigned. It is never excused a bad signature or a wrong key.
- **Key rotation**: a new pair is delivered over an authenticated check-in, and the old
  pair stops working once the agent uses the new one.
- **Restore guard**: a database restore that would lower the mode keeps the pre-restore
  mode and drops exemptions that were not active before.
- **Signed helper fetches**: the queued reinstall, backup upload, restore and policy
  artifact commands sign their requests (a multipart upload signs sha256 of the file).
- **Failure logging**: the reason code, firewall id, client IP and URL *path* are
  recorded (never the query string), and no key, secret or signature value. Responses
  stay generic.

---

## Secrets at rest

Values the application must read back are encrypted with XChaCha20-Poly1305
(libsodium AEAD, random 24-byte nonce per value) and stored as
`enc:v1:<base64(nonce||ciphertext)>`.

Encrypted: agent API keys and signing secrets, firewall SSH private keys, SMTP
credentials, AI provider keys, webhook and integration credentials, DNS provider credentials for firewall ACME certificates, MFA secrets and
recovery codes.

**Not encrypted:** user passwords. Those are hashed with `password_hash()` and verified
with `password_verify()`, and are rehashed on login when the algorithm is outdated.
Encryption is only for values that must be recovered.

**Also not encrypted, and holding secrets:** the working copy of each firewall SSH private key
(a 0600 file in `/etc/opnmgr/keys`, the database copy is encrypted); firewall configuration
backups (files under `backup_storage_path`, which contain the firewalls' own credentials and
VPN keys); and the manager's own backup archive, which bundles the database dump, `.env` (with
the master key) and the SSH keys. Protect them as described in
[docs/HARDENING.md](docs/HARDENING.md).

The master key lives in `.env` as `OPNMGR_MASTER_KEY`, never in the database, so a
database-only compromise — SQL injection, a stolen dump, a replica — does not yield
plaintext secrets. **Without a usable key — unset, malformed, or no sodium extension —
new secrets are refused, not stored** (since 3.80.3). Agent credentials are not issued, and two-factor enrolment and saving SMTP,
AI or integration credentials fail with the reason. `scripts/create_admin.php`
generates the key if it is missing and stops if the result is not usable, and every
administrator page shows a red banner naming the cause until it is fixed.

```bash
php scripts/generate_master_key.php   # generate; appends to .env, never overwrites
php scripts/encrypt_secrets.php       # encrypt anything stored in plaintext before; idempotent
```

Back the key up. Encrypted values cannot be recovered without it, and changing it makes
every already-encrypted value unreadable. Legacy plaintext is read transparently, so the
backfill does not have to be synchronised with a code deploy.

---

## Remote command execution

OPNManager needs to run things on managed firewalls. That capability is split rather than
removed.

**Structured actions** (`api/queue_action.php`) — a fixed catalogue addressed by action id
with typed, validated parameters. The shell text is built server-side from a template and
every interpolation goes through `escapeshellarg()`. Unknown actions, unexpected
parameters, out-of-range values and services outside the allow-list are **rejected, not
escaped**. Covers reboot, service start/stop/restart/status, update check and install,
ping, traceroute, DNS lookup, gateway diagnostics, VPN status and restart, and agent
control.

**Raw shell** (`api/queue_command.php`) — still available, because this is an MSP
administrator tool. It is administrator-only, **off unless `raw_command_mode` is `approved` or `any`** (older installations: `raw_command_enabled`)
(since 3.80.1; installs that already stored `1` keep it, and clean installs store `0`
since 3.80.3), refuses when that setting cannot
be read, requires an explicit confirmation flag, and always records the
command text, the user, the source IP, the target firewall and the timestamp in the audit
log before the agent ever sees it.

Since 3.110.2 `queue_firewall_command()` is the only code that inserts into
`firewall_commands`, and it records the audit entry; `tests/command_queue_routing_test.php`
scans every tracked PHP file and fails CI on any other insert. The agent check-in also
re-applies the platform gate at delivery.

## Roles

Signing in is not permission. Every page or endpoint that writes, queues or executes
checks a capability from `inc/permissions.php` with `require_permission()` before it
does so. `tests/role_gate_test.php` reads each file's PHP tokens and fails CI when any
state-changing statement is not preceded by a role check in its own or an enclosing
block, and pins every such endpoint to the capability it declares, so a new endpoint
cannot be added without one. Before 3.80.1 many checked only `requireLogin()`, so the
readonly role could create administrators and run commands.

## Two-factor authentication

`require_mfa_for_admins` is **on unless an installation stored `0`** (since 3.80.1).
Clean installs store `1` (since 3.80.3).
Administrators without a second factor are sent to enrol rather than locked out.

---

## Agent update integrity

Agent updates are fetched by a firewall and executed as root, so the payload is verified
before it runs:

1. The operator publishes a manifest listing each artifact with its SHA-256.
2. The manifest is signed with the manager's own Ed25519 key, whose secret half lives in `.env`
   (`OPNMGR_RELEASE_SIGNING_KEY`). This is a different key from the project release key
   (GitHub secret `OPNMGR_AGENT_RELEASE_KEY`, public half in `config/agent_release_keys.pub`) that
   signs the release record of each published agent package and is checked only when a manager
   stages the package; see [docs/UPDATE_TRUST.md](docs/UPDATE_TRUST.md).
3. The agent fetches the manifest over HTTPS, verifies the signature against a pinned
   public key, then verifies the artifact's SHA-256 against the manifest.
4. Installation of an upgrade (agent 1.9.7+, `update_apply.sh`) backs up the exact files it
   replaces (bytes, modes, owners), swaps each file atomically, restarts the agent detached,
   and commits only when the new agent is running and reports the new version; otherwise it
   restores the backup. A journal lets an interrupted update or rollback be finished or rolled
   back at the next agent start, watchdog run or update. One update runs at a time (lock).

Every verification failure is fatal. There is no fallback to installing unverified bytes.

**Officially installed agents are not FreeBSD packages (GitHub issue #77).** The official
installer extracts the plugin archive and copies it into `/usr/local`; nothing is registered
with `pkg`. Until the fix for issue #77 (agent 1.9.7) the manager's update command (Update Agent on the firewall page, bulk
agent update) installed with `pkg add`, verified with `pkg query` and rolled back with
`pkg create`/`pkg add`, so it failed on every officially installed agent, and the failure was
recorded as completed. It now detects the installed format: a tar-installed agent is upgraded
through the verified installer and `update_apply.sh` (the same path the automatic self-update
uses); an agent registered with `pkg` is refused with the reason and left unchanged, because the
manager publishes the archive, not a package. The command verifies the package and installer
against the SHA-256 the manager pinned into it, then the signed manifest with
`manifest_verify.py` - the agent's own copy (1.9.5+) against the release key pinned on the
firewall, or, for older agents, the copy inside the checksum-verified package against the
manager's public key carried in the command (the trust anchor is then the manager-pinned
checksum and the manager's key, not a key pinned on the device). Without `python3` it says so
and relies on HTTPS and the pinned checksum. Downgrades and same-version reinstalls are refused.

The command is recorded as **completed only after a verified start**: the update prints a final
`OPNMGR_AGENT_UPDATE:` marker; `FAILED` (or no marker) is recorded as failed, `STAGED` keeps the
command open, and the restarted agent (1.9.7+) reports the finaliser's result at check-in
(`agent_update_result`). `committed` for that command's update id completes it; a rollback, or no
confirmation within 20 minutes, fails it (`inc/agent_update_result.php`). Agent update commands
are excluded from the reboot/agent-restart settlement and from redelivery. Tested by
`tests/agent_update_tar_test.php`, which runs the generated command and the agent scripts with
`sh` against a fake firewall root with FreeBSD tools stubbed; not yet run on an OPNsense device.
Files the update never touches: `/usr/local/etc/opnmanager_hardware_id`,
`opnmanager_api_key`, `opnmanager_api_secret`, `opnmanager_release_pubkey`, everything under
`/var/db/opnmanager_agent` other than its update journal, and the agent's settings in
`/conf/config.xml` and `rc.conf`.

```bash
php scripts/sign_release.php --generate-key   # one-time
php scripts/sign_release.php --publish        # after changing artifacts
php scripts/sign_release.php --verify
```

Where a firewall cannot verify Ed25519 (no `python3` for `manifest_verify.py`), the update
says so explicitly and relies on HTTPS plus the server-pinned SHA-256 — it never silently
claims to have verified a signature it could not check.

**Which path an update takes.** Steps 3 and 4 describe the agent from 1.9.5 on. CI runs the
verification against a simulated firewall, and the maintainer recorded one production run on
2026-12-23: an OPNsense firewall self-updated from 1.9.8 to 1.9.9 through the verified package
(roadmap `agent.manifest_verify`, a production observation, not a CI result). A firewall still
on 1.9.4 or older takes the older path described under *Not covered* below. The agent pins the
manager's release public key (`/usr/local/etc/opnmanager_release_pubkey`, written by the
installer from `OPNMGR_RELEASE_PUBKEY` or from the first check-in that carries it, and never
replaced by the manager afterwards). Once a key is pinned, an update offered at check-in is
installed only through `self_update.sh`: `manifest_verify.py` (pure-Python RFC 8032 Ed25519,
no dependency on the firewall's openssl) checks the manifest signature against the pinned
key, refuses a version that is not newer than the running one, and checks the package and the
installer against the manifest; then the verified installer runs on the verified package. The
update command in the check-in response is not run. The manager offers such agents only
updates its published manifest covers, so re-sign after staging a package
(`php scripts/sign_release.php --publish`; `stage_agent_package.php` does it).

Not covered, by design of compatibility: agents 1.9.4 and older (they run the manager's
update command, which carries the SHA-256 the manager verified and, now, the key for the new
installer to pin); a manager with no release signing key (no key is ever pinned, and agents
keep that path); and update or reinstall commands an operator queues, which run
manager-built shell like every queued command (since agent 1.9.7 the operator's agent update
verifies the signed manifest on the firewall as described above, but the script that does so is
still the manager's). A rotated signing key is refused by every
agent that pinned the old one until the pinned file is deleted on the firewall.

---

## Role matrix

Staff roles are defined once in `inc/permissions.php` as a capability-to-roles matrix.
Code asks `can('backup.restore')` rather than testing role strings inline. An unknown
capability denies and is logged; a corrupted session role falls back to `readonly`.

| Role | Intended for | Cannot |
|---|---|---|
| **Administrator** | Application owners | — |
| **Technician** | Day-to-day fleet operations: monitoring, diagnostics, approved commands, backups, updates | Manage users, settings, secrets or integrations; run raw shell; restore configurations; delete firewalls |
| **Read Only** | Reporting and oversight | Change anything |

Structured commands derive their required capability from the catalogue's risk level, so
a technician can restart a service but not reboot a firewall or stop services.

## Customer scope

Roles say what a user may do; customer scopes (`inc/scope.php`, Users page) say to which customers. A technician or
read-only user with scope rows is limited to those customers; administrators and users without rows are unrestricted;
firewalls without a customer are visible only to unrestricted users. Since 3.119.0 the scope is enforced on every page
and API endpoint that takes an object id (firewall, backup, command, customer, saved VPN design, emergency block,
policy assignment or variable) with `require_firewall_scope()` / `scope_firewall_denied()`, and on every list, search,
count, dashboard widget and the audit log with `scope_sql()`. An out-of-scope object answers exactly like a missing one
(404 or "not found"), so ids cannot be probed. Objects that span customers (saved VPN designs, multi-customer emergency
blocks) are readable in full only by users whose scope covers all their customers; a partially covered emergency block
shows only the in-scope firewalls. Firewall groups (`inc/firewall_groups.php`) are visible to a scoped user only when
the group belongs to one of their customers and every member firewall is in their scope; otherwise the group answers
like a missing one everywhere (groups page, firewall list, dashboard and bulk-operation filters). A customer's group
holds only that customer's firewalls, members are only added from the acting user's scope (a set with one bad target is
refused as a whole), fleet-wide groups are for unrestricted users only, and a member that later moves to another
customer hides the group from that customer's scoped users until it is removed. Changes need `group.manage`.
Maintenance windows (they suppress alerts), policy deployments and update campaigns follow the same rule: a scoped user
creates, sees, cancels or drives them only when every firewall they cover is in scope; firewalls without a customer are
outside every scoped user's scope ([second review of 2026-12-15](docs/SECURITY_REVIEW_2026-12-15b.md)).
A scoped user with `customer.manage` who creates a customer gets that customer added to their own scope, in the same
transaction as the insert (`customer_save()`, `inc/customers.php`): before, the new customer was outside their scope, so
they could not see or change what they had just made, while every unrestricted user could. Creating a customer does not
reveal or touch any existing customer, and the scope only ever grows by the row just created; administrators and
unrestricted users get no scope row (one would narrow them). The audit entry records that the scope was extended.
`tests/endpoint_authz_test.php` fails when a staff page reads firewall rows without a scope helper, unless it is
administrator-only or listed with its reason.
Regression suites: `tests/scope_api_test.php`, `tests/scope_lists_test.php`, `tests/scope_pages_test.php`,
`tests/vpn_design_isolation_test.php`, `tests/emergency_block_test.php`, `tests/firewall_groups_test.php`,
`tests/security_review_b_test.php`.

Configuration search and the drift view never display or match secret values (`inc/config_secrets.php`), for any role.

## Public API tokens

The REST API under `api/v1/` ([docs/API.md](docs/API.md)) is off unless an administrator turns it on, and accepts only
`Authorization: Bearer` personal access tokens: never a session cookie, so it needs no CSRF protection. Creating a token
asks for the password and, when enrolled, a second-factor code; only its SHA-256 is stored and it is shown once. A
token is read-only (`read`) or read and write (`read,write`), chosen when it is created. A token acts as its user as the
user is now: an inactive account, a role change or a narrower customer scope applies to the next request, out-of-scope
objects are 404s identical to missing ones, and a write token never exceeds the role (a read-only user's write token
writes nothing). Changing the password, an administrator's password reset and deactivation revoke all of the
account's tokens for good.

Writes are few and fixed: acknowledge or resolve an incident, request a configuration backup, and queue an agent action
from the same catalogue, validation and risk-to-capability mapping as the web interface, through
`queue_firewall_command()` only. Manager-internal actions answer like unknown ones, raw shell is not reachable, and
nothing changes firewall policy. Writes require `Content-Type: application/json`, a JSON object of at most 8 KiB, and
POST; they have their own per-token rate limit, are audited (`api.write`) with their outcome, and accept an
`Idempotency-Key` whose stored response is replayed only after every authorisation check has passed again. Backups are
listed as metadata; the configuration file itself is returned only by a separate route gated by `backup.download` and
customer scope, audited like the web download. Command text and output are never returned.

Output is built from field allowlists (no credentials, keys, hashes, hardware ids, contact details or network
addresses) and passed through a secret scrubber. Requests are rate-limited per token, failed authentications per
address; creation, revocation, writes and refused requests are audited, and tokens never are. Regression suite:
`tests/public_api_test.php`.

---

## Single sign-on (OpenID Connect)

Off unless an administrator enables it on Settings > Single sign-on ([docs/SSO.md](docs/SSO.md)). One OpenID
Connect provider, authorization code flow with PKCE (S256), a fresh state and nonce per sign-in held in the session
and usable once. The ID token is verified in `inc/sso_oidc.php` with OpenSSL against the provider's JWK set
(RS256/384/512, ES256/384/512; `none`, HMAC and RSA keys under 2048 bits are refused), then `iss`, `aud`, `azp`,
`exp`, `iat`, `nbf` and `nonce` are checked with a clock-skew allowance capped at 5 minutes, and every accepted token
is recorded so it is never accepted twice. Provider requests are HTTPS only with certificate verification,
SSRF-checked and DNS-pinned, without redirects; private addresses only when the administrator says the provider is
internal. The client secret is stored encrypted like other secrets.

- **Accounts**: an identity signs in as the account linked to its issuer and `sub`; otherwise, when allowed, as the
  one account whose address matches a *verified* e-mail address (and the link is recorded). A deactivated account is
  never linked and never signed in. Auto-provisioning is **off** by default; when on, the role comes from a group
  claim mapping (most privileged match) or an explicit default role, never by assumption.
- **Second factor**: by default single sign-on replaces the password, **not** the second factor: an account with
  local TOTP still enters it (`verify2fa.php`), and `require_mfa_for_admins` still sends an un-enrolled administrator
  to enrol. Only in the `idp_amr` mode, and only when the ID token's `amr` contains `mfa`, does the provider's
  multi-factor sign-in count instead. That trusts the provider's assertion.
- **Break-glass**: turning local sign-in off refuses passwords for everyone except administrators, who always keep it.
- Session id regenerated on success; sign-in success, failure, linking, provisioning and role changes are audited;
  failures count toward a per-address lockout. Regression suite: `tests/sso_oidc_test.php`.
- Not built for OpenID Connect: front- or back-channel logout; reading claims from the userinfo endpoint.
- LDAP / Active Directory and SAML 2.0 sign-in were added in 3.149.0, also off until an administrator enables them,
  with the same account rules; see [docs/SSO.md](docs/SSO.md). They have integration tests in CI but have not been
  used against a real directory or identity provider in production.

---

## Sessions

- Session id regenerated on login and rotated every 15 minutes
- `HttpOnly`, `SameSite=Lax`, and `Secure` when the request is actually HTTPS
- `use_only_cookies` and `use_trans_sid` pinned, so a session id never appears in a URL
- Configurable idle timeout and a separate absolute lifetime, so a session cannot be kept
  alive indefinitely by activity
- Bound to the user agent it was issued to. Deliberately **not** bound to IP, which breaks
  mobile and multi-WAN clients for no real gain
- Login is rate-limited and lockout-protected, and carries a CSRF token. Every attempt costs exactly one password hash:
  an unknown user name, or an account whose password field is not a hash (single sign-on only), is checked against a
  constant dummy hash with the same algorithm and cost (`auth_password_verify()`, `inc/auth.php`), so the response
  time does not reveal whether a user name exists. Lockout counts unknown names like known ones.
- CSRF tokens on state-changing browser requests
- Content-Security-Policy (`inc/csp.php`): pages are sent `script-src 'self' 'nonce-…'` with a fresh nonce per request
  and no `'unsafe-inline'`, plus `object-src 'none'` and `base-uri 'self'`, so injected markup cannot run script. A page
  that still used inline event handlers would be listed in `CSP_INLINE_LEGACY_PAGES`, keep `'unsafe-inline'` and get
  the strict policy as `Content-Security-Policy-Report-Only`; since 3.126.0 that list is empty, so every page gets the
  strict policy. `tests/deferred_security_ops_test.php` derives the list from the source and fails when it is longer
  or shorter than needed, and renders every strict page to check its scripts carry the nonce.
- Documentation pages (`doc_viewer.php`) are Markdown rendered through an HTML allowlist (`doc_sanitize_html()`):
  no script, frames, forms, event handlers, `javascript:` URLs or CSS that loads a URL survive, whatever the stored page
  contains.

---

## Deployment hardening

Both are required; neither is sufficient alone.

**Web server.** `deploy/nginx-opnmgr-hardening.conf` denies the data and non-entry-point
directories (`backups/`, `scripts/`, `cron/`, `inc/`, `src/`, `database/`, `plugin/`,
`keys/`), dotfiles, editor leftovers and raw SQL, and sets the standard response headers.
Every rule uses the `^~` prefix form so it wins against the catch-all PHP regex regardless
of include order.

Without it, `scripts/` and `cron/` live inside the document root and are matched by
`location ~ \.php$`.

On Apache, `deploy/apache-opnmgr-hardening.conf` holds the same rules (included by the example virtual host
`deploy/apache-opnmanager.conf`); without one of the two, `.env`, `keys/` and `backups/` are downloadable.

**File ownership.** The application tree stays owned by root (or the administrator account), never by the web server
user: `deploy/sudoers-opnsense-manager` lets www-data run PHP scripts from it as root. www-data writes only to its data
directories (`keys/`, `backups/`, `diagnostics/`, `logs/`, `packages/`, `downloads/plugins/`).

**Application.** `inc/cli_guard.php` refuses any request whose entry point is a
maintenance script, applied across `scripts/` and `cron/`. It only rejects direct
execution, so files that web pages legitimately `require_once` keep working.

**PHP on the server (3.141.0).** `scripts/php_security_check.php` verifies the installed PHP packages by
distribution revision and origin against a version-controlled baseline (`config/php_security_baseline.json`), never by
`PHP_VERSION` alone; System Updates shows the result. Security updates are installed with
`sudo opnmgr-php-remediate` (root only: the web server has no sudo rule for it, for apt, dpkg or systemctl). The
installer, the in-app update and `scripts/deploy.sh` refuse to activate code on a known-vulnerable PHP. Details:
[docs/PHP_SECURITY.md](docs/PHP_SECURITY.md).

---

## AI and external data

AI features are optional and **off by default**. Nothing in OPNManager requires them:
configuration search, the security checks, health monitoring, update management, drift
detection, alerting and backups are all deterministic and work with AI disabled.

When AI is enabled, configuration is redacted before any of it leaves the server.
Redaction is not a setting — it applies to every configuration on every path, and a
document that fails to parse is refused rather than sent raw, so a parse failure can never
become a disclosure.

**Never transmitted:** user passwords and hashes, X.509 private keys and certificate
bodies, WireGuard private and public keys, IPsec pre-shared keys, RADIUS and LDAP bind
secrets, SNMP communities, API keys and tokens, MFA seeds and recovery codes, authorised
SSH keys.

**Transmitted:** the rule set, interface and network configuration, service configuration,
NAT rules, VPN structure without key material, hostname and OPNsense version, and — for
log analysis — log excerpts with credential-looking values pattern-stripped.

Element structure is preserved through redaction, so the model still sees that a key is
configured and where, plus non-secret context such as a certificate's description. That is
what makes an expiry finding readable without disclosing the certificate.

The disclosure is shown in the UI and must be acknowledged before AI can be enabled.

**Self-hosted Ollama.** The Ollama server URL is set by an administrator. Requests to it (the scan, report summaries and
the model list) go through the same SSRF guard as integrations and SSO (`inc/ai_ollama.php` →
`integration_http_request()`): http(s) only, no credentials or query in the URL, the host resolved once and pinned, no
redirects, the answer capped. Loopback, private and other internal addresses (and plain http to them) are refused unless
"Allow a private-network Ollama endpoint" is turned on in Settings > AI (setting `ai_ollama_allow_private`, off by
default, audited). Link-local addresses, including the cloud metadata service, are refused even then.

**IP geolocation.** ip-api.com offers HTTPS only on its paid endpoint. `geoip_lookup_mode` (Settings > Management server
location) is `off` by default; `https` uses `https://pro.ip-api.com` with a key stored encrypted (`geoip_ipapi_key`);
`http` is an explicit opt-in to the free plain-HTTP endpoint, whose answers can be altered in transit and which shows
each looked-up address to the network path. With lookups off, firewalls are placed by their manual, site or customer
location only, and the server by its configured location. Address geocoding (Nominatim) was already HTTPS.

---

## Audit log

`audit_log` records the timestamp, actor, source IP, action, object, target firewall,
success and metadata for authentication, user and MFA changes, enrollment, commands,
restores, updates, tunnels, settings changes and bulk operations.

Credential material is stripped centrally in `audit_scrub_metadata()` rather than being
left to each call site — keys matching `password`, `secret`, `token`, `key`, `hardware_id`
and similar are replaced with `[redacted]` before the row is written.

The log is kept indefinitely (no code prunes it) and is an ordinary database table: it is not
tamper-evident against someone with database write access. Export it to a separate log store
if you need that.

---

## After upgrading from a release older than 3.12.0

These steps date from 3.12.0, which introduced encryption at rest and signed agent updates.
A clean install does them through the installer; an installation upgraded from before 3.12.0
needs them once:

```bash
php scripts/generate_master_key.php     # back up the key it prints
php scripts/sign_release.php --generate-key
php scripts/migrate.php
php scripts/encrypt_secrets.php
php scripts/cleanup_legacy_endpoints.php
```

Then install the nginx snippet. Clean installs have started in `require_signed` since
3.85.0; an older installation that stored a weaker mode keeps it, with a warning banner,
until `php scripts/agent_auth_status.php` shows every firewall as `signed` and an
administrator switches (see [docs/AGENT_AUTH_MIGRATION.md](docs/AGENT_AUTH_MIGRATION.md)).
The regression suites refuse any database not named `opnsense_fw_test*`; run them against a
test database (`tests/lib/make_test_db.sh`), never against the installation's own.
