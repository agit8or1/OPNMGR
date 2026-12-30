# Security architecture

How OPNManager's parts trust each other, traced from the source at commit `abdaa08` (release v3.149.1).

**Method.** Every behavioural statement below links to the lines it was read from, pinned to that commit, or names a
test suite that CI runs. Unless a sentence says otherwise, the method is **source review** (reading the code on
2026-12-29), not a test run, a production observation or an independent assessment. No independent third-party
assessment of OPNManager is known. Where a statement rests on something else, it says so. Changes after `abdaa08` are
not covered; recheck the links against a newer commit before relying on them.

Related: [HARDENING.md](HARDENING.md) (operator checklist), [UPDATE_TRUST.md](UPDATE_TRUST.md) (agent and firmware
updates), [OUTBOUND_CONNECTIONS.md](OUTBOUND_CONNECTIONS.md) (what leaves the server),
[SECURITY_CLAIMS.md](SECURITY_CLAIMS.md) (which public statements are backed by what), [../SECURITY.md](../SECURITY.md)
(reporting and the detailed controls).

---

## Overview in plain English

**What is protected.** The fleet of OPNsense (and, not yet validated on real hardware, pfSense) firewalls an MSP
manages, their configurations and backups, and the credentials OPNManager holds to reach them.

**From whom.** People on the internet who can reach the manager's web server; firewalls (or anything pretending to be
one) that talk to the manager; staff accounts that should only do part of the work; and someone who obtains a copy of
the database.

**Who keeps power.** The manager can make every enrolled agent run commands as root on its firewall. So:

- whoever controls the **manager host** (root, the web server user, `.env`, the database plus `.env`) controls every
  managed firewall;
- an **administrator** account can do anything the product can do across the fleet (see
  [What can affect many firewalls at once](#what-can-affect-many-firewalls-at-once));
- the holder of the **project agent release key** can produce agent packages that managers accept at staging, and the
  holder of a **manager's own manifest key** can sign updates that firewalls of that manager install
  ([Residual risk](#residual-risk-if-a-key-or-the-manager-is-compromised)).

**On by default (clean install).** Signed agent requests (`require_signed`) [seed][seed-agent-auth]; administrator
two-factor [seed][seed-mfa]; raw shell off [seed][seed-raw]; new agent versions held until promoted
[seed][seed-rollout]; the public API, single sign-on, Agit8or Connect, AI and two-person approval off until an
administrator turns them on (sections below). Secrets that must be read back are encrypted with a key kept outside the
database [crypto][crypto-header].

**What the operator must set up.** TLS in front of the manager; the web server deny rules from `deploy/` (without them
`.env`, `keys/` and backups can be downloaded); file ownership; a backup of `OPNMGR_MASTER_KEY` kept apart from
database backups; and the rest of [HARDENING.md](HARDENING.md). The application cannot enforce these.

**What remains exposed.**

- The manager is a single point of control for the fleet. There is no per-firewall approval on the device.
- Firewall configuration backups are stored **unencrypted** on the manager's disk [backup storage][backup-storage];
  they contain the firewalls' own secrets.
- The manager's own backup archive bundles the database, `.env` (with the master key) and the firewall SSH keys in one
  file [system backup][sysbackup-header]; anyone holding it holds every secret.
- The audit log is an ordinary database table, kept indefinitely and not tamper-evident (no pruning or integrity
  chain found in the source).
- Customer scopes for staff restrict what a staff user sees and does; they are **not tenant isolation**: staff users
  without scope rows, and all administrators, see every customer [scope][scope-null].
- SSH host keys of firewalls are trusted on first use [ssh][tunnel-ssh].

**How to verify.** Follow the links to the code; run the named suites (`docs/TESTING.md`); read the CI results on the
[Actions page](https://github.com/agit8or1/OPNMGR/actions) and the evidence dashboard
[SECURITY_EVIDENCE.md](SECURITY_EVIDENCE.md); on a running installation, check the Security Center's Installation tab
(`security_installation.php`) and `php scripts/agent_auth_status.php`.

---

## Who is who

| Party | Where | Talks to | Authenticated by |
|---|---|---|---|
| Staff (browser) | anywhere that can reach the manager | manager web UI | password + TOTP, or OIDC/LDAP/SAML when enabled |
| Manager | MSP's server (PHP, MySQL, nginx or Apache) | agents (responses only), firewalls over SSH, outbound services | TLS server certificate (operator's) |
| OPNsense agent | `plugin/os-opnmanager-agent`, runs as root on the firewall | manager over HTTPS, outbound only | per-firewall API key + HMAC signature |
| pfSense agent | `agent/pfsense`, runs as root on the firewall | manager over HTTPS, outbound only | same scheme |
| Public API client | scripts, other tools | `api/v1/` | personal access token (off by default) |
| Integrations | ticketing/webhooks, Agit8or Connect (ClientSt0r), m0nitor | manager, both directions | per-integration HMAC or signed tokens |
| Customers | — | — | no login; organisational records only |

**Customers do not sign in.** OPNManager is for authorized MSP staff and the system integrations an administrator
configures. Releases 3.149.0 and 3.149.1 contained an optional, off-by-default, read-only customer portal; it is
retired in the next release by a separate change, so it is not described here as a feature.

---

## Trust boundaries

### 1. Agent to manager (check-in)

- **Direction and ports.** The agent opens HTTPS to the manager (normally 443) and polls; the manager never connects to
  the agent's check-in path. Commands travel back in the check-in response.
- **Transport.** Both agents verify the manager's TLS certificate by default
  ([OPNsense model default][agent-verifyssl], [pfSense agent][pf-verify]). An operator can switch verification off
  per firewall, and then the agent uses `curl -k` and logs a warning [agent.sh][agent-curlk]. Enrolment tokens are
  issued with verification on [enrolment key][enrol-key-issue].
- **Enrolment.** A token is 256 random bits, single-use, valid 24 hours, and issued only with `firewall.enroll`
  ([issue][enrol-key-issue], [redeem][enrol-redeem]). An unbound firewall row can be claimed only within
  `agent_claim_window_hours` (default 24, 0 = trust on first use) of a token redeemed for it
  [claim window][claim-window]; agents 1.9.5+ also present an enrolment proof whose hash was registered with the token
  [proof][enrol-proof].
- **Per-device identity.** `hardware_id` is an identifier, not a secret; each firewall gets a 256-bit API key and an
  HMAC signing secret; requests are signed over method, path, timestamp, nonce and body hash
  [agent_auth.php][agent-auth-header]. The timestamp window is `agent_signature_window` (default 300 s; a value outside
  30–3600 falls back to 300) [window][sig-window]; nonces are stored per firewall and a reused nonce, or an unavailable nonce store, is
  refused [nonce][nonce]. An invalid signature is always fatal [bad signature][agent-auth-badsig].
- **Mode.** `require_signed` is the default and is enforced whenever the setting is missing, unknown, unacknowledged or
  unreadable ([default][auth-mode-default], [resolution][auth-mode-resolve]). Weaker modes need an administrator
  acknowledgement with a reason [set mode][auth-mode-set]; per-firewall exemptions are time-limited
  [exemptions][auth-exempt]. Migration of older installations: [AGENT_AUTH_MIGRATION.md](AGENT_AUTH_MIGRATION.md).
- **Rotation.** An administrator can request a new key pair; the old pair works until the agent adopts the new one
  [rotation][auth-rotate].
- **Refusals in the audit log.** Capability refusals are audited `authz.denied`. At `abdaa08`, refusals by
  administrator-only pages (`requireAdmin()`) and refused enrolment-token redemptions wrote no audit row. **Fixed in
  3.150.0**: a `requireAdmin()` refusal is audited `authz.denied` (object type `page`, the script name), at most once
  per user and page every ten minutes so a polling page cannot flood the log; a refused redemption is audited
  `agent.enrol_refused` with the reason (`unknown`, `expired`, `used`, `unbound`) and the source address, never the
  token, at most once a minute per address and reason. Suite: `tests/trust_boundaries_test.php`.
- **Revocation.** There is no separate "revoke" or "disable" action. The options are rotation, or deleting the firewall
  (administrator only, refused while backups exist, audited `firewall.delete`) ([delete][delete-fw],
  [capability][perm-fwdelete]).
- **Tests.** `tests/agent_auth_policy_test.php`, `tests/agent_request_signing_test.php` and `tests/agent_signing_test.php`
  run in CI (see [TESTING.md](TESTING.md)).

### 2. Manager to firewall (SSH, tunnels, web GUI proxy)

- **Direction and ports.** The manager opens SSH to the firewall (WAN or LAN address) for on-demand tunnels and some
  maintenance. The firewall must accept SSH from the manager for these features; check-ins do not need it.
- **Host trust.** `ssh` runs with `StrictHostKeyChecking=accept-new`: the first host key seen is trusted
  [manage_ssh_tunnel.php][tunnel-ssh]; `known_hosts` is kept 0640 in a 0750 directory [ssh options][known-hosts].
- **Local exposure.** Tunnels forward to `127.0.0.1` ports in 8100–8200 [ports][tunnel-ports] and the per-tunnel nginx
  proxy listens on loopback [nginx proxy][tunnel-nginx]. Sessions last at most 30 minutes, 10 minutes idle
  [expiry][tunnel-expiry], cleaned up every 5 minutes [cron][tunnel-cleanup-cron].
- **Who.** Opening a tunnel needs `tunnel.open` (administrators and technicians), CSRF and customer scope
  ([endpoint][tunnel-start], [capability][perm-tunnel]).
- **Firewall web GUI through the tunnel.** `tunnel_proxy.php` fetches the firewall GUI over the loopback tunnel with
  certificate verification off [tunnel_proxy.php][tunnel-proxy-tls]; the SSH layer (trust on first use) is what
  authenticates the firewall on that path.
- **SSH private keys.** The database copy is encrypted ([column][ssh-key-column], [encrypt on write][ssh-key-encrypt]);
  the working copy is a plaintext 0600 file in `/etc/opnmgr/keys` (0700), falling back to `keys/` under the
  application root ([directory][ssh-key-dir], [file][ssh-key-file], [fallback][ssh-keydir-fallback]).

### 3. Browser to manager

- **Passwords** use `password_hash()` and are rehashed when the algorithm changes [rehash][pw-rehash]; unknown user
  names cost the same hash work [dummy hash][dummy-hash]. No default administrator exists: the first one is created by
  `scripts/create_admin.php` (password at least 12 characters) [create_admin][create-admin].
- **Lockout**: 5 attempts per 15 minutes, with a per-address threshold [brute force][bruteforce].
- **MFA**: TOTP with replay protection [totp][totp-replay]; administrators must enrol unless an installation stored
  `require_mfa_for_admins=0` [mfa][mfa-required]. Note: if the setting cannot be read (database error), the check
  fails open (same lines).
- **Sessions**: HttpOnly, SameSite=Lax, Secure when the request is HTTPS (including `X-Forwarded-Proto`) [cookies][cookies];
  id regenerated at login and every 15 minutes [regen][regen]; idle (default 1 h) and absolute (default 12 h)
  timeouts ([code][timeouts], [seed][seed-session]); bound to the user agent [ua][ua-bind].
- **CSRF**: per-session token compared in constant time [csrf][csrf]. **CSP**: every page gets the strict nonce policy;
  the legacy exception list is empty [csp][csp-legacy].
- **Roles**: administrator, technician, read-only [roles][perm-roles], a capability matrix [matrix][perm-matrix]; a
  denial is audited `authz.denied` [require_permission][perm-require]. `tests/role_gate_test.php` fails CI when a
  writing endpoint lacks a capability check.

### 4. Public API (`api/v1/`)

Off unless `public_api_enabled` is `1` [enabled][papi-enabled]. Bearer tokens only, stored as SHA-256, read or read+write,
re-evaluated against the user's current role and scope on every request, rate-limited [public_api.php][papi-header].
Regression suite: `tests/public_api_test.php`. Details: [../SECURITY.md#public-api-tokens](../SECURITY.md#public-api-tokens).

### 5. Single sign-on

All three methods are off by default.

- OIDC: PKCE, state and nonce, ID token verified against the provider's keys, `none`/HMAC refused
  [sso_oidc.php][oidc-header]. Suites: `tests/sso_oidc_test.php`, `tests/sso_saml_test.php`, `tests/sso_ldap_test.php`.
- SAML 2.0: signed assertions required, SHA-1 refused [sso_saml.php][saml-header].
- LDAP: TLS required unless explicitly allowed, certificate verified, filter values escaped [sso_ldap.php][ldap-header].

LDAP and SAML were added in 3.149.0 and have integration tests in CI; they have not been used with a real directory or
identity provider in production (roadmap `security.sso_saml_ldap`). Details: [SSO.md](SSO.md).

### 6. Integrations

- **Generic inbound webhooks**: per-destination secret, `X-OPNManager-Signature` HMAC over timestamp and body, 300 s
  window and nonce check [inbound.php][integ-inbound].
- **Outbound HTTP** to operator-configured URLs: SSRF block list, DNS pinning, no redirects, TLS verified
  [http.php][integ-http]. Destination secrets are encrypted at rest [secret settings][secret-settings].
- **m0nitor**: m0nitor posts findings signed with `X-Netmon-Signature` (HMAC over the body). m0nitor's sender signs no
  timestamp or nonce ([M0NITOR.md](M0NITOR.md)), so OPNManager cannot require one without breaking it, and a captured
  message cannot be rejected for its age. Instead an accepted signature is remembered for two days (an identical
  message is a no-op) and each finding id is recorded permanently per destination, so a replay never reopens a
  resolved incident; at most it refreshes one that is still open for the same finding [m0nitor.php][m0nitor]. Tested
  by `tests/m0nitor_connector_test.php` (duplicate, replay after the store is pruned) and
  `tests/integrations_pages_test.php` (the two-day pruning). Rechecked for 3.150.0: no change needed.
- **Agit8or Connect (ClientSt0r)**: off until `connect_enabled=1`, with a kill switch ([seed][seed-connect],
  [check][connect-enabled]); signed messages, private keys wrapped with a key derived from the master key
  [core.php][connect-core]; all Connect capabilities except viewing are administrator-only [capabilities][perm-connect].
  See [AGIT8OR_CONNECT.md](AGIT8OR_CONNECT.md).

### 7. AI providers

Off until enabled ([check][ai-enabled], [report AI seed][seed-ai]). Providers: OpenAI, Anthropic, Google, and a
self-hosted Ollama [ai_scan.php][ai-providers]; a private-network Ollama needs `ai_ollama_allow_private`
[ollama][ollama]. Configuration is redacted through one entry point that refuses to send a document it cannot parse
([prepare][ai-prepare], [deny list][ai-elements]); redaction cannot be switched off [redaction][ai-nodisable]. What is
and is not sent is stated in [ai_disclosure()][ai-disclosure]: rules, interfaces and addresses, NAT, service
configuration, hostname and version, and log excerpts **are** sent; passwords, keys, pre-shared keys and similar are
not.

### 8. Outbound services

The manager contacts third parties by default for: threat feeds (`security_feeds_enabled=1`) [seed][seed-feeds]
[feeds][feeds], CISA KEV and EPSS (`cve_intel_enabled=1`) [seed][seed-cve] [cve_intel][cve-intel], address geocoding
through Nominatim (`address_geocoding_enabled=1`) [seed][seed-geocode] [geocoding][geocode], php.net release data, and
the GitHub API when an administrator opens System Updates [update check][update-check]. IP geolocation is off by
default [geoip][geoip]. The full list is [OUTBOUND_CONNECTIONS.md](OUTBOUND_CONNECTIONS.md). No telemetry to the
project author was found in the source.

---

## Data classes: transit and rest

| Data | In transit | At rest | Notes |
|---|---|---|---|
| Agent API keys, signing secrets | TLS (agent verifies by default) | encrypted (XChaCha20-Poly1305) | [crypto][crypto-header] |
| SMTP, webhook, SSO, feed, AI credentials | TLS to their services | encrypted | [secret settings][secret-settings] |
| MFA secrets | — | encrypted | |
| User passwords | TLS (operator's) | hashed, not encrypted | [rehash][pw-rehash] |
| Firewall SSH private keys | — | encrypted in the database; plaintext 0600 working copy on disk | [file][ssh-key-file] |
| Firewall configuration backups | TLS from agent | **plaintext** files, 0640 in a 0750 directory, outside the web root by default | [storage][backup-storage], [modes][backup-perms] |
| Manager self-backup archive | download over TLS (admin) | **plaintext tar** with DB dump, `.env` and keys, 0600 in a 0700 directory | [archive][sysbackup-header], [dir][sysbackup-dir] |
| Audit log | — | plaintext rows, credential-like metadata scrubbed | [scrub][audit-scrub] |
| Master key `OPNMGR_MASTER_KEY` | — | `.env` on the manager | refused to store secrets without it [encrypt][crypto-encrypt] |

**Key custody.** `OPNMGR_MASTER_KEY` and `OPNMGR_RELEASE_SIGNING_KEY` live in `.env` on the manager; the database
credentials too [config.php][config-env]. The project agent release key is a GitHub Actions secret
(`OPNMGR_AGENT_RELEASE_KEY`) whose public half is committed in `config/agent_release_keys.pub`
([workflow][release-wf-key], [public key][release-pubkey]). Rotating the master key makes every encrypted value
unreadable; no key-rotation tool was found in `scripts/` (see [../SECURITY.md#secrets-at-rest](../SECURITY.md#secrets-at-rest)).

**Recovery.** Restoring the manager needs the database dump **and** the same `.env`. The self-backup restores only the
database through the UI; `.env` and keys are restored by hand [archive][sysbackup-header].

---

## Audit records

`audit_log` records actor, source IP, action, object, firewall, outcome and scrubbed metadata
([table][audit-table], [writer][audit-writer], [scrubbing][audit-scrub]). Every queued firewall command writes
`command.action` or `command.raw` [queue][queue-audit]. **Retention:** no code deletes audit rows; the telemetry
pruner skips them [prune][prune-telemetry]. **Integrity:** an ordinary table; anyone with database write access can
change it. Ship it to an external log store if you need tamper evidence. Action names per update path are in
[UPDATE_TRUST.md](UPDATE_TRUST.md).

---

## Tenant boundaries

- **Staff customer scope** (`inc/scope.php`): a scoped technician or read-only user sees and acts only on the
  customers in their scope rows; administrators and staff users with **no** rows see everything
  ([scope ids][scope-ids], [null = all][scope-null]); out-of-scope objects answer 404 and are audited
  `authz.scope_denied` ([require][scope-require], [lists][scope-sql]). This narrows staff access inside one MSP; it is
  not isolation between mutually distrusting tenants.
- **Customers** have no accounts (see [Who is who](#who-is-who)).

---

## What can affect many firewalls at once

| Power | Who (default roles) | Reach | Guard rails |
|---|---|---|---|
| Firmware update campaigns, window updates | `update.install` — administrators and technicians [caps][perm-update] | every firewall in scope | rings, HA ordering, maintenance windows; see [UPDATE_TRUST.md](UPDATE_TRUST.md) |
| Agent updates (firewall page and bulk) | `agent.update` (+ `bulk.operate` for bulk) — administrators and technicians [bulk][bulk-agent] | one firewall, or up to `bulk_max_targets` (200) per run, in the user's customer scope | at `abdaa08` neither path consulted the rollout stage; **since 3.150.0** both follow it, and only an administrator can go outside it, with an audited reason ([UPDATE_TRUST.md §3](UPDATE_TRUST.md#3-manual-agent-updates)) |
| Policy / security profile push | plan: technicians; approve and apply: administrators [caps][perm-template] | every target of the deployment | plan hash approval, optional two-person rule, backup first, auto-rollback ([deploy][policy-header]) |
| Emergency blocking | `security.emergency_block` — administrators and technicians; permanent blocks administrators only [caps][perm-emergency] | customer or fleet | expires by itself; not subject to two-person approval [two-person][two-person-emergency] |
| Raw shell | `command.raw` — administrators only, and only when `raw_command_mode` is not `off` ([cap][perm-raw], [mode][raw-mode-doc]) | any firewall, one command per request | off on clean installs [seed][seed-raw]; command text audited |
| Configuration restore | `backup.restore` — administrators [caps][perm-backup] | one firewall per restore | a pre-restore backup is required by default [seed][seed-restore] |
| VPN creation | `vpn.manage` / `vpn.configure` — administrators and technicians [caps][perm-vpn] | designed topologies can span many firewalls | planned and applied through the policy pipeline |
| Untested-capability writes | any firewall an administrator designates as a lab device [lab][lab-set] | that firewall | the designation is audited `platform.lab_designation` |
| Settings, users, secrets, integrations, agent auth mode | administrators [caps][perm-admin], [security.manage][perm-security] | whole installation | audited |
| Manager self-update | administrators [system update][system-update-admin] | the manager, hence the fleet | fast-forward `git pull` from the configured origin; no signature check (tag verification is staged, see [UPDATE_TRUST.md §8](UPDATE_TRUST.md#8-manager-updates)) [steps][system-update-steps]; audited `system.update.start` / `system.update.result` since 3.150.0 |

---

## Residual risk if a key or the manager is compromised

- **Manager host (root or web server user).** Full control of every enrolled firewall: the attacker can queue commands,
  read `.env` (master key, manifest signing key, database password), decrypt every stored secret, read every
  configuration backup and use the SSH keys. Firewalls keep working without the manager, but there is no on-device
  approval that would stop a malicious instruction. Recovery: rebuild the manager, rotate the master key and manifest
  key, rotate every firewall's agent credentials and SSH keys, change secrets held in backups (firewall passwords,
  VPN keys), and re-pin the release key on each firewall.
- **Database only (dump, SQL injection, replica).** Encrypted secrets stay protected while `.env` is not taken; password
  hashes, configuration metadata, audit records and the plaintext of anything not on the encrypted list are exposed.
  Configuration backup **files** are on disk, not in the database.
- **Manager manifest key (`OPNMGR_RELEASE_SIGNING_KEY`).** Firewalls that pinned the matching public key accept an
  agent update signed with it, still only if it is a newer version and matches the signed checksums
  ([verifier][mv-sig], [version and checksums][mv-version]). Rotation requires deleting the pinned key on each firewall. A firewall that pinned its key from the first check-in
(rather than at install time) trusted the key that check-in carried. Manifests carry no expiry. The pfSense agent
verifies no manifest at all; it relies on HTTPS and the SHA-256 in the command [pfSense installer][pf-install-sha].
- **Project release key (`OPNMGR_AGENT_RELEASE_KEY`).** Someone holding it can produce a release record that every
  manager accepts at staging ([verification][agent-package-verify], [trusted keys][agent-package-keys]); the manager
  then signs that package into its own manifest. A maintainer or an attacker with write access to the repository and
  its Actions secrets is inside this boundary. Staging with `--build-local` bypasses the release signature and trusts
  the checkout [local][agent-package-local].
- **Administrator account.** Equivalent to the manager for every firewall in scope (all of them). MFA and the optional
  two-person rule for policy pushes are the in-product controls.

---

## Responsibilities

| Layer | OPNManager (application) | Operator |
|---|---|---|
| Application | authentication, MFA, roles, scope, CSRF, CSP, agent auth, secret encryption, audit log, update verification | turning on optional features deliberately; reviewing the audit log |
| PHP | checks installed PHP packages against a baseline and refuses deploys on known-vulnerable PHP ([PHP_SECURITY.md](PHP_SECURITY.md)) | installing updates (`sudo opnmgr-php-remediate`) |
| Web server / proxy | ships hardening snippets ([nginx][nginx-hard], [headers][nginx-headers], [Apache][apache-hard]) | including them, TLS certificates, exposure to the internet, rate limiting at the edge |
| OS | ships a minimal sudoers file [sudoers][sudoers] and root-owned wrappers | patching, file ownership, SSH access to the host, firewalling the host, host backups |
| Database | uses prepared statements | MySQL account privileges, network exposure, backups and their encryption |
| Keys | refuses to store secrets without a usable master key [encrypt][crypto-encrypt] | backing up `.env` separately and securely; protecting the GitHub release secret (maintainer) |
| Firewalls | agent verifies the manager certificate and signed updates | keeping `verifySSL` on, OPNsense/pfSense updates, out-of-band access |

<!-- source-links:start (immutable links to commit abdaa08) -->

[agent-auth-badsig]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_auth.php#L676-L690
[agent-auth-header]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_auth.php#L10-L41
[agent-curlk]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/agent.sh#L1534-L1536
[agent-package-keys]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_package.php#L111-L130
[agent-package-local]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_package.php#L553-L594
[agent-package-verify]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_package.php#L239-L276
[agent-verifyssl]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/plugin/os-opnmanager-agent/src/opnsense/mvc/app/models/OPNsense/OPNManagerAgent/OPNManagerAgent.xml#L28-L31
[ai-disclosure]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/ai_redaction.php#L203-L244
[ai-elements]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/ai_redaction.php#L35-L56
[ai-enabled]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/ai_redaction.php#L183-L193
[ai-nodisable]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/ai_redaction.php#L20-L21
[ai-prepare]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/ai_redaction.php#L361
[ai-providers]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/api/ai_scan.php#L438-L452
[apache-hard]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/deploy/apache-opnmgr-hardening.conf#L15-L39
[audit-scrub]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/audit.php#L23-L40
[audit-table]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L381-L404
[audit-writer]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/audit.php#L155-L200
[auth-exempt]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_auth_policy.php#L237-L275
[auth-mode-default]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_auth_policy.php#L38-L40
[auth-mode-resolve]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_auth_policy.php#L79-L124
[auth-mode-set]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_auth_policy.php#L180-L231
[auth-rotate]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_auth_policy.php#L294-L327
[backup-perms]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/backup_storage.php#L188-L214
[backup-storage]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/backup_storage.php#L33-L57
[bruteforce]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/brute_force_protection.php#L16-L52
[bulk-agent]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/bulk_ops.php#L81-L83
[claim-window]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_auth.php#L148-L187
[config-env]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/config.php#L6-L15
[connect-core]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/connect/core.php#L3-L12
[connect-enabled]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/connect/core.php#L71-L74
[cookies]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/bootstrap.php#L94-L110
[create-admin]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/scripts/create_admin.php#L115
[crypto-encrypt]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/crypto.php#L142-L158
[crypto-header]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/crypto.php#L11-L21
[csp-legacy]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/csp.php#L21-L22
[csrf]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/csrf.php#L17-L23
[cve-intel]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/cve_intel.php#L24-L25
[delete-fw]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/api/delete_firewall.php#L7-L66
[dummy-hash]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/auth.php#L414-L428
[enrol-key-issue]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/api/enrollment_key.php#L19-L86
[enrol-proof]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_auth.php#L238-L276
[enrol-redeem]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/agent_enroll.php#L76-L109
[feeds]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/security/feeds.php#L1328-L1402
[geocode]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/firewall_location.php#L20
[geoip]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/geoip.php#L29-L44
[integ-http]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/integrations/http.php#L1-L15
[integ-inbound]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/integrations/inbound.php#L3-L21
[known-hosts]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/ssh_options.php#L43-L50
[lab-set]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/platform/platform.php#L120-L143
[ldap-header]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/sso_ldap.php#L1-L22
[m0nitor]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/integrations/m0nitor.php#L1-L24
[mfa-required]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/auth.php#L294-L332
[mv-sig]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/manifest_verify.py#L196-L200
[mv-version]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/manifest_verify.py#L219-L238
[nginx-hard]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/deploy/nginx-opnmgr-hardening.conf#L25-L169
[nginx-headers]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/deploy/nginx-opnmgr-hardening.conf#L171-L176
[nonce]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_auth.php#L409-L421
[oidc-header]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/sso_oidc.php#L1-L30
[ollama]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/ai_ollama.php#L12-L35
[papi-enabled]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/public_api.php#L85-L88
[papi-header]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/public_api.php#L5-L45
[perm-admin]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/permissions.php#L124-L130
[perm-backup]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/permissions.php#L79-L82
[perm-connect]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/permissions.php#L132-L136
[perm-emergency]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/permissions.php#L145-L146
[perm-fwdelete]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/permissions.php#L67
[perm-matrix]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/permissions.php#L44-L149
[perm-raw]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/permissions.php#L76
[perm-require]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/permissions.php#L214-L223
[perm-roles]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/permissions.php#L31-L33
[perm-security]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/permissions.php#L137
[perm-template]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/permissions.php#L104-L108
[perm-tunnel]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/permissions.php#L90-L91
[perm-update]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/permissions.php#L84-L88
[perm-vpn]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/permissions.php#L111-L112
[pf-install-sha]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/downloads/pfsense/install_opnmgr_agent_pfsense.sh#L8-L16
[pf-verify]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/agent/pfsense/opnmgr_agent.sh#L55-L62
[policy-header]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/policy/deploy.php#L3-L35
[prune-telemetry]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/cron/prune_telemetry.php#L85-L110
[pw-rehash]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/auth.php#L534-L537
[queue-audit]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_commands.php#L584
[raw-mode-doc]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_commands.php#L606-L631
[regen]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/auth.php#L161-L165
[release-pubkey]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/config/agent_release_keys.pub#L1-L12
[release-wf-key]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/.github/workflows/release.yml#L8-L10
[saml-header]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/sso_saml.php#L1-L20
[scope-ids]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/scope.php#L22-L53
[scope-null]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/scope.php#L40-L46
[scope-require]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/scope.php#L126-L152
[scope-sql]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/scope.php#L105-L115
[secret-settings]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/secrets.php#L25-L41
[seed-agent-auth]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3926
[seed-ai]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3974
[seed-connect]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3948-L3949
[seed-cve]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3954
[seed-feeds]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3984
[seed-geocode]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3925
[seed-mfa]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3981
[seed-raw]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3972-L3973
[seed-restore]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3982
[seed-rollout]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3927-L3928
[seed-session]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3988-L3989
[sig-window]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_auth.php#L375-L380
[ssh-key-column]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L1880
[ssh-key-dir]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/scripts/manage_ssh_keys.php#L65-L69
[ssh-key-encrypt]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/scripts/manage_ssh_keys.php#L22-L26
[ssh-key-file]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/scripts/manage_ssh_keys.php#L182-L184
[ssh-keydir-fallback]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/enrollment_key.php#L22-L28
[sudoers]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/deploy/sudoers-opnsense-manager#L17-L30
[sysbackup-dir]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/system_backup.php#L32-L36
[sysbackup-header]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/system_backup.php#L1-L24
[system-update-admin]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/system_update.php#L3-L4
[system-update-steps]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/system_update.php#L102-L195
[timeouts]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/auth.php#L67-L95
[totp-replay]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/auth.php#L598-L614
[tunnel-cleanup-cron]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/deploy/opnmanager.cron#L37
[tunnel-expiry]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/scripts/manage_ssh_access.php#L13-L16
[tunnel-nginx]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/scripts/manage_nginx_tunnel_proxy.php#L71-L77
[tunnel-ports]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/scripts/manage_ssh_access.php#L14-L17
[tunnel-proxy-tls]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/tunnel_proxy.php#L240-L241
[tunnel-ssh]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/scripts/manage_ssh_tunnel.php#L150-L159
[tunnel-start]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/api/start_ssh_tunnel.php#L13-L23
[two-person-emergency]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/policy/two_person.php#L11-L12
[ua-bind]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/auth.php#L139-L147
[update-check]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/system_update.php#L18-L19

<!-- source-links:end -->
