# Agent authentication: moving to `require_signed`

Since 3.85.0, `require_signed` is the default agent authentication mode. Every agent
request must carry a valid HMAC-SHA256 signature (see [SECURITY.md](../SECURITY.md#agent-authentication)).
This guide covers what changed, what an upgrade does to an existing installation, and how
to move a fleet to `require_signed` without losing a firewall.

## What changed in 3.85.0

| Situation | Before 3.85.0 | Since 3.85.0 |
|---|---|---|
| New installation | `prefer_signed` | `require_signed` |
| `agent_auth_mode` row missing or empty | `compatibility` was enforced | `require_signed` is enforced and reported |
| Unknown or misspelt value (`Compat`, `off`, ...) | `compatibility` was enforced | `require_signed` is enforced and reported as an error |
| `compatibility`/`prefer_signed` written by hand, an import or a partial restore | honoured | ignored unless an administrator acknowledgement for that same mode exists |
| Settings unreadable (database error) | `compatibility` | `require_signed` |
| Database restore holding a weaker mode | restored silently | the pre-restore mode is kept and the operator is told |
| Generic `save_setting('agent_auth_mode', ...)` | allowed | refused. Only `agent_auth_set_mode()` can change the mode |

A weaker mode needs an **acknowledgement** (`agent_auth_mode_ack`) that names the mode,
who chose it, when, and why. Only two things write it:

- the **Agent authentication** page (Settings → Agent authentication, `security.manage`).
  It asks for a reason and makes you type the mode name to confirm.
- the CLI: `php scripts/agent_auth_status.php --set-mode compatibility --reason "..." --yes`.

Migration 0037 also writes one, marked `source: upgrade`, for a weaker mode an
installation had already stored (see below).

While a weaker mode is in force, every page shows a red **Security warning** banner.

## What an upgrade does

Upgrading changes no firewall's connectivity:

- **Stored `compatibility` or `prefer_signed`.** The mode is kept and acknowledged as
  `source: upgrade`. The banner stays until an administrator moves to `require_signed`.
- **No stored mode.** You get `require_signed`.
- **Stored `require_signed`.** Nothing changes.
- **Invalid stored value.** It was enforced as `compatibility` before. It is never
  acknowledged and is now enforced as `require_signed`. Check `--check` before upgrading
  (step 1).

The firewall-side helper commands the manager queues now sign their requests whenever
the firewall holds a signing secret: agent reinstall/uninstall, configuration backup
upload, configuration restore fetch, and policy artifact fetch. Before 3.85.0 these were
the reason some installations had to stay on `compatibility`.

## Migration workflow

1. **Validate before upgrading** (optional but recommended):
   `php scripts/agent_auth_status.php --check`. Fix any `ERROR` line.
2. **Upgrade**: deploy, then `php scripts/migrate.php` (adds migration 0037). If the files
   land before the migration runs, authentication keeps working: the new columns are
   optional until then.
3. **Inventory**: Settings → Agent authentication, or `php scripts/agent_auth_status.php`.
   Each firewall shows how its agent authenticates:
   - `signed`: ready.
   - `api_key_only` / `hardware_id_only` (legacy): would be refused under
     `require_signed`. Upgrade the agent (any agent from 1.6.4 on signs; the pfSense agent
     has signed since 1.0.0), then wait for one check-in.
   - `not_enrolled`: no agent yet. It can still enrol under `require_signed` (see
     *Enrolment* below).
4. **Laggards you cannot upgrade yet**: grant a time-limited **legacy exemption** (1–30
   days, reason required, audited) on the inventory row. An exempt firewall may check in
   unsigned whatever the fleet mode. A wrong api_key or a bad signature is still refused.
5. **Switch**: click **Switch to require_signed** in the warning banner (3.85.1; offered to
   `security.manage` holders only when no enrolled firewall would be refused, re-checked on
   the server), choose `require_signed` on the page, or run
   `php scripts/agent_auth_status.php --set-mode require_signed`. No reason is needed to
   strengthen.
6. **Watch** the inventory's *Failures* column and the audit log (`agent.auth.failed`)
   for an hour. If a firewall is refused, exempt it or upgrade it. Moving back to a weaker
   mode needs a reason and is audited.

Rolling back is the same switch in the other direction. No agent-side change is needed in
either direction, because agents that sign keep signing in every mode.

## Enrolment under `require_signed`

A new agent has no secret until its first check-in. Under `require_signed`, an unsigned
first check-in is accepted only:

- on `agent_checkin.php`;
- while the enrolment window is open (an enrolment token redeemed for that firewall within
  `agent_claim_window_hours`, default 24);
- for a firewall that has never signed or confirmed a key.

The response then carries **only** the agent's credentials (`enrolment_only: true`). No
check-in is recorded, no commands are delivered, and no reported data is accepted. The
agent's next request is signed and is a normal check-in. Outside the window, an unsigned
firewall without credentials is refused and nothing is provisioned. Re-enrol it, or grant
an exemption.

## Key rotation

**Rotate** on an inventory row generates a new api_key/secret pair. The agent receives it
in its next authenticated check-in response, and the old pair keeps working until the
agent sends a request with the new pair. From that request on, the old pair is refused
(`agent.credentials.rotated` in the audit log). Unsigned requests are never handed the
new pair unless the firewall is exempt. Both agents (OPNsense and pfSense) overwrite their
stored credentials whenever a response carries `agent_credentials`, so no agent upgrade is
needed. A pending rotation can be cancelled.

## Restores and imports

`sysbackup_restore_database()` takes a snapshot before a restore and checks the result
afterwards:

- If the restored data would lower the mode, the pre-restore mode is kept. This includes
  a pre-3.85.0 backup holding `compatibility` without an acknowledgement, which a later
  `migrate.php` would otherwise acknowledge.
- Legacy exemptions in the restored data that were not active before are removed.

Both are audited (`agent.auth.restore_guard`) and shown in the restore result. To
deliberately restore a weaker mode, set it afterwards on the Agent authentication page.

## Validation reference

`php scripts/agent_auth_status.php --check` exits 1 when:

- the stored mode is invalid or unacknowledged (`require_signed` is being enforced instead);
- the settings cannot be read;
- `require_signed` is refusing enrolled firewalls that have no exemption.

It warns, without failing, when a weaker mode is in force, the mode row is missing, an
exemption is active, `agent_signature_window` is out of range, or
`agent_claim_window_hours` is 0.

## Platform notes

The OPNsense plugin agent (1.6.4+) and the pfSense agent use the same credential files
(`/usr/local/etc/opnmanager_api_key`, `/usr/local/etc/opnmanager_api_secret`) and the same
canonical string. The queued helper commands are POSIX `sh` with `openssl`, `curl` and
`od`, all of which ship in the base system of both platforms. The pfSense paths are
covered by fixture tests, and run on one pfSense CE 2.9.2 virtual lab machine since 2026-12-22 (roadmap `agent.pfsense`). No pfSense Plus or physical pfSense device has run them.
