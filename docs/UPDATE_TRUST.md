# Update trust

What has to be trusted, who decides and what is recorded for each kind of change OPNManager can push to firewalls or
to itself. Traced from the source at commit `abdaa08` (v3.149.1) on 2026-12-29. **Method: source review** unless a
line names a test suite (run by CI) or a recorded production observation. Links are pinned to that commit.
Statements marked **3.150.0** describe the unreleased 3.150.0 changes, read from that branch and its tests; they have no
pinned links until it is released.

| Kind of change | What moves | Default gate | Section |
|---|---|---|---|
| Agent release staging | a published agent package onto a manager | project release signature | [1](#1-agent-releases-staging-a-package) |
| Agent update offers | the staged agent onto firewalls at check-in | rollout stage `held` | [2](#2-agent-update-offers-and-promotion) |
| Manual agent updates | the staged agent onto chosen firewalls | the rollout stage (3.150.0); an administrator may override with an audited reason | [3](#3-manual-agent-updates) |
| Firmware updates | OPNsense/pfSense packages on firewalls | campaigns and rings, manual progression | [4](#4-firewall-firmware-update-campaigns) |
| Window updates | firmware updates inside a maintenance window | off unless scheduled or opted in | [5](#5-maintenance-window-updates) |
| Configuration campaigns | aliases, rules and profiles on firewalls | plan, approval, apply | [6](#6-configuration-campaigns-policy-deployments-and-profile-pushes) |
| Emergency blocking | a blocked address on many firewalls | the operator's action, expires | [7](#7-emergency-blocking) |
| Manager updates | OPNManager's own code | an administrator | [8](#8-manager-updates) |

---

## 1. Agent releases (staging a package)

Two different Ed25519 keys are involved; they are easy to confuse.

| Key | Where the secret lives | Signs | Checked by |
|---|---|---|---|
| Project release key | GitHub Actions secret `OPNMGR_AGENT_RELEASE_KEY` [workflow][release-wf-key] | the `.release.json` record attached to each GitHub release [sign][release-wf-sign] | a manager, when it stages the package, against `config/agent_release_keys.pub` (plus any `OPNMGR_AGENT_RELEASE_PUBKEYS`) ([keys][agent-package-keys], [verify][agent-package-verify]) |
| Manager manifest key | the manager's `.env`, `OPNMGR_RELEASE_SIGNING_KEY` [manifest key][manifest-key] | `downloads/manifest.json` on that manager [build][manifest-build] | each firewall that pinned the manager's public key ([verifier][mv-sig]) |

- The release workflow builds both agents from the tagged source, checks that the build is reproducible, verifies the
  signed record as a manager would, stages it into a scratch manager, and refuses to replace an asset already attached
  with different bytes ([sign and verify][release-wf-sign], [attach][release-wf-attach]).
- Staging is a CLI action on the manager host (`php scripts/stage_agent_package.php`); there is no web capability for
  it and no audit entry was found. Staging re-signs the manager's manifest. `--build-local` skips the release signature
  and trusts the local checkout; the record is marked `+local` [local build][agent-package-local].
- Suites: `tests/agent_package_test.php`, `tests/agent_release_staging_test.php`.
- How to check a downloaded package yourself: [RELEASE_VERIFICATION.md](RELEASE_VERIFICATION.md).

## 2. Agent update offers and promotion

- **Stages.** `held` (offered to nobody), `pilot` (only firewalls with `agent_rollout_pilot = 1`), `fleet` (everyone)
  [stages][rollout-stages]. A stage belongs to one version (`agent_rollout_version`); when the manager's published
  agent version differs from the promoted one, the effective stage is `held` ([settings][rollout-settings],
  [decision][rollout-effective]).
- **Gate.** At check-in a firewall behind the published version asks `agent_rollout_allows()`; when refused the
  response says `update_held` and the stage ([check-in][checkin-gate], [function][rollout-allows]).
- **Pilots.** Chosen by hand with `php scripts/agent_rollout.php --pilot <ids>` / `--unpilot`; no firewall is a pilot by
  default ([CLI][rollout-cli-usage], [pilot code][rollout-cli-pilot], [column default 0][seed-pilot-col]). There is no
  automatic pilot selection and no web page for it.
- **Promotion.** `php scripts/agent_rollout.php --stage pilot|fleet|held` is a dry run until `--apply`
  [CLI][rollout-cli-apply]; `agent_rollout_promote()` writes the stage for the current version and audits
  `agent.rollout.stage` [promote][rollout-promote]. `--stage held --apply` is the stop button.
- **Auto-promote.** Setting `agent_rollout_auto_promote`; only the value `1` turns it on, and the code default is off
  [default][rollout-auto-default]. When on, a newly published version goes straight to `fleet` and is audited
  [auto][rollout-auto]. It is changed on the Settings page (administrators, `system.maintenance`) and audited
  `agent.rollout.auto_promote` when the value changes ([settings][settings-autopromote], [setter][rollout-auto-set],
  [page gate][settings-admin], [capability][perm-maint]).
- **Defaults by install type.**
  - Fresh install (`database/schema.sql`): `agent_rollout_stage = held`, `agent_rollout_version = ''`
    [seed][seed-rollout]; no `agent_rollout_auto_promote` row, so auto-promote is **off**.
  - Upgraded install: migration 0021 seeds the same `held` stage and empty version [migration][mig-0021]; no migration
    writes `agent_rollout_auto_promote`, so it is **off** unless an administrator turned it on.
  - Either way, a new agent version is offered to no firewall until someone promotes it or turns on auto-promote.
- **What a firewall then checks.** For agents that pinned the manager's key (1.9.5+), the manager offers only an update
  its signed manifest covers and whose key matches the pinned one [offer][offer-check]; the agent runs
  `self_update.sh`, which needs the pinned key and python3 [self_update.sh][self-update]; `manifest_verify.py` checks
  the signature against the pinned key, refuses a version that is not newer, and checks the package and installer
  checksums and sizes ([signature][mv-sig], [version and checksums][mv-version]). The key is pinned by the installer
  from `OPNMGR_RELEASE_PUBKEY` or, failing that, from the first check-in that carries it (trust on first use), and is
  never replaced by the manager ([installer][installer-pin], [agent][agent-pin], [check-in][checkin-pin]).
- **Pinned agents ignore anything else.** Once a key is pinned, the agent starts only a manifest-verified update and
  never runs the update command from the check-in response [agent.sh][agent-pinned-only-verified]; the manager holds
  the offer (`manifest-unverified` or `release-key-mismatch`) when its manifest is stale or its key differs from the
  pinned one [check-in][checkin-hold-unverified].
- **Residual risks.** Pinning from the first check-in trusts whatever key that check-in carries; pin it at install
  time with `OPNMGR_RELEASE_PUBKEY` to avoid that. Manifests carry no expiry (none found in
  `inc/release_manifest.php`): an older signed manifest is refused only by the newer-version check. Removing or
  replacing a pinned key is a manual file deletion on the firewall.
- **pfSense agent.** It verifies no manifest: updates rely on HTTPS and the SHA-256 given to the installer
  [pfSense installer][pf-install-sha]; the installer has no downgrade check and does not restore the previous version
  if the new one fails to start [start][pf-install-start].
- **Rollback.** `update_apply.sh` backs up the exact files, swaps them atomically and commits only if the new agent
  starts; otherwise it restores [update_apply.sh][update-apply]. The manager marks an update complete only when the
  agent reports `committed` for the same update id; a rollback, or no confirmation within 20 minutes, is recorded as
  failed and audited `agent.update.confirmed` / `agent.update.failed` ([timeout][update-result-timeout],
  [result][update-result]).
- **Not a rollback tool.** The rollout stage is a release gate only; it never takes an installed agent back.
- **Failure thresholds.** None at fleet level: a failure on one firewall does not hold the stage for the others. The
  operator holds it with `--stage held --apply`.
- Suites: `tests/agent_rollout_test.php`, `tests/agent_manifest_verify_test.php`, `tests/agent_update_tar_test.php`.
  Production observation recorded by the maintainer (roadmap `agent.manifest_verify`): on 2026-12-23 an OPNsense
  firewall self-updated from 1.9.8 to 1.9.9 through this path.

### Public claim checked: "New agent versions wait for you to promote them"

[mspzero.com/security](https://mspzero.com/security) (read 2026-12-29; its OPNMGR row cites "Source at v3.81.3")
says: "New agent versions wait for you to promote them", "Mark your pilot firewalls, then promote each version once it
has run cleanly on them", default "On by default".

**Verdict at `abdaa08`: accurate for the defaults, with three limits the page does not mention.**

1. True on fresh and upgraded installs: the stage starts `held` and auto-promote is off unless an administrator turns
   it on (above). An installation that turned auto-promote on no longer waits.
2. At `abdaa08` the hold covered only the **automatic offer at check-in**; manual agent updates (section 3) did not
   consult the rollout stage. **Fixed in 3.150.0**: manual updates follow the same stage, and only an administrator
   can update outside it, with a reason that is audited.
3. Marking pilots and promoting are command-line actions on the manager host, not web actions.

The page reviewed v3.81.3; this verdict is for v3.149.1 and should be rechecked when either changes.

## 3. Manual agent updates

- **At `abdaa08`**: one firewall (Update Agent on the firewall page) was administrators only [endpoint][trigger-agent-update];
  Bulk operations needed `bulk.operate` + `agent.update`, which administrators **and technicians** hold
  ([page][bulk-page], [bulk agent][bulk-agent], [capabilities][perm-update]). Neither path consulted the rollout stage,
  and the bulk path queued the OPNsense update on pfSense firewalls too.
- **3.150.0: one rule for both paths** (`agent_manual_update_queue()` in `inc/agent_update.php`, gate
  `agent_manual_update_gate()` in `inc/agent_rollout.php`):
  - capability `agent.update` (administrators and technicians) on the firewall page and in bulk (with `bulk.operate`);
  - the firewall must be in the user's customer scope: the firewall page answers 404 and audits
    `authz.scope_denied`; bulk refuses the whole request when any target is outside the scope and checks each target
    again as it runs;
  - the update must pass the gate the check-in offer uses: for the OPNsense agent the rollout stage and pilot flag
    (`held` refuses everyone, `pilot` only pilot firewalls, `fleet` everyone; a package newer than the promoted version
    is held), for the pfSense agent its platform capability. Refusals are audited `agent.update.held`;
  - outside the gate only an administrator (`agent.rollout_override`) can go ahead, with a reason of at least 10
    characters, audited `agent.update.rollout_override` per firewall with the reason, stage and version.
  - Why this rule: the rollout stage is the release gate, so it now binds every path that installs an agent. Inside the
    stage a technician's manual update only brings forward what check-in would install anyway, so keeping the firewall
    page administrator-only added no protection; outside it, the decision needs an administrator and leaves a record.
  - Suites: `tests/trust_boundaries_test.php` (technician and administrator, scoped technician, held / pilot / fleet,
    override audited, bulk), `tests/api2_firewall_actions_test.php`, `tests/api_admin_actions_test.php`.
- What the queued command does is unchanged. It checks the package and installer against the SHA-256 the
  manager pinned into it [checksums][manual-update-sha], then runs `manifest_verify.py` against the key pinned on the
  firewall, or the manager's key carried in the command when none is pinned; without python3 it says so and relies on
  HTTPS and the pinned checksum [manifest step][manual-update-mv]. Downgrades and same-version reinstalls are refused
([command][manual-no-downgrade], [installer][apply-no-downgrade]); the manager refuses a target older than the
transactional updater, agent 1.9.7 [minimum][manual-min-version]. The only way back to an older agent is root running
the installer by hand on the firewall, which the manager does not record. There is no manager-initiated rollback;
rollback is automatic, inside `update_apply.sh`, when the new agent does not start.
- Logged: `command.action` for every queued command [queue][queue-audit]; bulk runs also `bulk.execute` /
  `bulk.denied`; since 3.150.0 also `agent.update.held` and `agent.update.rollout_override`.

## 4. Firewall firmware update campaigns

- **Rings** `canary`, `pilot`, `production` [rings][fleet-rings]; each firewall's ring is set by staff with
  `update.schedule`. A campaign starts as a draft with `auto_progress` off, maintenance windows respected and HA-safe
  ordering on [create][fleet-create]; targets are capped by `bulk_max_targets` (200).
- **Progression** is manual unless the campaign has `auto_progress` [header][fleet-header]. Starting a ring while an
  earlier ring's customer checks fail needs an override reason, which is audited
  `update.campaign.customer_check_override` [start ring][fleet-start]. A ring counts as clean only when no target
  failed, nothing is pending and the soak time (`update_ring_soak_hours`, default 24) has passed; automatic progression
  never advances past an unclean ring ([clean][fleet-clean], [tick][fleet-tick], [seed][seed-fleet]).
- **HA pairs**: never both members at once, wait for the partner to settle, BACKUP before MASTER [HA][fleet-ha].
- **Dispatch** holds offline firewalls and respects maintenance windows before queueing `install_updates`
  [dispatch][fleet-dispatch].
- **Failure thresholds**: no numeric threshold or automatic abort of a running ring; a failure stops progression only.
- **Who**: viewing needs `firewall.view`; creating, starting rings and dispatching need `update.install`; changing a
  firewall's ring needs `update.schedule` — administrators and technicians ([page][fleet-page-gates],
  [capabilities][perm-update]).
- **Logged**: `update.ring.set`, `update.campaign.create`, `update.campaign.ring`, `update.dispatch`,
  `update.campaign.completed`, `update.campaign.auto_progress`.
- **Trust**: the firewall installs packages from its own configured OPNsense/pfSense mirrors; OPNManager does not
  supply or verify firmware packages.
- Suite: `tests/fleet_test.php`.

## 5. Maintenance-window updates

- Two kinds: **scheduled** (an operator asks for "install in the next window") and **automatic** (opt-in policy per
  firewall, site or customer; off when nothing is set) ([kinds][wu-header], [policy][wu-policy]).
- Dispatch only while the window is open with at least `window_update_min_minutes` (20) left, the firewall online, no
  other update queued, not inside a running campaign, and the HA check passing [dispatch][wu-dispatch]. Reboots only
  inside the window [reboot][wu-reboot].
- **Who**: `update.install` (administrators and technicians). **Logged**: `update.window.schedule`,
  `update.window.cancel`, `update.window.policy`, `update.dispatch`, `update.window.reboot`.
- Suite: `tests/window_updates_test.php`. Not yet run on a real firewall (roadmap note).

## 6. Configuration campaigns (policy deployments and profile pushes)

- **Pipeline**: plan from a fresh backup, approval bound to the plan hash, targets one at a time in ring order, the
  first failure stops the deployment [deploy.php][policy-header]. Security profiles use the same pipeline.
- **Who**: plan, cancel and replan need `template.manage` (administrators and technicians); approve needs
  `template.approve` and execute needs `template.apply` (administrators only); **Push plan** is approve + execute
  ([page gates][policy-page-gates], [capabilities][perm-template]).
- **Two-person approval**: setting `policy_two_person` = `off` (default; not seeded), `high_impact` (3 or more firewalls
  or certain components) or `all` ([setting][two-person], [impact][two-person-impact]); a refused self-approval is
  audited `policy.deployment.approve_refused` [enforcement][policy-two-person-enforce]. Set on the Settings page by
  administrators.
- **Rollback**: the firewall reverts by itself unless the change is confirmed within `policy_recovery_window_seconds`
  (default 900) [seed][seed-policy]; coordinated deployments use `policy_coordinated_window_seconds` (default 1800)
  [coordinated][policy-coordinated]; the confirm is queued only after read-back verification
  [confirm][policy-confirm]; rollback [function][policy-rollback].
- **Untested platforms**: writes on a platform/version whose capability is untested are allowed only on firewalls an
  administrator designated as lab devices [gate][lab-gate].
- **Logged**: `policy.deployment.create`, `.approve`, `.approve_refused`, `.start`, `.schedule`, `.cancel`,
  `.complete`, `.stop`; `policy.target.apply`, `.failed`, `.succeeded`; `settings.two_person_approval`.
- Suites: `tests/policy_deploy_test.php`, `tests/two_person_test.php`.

## 7. Emergency blocking

`security.emergency_block` (administrators and technicians) blocks an address across a customer or the fleet; permanent
blocks need `security.emergency_permanent` (administrators) ([capabilities][perm-emergency],
[gate][emergency-gate], [permanent][emergency-permanent]). It does **not** go through policy approval or the two-person
rule [two-person][two-person-emergency]. Logged: `security.emergency.block` [audit][emergency-audit], `.unblock`,
`.retry`, `.expire` and related. Suite: `tests/emergency_block_test.php`.

## 8. Manager updates

- System Updates > Update now is administrator-only [page][system-update-admin]. It backs up, pulls, runs the PHP
  security preflight, syncs, migrates and verifies [steps][system-update-steps]; the pull is fast-forward only from the
  configured `origin` and refuses a diverged checkout [wrapper][update-wrapper-pull].
- **Trust**: the code is trusted because it came over HTTPS from the configured Git remote. No commit or tag signature
  is verified. **Staged, not built**: verifying a signed release tag before the pull needs the maintainer's signing key
  set up and published first; until then the pull is fast-forward only from the configured remote.
- **Audit (3.150.0)**: an update writes `system.update.start` (the administrator, the version and commit before) and
  `system.update.result` (success or the step that failed, the version and commit after) [`sysupdate_run_audited()` in
  `inc/system_update.php`; suite `tests/system_update_test.php`]. At `abdaa08` a manager update wrote no audit entry.
- `scripts/deploy.sh` and `scripts/install.sh` are host-level paths for the operator; both refuse a known-vulnerable PHP
  ([deploy][deploy-phpsec], [PHP_SECURITY.md](PHP_SECURITY.md)).
- Steps for each version: [UPGRADING.md](UPGRADING.md).

<!-- source-links:start (immutable links to commit abdaa08) -->

[agent-package-keys]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_package.php#L111-L130
[agent-package-local]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_package.php#L553-L594
[agent-package-verify]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_package.php#L239-L276
[agent-pin]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/agent.sh#L186-L205
[agent-pinned-only-verified]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/agent.sh#L1313-L1320
[apply-no-downgrade]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/update_apply.sh#L369
[bulk-agent]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/bulk_ops.php#L81-L83
[bulk-page]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/bulk_operations.php#L16
[checkin-gate]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/agent_checkin.php#L797-L829
[checkin-hold-unverified]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/agent_checkin.php#L865-L875
[checkin-pin]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/agent_checkin.php#L660-L668
[deploy-phpsec]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/scripts/deploy.sh#L34-L46
[emergency-audit]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/security/emergency.php#L520
[emergency-gate]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/security/emergency.php#L335-L339
[emergency-permanent]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/security/emergency.php#L154
[fleet-clean]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/fleet_updates.php#L679-L714
[fleet-create]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/fleet_updates.php#L255-L319
[fleet-dispatch]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/fleet_updates.php#L408-L566
[fleet-ha]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/fleet_updates.php#L162-L240
[fleet-header]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/fleet_updates.php#L7-L11
[fleet-page-gates]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/fleet_updates.php#L17-L21
[fleet-rings]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/fleet_updates.php#L38-L40
[fleet-start]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/fleet_updates.php#L335-L396
[fleet-tick]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/fleet_updates.php#L749-L814
[installer-pin]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/downloads/plugins/install_opnmanager_agent.sh#L164-L186
[lab-gate]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/platform/platform.php#L455-L477
[manifest-build]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/release_manifest.php#L83-L174
[manifest-key]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/release_manifest.php#L45-L63
[manual-min-version]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_update.php#L266-L269
[manual-no-downgrade]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_update.php#L133-L134
[manual-update-mv]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_update.php#L174-L192
[manual-update-sha]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_update.php#L144-L148
[mig-0021]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/migrations/0021_staged_agent_rollout.sql#L20-L35
[mv-sig]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/manifest_verify.py#L196-L200
[mv-version]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/manifest_verify.py#L219-L238
[offer-check]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_update.php#L363-L403
[perm-emergency]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/permissions.php#L145-L146
[perm-maint]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/permissions.php#L148
[perm-template]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/permissions.php#L104-L108
[perm-update]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/permissions.php#L84-L88
[pf-install-sha]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/downloads/pfsense/install_opnmgr_agent_pfsense.sh#L8-L16
[pf-install-start]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/downloads/pfsense/install_opnmgr_agent_pfsense.sh#L273-L276
[policy-confirm]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/policy/deploy.php#L1159-L1172
[policy-coordinated]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/policy/deploy.php#L863-L866
[policy-header]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/policy/deploy.php#L3-L35
[policy-page-gates]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/policy_deploy.php#L36-L105
[policy-rollback]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/policy/deploy.php#L1118-L1130
[policy-two-person-enforce]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/policy/deploy.php#L464-L470
[queue-audit]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_commands.php#L584
[release-wf-attach]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/.github/workflows/release.yml#L109-L126
[release-wf-key]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/.github/workflows/release.yml#L8-L10
[release-wf-sign]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/.github/workflows/release.yml#L81-L95
[rollout-allows]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_rollout.php#L205-L218
[rollout-auto]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_rollout.php#L82-L101
[rollout-auto-default]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_rollout.php#L174-L177
[rollout-auto-set]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_rollout.php#L182-L196
[rollout-cli-apply]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/scripts/agent_rollout.php#L86-L128
[rollout-cli-pilot]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/scripts/agent_rollout.php#L53-L79
[rollout-cli-usage]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/scripts/agent_rollout.php#L21-L27
[rollout-effective]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_rollout.php#L126-L146
[rollout-promote]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_rollout.php#L228-L291
[rollout-settings]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_rollout.php#L65-L71
[rollout-stages]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_rollout.php#L18-L39
[seed-fleet]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3996-L3997
[seed-pilot-col]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L1954
[seed-policy]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3969-L3971
[seed-rollout]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3927-L3928
[self-update]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/self_update.sh#L35-L91
[settings-admin]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/settings.php#L11
[settings-autopromote]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/settings.php#L54-L63
[system-update-admin]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/system_update.php#L3-L4
[system-update-steps]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/system_update.php#L102-L195
[trigger-agent-update]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/api/trigger_agent_update.php#L24
[two-person]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/policy/two_person.php#L16-L32
[two-person-emergency]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/policy/two_person.php#L11-L12
[two-person-impact]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/policy/two_person.php#L63-L81
[update-apply]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/update_apply.sh#L16-L31
[update-result]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_update_result.php#L132-L190
[update-result-timeout]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_update_result.php#L28-L31
[update-wrapper-pull]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/deploy/opnmgr-update-wrapper#L53-L78
[wu-dispatch]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/window_updates.php#L298-L361
[wu-header]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/window_updates.php#L9-L15
[wu-policy]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/window_updates.php#L150-L163
[wu-reboot]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/window_updates.php#L406-L439

<!-- source-links:end -->
