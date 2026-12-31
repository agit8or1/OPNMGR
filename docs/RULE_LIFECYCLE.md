# Rule lifecycle: ownership, recertification, temporary access

Phase 2 item 10 of the multi-vendor programme (docs/IMPLEMENTATION_LEDGER.md). Code: `inc/rule_lifecycle.php`,
`inc/rule_access.php`, `rule_lifecycle.php` (page), the Ownership column of `rules.php`, `cron/rule_lifecycle.php`,
migrations `0097_rule_lifecycle.sql` and `0100_rule_metadata_section.sql`. Tests: `tests/rule_lifecycle_test.php` (CI). Nothing here has run against a real
firewall yet: the temporary access pipeline is exercised with a simulated agent only.

## Rule records

A record belongs to one ordinary filter or NAT rule (port forward, outbound NAT, 1:1 NAT), keyed by firewall, kind and
the rule's native identity: the OPNsense `uuid`, or the pfSense `tracker` written `tracker:N`. Never the position, so a
record follows its rule when rules are reordered. A rule without either (some legacy NAT rules) shows "no identity" and
cannot carry a record.

An OPNsense upgrade can leave one rule in both the current rules and the old `<filter>` section under the same uuid. They
are two rules, so each copy has its own record (the section is part of the key) and the record page says which copy it is
about and links to the other. When a later backup has the rule in the other section only, and it was not there before, the
rule was moved and its record follows; when both copies existed and one was removed, that copy's record is marked missing.

| Field | Notes |
|---|---|
| Owner | An active staff account whose customer scope covers the firewall |
| Justification | Required |
| Source ticket | An existing ClientSt0r ticket link (`integration_ticket_links`) of the same firewall or customer, or a free reference and an https link. **Evidence only: a ticket never authorises a change.** |
| Customer authorisation | Who at the customer authorised the rule, when and how |
| Approver | A staff account (recorded with the time it was set) |
| Review interval / next review | Default 180 days (`rule_recert_default_interval_days`) |
| Expiry, renewal | Renewal is an explicit, audited action with a reason; never automatic |
| Notifications | Whether reminders and escalations raise incidents |

History comes from three sources and is shown on the record: edits of the record (`rule_metadata_history`, source
user); rule editor deployments whose revision names the rule (read from `policy_deployments`, never copied); and
configuration backups compared once per backup by the scheduler (changed, missing, back; source `config_revision`).

**Last observed use** comes from the rule usage counters of the rule's own identity on that firewall
([RULE_ANALYSIS.md](RULE_ANALYSIS.md)). It shows "No evidence" for NAT rules (they have no counters of their own) and until
an agent that reports counters is installed; OPNsense agent 1.9.10 and pfSense agent 1.0.9 do. The old copy of
a rule that is in both OPNsense sections shows "No evidence", because OPNsense counts by uuid for the current copy only.
Nothing is inferred from the absence of evidence.

## Recertification

`cron/rule_lifecycle.php` opens one review per record when its next review or expiry is within the reminder lead time
(`rule_recert_reminder_days`, default 14). Each review sends **one** reminder (`rule.recert_due`) when it opens and
**one** escalation (`rule.recert_overdue`) when no decision was recorded within `rule_recert_escalate_days` (default 7)
of the due date. Both go through the incident engine (`inc/alerting.php`): alert policy mutes are honoured (per rule:
object key `rule_meta:N`) and maintenance windows only delay notifications. Muting is never permission to change
anything.

The queue is per customer (filter on the Review queue tab). A review can be delegated to another staff member who holds
`rule.recertify` and can see the firewall; a delegated review is decided by the delegate or an administrator.

Decisions:

- **keep**: the next review is one interval ahead; an expiry review also needs a new expiry date (a renewal).
- **change**: recorded; the change itself is made with the rule editor and goes through the policy pipeline.
- **remove**: a filter rule becomes a **planned** rule editor deployment (`rules_editor_plan`, operation delete). It is
  not approved and nothing is queued for the firewall; approval and application happen on the deployment page like any
  other change. A NAT rule removal is recorded and must be planned by hand (the rule editor plans filter rules only).

## Temporary access

A request names the firewall, the rule (interface, protocol, source, destination, port; the source is never "any"),
the start as a local time in an explicit IANA timezone, and a duration (15 minutes to 7 days). The duration is elapsed
time: four hours from 00:30 EST on 14 March 2027 ends at 05:30 EDT. A start that does not exist in the timezone (the
hour skipped when clocks go forward) or exists twice (the hour repeated when they go back) is refused; choose another
time or give it in UTC. Times are stored as UTC epoch seconds.

The request creates a dedicated template (`managed_by = 'rule_access'`) with one pass rule and plans:

1. **activation**: an ordinary deployment, planned against the newest validated backup;
2. **reversion**: the template's removal, planned now against the projected configuration (the backup with the
   activation applied), so the approver sees both diffs.

`binding_hash` covers the grant, firewall, customer, requester and requester scope, revision and content hash, base
backup and fingerprint, activation plan hash and diff, expected reversion diff and plan hash, start, expiry and
timezone. Approval (`rule.access.approve` plus `template.approve` and `template.apply`) approves the activation through
`policy_deployment_approve()`, so its approval hash and the two-person rules apply unchanged, and records
`approval_hash = binding_hash`: the pre-approval of the reversion. The policy deployment pages refuse to approve, start
or schedule an access activation (`policy_deployment_access_locked()`); only the access scheduler starts it.

The scheduler (every 2 minutes; nothing runs while the instance is paused or another instance holds the dispatch
lease, `inc/instance_control.php`):

- 15 minutes before the start, requests a fresh backup; at the start, starts the activation. The usual pipeline then
  re-plans from the newest backup and refuses if anything changed since approval.
- After the activation succeeds, post-checks the read-back: the rule is present exactly once, and a digest of every
  other rule is recorded.
- 15 minutes before expiry, requests a configuration read. At expiry it rechecks the record (binding), that the
  firewall is online, that a configuration read taken at expiry exists, that the granted rule is unchanged and no other
  rule changed, that the approver still holds approval rights, that the firewall still belongs to the same customer,
  that the revision is intact, and that the interface still exists. It then plans the removal from the real
  configuration and starts it under the pre-approval only if its diff equals the approved one.
- Marks the access **revoked** only when a configuration read taken after the reversion no longer holds the rule.

Anything else is **unresolved access**: escalated once per cause as `rule.access_unresolved` (object key
`access_grant:N`; mutes honoured, the state stays on the page either way), never reported as revoked, and never
extended. The expiry is part of the binding; there is no extend operation, and a longer window is a new request with a
new approval. An offline firewall or a missing configuration read is retried automatically under the same
pre-approval. A changed configuration, rule, authorisation or dependency needs a person: **Plan removal for review**
creates an ordinary removal deployment that needs approval on the deployment page; the grant is marked revoked once a
later configuration read confirms it.

## Permissions

| Capability | Roles | What |
|---|---|---|
| `rule.lifecycle.view` | all | register, queue, temporary access, records, redacted evidence export (scoped) |
| `rule.metadata.manage` | admin, technician | create, update, renew, archive records; open a review |
| `rule.recertify` | admin, technician | decide and delegate reviews (planning a removal also needs `template.manage`) |
| `rule.access.request` | admin, technician | request, re-plan, cancel before activation |
| `rule.access.approve` | admin | approve (with `template.approve`, `template.apply`), reject, re-check, plan removal |

Every firewall, record, review and grant is limited to the user's customer scope; another customer's object answers 404.
Staff scope is not tenant isolation (OPNManager is staff-only).

## Evidence export

`rule_lifecycle.php?export=json` (records, reviews, grants) or `export=csv&section=records|reviews|grants`, optionally
`&customer=N`. Scoped to the caller; free text passes `integration_redact_string()` (credentials, long tokens, URL paths
removed); CSV cells cannot start a formula; no configuration content. Every export is audited
(`rule.lifecycle.export`).

## Limitations

- No validation on a real firewall: the activation, post-check, reversion and confirmation are tested with a simulated
  agent only. Applying is limited to `policy_apply_lab_firewall_ids` like every policy deployment.
- Last observed use depends on Phase 2 item 7.
- NAT rule removals are not planned automatically (the rule editor handles filter rules).
- Temporary access is a pass rule on one interface; it is not treated as high impact for two-person approval unless the
  mode is `all`.
- Reminders and escalations are incidents; who receives them is the incident engine's configuration, not per rule.

## Rollback

Migration 0097 adds four tables (`rule_metadata`, `rule_metadata_history`, `rule_reviews`, `rule_access_grants`) and the
`rule_lifecycle` scheduled task. With the code rolled back nothing reads them; they may be dropped, and the task row and
the crontab line removed. Templates created for temporary access (`managed_by = 'rule_access'`) remain ordinary
templates; any access still active must be removed through a removal deployment first.
