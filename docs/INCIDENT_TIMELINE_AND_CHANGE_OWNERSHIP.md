# Incident timeline, configuration ownership and the change calendar

Staff-only features added in 3.150.0 (unreleased). Migration `0099_incident_timeline_change_ownership.sql`.
Nothing described here sends anything to a firewall.

## Incident timeline (`incident_timeline.php`, `inc/incident_timeline.php`)

Open it from an incident (**Timeline**). It joins, for the incident's firewall and a look-back window (1 to 72 hours,
default 6): configuration backups (marked when the configuration changed), policy deployments, audit events,
certificate expiry, VPN and gateway state changes, CARP/HA incidents, monitoring gaps, customer probe results,
linked tickets and the incident's own history. **Export JSON** gives the same data.

- **Time.** Every entry has `at_utc`, the stored `source_time` (manager zone), the `source_clock` and
  `clock_uncertainty_s`: agent-reported state changes are received within one check-in interval of happening; manager
  actions are exact to the manager clock; certificate expiry is the certificate's own time. The firewall's last
  measured clock offset (`agent_clock_skew_seconds`) is shown.
- **Healthy / degraded.** First observed degraded = the incident's start, or an earlier degraded signal on the same
  firewall within 30 minutes. Last known healthy = the last heartbeat (or explicitly healthy signal) before it. The
  configuration diff between the backups at those two moments uses the drift diff (`drift_section_diff`).
- **Cause.** `confirmed` only when a policy deployment to the same firewall was applied before the degradation and the
  degradation began inside that deployment's recovery (confirmation) window. Everything else is `correlated`.
- **Who.** A technician is named only from the audit actor of a manager-made change. A configuration change that did
  not come through OPNManager is attributed to nobody.
- **Monitoring gaps.** Heartbeats come from the same sources as the availability reports. A silence of every reporting
  firewall at once is a *manager telemetry gap* (not evidence of a site outage); a silence of this firewall only is a
  *monitoring gap*; with fewer than two reporting firewalls the origin is *unknown*. Other firewalls are used only as
  witnesses; nothing about them is shown.
- **Grouping.** Upstream incidents (gateway down/degraded/flapping, firewall offline, high latency) of **one customer**
  that share a WAN provider label (Firewall > Edit > WAN provider, compared case-insensitively) or the same upstream
  gateway address, start within 15 minutes and span at least two sites form one *upstream outage*. Incidents on those
  firewalls, and VPN tunnels whose far end is one of them, are its *downstream symptoms*. Grouping is display-only:
  no incident is suppressed, merged, acknowledged or re-notified, unrelated incidents stay on their own, and customers
  are never grouped together.

## Configuration ownership (`config_ownership.php`, `inc/change_ownership.php`)

Open it from Configuration drift (**Ownership and decisions**). Three sides: the approved baseline, the latest
observed backup, and the desired configuration of any planned or approved deployment (rendered by the planner from the
latest backup). Each baseline-to-latest difference is classified:

| Class | Meaning |
|---|---|
| Planned | A succeeded deployment's own read-back (pre-change backup to verification backup) contains this exact change |
| Accepted exception | An active, unexpired exception (owner, reason, expiry at most 180 days) covers the path |
| Local emergency change | Staff recorded it as one, with a reason |
| Unexpected | Nothing explains it |
| Unresolved | A deployment set the same path to another value, or a deployment's read-back is missing |

Actions (drift.acknowledge; adoption also drift.set_baseline), each audited:

- **Classify** a difference as a local emergency change or unexpected. A new change to the same path is a new difference.
- **Time-limited exception** for a path and everything under it.
- **Reviewed adoption**: the latest backup becomes the baseline; the decision records every difference reviewed. It is
  refused if the configuration changed after the page was shown.
- **Draft revert**: the latest configuration with only the selected single values set back to the baseline, verified
  by re-diffing (only those paths change; every other local edit is kept). List entries (rules, users) are listed for a
  person to restore. Only a hash and the operations are stored, and nothing is queued: apply it through a policy
  template revision or the confirmed restore path.

**Possible concurrent ownership** is reported with its evidence, never asserted: an HA sync target configured on this
firewall (`synchronizetoip`), a CARP backup or linked HA partner (its synchronised sections are written by the peer),
a central management plugin, or a firewall-recorded save made by a sync.

**Unplanned local edit during approval.** When a backup arrives whose canonical configuration differs from the base a
planned or approved deployment target was planned from, the target is made stale at once (approval cleared, deployment
back to planned, audited `policy.target.stale`). `policy_deployment_approve()` repeats the check before binding an
approval. HA secondaries (read-back only) and running deployments (the executor re-plans) are not touched. An identical
configuration uploaded again changes nothing.

## Change calendar (`change_calendar.php`, `inc/change_calendar.php`)

Shows, in the user's customer scope: freezes and blackout windows (with overlaps), maintenance windows, weekly update
windows, scheduled deployments (blocked or overridden), deployments awaiting approval, pending update jobs, exceptions
that expire, and HA pairs. Contract and circuit dates are not shown: there is no circuit inventory.

- **Change permission** and **notification muting** are separate. A freeze or blackout (fleet, customer, site or
  firewall; at most 90 days; change.freeze, administrators) blocks `policy_deployment_schedule()` and
  `policy_deployment_execute()` for any deployment with a covered target, including the scheduled start run by the
  reconciler. A maintenance window only mutes notifications: it neither permits a change during a freeze nor blocks one.
- **Emergency override** (change.override, administrators only, enforced in the library too): one deployment, a reason
  of at least ten characters, an expiry at most 72 hours ahead. It covers a start only before its expiry; it can be
  withdrawn. Creating, using, withdrawing and every refusal are audited (`change.override.*`, `change.freeze.blocked`).

Not covered: window updates (firmware updates in the weekly window) and emergency blocks do not consult freezes.

## Rollback

Discard the code; the tables `config_ownership_decisions`, `change_freezes`, `change_overrides` and the column
`firewalls.upstream_provider` are read by nothing else and may be dropped.
