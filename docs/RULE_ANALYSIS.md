# Rule analysis, rule usage and Preview Optimization

`rule_analysis.php?id=<firewall id>` (button **Analyse rules** on the rule viewer) analyses an OPNsense or pfSense
firewall's filter rules, aliases and NAT from the **newest stored configuration backup**. It never contacts the firewall
and never changes it; a plan made from it reaches the firewall only through the policy deployment page.

| Roadmap item | What | Code | Tests |
|---|---|---|---|
| `rules.analysis` | static analysis, dependency graph | `inc/rule_analysis.php`, `inc/rule_analysis_sets.php` | `tests/rule_analysis_test.php` |
| `rules.usage` | per-rule counters, windows, coverage | `inc/rule_usage.php`, migration 0096, agent collectors | `tests/rule_usage_test.php` |
| `rules.optimize` | proposals, suppressions, plans | `inc/rule_optimization.php`, `rule_analysis.php` | `tests/rule_analysis_test.php` |

Evidence: synthetic fixtures only (`tests/fixtures/rule_analysis/`). Nothing here has run against a real firewall's
configuration on a device, except the pfSense rule counters (one lab VM, below).

## Input

The analysis reads an `opnmgr-snapshot/1` snapshot (`inc/providers/snapshot.php`, parser `config_model+snapshot/1.1`).
1.1 adds, per rule, what the analysis needs to be sound: tracker, state type, tag, tagged, associated NAT rule, the
match options the model does not evaluate (`match_extras`: ICMP type, TCP flags, OS, state limits, priority) and the
change stamps of pfSense/legacy rules (time only, never the user name).

## How pf decides, and what is proven

- Rules are evaluated in order; a matching **quick** rule ends evaluation, otherwise the **last** matching rule wins.
  Interface and group rules are quick; floating rules only when marked.
- **pfSense**: floating rules first, then interface-group rules, then interface rules, each in document order (a
  floating rule written last is still evaluated first).
- **OPNsense**: the current (MVC, by sequence) and legacy `<filter>` sections are separate lists with the same
  floating/group/interface order inside each. The order **between** them is the ruleset compiler's and not in the file:
  every relation that depends on it is reported as **uncertain**. Identical rules in the two sections are still a
  proven duplicate (either can go, whichever runs first). A rule that is in both sections under one uuid, as an upgrade
  can leave it, is two rules here: what is found about one copy, and how long it has been disabled, never applies to the other.
- Disabled rules are not loaded. Rules the firewall adds itself (anti-lockout, default deny, bogons, automatic outbound
  NAT) are not in the configuration. A rule proven to decide nothing stays proven (an implicit rule can only take
  traffic away from it); nothing here claims what a rule decides.

"B within A" is proven field by field: interface (groups expanded to members, interface negation), direction, address
family (inet/inet6/inet46; a family without addresses on both sides is not matched), protocol, source and destination
(aliases expanded recursively with cycle detection, negation by complement, interface networks and addresses), ports
(port aliases, ranges, common service names). A value the configuration does not pin down (URL table, GeoIP or other
dynamic alias, a host name, the network of an interface addressed by DHCP, `(self)`) is a **symbol**: it proves only
itself and otherwise makes the answer "cannot be proven". Options the model does not evaluate, schedules (time
dependent) and `tagged` make a **covering** rule uncertain (it could match less); on the covered rule they only narrow
it, so the proof stands.

## Findings

Each finding has a stable id, type, severity, confidence (`proven`, `likely`, `uncertain`), a summary, the rules and
the covering rules, a field-by-field proof, the objects involved, counterexamples considered, scope and uncertainty.

| Type | Meaning | Proposal |
|---|---|---|
| `duplicate` | identical match and options; the later one decides nothing | disable |
| `redundant` | wholly shadowed with the same action (by one rule or a combination), or covered by a later rule with the same action and options with nothing different in between | disable |
| `shadowed_conflict` | wholly shadowed with the opposite outcome: the rule's own action never takes effect | disable (with the note that the covering rule may be the mistake) |
| `matches_nothing` | its address family has no address on one side | disable |
| `possibly_shadowed` | would be shadowed, but cannot be proven (symbols, schedules, section order) | none |
| `partly_shadowed` | an earlier rule decides part of its traffic differently (the normal exception pattern) | none |
| `broad_permit` | pass any to any (high on an internet-facing interface, i.e. one with a gateway) | none |
| `unused_alias`, `unused_service` | not referenced by rules, NAT, aliases or any other configuration section (`likely`: consumers outside the configuration are unseen) | none |
| `alias_cycle` | aliases that contain each other | none |
| `redundant_nat` | port forward covered by an earlier one, outbound rules in automatic/disabled mode, two 1:1 mappings of one address, a port forward whose filter rule is disabled | none (export) |
| `missing_description` | no description (owner is not part of the configuration) | none |
| `long_disabled` | disabled at least 90 days (change stamp, or an unbroken run of stored backups as a lower bound); unknown age is `uncertain` | none: age alone never proposes |
| `consolidation` | two rules differing only in one exact source, destination or destination port, nothing different between them | none (export only: needs an alias) |

Rules a proof relies on are never proposed in the same analysis, and a selection that includes a proposal and the rule
its proof relies on is refused.

**Dependency graph** (Dependencies tab, JSON export): per alias, the aliases it contains and is contained in, the
filter and NAT rules using it directly, every rule affected through nesting (the impact of changing it), whether it is
in a cycle, used elsewhere in the configuration, unused, or OPNManager's own (`OPNMGR_*`).

## Rule usage

Counters are stored under the rule's identity, never its position: `uuid:<uuid>` or `tracker:<n>`. An agent reports
per pf rule a tracker (`ridentifier`), a uuid label, or only a label; a label is attributed only when it is exactly one
rule's uuid or the MD5 of exactly one rule's uuid (this cannot mis-attribute; if OPNsense's labels are something else,
nothing is attributed). Everything else, and a tracker two rules share, goes to `rule_usage_unattributed` and is never
counted for any rule.

| Situation | Stored as |
|---|---|
| first report of a rule | baseline only |
| counter grew, same boot and rule set load time | `exact` interval |
| rule set reloaded, reboot, or an unexplained decrease | new segment, `lower_bound` interval (the traffic between the last sample and the reset is unknown) |
| 32-bit counter just below its maximum and then small, same run | one wrap, `exact` |
| rule edited (what it matches changed) | new revision, new interval |
| rule disabled, not reported, gap between reports | no interval: **no evidence** |

Windows: 30, 60, 90, 180, 365 days or custom dates. Status per rule: `hits`, `observed zero` (exact intervals cover the
whole window, 15 minutes tolerance, and none has traffic), `no hits where observed (gaps)`, `no evidence`. HA pairs:
each node is its own series; the pair is "observed zero" only when every node is. pf counters do not depend on a rule's
log setting; log-based counts are refused. Intervals are kept at least 400 days (`cron/prune_telemetry.php`).

Ingestion: the check-in's `health.rule_counters` (`inc/firewall_health.php`), sent by OPNsense agent **1.9.10** and
pfSense agent **1.0.9** and later (`collect_rule_counters()` in `health_collect.py` and `opnmgr_collect.php`). They read
`pfctl -vvsr` once per check-in and change nothing on the firewall. A report holds packets, bytes and one identity per
rule (tracker, uuid or label; on pfSense the label contains the rule's description), at most 5000 rules, no addresses or
ports. A firewall with an older agent shows "no evidence". The first report is only a baseline, so usage appears from the
second. First run on a device on 2026-12-30: a pfSense CE 2.9.2 lab VM
with agent 1.0.9 reported 55 rules, all by `ridentifier <tracker>`, including 14 of its 16 configured rules under their
own tracker; the other two are LAN rules and its LAN is not connected.

**OPNsense labels.** OPNsense (25.7, 26.1 and 26.7 source) labels a rule of the current (MVC) section with its uuid and a
rule of the old `<filter>` section with a hash of its content, so only current rules can be counted; the old section's
hashes stay unattributed and those rules show "no evidence". An upgrade can leave the same rule in both sections under one
uuid, sometimes with different content: its counters belong to the current copy, and the Usage tab says so on the old one.
First run on a device on 2026-12-30 (OPNsense 26.7.11, agent 1.9.10): 59 labels, 18 of them the uuids of the 18 current
rules, 10 of which also had an old copy; the other 41 were hashes that match no configured uuid. With 3.151.2 all 18 are
counted (2026-12-31).

## Preview Optimization

The **Preview optimisation** tab lists proposals (before and after, traffic outcome, usage, exceptions) and the
estimated reduction with its denominator ("N of M enabled filter rules in the analysed backup"). The outcome is
**unchanged** only when the analysis proved it; otherwise **uncertain** (a tag, a NAT-linked rule, logging on an
overridden non-quick rule, counters showing traffic on a rule proven dead), which needs an explicit acknowledgement.

**Create a draft plan** re-runs the analysis on the newest validated backup (the one the planner uses) and turns the
selection into one revision of the firewall's own template (`policy_templates.managed_by = 'rule_optimization'`) with
one `filter_rule_edit` **toggle** (disable) per rule, carrying the rule's fingerprint, and a deployment for that firewall
(`inc/policy/deploy.php`). It is dry-run first; planner errors and anti-lockout blockers refuse it. From there the policy
pipeline is unchanged: approval (two-person when enabled), lab-firewall gating, pre-change backup, read-back
verification, automatic rollback. Recovery: re-enable the rule in the rule editor.

**Deletion** is a separate, later plan (`filter_rule_edit` **delete**), offered only for rules an earlier optimisation
plan disabled successfully (its deployment target succeeded) and that the newest backup still shows disabled.

**Suppressions**: owner, reason (10-500 characters), review date, expiry (within a year). A suppressed finding stays
listed, marked (and "review due" from the review date), and is never proposed; expired or withdrawn suppressions stop
applying and stay as the record.

## Access

Viewing and exporting need `config.search` (all roles) and the firewall's customer scope: another customer's firewall
is 404 for the page, the exports and every POST. Suppressing and planning need `rules.optimize` (administrators and
technicians) and CSRF; approving and applying stay `template.approve` and `template.apply`. Exports
(`config.rules_analysis_export`), suppressions (`rules.analysis_suppress`) and plans (`policy.rule_optimization`) are
audited.

## Limits

- Static: the newest backup, not live state; implicit firewall rules and runtime-generated rules are not modelled.
- NAT is reported, not changed (the rule editor does not edit NAT); consolidations need an alias, so they are export only.
- The combination check covers rules that differ from the covered rule in one dimension only (source, destination or
  destination port); other combinations are not searched.
- Rule ownership is not tracked (roadmap item 10); "missing owner" is reported as a missing description.
- At most 2000 rules are compared and 1500 findings reported per analysis (stated on the page when reached).
