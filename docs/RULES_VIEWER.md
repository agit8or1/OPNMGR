# Firewall rule viewer and rule editor

`rules.php?id=<firewall id>` shows a firewall's filter and NAT rules. Open it from the **Rules** tab on the
firewall details page. Nothing on the page changes a firewall. On OPNsense, users who may plan policy
deployments get links to the rule editor (see [Rule editor](#rule-editor)), which plans every change through the
policy pipeline.

## Where the rules come from

The page reads the **newest readable configuration backup** of the firewall, the same backup that
configuration search uses (`drift_latest_backup()`). It shows the backup number and the time it was taken.
The view is as current as that backup. A rule changed on the firewall since then is not shown until the next
backup arrives.

| What | OPNsense | pfSense |
|---|---|---|
| Filter rules, current (MVC) | `<OPNsense><Firewall><Filter><rules>`, ordered by `<sequence>` | n/a |
| Filter rules, legacy | `<filter><rule>`, document order | `<filter><rule>`, document order |
| Port forwards | `<nat><rule>` (by `<sequence>` where present) | `<nat><rule>` |
| Outbound NAT | `<nat><outbound>` mode and rules, plus MVC `<Filter><snatrules>` | `<nat><outbound>` |
| 1:1 NAT | `<nat><onetoone>` and MVC `<Filter><onetoone>` | `<nat><onetoone>` |
| Aliases | MVC `<Alias><aliases>` and legacy `<aliases>` | `<aliases>` |

On current OPNsense installations the legacy `<filter/>` section is usually empty and the real rules live in
the MVC section; both are read and labelled (**current** or **legacy**). Any other MVC section under
`<Filter>` that holds rules (for example NPTv6) is reported as a warning instead of being skipped silently.

Parsing reuses `inc/platform/config_model.php` (`platform_norm_filter()`, `platform_norm_aliases()`,
`platform_norm_interfaces()`); the display model is built in `inc/rules_viewer.php`.

## What the page shows

- Rules grouped as the firewall evaluates them: **Floating** first, then interface groups, then each interface
  in configuration order. Within a group, rules are in evaluation order with their position. OPNsense keeps
  current and legacy rules as separate sections; the Section column says which.
- Interface keys resolved to their descriptions (`lan` becomes "Office LAN net", `lanip` "Office LAN
  address", `(self)` "This firewall").
- Aliases shown by name. Hovering shows the resolved entries (nested aliases expanded); clicking expands
  the alias with its type, description and entries. An alias table lists every alias.
- Disabled rules greyed and marked "disabled"; negations, logging, non-quick floating rules and policy-routing
  gateways marked.
- Interface filter and text search (matches descriptions, addresses, ports, alias names and alias entries).
- **Export CSV**: the rows currently shown. Cells that start with `=`, `+`, `-` or `@` are prefixed with `'`
  so a spreadsheet does not run them. Each export is written to the audit log (`config.rules_export`).

## Access

The page requires `config.search`, the capability that already lets a user read configuration through
configuration search (all roles, including readonly), plus the firewall's customer scope
(`require_firewall_scope()`): a user scoped to one customer gets 404 for another customer's firewall, for the
page and the CSV alike.

## Limits

- Not live state: no rules generated at runtime (automatic outbound NAT, plugin or anti-lockout rules) and no
  changes made since the backup.
- The exact interleaving of OPNsense's current and legacy sections is not computed; each section is shown in
  its own order.
- pfSense parsing is tested against synthetic fixtures only; no pfSense device has been used.

Tests: `tests/rules_viewer_test.php` with synthetic fixtures in `tests/fixtures/rules/` (OPNsense MVC, OPNsense
legacy, pfSense) and the sanitized OPNsense 26.7 configurations in `tests/fixtures/configs/`.

## Rule editor

`rules_edit.php` (roadmap `policy.rules_editor`) changes one OPNsense filter rule at a time: **add**, **edit**,
**enable/disable**, **delete** and **move**, in the current (MVC) section and in the legacy `<filter>` section.
NAT rules are not edited. pfSense (3.140.0): rules of the `<filter>` section are edited like OPNsense legacy rules, addressed by their
`<tracker>`; a new rule gets a fresh tracker and a `<created>` stamp and no XML attribute (pfSense's parser drops attributes, so a
uuid would not survive the firewall's next write).

Nothing is written to a firewall from this page. A change is:

1. checked against the newest validated configuration backup by running the planner
   (`inc/policy/render_rules_edit.php`) on a copy of it, and shown as a before/after preview;
2. on **Plan the change**, saved as a new revision of the firewall's own rule-editor template
   (`policy_templates.managed_by = 'rules_editor'`) with one internal `filter_rule_edit` component, and a
   deployment for that firewall only (`inc/rules_editor.php`);
3. approved and applied on the policy deployment page like any other plan: rule changes are high impact for
   two-person approval; a plan is only approvable on firewalls listed in `policy_apply_lab_firewall_ids` whose
   agent keeps the recovery timer alive; the apply takes a backup first, is verified by read-back and rolls back
   automatically.

What an edit writes: action, enabled, interfaces, direction, quick, IP version, protocol, source and destination
(address, negation, port), log and description. Gateway, state options, schedules, tags and categories are kept.
A new rule gets a random uuid so planning again finds it; MVC placement sets a `<sequence>` between its neighbours
in the same interface (renumbering that interface in steps of 100 only when there is no gap, with a warning);
legacy placement is document order.

Validation (server side, against the configuration being planned): interfaces and interface groups that exist,
aliases that exist (a port alias only for ports), `any`, `(self)`, `<if>` and `<if>ip`, IP addresses and
network-aligned networks of the rule's IP version, ports 1-65535 and ranges, ports only with TCP/UDP, ICMP only
on IPv4 and IPv6-ICMP only on IPv6, printable descriptions without the `[opnmgr:` marker. A value the rule already
has is kept as it is. Rules an OPNManager template manages are not editable here. The form carries a fingerprint
of the rule; a rule that changed in a newer backup is refused, and at plan time a rule whose other options
changed is refused.

**Anti-lockout.** For every manager address in `policy_manager_source_ips`, every interface and the management
ports (TCP 22, 80, 443 and the configured web GUI and SSH ports), the planner evaluates the rule set before and
after the change the way pf does (floating rules, interface groups, interfaces; quick and last match; MVC and
legacy sections in both orders; OPNsense's implicit anti-lockout rule unless it is switched off; default deny
inbound), plus the firewall's outbound check-in to the manager on TCP 443. Unresolvable values (URL tables,
unknown aliases, DHCP addresses) count as "might match", and the changed block rule is judged pessimistically.
A change that turns a path that could pass into one that could block is refused. Without configured manager
addresses only description and log edits are accepted.

Access: `template.manage` (planning a deployment) for the form and every POST, CSRF on every POST, and the
firewall's customer scope (another customer's firewall is 404). Planned and refused changes are written to the
audit log (`policy.rules_edit`).

Limits: never applied to a real firewall; MVC field names follow the 26.x model and the synthetic fixture, not a
live device check; the evaluation does not model NAT, schedules, gateways or tags.

Tests: `tests/rules_editor_test.php` with `tests/fixtures/rules/opnsense-edit.xml` (documentation addresses only).

## Rule analysis

The **Analyse rules** button opens `rule_analysis.php` (roadmap `rules.analysis`, `rules.usage`, `rules.optimize`):
shadowed, duplicate and conflicting rules with field-by-field proofs, broad permits, unused aliases, redundant NAT, the
alias dependency graph, rule usage from agent counters, and optimisation proposals planned through the same policy
pipeline as the rule editor. See [RULE_ANALYSIS.md](RULE_ANALYSIS.md).
