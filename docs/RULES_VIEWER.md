# Firewall rule viewer (read-only)

`rules.php?id=<firewall id>` shows a firewall's filter and NAT rules. Open it from the **Rules** tab on the
firewall details page. It is read-only: nothing on the page changes a firewall, and rule editing is not
available.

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
- Editing rules is a separate, future roadmap item.

Tests: `tests/rules_viewer_test.php` with synthetic fixtures in `tests/fixtures/rules/` (OPNsense MVC, OPNsense
legacy, pfSense) and the sanitized OPNsense 26.7 configurations in `tests/fixtures/configs/`.
