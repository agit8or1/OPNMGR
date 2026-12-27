# Accessibility

How OPNManager is checked for accessibility, what the checks found, and what is still open (roadmap item
`ui.accessibility`).

**No screen reader was used.** The review below is automated (axe-core in a real browser) plus a structured reading of
the markup. No session with NVDA, JAWS, VoiceOver or Orca, and no test with users of assistive technology, has been run.
Until one has, nothing here claims that the console works with a screen reader; it claims only that the markup carries
the semantics a screen reader needs.

## The checks

| Check | Where | Runs in CI |
|---|---|---|
| axe-core 4.14.1 on every page, both themes, every tab pane and every modal | `scripts/axe_demo.sh` (runs `scripts/ui_check.js` with `UI_AXE=1`) | No: needs a browser and a demo database |
| Overflow, unnamed controls, one `h1`, PHP and console errors, dialog and drawer focus | `scripts/ui_check.js` | No (same reason) |
| The fixed patterns, read from source (labels, names, scopes, live regions, ARIA use, tag colours, badge text, timed reloads, dashboard focus, the axe setup) | `tests/accessibility_test.php` | Yes |
| Contrast of every token pair (262 pairs, light and dark) | `tests/design_system_test.php` | Yes |

### Running axe

One command, reproducible from a clean checkout (`composer install` and `npm ci` done, a local MariaDB reachable as root
through `sudo mysql`, as for the test suites), never against an installation with real data:

```
scripts/axe_demo.sh [database] [port]        # defaults: opnsense_fw_test_axe_demo, 8913
```

It builds a throwaway database from `database/schema.sql` and every migration (`tests/lib/make_test_db.sh`), seeds the
fictitious demo fleet into it (`scripts/demo_fixture.php`), gives the demo administrator a random one-run password, turns
the MFA requirement off and generates one customer report (`scripts/axe_demo_prepare.php`, so the report page is scanned
too), serves the checkout with PHP's built-in server on 127.0.0.1, signs in through the ordinary sign-in form and runs
the scan. The database name must start with `opnsense_fw_test` and end with `_demo`; both scripts refuse anything else and
check that the connection really targets that database. There is no sign-in bypass. Pages that update themselves while a
push runs are scanned with their own Pause updates control on, so a timed reload cannot cut a scan short; a page whose
address carries data (the report id) is added with `UI_EXTRA_PAGES`.

`UI_AXE=1` loads axe-core (a pinned development dependency, `npm ci` installs it) into each page through DevTools, so the
page's Content-Security-Policy is unchanged. It scans each page at 1440px in light and dark, the sign-in page signed out,
then activates every tab in turn and scans its pane, then shows every closed modal in place (with the dialog role
Bootstrap gives it on show) and scans it. Every axe rule runs (WCAG 2.0, 2.1 and 2.2 A and AA plus best practice);
none is disabled. Results go to `docs/ux/axe-report.json` (`UI_AXE_REPORT` to change it). Any violation not covered by an
exception is an error; `minor` ones are warnings. The ordinary `ui_check` findings are written to `UI_REPORT` as before.

### Exceptions

Exceptions live in `AXE_EXCEPTIONS` in `scripts/ui_check.js`. Each must name the rule, the page, the element and why it
is not a barrier, and be listed here. `tests/accessibility_test.php` fails otherwise.

There are **none**.

## Results

### Second pass (December 2026: pages and controls added in 3.123 to 3.148)

Same script, axe-core 4.14.1, every rule. 99 pages (the 91 of the first pass, less the retired
`platform_compatibility.php`, plus the ACME page of a firewall, the rule editor, VPN clients, single sign-on, the
standalone monitor, a custom security profile, two security profile deployments (a plan waiting for its backup and a
push being confirmed) and a generated customer report) plus the sign-in page: 200 views (page x theme). New tabs and
controls on existing pages (the firewall's Security tab with Push profile, the dashboard's Needs attention Dismiss, KEV
and EPSS on vulnerable packages, push progress) are scanned as part of their page.

| | critical | serious | moderate | minor | views with a finding |
|---|---|---|---|---|---|
| Recorded after the first pass (3.122.0) | 0 | 0 | 0 | 0 | 0 of 184 |
| Before: main at 3.148.8 | 2 | 32 | 6 | 0 | 13 of 200 |
| After: `feat/accessibility-finish` | 0 | 0 | 0 | 0 | 0 of 200 |

The "before" run used a pristine copy of main at 3.148.8 with only this branch's scan scripts (page list, the fixture fix
below, `scripts/axe_demo.sh`), against a database built the same way. The six `heading-order` nodes left on the first
pass's branch (`profile.php`, `inc/vpn/firewall_panel.php`) were already gone on main.

| Rule | Impact | Before | After | Where |
|---|---|---|---|---|
| `color-contrast` | serious | 18 | 0 | Status badges with Bootstrap's `text-dark` (`#212529 !important`) over the warning tone, unreadable on the dark theme (incidents, config drift, firewall health, fleet updates, policy compliance) |
| `link-in-text-block` | serious | 8 | 0 | Links in the firewall page's push and deployment callouts, told apart by colour only |
| `scrollable-region-focusable` | serious | 6 | 0 | The agent install guide's command blocks on Add Firewall scroll and could not be reached with the keyboard |
| `meta-refresh` | critical | 2 | 0 | `monitor.php` reloaded itself every 30 seconds with no way to stop it |
| `heading-order` | moderate | 2 | 0 | `monitor.php`: `h1` then `h3` |
| `landmark-one-main` | moderate | 2 | 0 | `monitor.php` had no `main` |
| `region` | moderate | 2 | 0 | `monitor.php`: content outside any landmark |

Per page (nodes, both themes: critical / serious / moderate / minor; every other page had none before or after):

| Page | Before | After |
|---|---|---|
| `/firewall_details.php?id=4` | 0 / 4 / 0 / 0 | 0 |
| `/firewall_details.php?id=4#vpn` | 0 / 4 / 0 / 0 | 0 |
| `/add_firewall_page.php` | 0 / 6 / 0 / 0 | 0 |
| `/incidents.php` | 0 / 9 / 0 / 0 | 0 |
| `/config_drift.php` | 0 / 3 / 0 / 0 | 0 |
| `/policy_compliance.php` | 0 / 3 / 0 / 0 | 0 |
| `/firewall_health.php` | 0 / 2 / 0 / 0 | 0 |
| `/fleet_updates.php` | 0 / 1 / 0 / 0 | 0 |
| `/monitor.php` | 2 / 0 / 6 / 0 | 0 |

Fixed in the second pass:

- **Contrast**: `text-dark` removed from every status-badge tone (17 places in 11 files), so the badge's own status text
  token applies; those token pairs are already in the CI contrast check for both themes. In the light theme the text is
  now the warning or info text colour instead of near-black.
- **Links in callouts** are underlined (`assets/css/pages/firewall_details.css`).
- **Install guide commands** on Add Firewall are named, focusable regions.
- **Timed reloads** (WCAG 2.2.1, 2.2.2). The monitor's `<meta http-equiv="refresh">` and the timers on the plan page
  (10 s), Security Center (20 s), emergency blocking (15 s), the firewall list while a firewall updates (10 s) and the
  firewall's Security tab while a profile is pushed (15 s) now go through one helper, `opnmgrAutoReload` in
  `assets/js/refresh.js`. It says on the page that the page updates, offers a **Pause updates** toggle button
  (`aria-pressed`, remembered for the tab and page) and returns keyboard focus to the control that had it after the
  reload. Before, a keyboard or screen-reader user was sent back to the top every few seconds and could not stop it.
- **monitor.php**: a `main` landmark; section headings are `h2` styled as before (`.h3`).
- **Dashboard focus**: widgets redraw on every refresh and toggle, which dropped keyboard focus to the top of the page. A
  redrawn widget now returns focus to the same control (same key, name and link) or, when it is gone, to the widget
  heading. After **Dismiss** (drift) or **Acknowledge** removes a row, focus goes to the widget heading and the result is
  announced (`#dashLive`). The Needs attention toggles keep focus when they open and close.
- **AI settings** (3.147): the result of fetching the model list is a `status` region; the spinner icons are hidden from
  assistive technology.
- **The scan itself**: the dark scan of `firewall_details.php?id=4#vpn` had run in the light theme (a `#fragment`
  navigation does not reload, so the theme was not applied); that page is now loaded afresh. A failed sign-in stops the
  run instead of scanning the sign-in page under every name.
- **The demo fixture** no longer fails to publish security profiles silently: on a fresh database no threat feed existed,
  publishing failed, and the Push profile controls were never drawn. It now syncs the built-in feeds, enables one whose
  terms allow delivery, and stops with an error if a profile does not publish.

Keyboard walk (Puppeteer pressing keys only, against the demo database; the focus ring checked as a computed outline or
box shadow). Every step passed:

| Control | Checked |
|---|---|
| Dashboard, Needs attention | Tab reaches the drift row's Show toggle; Enter opens it and focus stays on it; Tab reaches **Dismiss**; Enter dismisses, "Drift acknowledged" is announced, focus lands on the widget heading |
| Config drift | Tab reaches the actions, focus ring visible |
| Firewall, Security tab | Tab reaches **Push profile**; Enter opens the confirmation dialog with focus inside; Escape closes it and returns focus to the button; **View plan first** opens the plan page with Enter |
| Plan page | Tab reaches **Push when ready**; Enter opens the confirmation dialog with focus inside; Escape returns focus |
| Rule editor (add a rule) | All 19 fields and buttons in Tab order, each with a focus ring |
| Monitor | Tab reaches **Pause updates**; Space pauses and the note says so |

Asynchronous status added since 3.122, read in source: push and fresh-backup progress (`role="status"`,
`aria-live="polite"`, named progress bars), plan and deployment errors (`role="alert"`), the rule editor's result, the ACME
and VPN client pages' messages and the dashboard actions were already announced; the AI model list result was not (fixed
above). This walk is a script in the scratch area of the session that ran it, not a repository check; the patterns it
proved are pinned in `tests/accessibility_test.php`.

### First pass (3.122)

91 pages (the navigation, detail pages and every other page that draws the shell) plus the sign-in page, 184 views
(page x theme). Node counts: one node per element and rule, summed over both themes.

| | critical | serious | moderate | minor | views with a finding |
|---|---|---|---|---|---|
| Before (main at 3.121.1) | 324 | 369 | 174 | 66 | 184 of 184 |
| After (feat/accessibility alone) | 0 | 0 | 6 | 0 | 6 of 184 |
| After 3.122.0 integration | 0 | 0 | 0 | 0 | 0 of 184 |

The six nodes left on the accessibility branch were `heading-order` in files other work was changing at the time
(`inc/vpn/firewall_panel.php`'s VPN tab heading and `profile.php`'s card headings). They were fixed when 3.122.0
integrated the branches; the integrated scan (same script, same demo data) reports no violations at any impact.

The "before" run used the same script on a pristine copy of main at 3.121.1 against the same demo data.

### By rule

| Rule | Impact | Before | After |
|---|---|---|---|
| `select-name` | critical | 248 | 0 |
| `label-content-name-mismatch` | serious | 182 | 0 |
| `heading-order` | moderate | 162 | 6 |
| `color-contrast` | serious | 99 | 0 |
| `label` | critical | 62 | 0 |
| `empty-table-header` | minor | 36 | 0 |
| `link-in-text-block` | serious | 32 | 0 |
| `aria-allowed-role` | minor | 28 | 0 |
| `aria-dialog-name` | serious | 22 | 0 |
| `aria-prohibited-attr` | serious | 20 | 0 |
| `button-name` | critical | 14 | 0 |
| `region` | moderate | 8 | 0 |
| `label-title-only` | serious | 6 | 0 |
| `scrollable-region-focusable` | serious | 4 | 0 |
| `landmark-one-main` | moderate | 2 | 0 |
| `empty-heading` | minor | 2 | 0 |
| `list` | serious | 2 | 0 |
| `landmark-unique` | moderate | 2 | 0 |
| `aria-progressbar-name` | serious | 2 | 0 |

### What was fixed

- **Unnamed selects and inputs** (`select-name` 248, `label` 62, `label-title-only` 6): labels associated with their
  controls (`for`/`id`, or `aria-label` from the visible label text where the markup repeats in a loop), names on filter
  selects, per-row selects named after their row ("Update ring for fw-dal-edge01"), the alert-policy table's selects and
  thresholds named after their condition.
- **The account button** (`label-content-name-mismatch` on every page): its name came from an `aria-label` that did not
  contain the visible text. The name now comes from its content.
- **Contrast** (`color-contrast` 99): user-chosen tag colours get black or white text by WCAG contrast
  (`inc/tag_colour.php`, at least 4.58:1 for any colour, checked over 4,096 colours in the test); cards filled with a solid
  colour carry the matching on-solid text colour; the light theme's success text moved from green 700 to green 800
  (4.46:1 on sunken grounds) with twelve new token pairs (status text on sunken, both themes); the legacy accent fill of an
  active list item replaced by the design system's selected colours; badge tones and VPN topology numbers use status text
  colours; a hint at 65% opacity and 11.2px now full strength at 12px.
- **Links told apart by colour only** (`link-in-text-block` 32): links inside running text are underlined.
- **Dialogs** (`aria-dialog-name` 22, `button-name` 14): every Bootstrap modal named by its title, every close button
  named. The two AI-provider dialogs and the AI scan dialog were `div`s with a clickable `span`: they are now named modal
  dialogs with a real close button, Escape, focus moved in on open and returned on close.
- **Headings** (`heading-order` 162 to 6): levels renumbered so none is skipped, keeping each heading's size with
  Bootstrap's `.hN` class (no visual change); each tab pane starts at `h2`; numbers in stat cards ("N/A", "-", counts) are no
  longer headings.
- **Tables** (`empty-table-header` 36): every header cell has `scope` (771 cells, `col` in a `thead`, `row` beside data
  cells), and empty action-column headers say "Actions" to screen readers.
- **ARIA misuse**: `aria-label` on a generic `span` (`aria-prohibited-attr` 20), `role="listitem"` on links
  (`aria-allowed-role` 28), a `listbox` holding links in the global search, a `ul` holding `div`s (`list`).
- **Landmarks**: sign-in and two-factor pages have a `main` landmark (`landmark-one-main`, `region`); the two search
  landmarks on IP lookup are named apart (`landmark-unique`).
- **Keyboard**: scrolling log and exclude-list regions are focusable (`scrollable-region-focusable`); the firewall list's
  "Reboot Required" badge was a `span role="button"` the keyboard could not reach and is a button; a fake button in the SSH
  instructions is no longer focusable.

## Screen-reader pass (structured review, not a screen-reader session)

Read against each concern a screen-reader user meets, on the shared templates and on the pages above:

| Concern | Finding | Done |
|---|---|---|
| Landmarks | Shell: banner, named navigation, `main`, named search. Sign-in pages had no `main`. | `main` added; search landmarks named; the dashboard's widget grid is a named region. |
| Heading order | Skipped levels on 40 pages; values marked up as headings. | Renumbered; values are text. |
| Form labels and descriptions | Controls without a programmatic name on 27 pages (axe: 316 nodes); visible labels not tied to their control. | All named; `tests/accessibility_test.php` fails on any new one. |
| Live regions for async status | Global search results appeared silently; scan, update, diagnostics, tunnel and tool output, and toasts were silent. | A polite status announces the search result count; eleven status areas on ten pages are `status`, `alert` or `log` regions; toasts are announced. |
| Tables | Header cells without `scope`, empty headers. | All scoped and named. Captions were not added: each table follows a visible heading. |
| Dialogs | Unnamed modals; three hand-made dialogs without dialog semantics or focus handling. | Named; hand-made ones fixed (above). The shared confirmation dialog (3.92.0) was already correct. |
| Icon-only buttons | Close buttons without names; an info button in the system log; status dots that only had colour. | Named; status dots carry hidden text ("Online:", search results). |
| Charts | Six Chart.js canvases on firewall details were silent. | Named images ("Chart: CPU usage over the selected time frame"). The data is not exposed as text. |
| Click handlers | Clickable `span`s and a badge the keyboard could not reach. | Buttons; the test rejects new ones. |

## Deferred: files other work is changing

None. The three files deferred during the accessibility pass (`vpn_routes.php`, `profile.php`,
`inc/vpn/firewall_panel.php`) were fixed in the 3.122.0 integration and are covered by `tests/accessibility_test.php`.

## Not done

- No screen-reader session and no test with users of assistive technology (see the top of this page). That is
  validation, not development: it needs people using NVDA, JAWS, VoiceOver or Orca.
- axe sees only what the demo data renders. Not scanned: `vpn_hand_made_tunnel.php` (the demo has no hand-made tunnel of
  that kind), `connect_directory.php` (Connect is off in the demo), `verify2fa.php` (needs a sign-in waiting for its second
  factor), the VPN wizard pages that now redirect to the firewall page (their forms are scanned there as modals), POST-only
  handlers, the Connect responder and `firewall_connect.php` (it starts a connection). Collapsed sections, dropdown menus
  and content drawn only after a user action (wizard steps, search results) are scanned only in the state the page loads
  in; the keyboard walk above covers the states of the new controls.
- Error messages of server-side validated forms are not tied to their fields (`aria-describedby`/`aria-invalid`).
- Chart data is not available as text.
- The axe run is not in CI (CI does not run a browser); the static suite pins the fixed patterns instead.

## Per page, first pass (axe nodes, both themes: critical / serious / moderate / minor)

| Page | Before (critical / serious / moderate / minor) | After |
|---|---|---|
| `/login.php` | 0 / 0 / 10 / 0 | 0 |
| `/dashboard.php` | 0 / 8 / 0 / 30 | 0 |
| `/search.php?q=edge` | 0 / 2 / 0 / 0 | 0 |
| `/firewalls.php` | 0 / 20 / 0 / 0 | 0 |
| `/firewall_details.php?id=4` | 54 / 12 / 22 / 0 | 0 / 0 / 2 / 0 |
| `/firewall_edit.php?id=4` | 2 / 2 / 2 / 0 | 0 |
| `/customers.php` | 4 / 6 / 2 / 0 | 0 |
| `/sites.php` | 0 / 22 / 0 / 0 | 0 |
| `/firewall_details.php?id=4#vpn` | 54 / 14 / 22 / 0 | 0 / 0 / 2 / 0 |
| `/add_firewall_page.php` | 0 / 4 / 2 / 0 | 0 |
| `/manage_tags_ui.php` | 4 / 26 / 2 / 0 | 0 |
| `/fleet_updates.php` | 28 / 2 / 0 / 2 | 0 |
| `/bulk_operations.php` | 2 / 2 / 0 / 0 | 0 |
| `/customer_checks.php` | 6 / 2 / 0 / 0 | 0 |
| `/platform_compatibility.php` | 0 / 2 / 2 / 0 | 0 |
| `/alerts.php` | 0 / 4 / 2 / 0 | 0 |
| `/alert_history.php` | 4 / 4 / 2 / 0 | 0 |
| `/incidents.php` | 8 / 2 / 0 / 2 | 0 |
| `/maintenance.php` | 4 / 2 / 0 / 2 | 0 |
| `/firewall_health.php` | 0 / 2 / 0 / 2 | 0 |
| `/config_drift.php` | 0 / 2 / 0 / 2 | 0 |
| `/config_search.php` | 0 / 2 / 0 / 0 | 0 |
| `/customer_reports.php` | 10 / 6 / 0 / 4 | 0 |
| `/audit_log.php` | 8 / 2 / 0 / 0 | 0 |
| `/network_tools.php` | 2 / 2 / 2 / 0 | 0 |
| `/vpn_topology.php` | 0 / 3 / 0 / 0 | 0 |
| `/policy_templates.php` | 0 / 2 / 0 / 2 | 0 |
| `/security_center.php` | 0 / 4 / 0 / 0 | 0 |
| `/security_reputation.php` | 0 / 8 / 0 / 0 | 0 |
| `/security_geo.php` | 0 / 2 / 0 / 0 | 0 |
| `/security_feeds.php` | 0 / 4 / 0 / 2 | 0 |
| `/security_scan.php` | 0 / 7 / 0 / 0 | 0 |
| `/security_lookup.php?q=198.51.100.7` | 0 / 2 / 2 / 0 | 0 |
| `/users.php` | 4 / 4 / 2 / 0 | 0 |
| `/integrations.php` | 2 / 2 / 2 / 2 | 0 |
| `/connected_applications.php` | 0 / 2 / 2 / 0 | 0 |
| `/settings.php` | 2 / 12 / 2 / 0 | 0 |
| `/settings_tasks.php` | 0 / 2 / 0 / 0 | 0 |
| `/logs.php` | 2 / 4 / 2 / 0 | 0 |
| `/admin_queue.php` | 0 / 2 / 16 / 0 | 0 |
| `/about.php` | 0 / 10 / 2 / 0 | 0 |
| `/profile.php` | 0 / 2 / 2 / 0 | 0 / 0 / 2 / 0 |
| `/twofactor_setup.php` | 0 / 2 / 0 / 0 | 0 |
| `/ui_showcase.php` | 0 / 2 / 0 / 0 | 0 |
| `/firewall_view.php?id=4` | 2 / 9 / 2 / 0 | 0 |
| `/ai_reports.php` | 0 / 2 / 0 / 0 | 0 |
| `/ai_settings.php` | 6 / 8 / 0 / 0 | 0 |
| `/system_backup.php` | 0 / 2 / 4 / 0 | 0 |
| `/system_update.php` | 0 / 2 / 2 / 0 | 0 |
| `/nginx_logs.php` | 4 / 4 / 0 / 0 | 0 |
| `/package_builder.php` | 0 / 4 / 2 / 0 | 0 |
| `/fail2ban.php` | 4 / 4 / 2 / 0 | 0 |
| `/smtp_settings.php` | 2 / 2 / 2 / 0 | 0 |
| `/branding.php` | 0 / 2 / 2 / 0 | 0 |
| `/health_monitor.php` | 0 / 2 / 10 / 0 | 0 |
| `/approved_commands.php` | 4 / 2 / 2 / 0 | 0 |
| `/acme.php` | 4 / 2 / 2 / 0 | 0 |
| `/add_user.php` | 12 / 2 / 0 / 0 | 0 |
| `/edit_user.php?id=9` | 8 / 2 / 0 / 0 | 0 |
| `/agent_authentication.php` | 0 / 2 / 2 / 0 | 0 |
| `/dashboard_templates.php` | 0 / 2 / 0 / 0 | 0 |
| `/dev_features.php` | 0 / 2 / 2 / 0 | 0 |
| `/diagnostics.php` | 0 / 2 / 2 / 0 | 0 |
| `/doc_viewer.php` | 0 / 2 / 0 / 0 | 0 |
| `/features.php` | 0 / 12 / 6 / 0 | 0 |
| `/firewall_capabilities.php?id=4` | 0 / 4 / 2 / 0 | 0 |
| `/firewall_groups.php` | 0 / 2 / 0 / 0 | 0 |
| `/integration_deliveries.php` | 0 / 2 / 0 / 2 | 0 |
| `/integration_routes.php` | 52 / 2 / 2 / 2 | 0 |
| `/integration_tickets.php` | 0 / 2 / 0 / 2 | 0 |
| `/log_analysis.php` | 6 / 2 / 12 / 0 | 0 |
| `/policy_compliance.php` | 0 / 2 / 0 / 2 | 0 |
| `/policy_deploy.php` | 0 / 2 / 0 / 0 | 0 |
| `/policy_template.php?id=8` | 16 / 6 / 0 / 6 | 0 |
| `/proxy_settings.php` | 0 / 4 / 2 / 0 | 0 |
| `/rules.php?id=4` | 0 / 2 / 0 / 0 | 0 |
| `/security_dns.php` | 0 / 6 / 0 / 0 | 0 |
| `/security_emergency.php` | 0 / 2 / 0 / 0 | 0 |
| `/security_exceptions.php` | 0 / 2 / 0 / 0 | 0 |
| `/security_exposure.php` | 0 / 2 / 0 / 0 | 0 |
| `/security_exposure_report.php?customer=1` | 0 / 2 / 0 / 0 | 0 |
| `/security_profiles.php` | 0 / 2 / 0 / 0 | 0 |
| `/security_profile.php?id=1` | 0 / 4 / 0 / 0 | 0 |
| `/security_tools.php` | 0 / 4 / 0 / 0 | 0 |
| `/ssh_access_instructions.php` | 2 / 2 / 4 / 0 | 0 |
| `/support.php` | 0 / 2 / 2 / 0 | 0 |
| `/support_project.php` | 0 / 2 / 2 / 0 | 0 |
| `/update_docs_trigger.php` | 2 / 2 / 4 / 0 | 0 |
| `/vpn_designer.php` | 0 / 2 / 0 / 0 | 0 |
| `/vpn_diagnostics.php` | 0 / 2 / 0 / 2 | 0 |
| `/vpn_routes.php?firewall=4` | 0 / 2 / 0 / 0 | 0 |
| `/vpn_hand_made.php?firewall_id=4` | 0 / 2 / 0 / 0 | 0 |

