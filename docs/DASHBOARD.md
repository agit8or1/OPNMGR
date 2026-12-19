# Dashboard

The dashboard (since 3.103.0) is a grid of widgets that each technician can arrange for their own work. It opens with
a default layout that fits one desktop screen and answers, at a glance: what is broken, which customers are affected,
what needs attention, what the security risks are, what needs maintenance, and whether the fleet is running normally.

![Dashboard](images/github/fleet-dashboard-dark.png)

## The default layout

| Left, two thirds of the width | Right, one third |
|---|---|
| **Needs attention**: incidents and outages, most severe first, grouped | **Locations**: the map |
| **Firewall inventory and health**: the fleet table | **Security overview**: coverage and findings |
| **Recent activity**: operational events | **Fleet status**: online, stale, offline |

Above the grid are six summary cards: firewalls online, open incidents, fleet health, gateways and VPNs down, updates
available, and drift and backups. Each card links to the page behind it and explains its calculation on hover.

The two sides flow independently, and the row height is calculated from the window so the default layout fits without
scrolling from 1366x768 upwards. On a tablet the grid has six columns; on a phone it has one, ordered by priority:
Needs attention, fleet status, security, inventory, then the rest, with the map and activity last. Smaller screens and
layouts taller than the window scroll normally; widgets scroll inside themselves, and text is never shrunk to fit.

A red **critical** marker beside the title counts critical incidents and offline firewalls. It stays visible even if
you hide the Needs attention widget.

## Widgets

**Needs attention** lists open incidents and the conditions OPNManager measures directly: offline, stale and
never-seen firewalls, gateways down, monitored VPN tunnels down, failed backups, unacknowledged drift, certificates
in use that are expired or expiring, firmware updates and reboots, failed or rolled-back deployments, firewalls at
high or critical exposure risk, threat feeds that are failing, and failed integration deliveries. Rows are sorted
critical, high, warning, info, then by how many firewalls are affected and age. Three or more incidents of one kind
become one row that expands to list them. *Acknowledge* is offered for open incidents to users who may acknowledge;
assigning, resolving and snoozing are not offered because OPNManager does not have them (incidents resolve themselves
when the condition clears). Nothing is acknowledged or resolved automatically. With few rows the widget shrinks and
gives the space to the widget below it, unless you sized it yourself.

**Firewall inventory and health** is paged and sorted on the server (25 rows by default), so it stays fast with
thousands of firewalls. It has search, status, customer, site and platform filters, *Problems* and *Favourites*
toggles, and a star on each row to make a firewall a favourite. The columns follow the widget's width (status,
firewall, health and last seen when narrow; customer, gateway, VPN and updates as it widens; site, platform,
firmware, scan grade, memory, disk, backup, drift, alerts, agent and actions when wide), or choose them in the
widget's settings. CPU is shown as *n/a*: agents do not report it yet.

**Locations** shows firewalls coloured by state (green healthy, yellow warning, orange degraded, red offline or
critical, grey stale or unknown, blue the management server; each also has a symbol, so colour is not the only cue),
clustered when close together. It follows the theme (a subdued dark or light style) or a fixed style chosen in its
settings. Buttons fit all firewalls, reset the view, centre on the management server, change the style and remember
the current view. The view is kept across refreshes. The scroll wheel (and a one-finger drag on phones) does not move
the map until you click or tap it.

**Security overview** shows configuration scans, exposure assessments, IP reputation and Geo-IP coverage, threat feed
health, waiting updates, critical exposure and certificate problems as compact bars, each linking to its page.
Blocked connections are *Not measured*: agents do not report firewall-log statistics yet.

**Fleet status** is a segmented bar with counts and percentages; choose a donut, numbers or one bar per state in its
settings. Clicking a state filters the inventory (or opens the firewall list).

**Recent activity** shows operational events, not the audit log: firewalls going offline, gateway and VPN state
changes, incidents opened and resolved, backups, firmware updates, configuration changes, deployments and threat
feed updates. Filter by category and severity in the widget header. User actions stay in the audit log.

The **catalog** (*Customize*, then *Add widget*) has 52 widgets in nine categories (48 with data): network (gateways, latency, loss,
bandwidth, interfaces, outage history), VPN (active, disconnected, site-to-site, remote access, disconnect history),
security (findings, risk distribution, reputation and Geo-IP coverage, feed health, emergency blocks, internet-facing
services, certificate expiry, update compliance), maintenance (updates, reboots, backup compliance and failures,
drift, maintenance windows, deployments, failed tasks), system (management server, agent versions and connectivity,
command queue, storage, scheduled jobs, integrations) and customers (customer health, customers needing attention,
lowest health, incidents per customer, site availability, favourites, one customer's overview). A widget whose
data OPNManager does not collect is listed as unavailable with the reason instead of drawing zeros. Top blocked
countries and top blocked services use agent 1.9.0 telemetry (3.107.0) and say *not measured* until a firewall in view
reports. Agent 1.9.3 (3.111.0) adds:

- **CPU** in the firewall list: utilisation since the previous check-in (from `kern.cp_time`, not the load average);
  *n/a* for older agents or a reading older than 15 minutes.
- **DNS health**: whether each firewall's own resolver (Unbound on 127.0.0.1) answers two well-known names, and how
  fast; failing resolvers first, with when they started failing; *Not reported* for older agents.
- **Package updates**: packages with an update per firewall, from `pkg upgrade -n` (not the GUI's possibly stale
  `/tmp/pkg_upgrade.json`), refreshed at most every six hours by a detached process so a check-in never waits.

Agent 1.9.4 adds **Vulnerable packages** (security): installed packages with a published advisory, from
`pkg audit -F` (FreeBSD VuXML, the same check as OPNsense's firmware security audit), run by the same six-hourly
refresher. Vulnerable firewalls first with packages and CVE counts, then *Not reported (agent 1.9.4 or later)*, then
*None known*; an audit older than a day is marked stale. The same data is on each firewall's Security tab and in the
Security Center, and the opt-in alert condition *Vulnerable packages installed* (threshold: number of packages) raises
an incident. The pfSense agent reports the same from 1.0.3 (a detached pkg audit at most every six hours; not yet run on
a real pfSense firewall). pkg audit sees only what is registered in pkg's database; the base system and kernel, which OPNsense ships
as sets, are probably not covered (not yet verified on a firewall).
Since 3.131.0 the widget adds the number of CVEs in the CISA Known Exploited Vulnerabilities catalog and lists those
firewalls first; see [Known exploited vulnerabilities](SECURITY_CENTER.md#known-exploited-vulnerabilities-and-epss-31310).

Every widget header has *Refresh*, *Full screen* (Escape closes it), *Collapse* and *Settings* (title, own refresh
interval, its own customer or site filter instead of the dashboard's, and options of that widget). Removing a widget
never deletes any data.

## Customizing

Choose **Customize**. Widgets show grid lines, drag handles (the header) and resize handles (the corners and edges).
Drag to move; neighbouring widgets move out of the way and never overlap. With a widget header focused, the arrow keys
move it and Shift+arrow keys resize it; Delete hides it. The toolbar has *Add widget*, *Undo* and *Redo* (Ctrl+Z,
Ctrl+Y), *Compact* (close empty gaps), density (automatic, compact, standard, comfortable), *Fit to window*,
*Reset to default*, *Cancel* and *Save layout*. In this mode you can also reorder, hide, add and resize the summary
cards. Outside Customize mode nothing can be dragged by accident.

A size you set yourself takes precedence over automatic sizing. On a phone, Customize arranges the phone layout,
which is stored separately and leaves the desktop layout as it is. Tablets show the desktop layout in six columns and
cannot be customized.

## Layouts

Layouts are stored on the server for each user, so they follow you to other computers and browsers. The menu beside
the layout selector duplicates, renames, deletes and sets the layout that opens by default, and copies a template.
*Default (built-in)* cannot be changed or deleted: the first change you save to it becomes your own layout,
*My dashboard*, which then opens by default.

Each saved layout has a revision. If two tabs or browsers change the same layout, the second save is refused and you
choose between loading the newer version or saving yours under a new name; nothing is silently overwritten.

When a layout is opened, every widget and filter in it is checked again against your permissions and customer scope.
Widgets you may no longer use are hidden (with a notice), and filters naming customers you no longer see are dropped.
A layout that cannot be read after an upgrade opens as the default layout, with a notice, and the saved copy is left
untouched until you save.

## Filters

The filter bar (the *Filters* button on screens narrower than 1600 px) narrows every widget at once: customer, site,
tag, firewall group (*Fleet > Groups*, only groups you can see), firewall, platform, favourites, problems only, and the
time range for activity. The server checks every
filter against your scope and drops any it does not allow, so a filter can only narrow what you see. *Saved filters*
keeps named presets for you. A widget set to use its own filter shows *Own filter* in its header.

## Templates (administrators)

*Administration > Dashboard templates* (capability `dashboard.templates`, administrators by default) turns one of your
layouts into a shared template. A template can be the starting layout for one or more roles (one template per role)
and the default for everyone else; it can lock widgets, which then stay in place and cannot be hidden in the copies
users make. Every change is a new version and earlier versions can be restored. Templates hold positions and options
only: customer filters are removed, and every widget still shows each user only what they may see. Changing or
deleting a template never changes the copies users already made. Template changes are audited.

## Wallboard (NOC) mode

The screen button beside *Emergency block* switches to wallboard mode: no sidebar or top bar, a status bar with the
time, the last successful refresh, the connection state and a critical-incident marker, and buttons for full screen,
pausing rotation, the next layout and leaving. *Wallboard settings* (layout menu) choose:

- layouts to rotate through and how long each is shown (15 seconds to 10 minutes);
- larger text;
- presentation mode, which hides actions, WAN addresses and site addresses (it grants nothing extra);
- a slight shift of the picture every three minutes, for permanently mounted screens;
- reduced brightness, always or between two times.

`/dashboard.php?noc=1` opens in wallboard mode. It is the normal dashboard page: the session, MFA, permissions and
customer scope apply unchanged, and the wallboard says *Signed out* and stops when the session ends. There is no
public or unauthenticated dashboard URL.

## Refreshing

The dashboard refreshes every minute by default; choose manual, 15 seconds to 15 minutes, or a different interval
for one widget. One request fetches the summary cards and every visible widget. Requests never overlap, an outdated
one is cancelled, and polling pauses while the tab is hidden and catches up when it is shown again. If a refresh
fails, the last good data stays on screen with a *Stale* marker and the time of the last successful refresh; values
are never replaced with zeros. Refreshing never moves or resizes widgets.

The dashboard reads what agents already report; it never polls firewalls.

## Map tiles and privacy

*Settings > Dashboard map tiles* chooses the background of the Locations map:

| Mode | What it does |
|---|---|
| **OpenStreetMap** (default) | `https://tile.openstreetmap.org/{z}/{x}/{y}.png`: free, no key, a donated service with a [usage policy](https://operations.osmfoundation.org/policies/tiles/) |
| **Another provider** | any `https://` XYZ tile URL with `{z}`, `{x}` and `{y}` (optionally a `{s}.` subdomain), no query string; attribution required |
| **Self-hosted** | tiles served by this server, for example `/tiles/{z}/{x}/{y}.png` |
| **No background map** | the widget lists firewall locations (state, health, place) instead |

*Test provider* loads one tile of the saved provider in your browser and, for OpenStreetMap, checks that it is a real
tile. *Reset to default* returns to OpenStreetMap. The card shows when a browser last loaded tiles successfully and the
last failure it saw.

**OpenStreetMap's rules, and how the dashboard meets them (3.103.2).** The canonical URL only (the old
`a/b/c.tile.openstreetmap.org` and `{s}.` forms saved by earlier versions are served as the canonical URL); a valid
Referer from the browser (the page's origin only, `https://your-server/`, never a path or query string); the browser's
own User-Agent; normal HTTP caching (no cache-busting parameters); visible attribution linking to
<https://www.openstreetmap.org/copyright>; and no bulk or prefetch downloads. The map loads tiles only for what is on
screen, only once panning or zooming stops, not for a placeholder world view before it is fitted, not while the widget
is collapsed, and never again on a dashboard refresh (refreshes replace markers only). For many wall screens or heavy
use, use another provider or host your own tiles.

**When the map cannot load.** OpenStreetMap answers a refused request (for example one without a Referer) with HTTP 200
and an "Access blocked" picture, which looks like a tile to the browser. The dashboard therefore checks the first tile
once per page: it re-reads it, normally from the browser's cache, and looks at its `Cache-Control` header (real tiles
carry `max-age`, block pictures `no-cache`). Repeated tile errors, a provider outage and a Content-Security-Policy
refusal are recognised too. The widget then stops requesting tiles and shows *Map temporarily unavailable*, with
*Retry*, *View firewall locations as a list* and, for administrators, a link to the provider settings. It never retries
by itself. Firewall states stay available in the list.

Troubleshooting *access blocked*: something between the browser and OpenStreetMap is removing the Referer (a proxy,
a privacy extension, or a `Referrer-Policy: no-referrer` added by a reverse proxy in front of OPNManager). Remove it,
or choose another provider.

**Privacy.** Each viewer's browser loads tiles directly; OPNManager never requests or proxies tiles itself. The
provider sees the viewer's IP address and the map area being viewed; OpenStreetMap also sees this installation's
origin, which its policy requires. Other providers receive no Referer. Firewall names, addresses, customers and
identifiers are never sent. The configured provider's host (exactly that host) is added to the
Content-Security-Policy; with OpenStreetMap that is `https://tile.openstreetmap.org` for images and for the one block
check. The audit log records the provider's host, not its URL, since a URL can contain an API key (a key in a tile
URL is visible to every viewer's browser in any case).

Firewalls without coordinates are placed from their site or customer address (geocoded once) or, failing that, from
their WAN address through the existing GeoIP lookup (a few per page load, cached), as before.

## Permissions

| Capability | Who (default) | Allows |
|---|---|---|
| `dashboard.view` | everyone | the dashboard, own layouts, favourites, filter presets, wallboard settings |
| `dashboard.templates` | administrators | shared templates |
| `alert.acknowledge` | administrators, technicians | *Acknowledge* in Needs attention |
| each widget's capability | per widget | the widget (for example `security.view` for the security widgets, `settings.manage` for the management server) |

## Adding a widget (developers)

1. Register it in `inc/dashboard/registry.php`: id, name, description, category, icon, default, minimum and maximum
   size, capability, renderer and options. Options are typed (bool, int, enum, string, columns, customer, site) and are
   validated on save; nothing else can be stored.
2. Add `dashboard_provider_<id>(DashCtx $ctx, array $config, array $params, array $filters): array` to
   `inc/dashboard/data.php`. Use `$ctx->fleet($filters)` (already scoped and filtered, read once per request) or
   `$ctx->inIds()` for joins, and keep the number of queries independent of the fleet size. Return plain text and
   site-relative links.
3. Use a generic renderer (`list`, `bars`, `table`, `stat`, `kv`, `timeline`) or add one to
   `assets/js/dashboard/widgets.js` (`render`, and optionally `resize` and `destroy`). Build DOM with `OPNDash.util.h`;
   never insert HTML.
4. If the data does not exist yet, register the widget with `'available' => false` and `'needs'` saying what is
   missing.

`tests/dashboard_test.php` fails if a widget lacks a provider or renderer, and `tests/performance_test.php` loads every
widget at 20 and 200 firewalls and fails if the statement count grows.

## Upgrading and rolling back

The upgrade adds migration `0051_dashboard_layouts.sql` (tables `dashboard_layouts`, `dashboard_templates`,
`dashboard_template_versions`, `dashboard_user_prefs` and `dashboard_favorites`) and the capability
`dashboard.templates`. Run `scripts/migrate.php` as usual. Everyone starts on the built-in layout. No existing data
changes.

To roll back to 3.102.x, deploy the earlier release. The new tables are not read by it and can stay (or be dropped
with the statements in the migration reversed); nothing else needs undoing. Layouts saved in 3.103.0 are kept for a
later upgrade.

## Testing

- `tests/dashboard_test.php` (CI): registry, validation, ownership, revisions, recovery, templates, locks, scoped data,
  map tile settings and endpoints.
- `tests/performance_test.php` (CI): statement counts for the page and for every widget at two fleet sizes.
- `scripts/dashboard_check.js` (run by hand against a demo installation, never production): drives the real page in a
  browser: dragging, resizing, keyboard, catalog, hiding, undo and redo, saving, reloading, a second session,
  conflicting saves, cancel, reset, named layouts, wallboard rotation, full-screen map, themes, failed refreshes,
  phones, a scoped technician and a read-only user.
