# Design system (MSPZero)

OPNManager uses the **MSPZero shared design system** with ClientSt0r and Rem0te: the same palette, type, spacing,
navigation conventions and component behaviour. From 3.91.0.

- Specification and tokens: ClientSt0r `docs/ux/SHARED_DESIGN_SYSTEM.md` and `docs/ux/design-tokens.json`
  (v1.0.0). OPNManager keeps a copy of the token file in [design-tokens.json](design-tokens.json); update it from
  ClientSt0r, never edit it here.
- Shell reference: Rem0te's shipped navigation (`docs/NAVIGATION_ARCHITECTURE.md`, `docs/UI_DESIGN_SYSTEM.md`).
- Showcase: *Administration › Design system* (`/ui_showcase.php`, administrators): every component in the current
  theme and density, with measured contrast, from fixture text only.
- Audit that preceded it: [UI_AUDIT.md](UI_AUDIT.md).

## Files

| File | Role |
|---|---|
| `docs/ux/design-tokens.json` | The shared tokens (W3C design-token format). |
| `scripts/build_design_tokens.php` | Writes `assets/css/tokens.css`; `--check` fails when it is stale (CI). |
| `assets/css/tokens.css` | Generated: 413 `--cs-*` variables, light / dark / system, density, touch, reduced motion. Never edit. |
| `assets/css/app.css` | Legacy component styles. Its variables (`--bg`, `--text-muted` …) now read the tokens. |
| `assets/css/design-system.css` | The token mapping for legacy and Bootstrap variables, the shell, and the shared components. Colours only through tokens (no hex; tested). |
| `assets/css/auth.css` | Sign-in and two-factor pages, tokens only. |
| `inc/head_assets.php` | The one `<head>`: theme / density / sidebar applied before the first paint, then the self-hosted stylesheets. |
| `inc/navigation_model.php` | The one navigation definition (groups, entries, icons, permission checks). |
| `assets/js/theme.js`, `assets/js/sidebar.js` | Theme and density changes; sidebar, rail, flyouts, phone drawer. |
| `assets/vendor/` | Bootstrap 5.3.8, Font Awesome 6.7.2 Free, Inter 4.1 (variable, OFL), Chart.js 4.5.1, Leaflet 1.9.4, Leaflet.markercluster 1.5.3 (`markercluster-1.5.3`), GridStack 14.1.1 (dashboard grid, 3.103.0), each with its licence. |

Load order: Bootstrap → Font Awesome → `tokens.css` → `app.css` → `design-system.css`.

## Colour

Use the semantic tokens, never a literal colour:

| Purpose | Token |
|---|---|
| Page, card, menu, well | `--cs-color-bg-page`, `-bg-surface`, `-bg-raised`, `-bg-sunken` |
| Row hover, selection | `--cs-color-bg-hover`, `-bg-selected` |
| Text | `--cs-color-text-primary`, `-secondary`, `-muted`, `-link` |
| Borders | `--cs-color-border-subtle` (decorative), `-default` (table grid), `-strong` (controls, ≥ 3:1) |
| Focus | `--cs-color-focus-ring` (2px ring, 2px offset) |
| Status | `--cs-color-status-{success,warning,danger,info,pending,neutral}-{text,subtle,border,graphic,solid,on-solid}` |
| Navigation | `--cs-color-nav-*` (navy in both themes; active row teal with a 3px indicator) |
| Charts | `--cs-color-chart-1` … `-8`, `-grid`, `-axis` (categorical only; status uses status tokens) |

| | Light | Dark |
|---|---|---|
| Background | `#F4F7FB` | `#0B1220` |
| Card | `#FFFFFF` | `#152033` |
| Text / secondary / muted | `#172033` / `#3F4A5C` / `#5B6576` | `#E2E8F0` / `#B8C2D1` / `#94A3B8` |
| Borders subtle / default | `#DCE3EC` / `#C5CED9` | `#24395A` / `#2B3A55` |
| Primary button | `#2563EB` | `#2563EB` |
| Link | `#1D4ED8` | `#93C5FD` |
| Navigation | `#14243A` | `#14243A` |

Every one of the specification's 250 contrast pairs meets its minimum (computed in `tests/design_system_test.php`).
A status is never colour alone: badges carry a word, dots sit beside a label or have an accessible name.

**Status classes.** `.status-badge.tone-{success|warning|danger|info|pending|neutral}` (a pill with a dot and a
word); `.status-dot.status-dot-{tone}`. Bootstrap badges (`.badge.bg-success` …) are restyled to the same soft
tones, so existing pages follow automatically.

## Theme

Light, Dark and System (default; follows the OS and its changes). Chosen from the top bar; stored in
`localStorage["opnmgr-theme"]` (older stored `dark` / `light` values remain valid). The inline script in
`inc/head_assets.php` sets, before any stylesheet loads:

- `data-cs-theme` = the choice (`light`, `dark` or `system`; the token stylesheet follows the OS for `system`);
- `data-theme` and `data-bs-theme` = the resolved `light` or `dark` (Bootstrap and `app.css` read these).

`theme.js` fires `themechange` (`detail.theme` resolved, `detail.choice` stored) on every change, including OS changes
on System, so charts can recolour. The same markup serves both themes.

## Shell

| | Size |
|---|---|
| Top bar | 48px: menu button, brand, global search (`/` focuses it), incidents indicator, theme menu, account menu |
| Sidebar | 232px, navy in both themes; ≥ 1280px expanded by default |
| Rail | 60px: 768–1279px by default, or when collapsed; the choice persists (`opnmgr-sidebar`) |
| Phone (< 768px) | off-canvas drawer: a modal dialog *Main menu*, focus kept inside, Esc or the backdrop closes it, focus returns to the menu button |
| Rows | compact 32 / 28px, comfortable 36 / 32px (group / page) |

Groups: **Overview**, **Fleet**, **Operations**, **Network**, **Security Center**, **Administration**. Each is a
button with `aria-expanded`; the group holding the current page opens itself, the others remember their state. The
current page has `aria-current="page"`, the teal text and a 3px indicator. In the rail, a group shows its name on
hover and focus and opens a flyout on click or Enter (arrow keys move, Esc closes). Nothing needs hover. A skip link
(*Skip to content*) is the first focusable element. Every destination keeps its permission check (pinned in
`tests/design_system_test.php`); account pages are also in the account menu.

## Components

| Component | Convention |
|---|---|
| Page header | `.page-header` with an `h1` (22px; 26px comfortable), `.page-description`, `.page-actions` (one primary). Every shell page has exactly one, with exactly one `h1` (pinned in `tests/design_system_test.php`, with a commented allowlist) |
| Sub-navigation | Security Center pages put `inc/security_subnav.php` (underline tabs, gated by `security.view`, `aria-current`) right under the header |
| Section | `.section-title` (16/600) |
| Card | `.card`: surface, 1px subtle border, radius 8, no shadow; padding from density |
| Buttons | `.btn-primary` (one per region), `.btn-secondary` (default), `.btn-ghost` (toolbars), `.btn-danger` / `.btn-outline-danger` (destructive), `.btn-link`; height 36 (32 small) compact; busy = `aria-busy` + spinner + disabled. Destructive actions keep their confirmation. |
| Icon button | `.icon-button`: 32px (40 comfortable, 44 touch), always `aria-label` + `title` |
| Table | header on sunken, 13/500 secondary; row hover; padding from density; numbers `.num` right-aligned, tabular; on phones a table scrolls inside its own frame (a named, focusable region), never the page |
| Forms | 36px controls, strong border, labels 13/500 secondary, help text muted, invalid with the danger tokens |
| Badges / status | soft tones with a word; `.status-badge`, `.status-dot` |
| Alerts | subtle tint, status text, 3px left indicator |
| Menus, dialogs, tooltips, toasts | raised surface, radius 6 (menus) / 12 (dialogs), shadows 2 / 3; tooltip inverse; z-index from `--cs-z-*` (nothing above 1100) |
| Tabs | underline (2px) on the active tab |
| States | `.empty-state` (what, why, next step; no status colour), `.error-state` (what failed, whether retrying is safe), `.skeleton` (pulses only without reduced motion) |
| KPI tile | `.kpi-tile` with `.kpi-label`, `.kpi-value` (28/600, tabular), `.kpi-meta`; `.tone-*` adds a status edge. Unavailable data says so ("Not measured"), never 0 |

Layout and colour outside the stylesheets (ui.page_sweep): pages do not write `<style>` blocks or layout `style=""`.
Use Bootstrap utilities, the named utilities in section 17 of `assets/css/design-system.css` (`.text-xs`, `.code-pre`,
`.surface-sunken`, `.callout-*`, `.chart-box`, `.scroll-y-*` …), or a page stylesheet in `assets/css/pages/` (tokens
only; the same no-hex / 12px / z-index rules are tested). Inline styles remain only for values computed at run time
(bar widths, SVG geometry) and for `display:none` that a script toggles through `element.style`. Scripts read
colours from the tokens with `window.opnmgrToken('color-chart-1')` (`assets/js/theme.js`) and recolour on the
`themechange` event; `hex_literals_js` (assets/js) has a ceiling of 0.

Type: Inter (self-hosted), 14px body, 13px metadata, 12px minimum; monospace for addresses, hostnames and code.
Motion: 120 / 180 / 260ms; `prefers-reduced-motion: reduce` stops transitions and animations (spinners keep turning,
always with text).

## Confirmation

One dialog for the whole console (`assets/js/confirm.js`, from 3.92.0); pages never call the browser's `confirm()`
(the drift ceiling is 0).

- Declarative: `data-confirm="Question"` on a form (asked on submit; the clicked submit button still reaches the
  server), a link or a button (asked on click). Optional `data-confirm-title`, `data-confirm-label`,
  `data-confirm-danger`.
- Script: `if (!(await opnmgrConfirm('Delete this backup?'))) return;` or
  `opnmgrConfirm({ title, message, confirmLabel, destructive })`. A function that awaits must be `async`; one that
  needs the click event captures `window.event` before the `await`.
- Escape, Cancel and clicking outside answer no; focus returns to the element that asked; a destructive question
  (by flag or by wording: delete, remove, reset, reboot, restore, overwrite, kill, purge, clear, revoke …) gets a
  danger button and starts on Cancel. The message keeps its line breaks; the first line becomes the title.

## Dashboard

Order of importance: **Needs attention** (open incidents by severity, offline firewalls, gateways and VPNs down,
failed backups, unacknowledged drift, certificates) → KPI tiles (online, incidents, health, outages, updates, drift
and backups) → the firewall table with status words, customer / site, health, scan grade and agent → Security
(scan grades, IP reputation protection, threat feeds, blocked connections "not measured") → status chart with a text
alternative → map → recent activity. Every query is limited to the user's customers. Charts read the status tokens
and recolour on theme change.

Since 3.103.0 these are widgets in a customizable grid (`assets/css/dashboard.css`, tokens only: gaps 10–14px,
widget padding 10–16px, 34–42px headers, 30–38px table rows by density; state is never colour alone). See
[DASHBOARD.md](../DASHBOARD.md).

## Sweeping a page

`python3 scripts/ui_sweep_colours.py page.php` maps literal colours in `style="…"` and `<style>` blocks to tokens by
property and hue (text, surfaces, borders, status), raises sub-12px sizes to 12px, and gives text on a status tint
that status's text colour. It never touches JavaScript, e-mail, PDF or shared customer reports. Review the diff, check
the page in both themes, then lower the ceilings in `scripts/design-drift.json`.

## Checks

- `php scripts/build_design_tokens.php --check`: `tokens.css` matches the JSON.
- `tests/design_system_test.php` (CI): the token file and its 250 contrast pairs; no hex, sub-12px text or z-index
  above 1100 in the design-system stylesheets; no CDN or font host anywhere and a strict CSP; the **drift ceilings**
  in `scripts/design-drift.json` (hex colours, inline styles, `<style>` blocks, `confirm()`, small fonts in PHP; hex
  in `app.css`), which may only go down (lower a ceiling in the same change as the sweep that lowers the count);
  every navigation destination with its permission check; the shell's landmarks, skip link, `aria-current`, theme
  and density menus, role filtering; sign-in and two-factor on the shared assets.
- `scripts/ui_check.js` (Puppeteer, against the demo environment only): every page at 1920, 1440, 1366, 1024, 768,
  390 and 360px in light and dark. It records HTTP status, console errors, uncaught exceptions, PHP error text,
  horizontal page overflow, unnamed controls, images without alt and duplicate `h1`, checks the rail flyout and the
  phone drawer (focus in, Esc out), and with `UI_SHOTS=1` writes [screenshots](screenshots/).
  The last report is [ui-check-report.json](ui-check-report.json).
- [VISUAL_REGRESSION_CHECKLIST.md](VISUAL_REGRESSION_CHECKLIST.md): what to look at by hand before a release.
