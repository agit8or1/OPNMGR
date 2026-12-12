# OPNManager UI audit (3.90.2, before the MSPZero design system)

Measured on the repository at 3.90.2 (2026-12-12), before any change in 3.91.0. The counts are reproducible with
`tests/design_system_test.php`, which now holds them as ceilings (`scripts/design-drift.json`).

## Inventory

| Area | What exists |
|---|---|
| Pages | 112 top-level PHP files; **77 render the shared shell** (`inc/header.php` / `inc/footer.php`). Seven render their own `<html>`: `login.php`, `verify2fa.php`, `monitor.php`, `generate_pdf.php`, `tunnel_proxy.php`, `firewall_proxy_ondemand.php`, `enroll_firewall_new.php`; `admin/reset_agent.php` also has its own head. |
| Stylesheets | `assets/css/app.css` (1,802 lines: variables, shell, every component, print), `auth.css` (sign-in, 102 lines, hard-coded colours and gradients), `vpn_topology.css` (54 lines). **36 `<style>` blocks in 35 PHP files.** |
| Inline styling | **617 `style="…"` attributes** (most in `firewall_details.php` 142, `ai_reports.php` 64, `ai_settings.php` 60, `security_scan.php` 57, `inc/ai_scan_widget.php` 53, `dashboard.php` 28, `firewalls.php` 25, `firewall_edit.php` 22); **685 hex colour literals** in PHP, 63 in `app.css`; 168 `!important` in PHP. |
| Text size | 39 font sizes below 12px in PHP (`0.6rem`–`0.7rem`, `10px`, `11px`). |
| Dialogs | 75 browser `confirm()` calls. |
| External assets | Bootstrap 5.3.8, Font Awesome 6.7.2, Inter (Google Fonts), Chart.js 4.5.1 and Leaflet 1.9.4, all from CDNs (jsDelivr, cdnjs, Google). The CSP had to allow those hosts. |
| Theme | `assets/js/theme.js`: dark/light only, toggled by one button. "System" was used only until a choice was stored; there was no System option. The page rendered dark first and switched in script (a flash on light). The installation `theme` setting forced dark/light on `<html>`. |
| Shell | 56px top bar; a 72px sidebar that expanded to 250px **on hover** unless pinned; groups "Main", "Monitoring", "Security Center", "Account" (which held fleet, compliance, VPN, reports, integrations and audit pages), and a collapsible "Admin/Operations" group. Mobile drawer without focus management. No skip link; no `aria-current`. |
| Palette | "Datadog/Grafana-inspired": dark `#0f1117` / `#1a1d23`, light `#f0f2f5`; muted text `#6b7280` (dark) and `#9ca3af` (light), which are below 4.5:1 on their backgrounds; translucent borders. Status colours were Tailwind 500s (`#22c55e`, `#f59e0b`, `#ef4444`) used as text, below AA in the light theme. |
| Bootstrap | Used throughout (grid, cards, tables, forms, modals, dropdowns, badges `bg-*`, alerts, tabs, tooltips, toasts, pagination). Many page-level overrides with `!important` (for example `firewall_edit.php` forces white labels, which breaks the light theme). |
| JavaScript | `theme.js`, `sidebar.js` (hover expand, pin), `fail2ban_modal.js`, `vpn_topology.js`, plus large inline scripts (dashboard charts and map, global search, firewall details tabs and charts). |

## Inconsistencies found

1. **Two navigation models in one sidebar**: role-gated entries were grouped by history, not by task ("Account" held twelve operational pages).
2. **Hover-only expansion**: the sidebar's names were reachable only by hovering or pinning.
3. **Status colour by hue alone** in places (status dots in search results, health bars) and status colours that fail AA as text in the light theme.
4. **Theme drift**: pages with inline dark colours (`#fff`, `#9aa0a6`, `rgba(255,255,255,…)`) are hard to read in the light theme.
5. **Tables wider than the phone viewport** on six pages (security feeds, customer reports, about, alert history, VPN topology legend).
6. **Controls without accessible names** on nine pages (time and date inputs, select-all checkboxes, icon-only buttons, a colour input).
7. **Several `h1` elements** on the About page (used for big numbers).
8. **CDN dependence**: the console would not style itself on a host without internet access, and the CSP trusted three third parties.

## What 3.91.0 changes (foundation and shell)

- Self-hosted assets (`assets/vendor/`): Bootstrap, Font Awesome, Inter (variable, OFL), Chart.js, Leaflet. No CDN; the CSP now allows only this installation (and OpenStreetMap tiles).
- `docs/ux/design-tokens.json` (the shared MSPZero specification, v1.0.0) → generated `assets/css/tokens.css` (413 `--cs-*` variables; `scripts/build_design_tokens.php`, checked in CI).
- `assets/css/design-system.css`: legacy and Bootstrap variables mapped onto the tokens (every page adopts the palette), the new shell, and the shared components.
- New shell: 48px top bar with global search, incidents indicator, theme menu (Light / Dark / System) and account menu (density, profile, two-factor, about, sign out); 232px navy sidebar collapsible to a 60px rail with flyouts; phone drawer as a modal dialog; skip link; one navigation definition (`inc/navigation_model.php`).
- Light / Dark / System themes applied before the first paint; density (compact / comfortable).
- The six phone overflows and the unnamed controls above fixed; About uses KPI values instead of `h1`.

## 3.92.0

- Dashboard rebuilt on the design system (attention first, scoped to the user's customers, token-coloured charts and
  map, no hex).
- `confirm()` replaced by the shared dialog everywhere: 75 → 0 (30 declarative, 45 in scripts).
- Colour sweep of 27 shell pages and the scan widget: hex colours in PHP 679 → 162, sub-12px font sizes 38 → 2;
  firewall details charts follow the theme; `firewall_edit.php` no longer forces white text.
- Bootstrap utility colours and coloured card headers follow the design system.

## Not yet done (later increments)

- Per-page sweeps: the remaining hex colours (mostly JavaScript), 576 inline style attributes and 36 `<style>` blocks (layout values), page headers on every page, firewall list and details reorganisation, Security Center polish.
- Chart colours from the chart tokens; a text alternative for every chart.
- The standalone pages other than sign-in and two-factor (`monitor.php`, `generate_pdf.php`, proxy pages) still use their own styling.
- Automated accessibility scanning with axe-core (not added: it would be a new dependency); the current checks are the heuristics in `scripts/ui_check.js`.
