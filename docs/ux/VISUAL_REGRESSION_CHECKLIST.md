# Visual regression checklist

Run before every release that touches CSS, the shell or a page's markup. Use the demo environment
(`scripts/demo_fixture.php`), never an installation, and `scripts/ui_check.js` first: it must report **0 errors**.
Then look at each screen below in **light and dark**, at **1440px and 390px**, in **compact** (default) and once in
**comfortable**.

## Shell (any page)

- [ ] Top bar 48px; brand, search, incidents count, theme menu (Light / Dark / System with a check on the current one), account menu.
- [ ] Sidebar navy in both themes; group labels upper case and muted; the current page teal with a 3px bar.
- [ ] Collapse to the 60px rail: icons centred, name tip on hover and on keyboard focus, a flyout on click with focus inside, Esc returns focus.
- [ ] 1024px: rail by default; expanding it persists.
- [ ] 390px: menu button opens the drawer over a backdrop; Tab stays inside; Esc closes and focus returns.
- [ ] Tab from the address bar: *Skip to content* appears first; every control shows a visible focus ring.
- [ ] Theme System: switch the OS theme with the page open; it follows without a reload and without a flash on load.
- [ ] Reduced motion on: no sidebar or menu animation.

## Screens

| Screen | Check |
|---|---|
| Sign in, two-factor | Card centred, no gradient, theme menu top right, readable in both themes |
| Dashboard | KPI order (incidents and outages first), map and chart legible, chart legend recolours on theme change |
| Firewalls | Customer / site column, status badges with words, version, last contact, actions visible |
| Firewall details | Tabs, interface tables scroll inside their frame on phones, charts legible |
| Customers and sites | Site edit dialog, addresses shown, maintenance window inputs labelled |
| Incidents, alerts, alert history | Severity badges, no page overflow on phones |
| Security overview, IP reputation, geographic restrictions, threat intelligence, IP lookup | Status tones, "Not measured" never shown as zero, wide tables scroll in place |
| Settings, users, integrations, connected applications | Forms aligned, labels readable in light theme |
| Design system (showcase) | Every contrast row says pass in both themes; dialog, toast and tooltip open and close |

## Known not yet swept (expected differences)

Pages with inline colours (see the drift ceilings) may still show dark-only text colours in the light theme, for
example parts of `firewall_details.php`, `firewall_edit.php`, `ai_reports.php`, `ai_settings.php` and
`security_scan.php`. Note them; they are scheduled per area.
