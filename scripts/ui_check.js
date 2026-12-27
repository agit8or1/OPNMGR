/**
 * UI acceptance run for the MSPZero design system (3.91.0): every page at every reference width in light and dark.
 *
 * Point it at the isolated demo environment (scripts/demo_fixture.php), never at an installation:
 *
 *   OPNMGR_DEMO=1 DB_NAME=opnsense_fw_demo php scripts/demo_fixture.php
 *   DB_NAME=opnsense_fw_demo php -S 127.0.0.1:8899 ...
 *   UI_URL=http://127.0.0.1:8899 UI_LOGIN_URL=/__login node scripts/ui_check.js      (a dev-only sign-in route)
 *   UI_URL=... DEMO_USER=... DEMO_PASS=... node scripts/ui_check.js                  (or the sign-in form)
 *
 * Per page, width and theme it records: the HTTP status, console errors and uncaught exceptions, horizontal page
 * overflow (with the widest offending element), and accessibility basics (buttons, links and form controls without
 * an accessible name, images without alt, more than one h1). UI_SHOTS=1 also writes screenshots of the major screens
 * to docs/ux/screenshots/. The report is written to UI_REPORT (default docs/ux/ui-check-report.json) and the process
 * exits 1 on any error-level finding.
 *
 *   UI_PAGES   comma-separated paths (default: the navigation plus detail pages)
 *   UI_EXTRA_PAGES  comma-separated paths added to UI_PAGES (pages whose URL depends on the data, e.g. a report id)
 *   UI_WIDTHS  default 1920,1440,1366,1024,768,390,360
 *
 * axe-core (ui.accessibility): UI_AXE=1 also runs the axe-core engine (devDependency, pinned in package.json) on every
 * page at 1440px in both themes, on the sign-in page, on every tab pane of a page (each tab is activated in turn) and
 * on every modal (shown in place, one at a time). Every axe rule runs (WCAG 2.0/2.1/2.2 A and AA plus best practice);
 * nothing is disabled globally. A violation is an error unless it matches a narrow, documented entry in AXE_EXCEPTIONS
 * below (also listed in docs/ACCESSIBILITY.md). Results go to UI_AXE_REPORT (default docs/ux/axe-report.json).
 * A quick axe-only run: UI_AXE=1 UI_WIDTHS=1440 node scripts/ui_check.js. The reproducible run, from a throwaway demo database
 * to the report, is scripts/axe_demo.sh (docs/ACCESSIBILITY.md).
 */
const puppeteer = require('puppeteer');
const fs = require('fs');
const path = require('path');

const BASE = process.env.UI_URL || 'http://127.0.0.1:8899';
const WIDTHS = (process.env.UI_WIDTHS || '1920,1440,1366,1024,768,390,360').split(',').map(Number);
const THEMES = ['light', 'dark'];
const SHOTS = process.env.UI_SHOTS === '1';
const OUT = path.join(__dirname, '..', 'docs', 'ux', 'screenshots');
const REPORT = process.env.UI_REPORT || path.join(__dirname, '..', 'docs', 'ux', 'ui-check-report.json');
const PAGES = (process.env.UI_PAGES || [
  '/dashboard.php', '/search.php?q=edge', '/firewalls.php', '/firewall_details.php?id=4', '/firewall_edit.php?id=4', '/customers.php', '/sites.php', '/firewall_details.php?id=4#vpn',
  '/add_firewall_page.php', '/manage_tags_ui.php', '/fleet_updates.php', '/bulk_operations.php', '/customer_checks.php',
  '/alerts.php', '/alert_history.php', '/incidents.php', '/maintenance.php', '/firewall_health.php', '/config_drift.php', '/config_search.php',
  '/customer_reports.php', '/audit_log.php', '/network_tools.php', '/vpn_topology.php', '/policy_templates.php',
  '/security_center.php', '/security_reputation.php', '/security_geo.php', '/security_feeds.php', '/security_scan.php', '/security_lookup.php?q=198.51.100.7',
  '/users.php', '/integrations.php', '/connected_applications.php', '/settings.php', '/settings_tasks.php', '/logs.php', '/admin_queue.php',
  '/about.php', '/profile.php', '/twofactor_setup.php', '/ui_showcase.php',
  '/firewall_view.php?id=4', '/ai_reports.php', '/ai_settings.php', '/system_backup.php', '/system_update.php', '/nginx_logs.php',
  '/package_builder.php', '/fail2ban.php', '/smtp_settings.php', '/branding.php', '/health_monitor.php', '/approved_commands.php',
  // ui.accessibility: every other page that renders the shell (POST-only handlers, the Connect responder and pages
  // that start a connection are not visited).
  '/acme.php', '/add_user.php', '/edit_user.php?id=9', '/agent_authentication.php', '/dashboard_templates.php', '/dev_features.php',
  '/diagnostics.php', '/doc_viewer.php', '/features.php', '/firewall_capabilities.php?id=4', '/firewall_groups.php', '/integration_deliveries.php',
  '/integration_routes.php', '/integration_tickets.php', '/log_analysis.php', '/policy_compliance.php', '/policy_deploy.php',
  '/policy_template.php?id=8', '/proxy_settings.php', '/rules.php?id=4', '/security_dns.php', '/security_emergency.php',
  '/security_exceptions.php', '/security_exposure.php', '/security_exposure_report.php?customer=1', '/security_profiles.php',
  '/security_profile.php?id=1', '/security_tools.php', '/ssh_access_instructions.php', '/support.php', '/support_project.php',
  '/update_docs_trigger.php', '/vpn_designer.php', '/vpn_diagnostics.php', '/vpn_routes.php?firewall=4', '/vpn_hand_made.php?firewall_id=4',
  // Pages added since 3.122 (ACME per firewall, rule editor, VPN clients, single sign-on, monitor, a custom profile).
  '/firewall_acme.php?firewall_id=4', '/rules_edit.php?id=4&op=add&group=wan', '/vpn_clients.php?firewall_id=4', '/sso_settings.php', '/monitor.php',
  '/security_profile.php?id=2', '/policy_deploy.php?id=1', '/policy_deploy.php?id=2',
].join(',')).split(',').concat((process.env.UI_EXTRA_PAGES || '').split(',').filter(Boolean));
const SHOT_PAGES = new Set(['/dashboard.php', '/firewalls.php', '/firewall_details.php?id=4', '/customers.php', '/incidents.php',
  '/security_center.php', '/security_reputation.php', '/security_geo.php', '/ui_showcase.php', '/firewall_edit.php?id=4', '/ai_reports.php',
  '/security_scan.php']);

const AXE = process.env.UI_AXE === '1';
const AXE_REPORT = process.env.UI_AXE_REPORT || path.join(__dirname, '..', 'docs', 'ux', 'axe-report.json');
const AXE_SOURCE = AXE ? fs.readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8') : '';
// Narrow exceptions: { rule, page (path prefix), target (substring of the axe selector), why }. Each must say why the
// finding is not a barrier and be listed in docs/ACCESSIBILITY.md. Never a rule without a page and target.
const AXE_EXCEPTIONS = [];
const axeExcepted = (p, v, target) => AXE_EXCEPTIONS.some((x) => x.rule === v.id && p.startsWith(x.page) && target.includes(x.target));

// Runs axe on the page, then on each tab pane (activating its tab) and each modal (shown in place). Returns the
// violations, one entry per rule with the distinct offending selectors.
async function axeScan(pg) {
  await pg.evaluate(AXE_SOURCE);   // DevTools evaluation is not subject to the page's Content-Security-Policy
  const run = (include) => pg.evaluate(async (inc) => {
    const r = await window.axe.run(inc ? { include: [inc] } : document, { resultTypes: ['violations'] });
    return r.violations.map((v) => ({ id: v.id, impact: v.impact, help: v.help, targets: v.nodes.map((n) => n.target.join(' ')) }));
  }, include);
  const all = await run(null);
  const tabs = await pg.evaluate(() => Array.from(document.querySelectorAll('[data-bs-toggle="tab"], [data-bs-toggle="pill"]'))
    .filter((t) => t.offsetParent !== null && !t.classList.contains('active'))
    .map((t, i) => { t.setAttribute('data-axe-tab', String(i)); return { i, pane: t.getAttribute('data-bs-target') || t.getAttribute('href') }; })
    .filter((t) => t.pane && /^#[A-Za-z][\w-]*$/.test(t.pane)));
  for (const t of tabs) {
    await pg.evaluate((i) => { const el = document.querySelector('[data-axe-tab="' + i + '"]'); if (el) { window.bootstrap.Tab.getOrCreateInstance(el).show(); } }, t.i);
    // Let the pane finish fading in and load what it fetches on show (a half-faded pane reads as low contrast).
    await pg.waitForNetworkIdle({ idleTime: 300, timeout: 5000 }).catch(() => {});
    await new Promise((r) => setTimeout(r, 300));
    if (await pg.$(t.pane)) { all.push(...await run(t.pane)); }
  }
  const modals = await pg.evaluate(() => Array.from(document.querySelectorAll('.modal:not(.show)')).map((m, i) => { if (!m.id) { m.id = 'axe-modal-' + i; } return '#' + m.id; }));
  for (const m of modals) {
    await pg.evaluate((sel) => { const el = document.querySelector(sel); el.setAttribute('data-axe-hidden', el.getAttribute('aria-hidden') || ''); el.style.display = 'block'; el.classList.add('show'); el.removeAttribute('aria-hidden'); el.setAttribute('aria-modal', 'true');
      if (!el.hasAttribute('role')) { el.setAttribute('role', 'dialog'); el.setAttribute('data-axe-role', '1'); } }, m);   // as Bootstrap does on show
    all.push(...await run(m));
    await pg.evaluate((sel) => { const el = document.querySelector(sel); el.style.display = ''; el.classList.remove('show'); el.removeAttribute('aria-modal');
      if (el.getAttribute('data-axe-hidden')) { el.setAttribute('aria-hidden', el.getAttribute('data-axe-hidden')); } el.removeAttribute('data-axe-hidden');
      if (el.hasAttribute('data-axe-role')) { el.removeAttribute('role'); el.removeAttribute('data-axe-role'); } }, m);
  }
  const byRule = new Map();
  for (const v of all) {
    const e = byRule.get(v.id) || { id: v.id, impact: v.impact, help: v.help, targets: new Set() };
    v.targets.forEach((t) => e.targets.add(t));
    byRule.set(v.id, e);
  }
  return Array.from(byRule.values()).map((e) => ({ ...e, targets: Array.from(e.targets) }));
}

const slug = (p) => p.replace(/^\//, '').replace(/\.php/, '').replace(/[^a-z0-9]+/gi, '-').replace(/-+$/, '') || 'root';

(async () => {
  const browser = await puppeteer.launch({ headless: true, args: ['--no-sandbox'] });
  const page = await browser.newPage();
  const findings = [];
  const add = (level, where, what) => findings.push({ level, where, what });
  const axeResults = [];
  const axeRecord = (p, theme, violations) => {
    const kept = [];
    for (const v of violations) {
      const targets = v.targets.filter((t) => !axeExcepted(p, v, t));
      if (targets.length) { kept.push({ ...v, targets }); }
    }
    axeResults.push({ page: p, theme, violations: kept, excepted: violations.reduce((n, v) => n + v.targets.length, 0) - kept.reduce((n, v) => n + v.targets.length, 0) });
    for (const v of kept) {
      add(v.impact === 'minor' ? 'warning' : 'error', `${p} ${theme} axe`, `${v.impact} ${v.id} (${v.targets.length}): ${v.targets.slice(0, 3).join(' | ')}`);
    }
  };
  let current = '';
  page.on('console', (m) => { if (m.type() === 'error' && !/favicon/.test(m.text())) { add('error', current, 'console: ' + m.text().slice(0, 300)); } });
  page.on('pageerror', (e) => add('error', current, 'exception: ' + String(e.message || e).slice(0, 300)));

  await page.setViewport({ width: 1440, height: 900 });
  if (process.env.UI_LOGIN_URL) {
    await page.goto(BASE + process.env.UI_LOGIN_URL, { waitUntil: 'networkidle2' });
  } else {
    await page.goto(BASE + '/login.php', { waitUntil: 'networkidle2' });
    await page.type('#username', process.env.DEMO_USER || '');
    await page.type('#password', process.env.DEMO_PASS || '');
    await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle2' }), page.click('button[type=submit]')]);
  }
  // A failed sign-in would scan the sign-in page under every name and report nothing: stop instead.
  if (/\/(login|verify2fa|twofactor_setup)\.php/.test(page.url())) { console.error('sign-in failed: ' + page.url()); process.exit(2); }
  if (SHOTS) { fs.mkdirSync(OUT, { recursive: true }); }

  // Sign-in page in both themes, signed out, from a separate context.
  const anon = await browser.createBrowserContext();
  const ap = await anon.newPage();
  for (const theme of THEMES) {
    for (const w of [1440, 390]) {
      await ap.setViewport({ width: w, height: 900 });
      await ap.evaluateOnNewDocument((t) => { try { localStorage.setItem('opnmgr-theme', t); } catch (e) {} }, theme);
      await ap.goto(BASE + '/login.php', { waitUntil: 'networkidle2' });
      const over = await ap.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
      if (over > 1) { add('error', `/login.php ${theme} ${w}`, `horizontal overflow ${over}px`); }
      if (SHOTS) { await ap.screenshot({ path: path.join(OUT, `login-${theme}-${w}.png`) }); }
      if (AXE && w === 1440) { axeRecord('/login.php', theme, await axeScan(ap)); }
    }
  }
  await anon.close();

  for (const p of PAGES) {
    for (const theme of THEMES) {
      // Pages that update themselves while a push runs are paused (their own Pause updates control), so a timed reload
      // cannot cut a scan short.
      await page.evaluateOnNewDocument((t) => { try { localStorage.setItem('opnmgr-theme', t); localStorage.removeItem('opnmgr-sidebar');
        sessionStorage.setItem('opnmgr-reload-paused:' + location.pathname + location.search, '1'); } catch (e) {} }, theme);
      for (const w of WIDTHS) {
        current = `${p} ${theme} ${w}`;
        await page.setViewport({ width: w, height: w < 768 ? 844 : 900 });
        let resp;
        try {
          // A path that differs from the current one only by its #fragment would be a same-document navigation: no
          // reload, so the theme set above would not apply (firewall_details.php?id=4#vpn was scanned light twice).
          if (page.url().split('#')[0] === BASE + p.split('#')[0]) { await page.goto('about:blank'); }
          resp = await page.goto(BASE + p, { waitUntil: 'networkidle2', timeout: 30000 });
        } catch (e) {
          add('error', current, 'navigation failed: ' + e.message);
          continue;
        }
        const status = resp ? resp.status() : 0;
        if (status >= 400) { add('error', current, 'HTTP ' + status); continue; }
        const r = await page.evaluate(() => {
          const out = { overflow: document.documentElement.scrollWidth - window.innerWidth, culprit: '', theme: document.documentElement.getAttribute('data-theme'),
                        unnamed: [], h1: document.querySelectorAll('h1').length, phpError: /(Warning|Notice|Fatal error|Deprecated)<\/b>:|Uncaught /.test(document.body.innerHTML) };
          if (out.overflow > 1) {
            let worst = null, max = window.innerWidth;
            document.querySelectorAll('body *').forEach((el) => {
              const rc = el.getBoundingClientRect();
              if (rc.right > max + 1 && el.offsetParent !== null && getComputedStyle(el).position !== 'fixed') {
                let skip = false; for (let a = el.parentElement; a; a = a.parentElement) { const ox = getComputedStyle(a).overflowX; if (ox === 'auto' || ox === 'scroll' || ox === 'hidden') { skip = true; break; } }
                if (!skip) { max = rc.right; worst = el; }
              }
            });
            if (worst) { out.culprit = worst.tagName.toLowerCase() + (worst.id ? '#' + worst.id : '') + (worst.className && typeof worst.className === 'string' ? '.' + worst.className.trim().split(/\s+/).slice(0, 3).join('.') : ''); }
          }
          const name = (el) => (el.getAttribute('aria-label') || el.getAttribute('title') || el.textContent || '').trim() ||
                               (el.id && document.querySelector('label[for="' + el.id + '"]') ? 'label' : '') || (el.closest('label') ? 'label' : '') ||
                               (el.getAttribute('aria-labelledby') ? 'labelledby' : '') || (el.querySelector('img[alt]') ? 'img' : '') || (el.value && el.type === 'submit' ? el.value : '') ||
                               (el.getAttribute('placeholder') && el.tagName !== 'SELECT' ? 'placeholder' : '');
          document.querySelectorAll('button, a[href], input:not([type=hidden]), select, textarea').forEach((el) => {
            if (el.offsetParent === null) { return; }
            if (!name(el)) { out.unnamed.push(el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') + (el.name ? '[name=' + el.name + ']' : '') + (el.className && typeof el.className === 'string' ? '.' + el.className.trim().split(/\s+/)[0] : '')); }
          });
          out.imgNoAlt = Array.from(document.querySelectorAll('img:not([alt])')).filter((i) => i.offsetParent !== null).length;
          return out;
        });
        if (r.phpError) { add('error', current, 'PHP error text on the page'); }
        if (r.theme !== theme) { add('error', current, `theme is ${r.theme}, expected ${theme}`); }
        if (r.overflow > 1) { add(w >= 768 ? 'error' : 'warning', current, `horizontal page overflow ${r.overflow}px (${r.culprit || 'unknown element'})`); }
        if (w === 1440 && theme === 'light') {
          if (r.unnamed.length) { add('warning', current, `${r.unnamed.length} control(s) without an accessible name: ${r.unnamed.slice(0, 6).join(', ')}`); }
          if (r.imgNoAlt) { add('warning', current, `${r.imgNoAlt} image(s) without alt`); }
          if (r.h1 > 1) { add('warning', current, `${r.h1} h1 elements`); }
        }
        if (AXE && w === 1440) {
          try { axeRecord(p, theme, await axeScan(page)); } catch (e) { add('error', current, 'axe failed: ' + String(e.message || e).slice(0, 200)); }
        }
        if (SHOTS && SHOT_PAGES.has(p) && (w === 1440 || w === 390)) {
          await page.screenshot({ path: path.join(OUT, `${slug(p)}-${theme}-${w}.png`), fullPage: w === 390 ? false : false });
        }
      }
    }
  }
  // The shared confirmation dialog: Escape answers no and returns focus; the confirm button runs the action.
  current = 'confirm-dialog';
  await page.evaluateOnNewDocument(() => { try { localStorage.setItem('opnmgr-theme', 'light'); } catch (e) {} });
  await page.setViewport({ width: 1440, height: 900 });
  await page.goto(BASE + '/ui_showcase.php', { waitUntil: 'networkidle2' });
  await page.click('#sc-confirm');
  await page.waitForSelector('#opnmgr-confirm.show', { timeout: 3000 }).catch(() => add('error', 'confirm', 'dialog did not open'));
  await new Promise((r) => setTimeout(r, 500));
  const cd = await page.evaluate(() => ({ title: document.getElementById('opnmgr-confirm-title').textContent, focusIn: !!document.activeElement.closest('#opnmgr-confirm'),
                                          danger: !!document.querySelector('#opnmgr-confirm [data-role="ok"].btn-danger') }));
  if (cd.title !== 'Delete fw-lab-03?' || !cd.focusIn || !cd.danger) { add('error', 'confirm', 'dialog content or focus wrong: ' + JSON.stringify(cd)); }
  await page.keyboard.press('Escape');
  await new Promise((r) => setTimeout(r, 500));
  const esc = await page.evaluate(() => ({ res: document.getElementById('sc-confirm-result').textContent, focus: document.activeElement.id }));
  if (esc.res !== 'Not confirmed' || esc.focus !== 'sc-confirm') { add('error', 'confirm', 'Escape did not answer no and return focus: ' + JSON.stringify(esc)); }
  await page.click('#sc-confirm');
  await page.waitForSelector('#opnmgr-confirm.show', { timeout: 3000 }).catch(() => {});
  await new Promise((r) => setTimeout(r, 500));   // let the fade-in finish before clicking
  await page.click('#opnmgr-confirm [data-role="ok"]');
  await new Promise((r) => setTimeout(r, 500));
  const okd = await page.evaluate(() => document.getElementById('sc-confirm-result').textContent);
  if (okd !== 'Confirmed') { add('error', 'confirm', 'confirming did not run the action'); }
  if (SHOTS) { await page.click('#sc-confirm'); await new Promise((r) => setTimeout(r, 400)); await page.screenshot({ path: path.join(OUT, 'confirm-dialog-light-1440.png') }); await page.keyboard.press('Escape'); }

  // Collapsed rail and the phone drawer, once each.
  await page.evaluateOnNewDocument(() => { try { localStorage.setItem('opnmgr-theme', 'dark'); localStorage.setItem('opnmgr-sidebar', 'collapsed'); } catch (e) {} });
  await page.setViewport({ width: 1440, height: 900 });
  current = 'rail';
  await page.goto(BASE + '/dashboard.php', { waitUntil: 'networkidle2' });
  const railW = await page.evaluate(() => document.getElementById('sidebar').getBoundingClientRect().width);
  if (Math.round(railW) !== 60) { add('error', 'rail', `collapsed width ${railW}px, expected 60`); }
  await page.click('.nav-group[data-group="security"] .nav-group-toggle');
  const fly = await page.evaluate(() => { const l = document.querySelector('.nav-group[data-group="security"] .nav-items'); return getComputedStyle(l).display + ' ' + (document.activeElement && document.activeElement.closest('.nav-items') ? 'focus-in' : 'no-focus'); });
  if (fly !== 'block focus-in') { add('error', 'rail', 'flyout did not open with focus inside: ' + fly); }
  await page.keyboard.press('Escape');
  if (SHOTS) { await page.screenshot({ path: path.join(OUT, 'rail-collapsed-dark-1440.png') }); }
  await page.evaluateOnNewDocument(() => { try { localStorage.removeItem('opnmgr-sidebar'); } catch (e) {} });
  await page.setViewport({ width: 390, height: 844 });
  current = 'drawer';
  await page.goto(BASE + '/dashboard.php', { waitUntil: 'networkidle2' });
  await page.click('#nav-toggle');
  await new Promise((r) => setTimeout(r, 400));
  const dr = await page.evaluate(() => ({ open: document.documentElement.getAttribute('data-drawer'), role: document.getElementById('sidebar').getAttribute('role'),
                                          inside: !!(document.activeElement && document.activeElement.closest('#sidebar')) }));
  if (dr.open !== 'open' || dr.role !== 'dialog' || !dr.inside) { add('error', 'drawer', 'phone drawer: ' + JSON.stringify(dr)); }
  if (SHOTS) { await page.screenshot({ path: path.join(OUT, 'drawer-dark-390.png') }); }
  await page.keyboard.press('Escape');
  const closed = await page.evaluate(() => document.documentElement.getAttribute('data-drawer') === null && document.activeElement.id === 'nav-toggle');
  if (!closed) { add('error', 'drawer', 'Escape did not close the drawer and return focus to the menu button'); }

  await browser.close();
  const summary = { pages: PAGES.length, widths: WIDTHS, themes: THEMES, views: PAGES.length * WIDTHS.length * THEMES.length,
                    errors: findings.filter((f) => f.level === 'error').length, warnings: findings.filter((f) => f.level === 'warning').length };
  fs.writeFileSync(REPORT, JSON.stringify({ summary, findings }, null, 2));
  if (AXE) {
    const count = (impact) => axeResults.reduce((n, r) => n + r.violations.filter((v) => v.impact === impact).reduce((m, v) => m + v.targets.length, 0), 0);
    const axeSummary = { axe: require('axe-core/package.json').version, views: axeResults.length,
                         nodes: { critical: count('critical'), serious: count('serious'), moderate: count('moderate'), minor: count('minor') },
                         viewsWithViolations: axeResults.filter((r) => r.violations.length).length, exceptions: AXE_EXCEPTIONS.length };
    fs.writeFileSync(AXE_REPORT, JSON.stringify({ summary: axeSummary, results: axeResults }, null, 2) + '\n');
    console.log(JSON.stringify(axeSummary));
  }
  console.log(JSON.stringify(summary));
  findings.filter((f) => f.level === 'error').slice(0, 60).forEach((f) => console.log('ERROR', f.where, '-', f.what));
  process.exit(summary.errors ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(2); });
