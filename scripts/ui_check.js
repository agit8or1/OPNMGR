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
 *   UI_WIDTHS  default 1920,1440,1366,1024,768,390,360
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
  '/add_firewall_page.php', '/manage_tags_ui.php', '/fleet_updates.php', '/bulk_operations.php', '/customer_checks.php', '/platform_compatibility.php',
  '/alerts.php', '/alert_history.php', '/incidents.php', '/maintenance.php', '/firewall_health.php', '/config_drift.php', '/config_search.php',
  '/customer_reports.php', '/audit_log.php', '/network_tools.php', '/vpn_topology.php', '/policy_templates.php',
  '/security_center.php', '/security_reputation.php', '/security_geo.php', '/security_feeds.php', '/security_scan.php', '/security_lookup.php?q=198.51.100.7',
  '/users.php', '/integrations.php', '/connected_applications.php', '/settings.php', '/settings_tasks.php', '/logs.php', '/admin_queue.php',
  '/about.php', '/profile.php', '/twofactor_setup.php', '/ui_showcase.php',
  '/firewall_view.php?id=4', '/ai_reports.php', '/ai_settings.php', '/system_backup.php', '/system_update.php', '/nginx_logs.php',
  '/package_builder.php', '/fail2ban.php', '/smtp_settings.php', '/branding.php', '/health_monitor.php', '/approved_commands.php',
].join(',')).split(',');
const SHOT_PAGES = new Set(['/dashboard.php', '/firewalls.php', '/firewall_details.php?id=4', '/customers.php', '/incidents.php',
  '/security_center.php', '/security_reputation.php', '/security_geo.php', '/ui_showcase.php', '/firewall_edit.php?id=4', '/ai_reports.php',
  '/security_scan.php']);

const slug = (p) => p.replace(/^\//, '').replace(/\.php/, '').replace(/[^a-z0-9]+/gi, '-').replace(/-+$/, '') || 'root';

(async () => {
  const browser = await puppeteer.launch({ headless: true, args: ['--no-sandbox'] });
  const page = await browser.newPage();
  const findings = [];
  const add = (level, where, what) => findings.push({ level, where, what });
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
    }
  }
  await anon.close();

  for (const p of PAGES) {
    for (const theme of THEMES) {
      await page.evaluateOnNewDocument((t) => { try { localStorage.setItem('opnmgr-theme', t); localStorage.removeItem('opnmgr-sidebar'); } catch (e) {} }, theme);
      for (const w of WIDTHS) {
        current = `${p} ${theme} ${w}`;
        await page.setViewport({ width: w, height: w < 768 ? 844 : 900 });
        let resp;
        try {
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
  console.log(JSON.stringify(summary));
  findings.filter((f) => f.level === 'error').slice(0, 60).forEach((f) => console.log('ERROR', f.where, '-', f.what));
  process.exit(summary.errors ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(2); });
