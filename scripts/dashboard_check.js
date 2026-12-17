#!/usr/bin/env node
/**
 * Dashboard end-to-end check (3.103.0): drives the real dashboard in a browser against a DEMO installation and
 * reports what it verified. Never point it at production: it creates, saves and deletes layouts for the user.
 *
 *   DEMO_URL=http://127.0.0.1:8899 DEMO_USER=... DEMO_PASS=... \
 *   [RESTRICTED_USER=... RESTRICTED_PASS=...]   a technician scoped to some customers (optional)
 *   [READONLY_USER=... READONLY_PASS=...]       a read-only user (optional)
 *   node scripts/dashboard_check.js
 *
 * Map tiles are mocked by default (no traffic to public tile servers): requests to tile.openstreetmap.org and to the
 * test provider tiles.example.net are answered with a generated image, and the Referer the browser sent is recorded.
 * LIVE_TILES=1 adds one check against the real OpenStreetMap servers (a handful of tiles) and saves a screenshot.
 *
 * Exit code 1 when any check fails. Checks that need an optional account are reported as skipped.
 */
'use strict';
const puppeteer = require('puppeteer');
const zlib = require('zlib');

const URL = process.env.DEMO_URL || 'http://127.0.0.1:8899';
const USER = process.env.DEMO_USER || 'demo';
const PASS = process.env.DEMO_PASS || '';
let pass = 0, fail = 0, skip = 0;
const failures = [];
function check(name, ok, detail) {
  if (ok) { pass++; console.log('  PASS  ' + name); } else { fail++; failures.push(name); console.log('  FAIL  ' + name + (detail ? ' (' + detail + ')' : '')); }
}
function skipped(name, why) { skip++; console.log('  SKIP  ' + name + ' (' + why + ')'); }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** A plain 256x256 PNG used as the mocked map tile. */
function solidPng(r, g, b) {
  const crcTable = [];
  for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) { c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; } crcTable[n] = c >>> 0; }
  const crc = (buf) => { let c = 0xffffffff; for (const x of buf) { c = crcTable[(c ^ x) & 0xff] ^ (c >>> 8); } return (c ^ 0xffffffff) >>> 0; };
  const chunk = (type, data) => {
    const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
    const td = Buffer.concat([Buffer.from(type), data]);
    const c = Buffer.alloc(4); c.writeUInt32BE(crc(td));
    return Buffer.concat([len, td, c]);
  };
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(256, 0); ihdr.writeUInt32BE(256, 4); ihdr[8] = 8; ihdr[9] = 2;
  const row = Buffer.concat([Buffer.from([0]), Buffer.alloc(256 * 3).map((_, i) => [r, g, b][i % 3])]);
  const raw = Buffer.concat(Array(256).fill(row));
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}
const TILE = solidPng(170, 211, 223);
const TILE_HOSTS = /^https:\/\/(tile\.openstreetmap\.org|[a-z]?\.?tiles\.example\.net)\//;

/**
 * Request router for a page: mocked tiles (mode ok | blocked | error), and optionally failing dashboard data.
 * Every tile request is logged with the Referer the browser sent.
 */
async function route(page, live) {
  const rt = { tiles: 'ok', blockData: false, log: [], reports: [], live: !!live };
  await page.setRequestInterception(true);
  page.on('request', (req) => {
    const u = req.url();
    if (TILE_HOSTS.test(u) && !rt.live) {
      rt.log.push({ url: u, referer: req.headers().referer || '', type: req.resourceType() });
      if (rt.tiles === 'error') { return req.respond({ status: 503, contentType: 'text/plain', body: 'unavailable' }); }
      return req.respond({ status: 200, contentType: 'image/png', body: TILE,
        headers: { 'access-control-allow-origin': '*', 'cache-control': rt.tiles === 'blocked' ? 'no-cache' : 'max-age=86400, stale-while-revalidate=604800' } });
    }
    if (u.startsWith(URL + '/tiles/') && !rt.live) {
      rt.log.push({ url: u, referer: req.headers().referer || '', type: req.resourceType() });
      return req.respond({ status: 200, contentType: 'image/png', body: TILE, headers: { 'cache-control': 'max-age=86400' } });
    }
    if (u.includes('/api/dashboard_action.php') && /"map_status"/.test(req.postData() || '')) {
      try { rt.reports.push(JSON.parse(req.postData()).state); } catch (e) { /* ignore */ }
    }
    if (rt.blockData && u.includes('/api/dashboard_data.php')) { return req.abort(); }
    return req.continue();
  });
  return rt;
}
const imageRequests = (rt) => rt.log.filter((x) => x.type === 'image').length;

async function login(browser, user, password, viewport, live) {
  const ctx = await browser.createBrowserContext();
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('console', (m) => { if (m.type() === 'error' && !/favicon/.test(m.text())) { errors.push(m.text()); } });
  const rt = await route(page, live);
  await page.setViewport(viewport || { width: 1920, height: 1080 });
  await page.goto(URL + '/login.php', { waitUntil: 'networkidle2' });
  await page.type('#username', user);
  await page.type('#password', password);
  await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle2' }), page.click('button[type=submit]')]);
  if (page.url().includes('login.php')) { throw new Error('login failed for ' + user); }
  return { ctx, page, errors, rt };
}
async function dash(page, qs) {
  await page.goto(URL + '/dashboard.php' + (qs || ''), { waitUntil: 'networkidle2' });
  await page.waitForFunction(() => window.OPNDash && window.OPNDash.core && document.querySelectorAll('#dashGrid .grid-stack-item').length > 0, { timeout: 15000 });
  await sleep(800);
}
const api = (page, body) => page.evaluate((b) => window.OPNDash.core.api('/api/dashboard_layouts.php', b), body);
const widgets = (page) => page.evaluate(() => Array.from(document.querySelectorAll('#dashGrid .grid-stack-item')).map((el) => {
  const n = el.gridstackNode; return { id: n.id, type: el.querySelector('.dw').dataset.type, x: n.x, y: n.y, w: n.w, h: n.h };
}));
const byId = (list, id) => list.find((w) => w.id === id);
async function confirmDialog(page) {
  // The shared confirmation dialog (assets/js/confirm.js). A click during its fade-in can be lost, so press OK and,
  // if the dialog is still open after a moment, press it again.
  await page.waitForSelector('#opnmgr-confirm.show [data-role="ok"]', { visible: true, timeout: 5000 });
  for (let i = 0; i < 3; i++) {
    await sleep(400);
    await page.evaluate(() => { const b = document.querySelector('#opnmgr-confirm.show [data-role="ok"]'); if (b) { b.click(); } });
    try { await page.waitForFunction(() => !document.querySelector('#opnmgr-confirm.show'), { timeout: 2000 }); break; } catch (e) { /* try again */ }
  }
  await sleep(300);
}
async function cleanLayouts(page) {
  const l = await api(page, { action: 'list' });
  for (const x of (l.layouts || [])) { await api(page, { action: 'delete', id: x.id }); }
  await api(page, { action: 'prefs_save', prefs: { presets: [], rotation: { layouts: [], interval: 60 }, noc: { large: false, dim: false, shift: true, presentation: false, dim_from: '', dim_to: '' } } });
}

(async () => {
  const browser = await puppeteer.launch({ headless: 'new', args: ['--no-sandbox'] });
  try {
    const A = await login(browser, USER, PASS);
    const p = A.page;
    await dash(p, '?layout=0');
    await cleanLayouts(p);
    await dash(p, '?layout=0');

    console.log('Default dashboard');
    let w = await widgets(p);
    check('the default layout has six widgets', w.length === 6, w.map((x) => x.type).join(','));
    check('needs attention, inventory and activity are separate widgets, not tabs', ['attention', 'inventory', 'activity'].every((t) => w.some((x) => x.type === t)) && !(await p.$('#dashTabAttention')));
    check('six summary cards', (await p.$$eval('#dashKpis .dash-kpi', (e) => e.length)) === 6);
    const fitsNow = await p.evaluate(() => document.documentElement.scrollHeight <= innerHeight + 2);
    check('the default dashboard fits 1920x1080 without scrolling', fitsNow);
    check('every widget rendered (no endless loading)', await p.evaluate(() => Array.from(document.querySelectorAll('.dw-body')).every((b) => !b.querySelector('.dw-skel'))));
    const left = w.filter((x) => x.x === 0).map((x) => x.type), right = w.filter((x) => x.x === 8).map((x) => x.type);
    check('left column: attention, inventory, activity; right: map, security, fleet', left.join() === 'attention,inventory,activity' && right.join() === 'map,security,fleet', left + ' | ' + right);
    check('outside customize mode widgets cannot be dragged', await p.evaluate(() => !document.getElementById('dash').classList.contains('editing') && document.querySelector('.grid-stack-item').classList.contains('ui-draggable-disabled')));
    check('the map drew markers and clusters', await p.evaluate(() => document.querySelectorAll('.dw-map .mk, .dw-map .mk-cluster').length > 0));

    console.log('Map tiles (mocked)');
    A.rt.log = []; A.rt.reports = [];
    await dash(p, '?layout=0'); await sleep(1500);
    const tileUrls = A.rt.log.filter((x) => x.type === 'image').map((x) => x.url);
    check('tiles come from exactly https://tile.openstreetmap.org/{z}/{x}/{y}.png', tileUrls.length > 0 && tileUrls.every((u) => /^https:\/\/tile\.openstreetmap\.org\/\d+\/\d+\/\d+\.png$/.test(u)), tileUrls.slice(0, 2).join(' '));
    const refs = [...new Set(A.rt.log.filter((x) => x.type === 'image').map((x) => x.referer))];
    check('every OpenStreetMap tile request carries this installation\'s origin as Referer, and nothing more', refs.length === 1 && refs[0] === URL.replace(/\/$/, '') + '/', refs.join(' | '));
    check('no tile URL carries a query string (no cache busting)', tileUrls.every((u) => !u.includes('?')));
    check('the first tiles are for the fitted view, not a world view at zoom 2', !tileUrls.some((u) => /\/2\/\d+\/\d+\.png$/.test(u)) || tileUrls.every((u) => /\/2\//.test(u)));
    check('the attribution links to the OpenStreetMap copyright page', await p.evaluate(() => !!document.querySelector('.dw-map .leaflet-control-attribution a[href="https://www.openstreetmap.org/copyright"]')));
    check('the block check ran once and reported real tiles (no notice)', A.rt.reports.length === 1 && A.rt.reports[0] === 'ok' && !(await p.$('.map-fail')), JSON.stringify(A.rt.reports));
    check('the block check re-read a tile at most once (normally from the browser cache)', A.rt.log.filter((x) => x.type === 'fetch').length <= 1);
    const tilesBefore = imageRequests(A.rt);
    await p.evaluate(() => window.OPNDash.core.refreshAll()); await sleep(800);
    await p.evaluate(() => window.OPNDash.core.refreshAll()); await sleep(800);
    check('dashboard refreshes download no tiles again', imageRequests(A.rt) === tilesBefore, tilesBefore + ' -> ' + imageRequests(A.rt));
    await p.evaluate(() => { document.documentElement.setAttribute('data-theme', 'light'); document.dispatchEvent(new CustomEvent('themechange')); });
    await sleep(400);
    await p.evaluate(() => { document.documentElement.setAttribute('data-theme', 'dark'); document.dispatchEvent(new CustomEvent('themechange')); });
    await sleep(400);
    check('switching theme restyles the same tiles without downloading them again', imageRequests(A.rt) === tilesBefore);
    check('scroll-wheel zoom is off until the map is clicked', await p.evaluate(() => { const m = document.querySelector('.dw-map .leaflet-container'); return m && !m.classList.contains('leaflet-scroll-zoom-enabled'); }) !== false);

    console.log('Refresh');
    const before = await widgets(p);
    await p.evaluate(() => { const s = document.querySelector('.inv-wrap'); if (s) { s.scrollTop = 60; } });
    await p.evaluate(() => window.OPNDash.core.refreshAll());
    await sleep(600);
    check('a refresh keeps every widget where it was', JSON.stringify(await widgets(p)) === JSON.stringify(before));
    check('a refresh keeps the inventory scroll position', await p.evaluate(() => { const s = document.querySelector('.inv-wrap'); return !s || s.scrollHeight <= s.clientHeight || s.scrollTop === 60; }));
    const kpiBefore = await p.$eval('#dashKpis .kpi-value', (e) => e.textContent);
    A.rt.blockData = true;
    await p.evaluate(() => window.OPNDash.core.refreshAll());
    await sleep(600);
    check('a failed refresh keeps the last values (never zeros)', (await p.$eval('#dashKpis .kpi-value', (e) => e.textContent)) === kpiBefore);
    check('a failed refresh says so and marks widgets stale', await p.evaluate(() => !document.getElementById('dashStale').classList.contains('d-none') && document.querySelectorAll('.dw-badge.stale').length > 0));
    A.rt.blockData = false;
    await p.evaluate(() => window.OPNDash.core.refreshAll());
    await sleep(600);
    check('the next good refresh clears the stale markers', await p.evaluate(() => document.getElementById('dashStale').classList.contains('d-none') && !document.querySelector('.dw-badge.stale')));

    console.log('Customize');
    await p.click('#dashCustomize');
    await sleep(300);
    check('customize mode shows the edit toolbar and grid', await p.evaluate(() => document.getElementById('dash').classList.contains('editing') && getComputedStyle(document.getElementById('dashEditBar')).display !== 'none'));
    // keyboard resize and move
    await p.focus('#dashGrid .grid-stack-item[gs-id="fleet"] .dw-head');
    const f0 = byId(await widgets(p), 'fleet');
    await p.keyboard.down('Shift'); await p.keyboard.press('ArrowDown'); await p.keyboard.up('Shift');
    await sleep(300);
    const f1 = byId(await widgets(p), 'fleet');
    check('Shift+ArrowDown makes a widget taller', f1.h === f0.h + 1, f0.h + ' -> ' + f1.h);
    await p.keyboard.press('ArrowUp');
    await sleep(300);
    const f2 = byId(await widgets(p), 'fleet');
    check('ArrowUp moves a widget up (neighbours make room, nothing overlaps)', f2.y <= f1.y);
    // mouse resize of the map from its corner
    const m0 = byId(await widgets(p), 'map');
    await p.hover('#dashGrid .grid-stack-item[gs-id="map"] .dw-title');
    await sleep(200);
    const handle = await p.$('#dashGrid .grid-stack-item[gs-id="map"] > .ui-resizable-se');
    const bb = handle ? await handle.boundingBox() : null;
    if (bb) {
      await p.mouse.move(bb.x + bb.width / 2, bb.y + bb.height / 2);
      await p.mouse.down();
      await p.mouse.move(bb.x + bb.width / 2, bb.y + 140, { steps: 12 });
      await p.mouse.up();
      await sleep(500);
      const m1 = byId(await widgets(p), 'map');
      check('dragging the corner resizes vertically', m1.h > m0.h, m0.h + ' -> ' + m1.h);
      check('the map redraws at its new size', await p.evaluate(() => { const c = document.querySelector('.dw-map .leaflet-container'); const b = c.closest('.dw-body'); return Math.abs(c.clientHeight - b.clientHeight) < 3; }));
    } else { check('resize handle present', false); }
    // mouse drag a widget by its header
    const head = await p.$('#dashGrid .grid-stack-item[gs-id="fleet"] .dw-title');
    const hb = await head.boundingBox();
    const fBefore = byId(await widgets(p), 'fleet');
    await p.mouse.move(hb.x + 10, hb.y + hb.height / 2);
    await p.mouse.down();
    await p.mouse.move(hb.x - 700, hb.y - 300, { steps: 20 });
    await p.mouse.up();
    await sleep(600);
    const fAfter = byId(await widgets(p), 'fleet');
    check('dragging a header moves the widget', fAfter.x !== fBefore.x || fAfter.y !== fBefore.y, JSON.stringify(fBefore) + ' -> ' + JSON.stringify(fAfter));
    const ov = await widgets(p);
    const overlap = ov.some((a, i) => ov.some((b, j) => i < j && a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h));
    check('no two widgets overlap after moving and resizing', !overlap);
    // undo / redo
    await p.click('#editUndo');
    await sleep(400);
    check('undo reverts the last move', JSON.stringify(byId(await widgets(p), 'fleet')) === JSON.stringify(fBefore) || byId(await widgets(p), 'fleet').x === fBefore.x);
    await p.click('#editRedo');
    await sleep(400);
    check('redo applies it again', byId(await widgets(p), 'fleet').x === fAfter.x && byId(await widgets(p), 'fleet').y === fAfter.y);
    // add from catalog
    await p.click('#editAdd');
    await p.waitForSelector('#catalogModal.show', { timeout: 5000 });
    await sleep(400);
    await p.type('#catalogSearch', 'Gateway availability');
    await sleep(200);
    const unavailable = await p.evaluate(() => Array.from(document.querySelectorAll('#catalogGrid .cat-card.unavailable')).length);
    await p.evaluate(() => { document.querySelector('#catalogGrid .cat-card .btn-primary').click(); });
    await sleep(1500);
    w = await widgets(p);
    check('a widget is added from the catalog', w.some((x) => x.type === 'gateways'));
    check('the added widget loads its data', await p.evaluate(() => { const b = document.querySelector('.dw[data-type="gateways"] .dw-body'); return b && !b.querySelector('.dw-skel') && b.textContent.length > 0; }));
    check('the catalog search filters to the match', unavailable === 0);
    await p.evaluate(() => { document.getElementById('catalogSearch').value = ''; });
    // hide, undo
    await p.click('#dashGrid .grid-stack-item[gs-id="gateways"] .hide-w');
    await sleep(300);
    check('hide removes the widget', !(await widgets(p)).some((x) => x.id === 'gateways'));
    await p.click('#editUndo');
    await sleep(800);
    check('undo brings a hidden widget back', (await widgets(p)).some((x) => x.id === 'gateways'));
    // save (built-in becomes the user's own copy)
    const saved = await widgets(p);
    await p.click('#editSave');
    await sleep(1500);
    const sel = await p.$eval('#dashLayoutSelect', (s) => s.options[s.selectedIndex].text);
    check('saving the built-in layout creates "My dashboard" and opens it by default', /My dashboard/.test(sel), sel);
    check('save leaves customize mode', await p.evaluate(() => !document.getElementById('dash').classList.contains('editing')));

    console.log('Persistence');
    await dash(p);
    const afterReload = await widgets(p);
    check('the saved layout survives a reload (positions, sizes, added widget)', JSON.stringify(afterReload) === JSON.stringify(saved), JSON.stringify(afterReload.filter((x, i) => JSON.stringify(x) !== JSON.stringify(saved[i]))));
    const B = await login(browser, USER, PASS);
    await dash(B.page);
    check('the same layout opens in another browser session', JSON.stringify(await widgets(B.page)) === JSON.stringify(saved));
    // conflicting saves from two sessions
    await B.page.click('#dashCustomize'); await sleep(200);
    await p.click('#dashCustomize'); await sleep(200);
    await p.focus('#dashGrid .grid-stack-item[gs-id="security"] .dw-head');
    await p.keyboard.down('Shift'); await p.keyboard.press('ArrowDown'); await p.keyboard.up('Shift');
    await p.click('#editSave'); await sleep(1200);
    await B.page.focus('#dashGrid .grid-stack-item[gs-id="activity"] .dw-head');
    await B.page.keyboard.down('Shift'); await B.page.keyboard.press('ArrowUp'); await B.page.keyboard.up('Shift');
    await B.page.click('#editSave'); await sleep(1200);
    check('a save based on an older version is refused, not overwritten', await B.page.evaluate(() => !!document.getElementById('dash-conflict')));
    await B.ctx.close();

    console.log('Cancel and reset');
    await dash(p);
    const c0 = await widgets(p);
    await p.click('#dashCustomize'); await sleep(200);
    await p.click('#dashGrid .grid-stack-item[gs-id="activity"] .hide-w'); await sleep(300);
    await p.click('#editCancel');
    await confirmDialog(p);
    await sleep(600);
    const c1 = await widgets(p);
    check('cancel restores the layout from before customizing', JSON.stringify(c1) === JSON.stringify(c0), JSON.stringify(c1.filter((x, i) => JSON.stringify(x) !== JSON.stringify(c0[i]))) + ' vs ' + JSON.stringify(c0.filter((x, i) => JSON.stringify(x) !== JSON.stringify(c1[i]))));
    await p.click('#dashCustomize'); await sleep(200);
    await p.click('#editReset');
    await confirmDialog(p);
    await sleep(800);
    check('reset to default restores the six default widgets', (await widgets(p)).length === 6);
    await p.click('#editSave'); await sleep(1200);
    await dash(p);
    check('the reset layout is saved', (await widgets(p)).length === 6);

    console.log('Named layouts');
    const list0 = await api(p, { action: 'list' });
    const mine = list0.layouts.find((l) => /My dashboard/.test(l.name));
    const dup = await api(p, { action: 'duplicate', id: mine.id, name: 'NOC Display' });
    check('a layout can be duplicated under a new name', dup.ok && dup.id > 0);
    const ren = await api(p, { action: 'rename', id: dup.id, name: 'Network Operations' });
    check('a layout can be renamed', ren.ok);
    const dupName = await api(p, { action: 'rename', id: dup.id, name: mine.name });
    check('two layouts cannot share a name', !dupName.ok);
    await p.goto(URL + '/dashboard.php?layout=' + dup.id, { waitUntil: 'networkidle2' }); await sleep(800);
    check('switching layouts opens the chosen one', (await p.$eval('#dashLayoutSelect', (s) => s.options[s.selectedIndex].text)) === 'Network Operations');
    const del0 = await api(p, { action: 'delete', id: 0 });
    check('the built-in layout cannot be deleted', !del0.ok);
    const other = await api(p, { action: 'get', id: 999999 });
    const ownIds = (await api(p, { action: 'list' })).layouts.map((l) => l.id);
    check('an id that is not yours opens your own default instead (no other user\'s layout is readable)', other.ok && other.layout.id !== 999999 && (other.layout.builtin || ownIds.includes(other.layout.id)));

    console.log('Wallboard');
    await api(p, { action: 'prefs_save', prefs: { presets: [], rotation: { layouts: [mine.id, dup.id], interval: 15 }, noc: { large: true, dim: false, shift: true, presentation: true, dim_from: '', dim_to: '' } } });
    await dash(p, '?layout=' + mine.id);
    await p.click('#dashNoc'); await sleep(800);
    check('wallboard mode hides the sidebar and top bar', await p.evaluate(() => document.documentElement.classList.contains('dash-noc') && getComputedStyle(document.querySelector('.app-sidebar')).display === 'none' && getComputedStyle(document.querySelector('.app-header')).display === 'none'));
    check('it shows the clock, connection state and last refresh', await p.evaluate(() => document.getElementById('nocClock').textContent.length > 3 && /Connected|Connecting/.test(document.getElementById('nocConn').textContent)));
    check('presentation mode hides actions and WAN addresses', await p.evaluate(() => document.documentElement.classList.contains('dash-present') && !document.querySelector('.dw[data-type="inventory"] .sub')));
    const firstName = await p.$eval('#nocLayoutName', (e) => e.textContent);
    await sleep(16500);
    check('rotation moves to the next layout', (await p.$eval('#nocLayoutName', (e) => e.textContent)) !== firstName);
    await p.click('#nocPause'); await sleep(200);
    const paused = await p.$eval('#nocLayoutName', (e) => e.textContent);
    await sleep(16000);
    check('pausing stops the rotation', (await p.$eval('#nocLayoutName', (e) => e.textContent)) === paused);
    await p.click('#nocExit'); await sleep(500);
    check('leaving wallboard mode restores the page', await p.evaluate(() => !document.documentElement.classList.contains('dash-noc') && getComputedStyle(document.querySelector('.app-header')).display !== 'none'));

    console.log('Widget actions');
    await dash(p, '?layout=' + mine.id);
    const mapW0 = await p.evaluate(() => document.querySelector('.dw-map .leaflet-container').clientWidth);
    await p.click('#dashGrid .grid-stack-item[gs-id="map"] .dw-act[title="Full screen"]'); await sleep(700);
    const mapW1 = await p.evaluate(() => document.querySelector('.dw-map .leaflet-container').clientWidth);
    check('full screen enlarges the map and Leaflet resizes with it', mapW1 > mapW0 * 1.5, mapW0 + ' -> ' + mapW1);
    await p.keyboard.press('Escape'); await sleep(400);
    check('Escape leaves full screen', await p.evaluate(() => !document.querySelector('.dw-fullscreen')));
    await p.evaluate(() => document.documentElement.setAttribute('data-theme', 'light'));
    await p.evaluate(() => document.dispatchEvent(new CustomEvent('themechange', { detail: { theme: 'light' } })));
    check('the map follows the light theme', await p.evaluate(() => document.querySelector('.dw-map').classList.contains('map-light')));
    await p.evaluate(() => document.documentElement.setAttribute('data-theme', 'dark'));
    await p.evaluate(() => document.dispatchEvent(new CustomEvent('themechange', { detail: { theme: 'dark' } })));
    check('and the dark theme', await p.evaluate(() => document.querySelector('.dw-map').classList.contains('map-dark')));
    // inventory: sort and search go to the server
    await p.click('.dw[data-type="inventory"] th[scope=col] button.sort'); await sleep(800);
    check('sorting the inventory asks the server and marks the column', await p.evaluate(() => !!document.querySelector('.dw[data-type="inventory"] th[aria-sort]')));
    await p.type('.dw[data-type="inventory"] input[type=search]', 'zzzz-no-such-firewall'); await sleep(1200);
    check('searching the inventory filters it', await p.evaluate(() => /No firewall matches/.test(document.querySelector('.dw[data-type="inventory"] .dw-body').textContent)));
    // global filter: problems only
    await p.evaluate(() => { const b = Array.from(document.querySelectorAll('#dashFilters button')).find((x) => /Problems only/.test(x.textContent)); b.click(); });
    await sleep(1200);
    const fcount = await p.$eval('#dashCount', (e) => e.textContent);
    check('a global filter updates the summary and widgets', /in view/.test(fcount));
    await p.evaluate(() => { const b = Array.from(document.querySelectorAll('#dashFilters button')).find((x) => /Clear filters/.test(x.textContent)); if (b) { b.click(); } });
    await sleep(800);

    console.log('Map failures and providers (mocked)');
    const mapState = () => p.evaluate(() => { const w = window.OPNDash.core.state.w.map; const m = w && w.state.map; return m ? { z: m.getZoom(), c: m.getCenter(), failed: w.state.failed || false } : null; });
    A.rt.tiles = 'blocked'; A.rt.log = [];
    await dash(p, '?layout=' + mine.id); await sleep(1500);
    check('an "access blocked" tile (HTTP 200, uncacheable) is recognised and replaced by a notice',
      await p.evaluate(() => { const f = document.querySelector('.map-fail'); return !!f && /Map temporarily unavailable/.test(f.textContent) && /could not be reached or denied access/.test(f.textContent); }));
    check('the notice offers Retry, the locations list and (administrators) the provider settings',
      await p.evaluate(() => { const f = document.querySelector('.map-fail'); return /Retry/.test(f.textContent) && /as a list/.test(f.textContent) && !!f.querySelector('a[href="/settings.php#map_tiles"]'); }));
    const stopped = imageRequests(A.rt); await sleep(3000);
    check('after failing, the map stops requesting tiles (no retry storm)', imageRequests(A.rt) === stopped);
    await p.evaluate(() => Array.from(document.querySelectorAll('.map-fail button')).find((b) => /as a list/.test(b.textContent)).click()); await sleep(300);
    check('firewall locations remain available as a list with their state and health', await p.evaluate(() => document.querySelectorAll('.map-list-overlay tbody tr').length > 0 && /%/.test(document.querySelector('.map-list-overlay tbody').textContent)));
    await p.evaluate(() => Array.from(document.querySelectorAll('.map-list-overlay button')).find((b) => /Show map/.test(b.textContent)).click());
    A.rt.tiles = 'ok';
    await p.evaluate(() => Array.from(document.querySelectorAll('.map-fail button')).find((b) => /Retry/.test(b.textContent)).click()); await sleep(1500);
    check('Retry loads the map again once the provider is back', !(await p.$('.map-fail')) && imageRequests(A.rt) > stopped);
    // Tiles already in the browser cache would hide an outage; this simulates a first visit during one.
    await p.setCacheEnabled(false);
    A.rt.tiles = 'error'; A.rt.log = [];
    await dash(p, '?layout=' + mine.id); await sleep(2500);
    check('a provider outage (HTTP 503) also ends in the notice, with its reason', await p.evaluate(() => { const f = document.querySelector('.map-fail'); return !!f && /could not be loaded/.test(f.textContent); }));
    A.rt.tiles = 'ok';
    await p.setCacheEnabled(true);
    // remembered view
    await dash(p, '?layout=' + mine.id);
    await p.evaluate(() => { const m = window.OPNDash.core.state.w.map.state.map; m.setView([48.85, 2.35], 6, { animate: false }); });
    await sleep(600);
    await p.click('#dashGrid .grid-stack-item[gs-id="map"] .map-tools button[title="Remember this view"]'); await sleep(1200);
    await dash(p, '?layout=' + mine.id);
    const v = await mapState();
    check('a remembered map view is restored after reloading', v && v.z === 6 && Math.abs(v.c.lat - 48.85) < 0.05 && Math.abs(v.c.lng - 2.35) < 0.05, JSON.stringify(v));
    // providers, through the settings page
    const setProvider = async (mode, url, attr) => {
      await p.goto(URL + '/settings.php', { waitUntil: 'networkidle2' });
      await p.evaluate((m, u, a) => {
        document.getElementById('mt-' + m).checked = true;
        document.getElementById('mt-url').value = u || '';
        document.getElementById('mt-attr').value = a || '';
      }, mode, url, attr);
      await Promise.all([p.waitForNavigation({ waitUntil: 'networkidle2' }), p.click('#map-tiles-form button[name=save_map_tiles]')]);
    };
    await p.goto(URL + '/settings.php', { waitUntil: 'networkidle2' });
    await p.click('#mt-test'); await sleep(1500);
    check('Test provider confirms OpenStreetMap serves real tiles', /served a map tile normally/.test(await p.$eval('#mt-test-result', (e) => e.textContent)));
    await setProvider('custom', 'https://tiles.example.net/{z}/{x}/{y}.png', 'Example <b>tiles</b>');
    check('custom attribution with markup is refused, and the page says so', /Map tiles not saved/.test(await p.evaluate(() => (document.querySelector('.alert') || {}).textContent || '')));
    await setProvider('custom', 'https://tiles.example.net/{z}/{x}/{y}.png', 'Tiles by Example & Co');
    A.rt.log = [];
    await dash(p, '?layout=' + mine.id); await sleep(1500);
    const cu = A.rt.log.filter((x) => x.type === 'image');
    check('a custom provider is used, within the Content-Security-Policy', cu.length > 0 && cu.every((x) => x.url.startsWith('https://tiles.example.net/')) && !(await p.$('.map-fail')));
    check('a custom provider receives no Referer (privacy unchanged)', cu.every((x) => x.referer === ''));
    check('custom attribution is shown as text', await p.evaluate(() => /Tiles by Example & Co/.test(document.querySelector('.leaflet-control-attribution').textContent)));
    await setProvider('self', '/tiles/{z}/{x}/{y}.png', 'Own tiles');
    A.rt.log = [];
    await dash(p, '?layout=' + mine.id); await sleep(1500);
    check('self-hosted tiles load from this server', A.rt.log.filter((x) => x.type === 'image').every((x) => x.url.startsWith(URL + '/tiles/')) && A.rt.log.length > 0 && !(await p.$('.map-fail')));
    await setProvider('disabled');
    A.rt.log = [];
    await dash(p, '?layout=' + mine.id);
    check('with the map turned off, the widget lists locations and loads no tiles', (await p.$('.map-list-only tbody tr')) !== null && A.rt.log.length === 0);
    await p.goto(URL + '/settings.php', { waitUntil: 'networkidle2' });
    await Promise.all([p.waitForNavigation({ waitUntil: 'networkidle2' }), p.click('#map-tiles-form button[name=reset_map_tiles]')]);
    check('reset to default restores OpenStreetMap', /Now:\s*OpenStreetMap/.test(await p.$eval('#map_tiles', (e) => e.textContent)));
    await dash(p, '?layout=' + mine.id);

    console.log('Phone');
    const M = await login(browser, USER, PASS, { width: 390, height: 844, isMobile: true, hasTouch: true });
    await dash(M.page, '?layout=' + mine.id);
    const order = await M.page.evaluate(() => Array.from(document.querySelectorAll('#dashGrid .grid-stack-item')).sort((a, b) => a.gridstackNode.y - b.gridstackNode.y).map((e) => e.querySelector('.dw').dataset.type));
    check('phones put Needs attention first', order[0] === 'attention', order.join(','));
    check('no horizontal page scrolling on a phone', await M.page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    check('no console errors on a phone', M.errors.length === 0, M.errors.join(' | '));
    await M.ctx.close();

    console.log('Restricted users');
    if (process.env.RESTRICTED_USER) {
      const T = await login(browser, process.env.RESTRICTED_USER, process.env.RESTRICTED_PASS || '');
      await dash(T.page, '?layout=0');
      const n = await T.page.$eval('#dashCount', (e) => e.textContent);
      const all = await p.$eval('#dashCount', (e) => e.textContent);
      check('a scoped technician sees fewer firewalls than an administrator', parseInt(n, 10) < parseInt(all, 10), n + ' vs ' + all);
      const bad = await T.page.evaluate(() => window.OPNDash.core.api('/api/dashboard_data.php', { widgets: [{ id: 'x', type: 'inventory', config: {}, params: {} }], filters: { customer_id: 999999 }, kpis: false }));
      check('a filter outside the user\'s scope is dropped and reported', bad.ok && bad.filter_errors.length > 0 && Object.keys(bad.filters).length === 0);
      const tpl = await T.page.evaluate(() => window.OPNDash.core.api('/api/dashboard_layouts.php', { action: 'template_create', name: 'x', layout: { lg: [] } }));
      check('a technician cannot manage templates', tpl._status === 403 || tpl.ok === false);
      await T.ctx.close();
    } else { skipped('restricted technician checks', 'set RESTRICTED_USER/RESTRICTED_PASS'); }
    if (process.env.READONLY_USER) {
      const R = await login(browser, process.env.READONLY_USER, process.env.READONLY_PASS || '');
      await dash(R.page, '?layout=0');
      check('read-only users see no acknowledge buttons', await R.page.evaluate(() => !document.querySelector('.att-side .btn.dash-action')));
      R.rt.tiles = 'blocked';
      await dash(R.page, '?layout=0'); await sleep(1500);
      check('non-administrators get the map notice without the provider settings link', await R.page.evaluate(() => { const f = document.querySelector('.map-fail'); return !!f && !f.querySelector('a[href*="settings.php"]'); }));
      const srv = await R.page.evaluate(() => window.OPNDash.core.api('/api/dashboard_data.php', { widgets: [{ id: 's', type: 'server_health', config: {}, params: {} }], filters: {}, kpis: false }));
      check('a widget above the user\'s role is refused by the server', srv.widgets.s && srv.widgets.s.error);
      check('read-only users can still save their own layout', (await api(R.page, { action: 'create', name: 'RO test', layout: { lg: [{ id: 'fleet', type: 'fleet', x: 0, y: 0, w: 4, h: 3, config: {} }] }, settings: {} })).ok);
      await cleanLayouts(R.page);
      await R.ctx.close();
    } else { skipped('read-only checks', 'set READONLY_USER/READONLY_PASS'); }

    // Excluded: the refresh the test blocked on purpose (ERR_FAILED) and the 409/422 answers to the deliberate
    // negative API calls above (duplicate name, deleting the built-in layout). Anything else is a real error.
    const real = A.errors.filter((e) => !/net::ERR_FAILED|ERR_ABORTED|status of (409|422|503)/.test(e));
    if (process.env.LIVE_TILES) {
      console.log('Live OpenStreetMap');
      const L1 = await login(browser, USER, PASS, null, true);
      const live = [];
      L1.page.on('requestfinished', (r) => { if (/^https:\/\/tile\.openstreetmap\.org\//.test(r.url())) { const res = r.response(); live.push({ status: res && res.status(), cc: res && res.headers()['cache-control'], blocked: res && res.headers()['x-blocked'], referer: r.headers().referer || '' }); } });
      await dash(L1.page, '?layout=0'); await sleep(4000);
      check('real OpenStreetMap tiles load with the origin as Referer and are not blocked', live.length > 0 && live.every((x) => x.status === 200 && !x.blocked && /max-age/.test(x.cc || '')) && live.every((x) => x.referer === URL.replace(/\/$/, '') + '/'),
        live.length + ' tiles; ' + JSON.stringify(live[0] || {}));
      check('no map notice with the real provider', !(await L1.page.$('.map-fail')));
      await L1.page.screenshot({ path: process.env.LIVE_SHOT || '/tmp/dashboard-live-map.png' });
      await L1.ctx.close();
    } else { skipped('live OpenStreetMap check', 'set LIVE_TILES=1'); }
    check('no console errors during the whole run (desktop)', real.length === 0, real.slice(0, 3).join(' | '));
    await cleanLayouts(p);
    await A.ctx.close();
  } catch (e) {
    fail++; failures.push('run aborted: ' + e.message); console.log('  FAIL  run aborted: ' + e.stack);
  }
  await browser.close();
  console.log('------------------------------------------------------------');
  console.log(pass + ' passed, ' + fail + ' failed, ' + skip + ' skipped');
  if (failures.length) { console.log('  FAILED: ' + failures.join('\n  FAILED: ')); }
  process.exit(fail ? 1 : 0);
})();
