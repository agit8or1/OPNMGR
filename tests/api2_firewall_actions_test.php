<?php
/**
 * api/ coverage, second pass: per-firewall actions - alerts toggle, agent reset, wake, location, reverse proxy removal,
 * firmware update requests (trigger_update, update_firewall), the verified agent update, and the dashboard layouts API.
 *
 * Run with: tests/lib/make_test_db.sh opnsense_fw_test && DB_NAME=opnsense_fw_test php tests/api2_firewall_actions_test.php
 *
 * Each endpoint: anonymous, a role without the capability, wrong CSRF token, bad input, another customer's firewall
 * (the same answer as a missing one) and the success path checked in the database. sudo (reverse proxy removal) is a
 * recording stand-in on PATH. The agent update is built from a local signed release manifest (OPNMGR_DOWNLOADS_DIR and
 * a throwaway Ed25519 key, as tests/agent_update_tar_test.php does); nothing is downloaded or sent.
 */

$releaseSk = sodium_crypto_sign_secretkey(sodium_crypto_sign_keypair());
putenv('OPNMGR_RELEASE_SIGNING_KEY=' . base64_encode($releaseSk));
putenv('APP_URL=https://manager.example.com');

require_once __DIR__ . '/lib/api2_fixtures.php';
require_once TEST_ROOT . '/inc/release_manifest.php';

$origPath = (string)getenv('PATH');
$admin    = api_fx_user('admin');
$tech     = api_fx_user('technician');
$readonly = api_fx_user('readonly');
$custA    = api_fx_customer('fa-a');
$custB    = api_fx_customer('fa-b');
$scoped   = api_fx_user('technician');
api2_scope($scoped, [$custA]);
$fwA = api_fx_firewall('fa-a', $custA, ['alerts_enabled' => 1, 'proxy_port' => 8443, 'proxy_enabled' => 1]);
$fwB = api_fx_firewall('fa-b', $custB, ['alerts_enabled' => 1]);
$col = fn(array $fw, string $c) => api2_val("SELECT `{$c}` FROM firewalls WHERE id = ?", [$fw['id']]);
$same = fn(array $a, array $b) => $a['status'] === $b['status'] && $a['body'] === $b['body'];

// ---------------------------------------------------------------------------------------------------------------------
T::group('toggle_alerts.php');
$ta = fn(?array $u, array $json, $csrf = API_FX_CSRF) => api_req('api/toggle_alerts.php', $u, ['json' => $json + ['csrf' => $csrf]]);
T::eq(401, $ta(null, ['firewall_id' => $fwA['id'], 'alerts_enabled' => 0])['status'], 'anonymous: 401');
T::eq(403, $ta($tech, ['firewall_id' => $fwA['id'], 'alerts_enabled' => 0])['status'], 'technician: 403 (settings.manage)');
T::eq(403, $ta($admin, ['firewall_id' => $fwA['id'], 'alerts_enabled' => 0], 'bad')['status'], 'wrong CSRF token: 403');
T::eq(400, $ta($admin, ['firewall_id' => $fwA['id']])['status'], 'missing alerts_enabled: 400');
T::eq(400, $ta($admin, ['firewall_id' => $fwA['id'], 'alerts_enabled' => 5])['status'], 'alerts_enabled other than 0/1: 400');
$r = $ta($admin, ['firewall_id' => 2000000000, 'alerts_enabled' => 0]);
T::eq(404, $r['status'], 'an unknown firewall: 404, not "updated successfully"');
$r = $ta($admin, ['firewall_id' => $fwA['id'], 'alerts_enabled' => 0]);
T::ok(($r['json']['success'] ?? false) === true && (int)$col($fwA, 'alerts_enabled') === 0 && (int)$col($fwB, 'alerts_enabled') === 1, 'alerts switched off for that firewall only');
api2_without_table('firewalls', function () use ($ta, $admin, $fwA) {
    $r = $ta($admin, ['firewall_id' => $fwA['id'], 'alerts_enabled' => 1]);
    T::ok($r['status'] === 500 && !str_contains($r['body'], 'SQLSTATE'), 'database failure: 500 without detail');
});

// ---------------------------------------------------------------------------------------------------------------------
T::group('reset_agent.php');
$ra = fn(?array $u, array $o) => api_req('api/reset_agent.php', $u, $o);
T::eq(403, $ra($tech, ['post' => ['firewall_id' => $fwA['id']]])['status'], 'technician: 403');
T::eq(405, $ra($admin, ['method' => 'GET'])['status'], 'GET: 405');
T::eq(403, $ra($admin, ['post' => ['firewall_id' => $fwA['id']], 'csrf' => 'bad'])['status'], 'wrong CSRF token: 403');
T::eq('Missing firewall ID', $ra($admin, ['post' => []])['json']['error'] ?? null, 'no firewall: refused');
T::eq('Firewall not found', $ra($admin, ['post' => ['firewall_id' => 2000000000]])['json']['error'] ?? null, 'unknown firewall: not found');
$r = $ra($admin, ['post' => ['firewall_id' => $fwA['id']]]);
$row = db()->query("SELECT * FROM firewall_commands WHERE firewall_id = {$fwA['id']} AND action = 'agent_restart'")->fetch(PDO::FETCH_ASSOC);
T::ok(($r['json']['success'] ?? false) === true && $row && (int)$row['is_raw'] === 0, 'an agent restart is queued as a structured action');
T::ok((int)api2_val("SELECT COUNT(*) FROM system_logs WHERE category = 'AGENT' AND message LIKE ?", ["Queued agent restart for firewall #{$fwA['id']}%"]) === 1, 'and logged');

// ---------------------------------------------------------------------------------------------------------------------
T::group('wake_firewall.php / wake_agent.php');
foreach (['api/wake_firewall.php' => 'json', 'api/wake_agent.php' => 'post'] as $ep => $how) {
    $call = fn(?array $u, array $data, $csrf = API_FX_CSRF) => api_req($ep, $u, [$how => $data, 'csrf' => $csrf]);
    db()->prepare('UPDATE firewalls SET wake_agent = 0 WHERE id IN (?, ?)')->execute([$fwA['id'], $fwB['id']]);
    T::eq(403, $call($readonly, ['firewall_id' => $fwA['id']])['status'], "{$ep}: read-only, 403");
    T::eq(403, $call($tech, ['firewall_id' => $fwA['id']], 'bad')['status'], "{$ep}: wrong CSRF token, 403");
    T::eq(400, $call($tech, ['firewall_id' => 0])['status'], "{$ep}: no firewall, 400");
    T::ok($same($call($scoped, ['firewall_id' => $fwB['id']]), $call($scoped, ['firewall_id' => 2000000000])) && (int)$col($fwB, 'wake_agent') === 0, "{$ep}: another customer's firewall answers like a missing one, not woken");
    T::eq(404, $call($admin, ['firewall_id' => 2000000000])['status'], "{$ep}: an unknown firewall is 404, not \"signal sent\"");
    $r = $call($scoped, ['firewall_id' => $fwA['id']]);
    T::ok(($r['json']['success'] ?? false) === true && (int)$col($fwA, 'wake_agent') === 1, "{$ep}: the wake flag is set");
}
T::eq(405, api_req('api/wake_firewall.php', $tech, ['method' => 'GET'])['status'], 'wake_firewall GET: 405');

// ---------------------------------------------------------------------------------------------------------------------
T::group('set_firewall_location.php');
$sl = fn(?array $u, array $post, $csrf = API_FX_CSRF) => api_req('api/set_firewall_location.php', $u, ['post' => $post, 'csrf' => $csrf]);
T::eq(403, $sl($readonly, ['firewall_id' => $fwA['id'], 'latitude' => 1, 'longitude' => 1])['status'], 'read-only: 403');
T::eq(405, api_req('api/set_firewall_location.php', $tech, ['method' => 'GET'])['status'], 'GET: 405');
T::eq(403, $sl($tech, ['firewall_id' => $fwA['id']], 'bad')['status'], 'wrong CSRF token: 403');
T::eq(400, $sl($tech, ['firewall_id' => 0])['status'], 'no firewall: 400');
T::eq(404, $sl($scoped, ['firewall_id' => $fwB['id'], 'latitude' => 1, 'longitude' => 1])['status'], 'out of scope: 404');
T::eq(400, $sl($tech, ['firewall_id' => $fwA['id'], 'latitude' => 'north', 'longitude' => 1])['status'], 'coordinates that are not numbers: 400');
$r = $sl($tech, ['firewall_id' => $fwA['id'], 'latitude' => 123, 'longitude' => 1]);
T::ok($r['status'] === 400 && ($r['json']['error'] ?? '') !== '', 'a latitude out of range: 400 with the reason');
$r = $sl($scoped, ['firewall_id' => $fwA['id'], 'latitude' => '40.7128', 'longitude' => '-74.0060']);
T::ok(($r['json']['success'] ?? false) === true && abs((float)$col($fwA, 'latitude') - 40.7128) < 0.0001 && $col($fwA, 'location_source') === 'manual', 'a manual location is stored and marked manual');
$r = $sl($scoped, ['firewall_id' => $fwA['id'], 'automatic' => 1]);
T::ok(($r['json']['success'] ?? false) === true && $col($fwA, 'location_source') !== 'manual', 'switching back to automatic clears the manual pin');

// ---------------------------------------------------------------------------------------------------------------------
T::group('remove_reverse_proxy.php');
$bin = api_fx_stub_bin(['sudo' => 'exit 0']);
$rp = function (?array $u, array $post, $csrf = API_FX_CSRF) use ($bin, $origPath) {
    putenv('PATH=' . $bin . ':/usr/bin:/bin');
    try {
        return api_req('api/remove_reverse_proxy.php', $u, ['post' => $post, 'csrf' => $csrf]);
    } finally {
        putenv('PATH=' . $origPath);
    }
};
T::eq(401, $rp(null, ['firewall_id' => $fwA['id']])['status'], 'anonymous: 401');
T::eq(403, $rp($readonly, ['firewall_id' => $fwA['id']])['status'], 'read-only: 403 (tunnel.close)');
T::eq(403, $rp($tech, ['firewall_id' => $fwA['id']], 'bad')['status'], 'wrong CSRF token: 403');
T::eq(400, $rp($tech, ['firewall_id' => -1])['status'], 'bad firewall id: 400');
T::eq(404, $rp($scoped, ['firewall_id' => $fwB['id']])['status'], 'out of scope: 404');
T::eq(404, $rp($admin, ['firewall_id' => 2000000000])['status'], 'unknown firewall: 404');
T::eq('', api_fx_calls($bin), 'nothing was run for any refusal');
$r = $rp($scoped, ['firewall_id' => $fwA['id']]);
$calls = api_fx_calls($bin);
T::ok(($r['json']['success'] ?? false) === true && $col($fwA, 'proxy_port') === null && (int)$col($fwA, 'proxy_enabled') === 0, 'the proxy is removed from the firewall row');
T::ok(str_contains($calls, "[remove-site] [firewall-proxy-{$fwA['id']}]") && str_contains($calls, '[systemctl] [reload] [nginx]'), 'its nginx site is removed through the wrapper and nginx reloaded');
$before = api_fx_calls($bin);
$r = $rp($scoped, ['firewall_id' => $fwA['id']]);
T::ok(($r['json']['success'] ?? false) === true && api_fx_calls($bin) === $before, 'no proxy configured: nothing to run, still succeeds');
api2_without_table('firewalls', function () use ($rp, $admin, $fwA) {
    T::eq(500, $rp($admin, ['firewall_id' => $fwA['id']])['status'], 'database failure: 500');
});

// ---------------------------------------------------------------------------------------------------------------------
T::group('trigger_update.php');
$tu = fn(?array $u, array $json, $csrf = API_FX_CSRF) => api_req('api/trigger_update.php', $u, ['json' => $json + ['csrf' => $csrf]]);
T::eq(403, $tu($readonly, ['firewall_id' => $fwA['id']])['status'], 'read-only: 403 (update.install)');
T::eq(405, api_req('api/trigger_update.php', $admin, ['method' => 'GET'])['status'], 'GET: 405');
T::eq(403, $tu($admin, ['firewall_id' => $fwA['id']], 'bad')['status'], 'wrong CSRF token: 403');
T::eq(400, $tu($admin, [])['status'], 'no firewall: 400');
T::eq(404, $tu($admin, ['firewall_id' => 2000000000])['status'], 'unknown firewall: 404');
db()->prepare("UPDATE firewalls SET status = 'updating' WHERE id = ?")->execute([$fwB['id']]);
T::eq('Firewall is already updating', $tu($admin, ['firewall_id' => $fwB['id']])['json']['message'] ?? null, 'already updating: refused');
db()->prepare("UPDATE firewalls SET status = 'online', update_requested = 0 WHERE id = ?")->execute([$fwB['id']]);
$r = $tu($admin, ['firewall_id' => $fwB['id']]);
T::ok(($r['json']['success'] ?? false) === true && (int)$col($fwB, 'update_requested') === 1, 'an update is requested');
T::eq(1, (int)api2_val("SELECT COUNT(*) FROM audit_log WHERE action = 'update.trigger' AND firewall_id = ?", [$fwB['id']]), 'and audited');
api2_without_table('firewalls', function () use ($tu, $admin, $fwB) {
    $r = $tu($admin, ['firewall_id' => $fwB['id']]);
    T::ok($r['status'] === 500 && ($r['json']['message'] ?? '') === 'Database error', 'database failure: 500');
});

T::group('update_firewall.php');
$uf = fn(?array $u, array $o) => api_req('api/update_firewall.php', $u, $o);
T::eq(403, $uf($readonly, ['json' => ['firewall_id' => $fwA['id']]])['status'], 'read-only: 403');
T::eq(405, $uf($admin, ['method' => 'GET'])['status'], 'GET: 405');
T::eq(403, $uf($admin, ['json' => ['firewall_id' => $fwA['id'], 'csrf' => 'bad']])['status'], 'wrong CSRF token (JSON): 403');
$r = $uf($admin, ['post' => ['firewall_id' => $fwA['id'], 'action' => 'update', 'csrf' => 'bad'], 'csrf' => false]);
T::ok(in_array($r['status'], [200, 302], true) && !str_contains($r['body'], '"success":true'), 'wrong CSRF token (form): sent back to the firewall list');
T::eq('Invalid firewall ID', $uf($admin, ['json' => ['firewall_id' => 0]])['json']['message'] ?? null, 'no firewall (JSON): refused');
$r = $uf($admin, ['post' => ['firewall_id' => 0, 'action' => 'update']]);
T::ok(!str_contains($r['body'], '"success":true'), 'no firewall (form): refused');
T::eq(404, $uf($scoped, ['json' => ['firewall_id' => $fwB['id']]])['status'], 'out of scope: 404');
T::eq('Firewall not found', $uf($admin, ['json' => ['firewall_id' => 2000000000]])['json']['message'] ?? null, 'unknown firewall: not found');
$r = $uf($scoped, ['json' => ['firewall_id' => $fwA['id'], 'update_type' => 'everything']]);
$cid = (int)($r['json']['command_id'] ?? 0);
T::ok(($r['json']['success'] ?? false) === true && api2_val('SELECT action FROM firewall_commands WHERE id = ?', [$cid]) === 'install_updates', 'an update is queued (an unknown type falls back to a full update)');
$r2 = $uf($scoped, ['json' => ['firewall_id' => $fwA['id']]]);
T::ok(($r2['json']['success'] ?? false) === true && (int)$r2['json']['command_id'] === $cid, 'asking again while one is pending returns the queued one, not a second');
T::eq(1, (int)api2_val("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = ? AND action = 'install_updates'", [$fwA['id']]), 'one update command');

// ---------------------------------------------------------------------------------------------------------------------
T::group('trigger_agent_update.php (verified update from a signed manifest)');
$dl = api_fx_tmpdir('downloads');
mkdir("$dl/plugins", 0700, true);
$tag = '9.8.7';
file_put_contents("$dl/plugins/os-opnmanager-agent-{$tag}.tar.gz", random_bytes(64));
copy(TEST_ROOT . '/downloads/plugins/install_opnmanager_agent.sh', "$dl/plugins/install_opnmanager_agent.sh");
putenv('OPNMGR_DOWNLOADS_DIR=' . $dl);
$tg = fn(?array $u, array $json, $csrf = API_FX_CSRF) => api_req('api/trigger_agent_update.php', $u, ['json' => $json + ['csrf' => $csrf]]);
T::eq(405, api_req('api/trigger_agent_update.php', $admin, ['method' => 'GET'])['status'], 'GET: 405');
T::eq(403, $tg($readonly, ['firewall_id' => $fwA['id']])['status'], 'read-only: 403 (agent.update)');
T::eq(403, $tg($admin, ['firewall_id' => $fwA['id']], 'bad')['status'], 'wrong CSRF token: 403');
T::eq(400, $tg($admin, [])['status'], 'no firewall: 400');
T::eq(404, $tg($admin, ['firewall_id' => 2000000000])['status'], 'unknown firewall: 404');
$r = $tg($admin, ['firewall_id' => $fwA['id']]);
T::ok($r['status'] === 503 && str_contains((string)$r['json']['message'], 'manifest'), 'no signed manifest published: 503, nothing queued');
$body = json_encode(build_release_manifest($dl), JSON_UNESCAPED_SLASHES);
file_put_contents("$dl/manifest.json", json_encode(['algorithm' => 'Ed25519', 'public_key' => base64_encode(sodium_crypto_sign_publickey_from_secretkey($releaseSk)),
    'signature' => base64_encode(sodium_crypto_sign_detached($body, $releaseSk)), 'manifest' => $body], JSON_UNESCAPED_SLASHES));
// 9.8.7 is not the promoted agent version, so the rollout holds it (3.150.0): refused for both roles without an
// override; an administrator's override with a reason queues it.
$heldCmds = (int)api2_val("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = ? AND action = 'agent_update'", [$fwA['id']]);
foreach (['technician' => $tech, 'admin' => $admin] as $label => $u) {
    $r = $tg($u, ['firewall_id' => $fwA['id']]);
    T::ok($r['status'] === 409 && ($r['json']['code'] ?? '') === 'rollout_held', "{$label}: a version the rollout holds is refused (409)");
}
T::eq($heldCmds, (int)api2_val("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = ? AND action = 'agent_update'", [$fwA['id']]), 'and nothing was queued');
T::eq(409, $tg($tech, ['firewall_id' => $fwA['id'], 'override_reason' => 'a technician may not override'])['status'], 'technician: no override (409)');
$r = $tg($admin, ['firewall_id' => $fwA['id'], 'override_reason' => 'lab check of the new agent']);
$row = db()->query('SELECT * FROM firewall_commands WHERE id = ' . (int)($r['json']['command_id'] ?? 0))->fetch(PDO::FETCH_ASSOC);
T::ok(($r['json']['success'] ?? false) === true && $r['json']['version'] === $tag && $r['json']['artifact'] === "plugins/os-opnmanager-agent-{$tag}.tar.gz", 'the newest signed agent package is chosen');
T::ok($row && $row['action'] === 'agent_update' && (int)$row['is_update_command'] === 1 && $row['risk_level'] === 'HIGH', 'queued as a HIGH-risk update command');
T::ok(str_contains((string)$row['command'], hash('sha256', (string)file_get_contents("$dl/plugins/os-opnmanager-agent-{$tag}.tar.gz"))), 'the command pins the package checksum');
T::ok(api_leaks_none($r['body'] . $row['command'], [base64_encode($releaseSk)]), 'the release signing key appears nowhere');
putenv('OPNMGR_DOWNLOADS_DIR');

// ---------------------------------------------------------------------------------------------------------------------
T::group('dashboard_layouts.php');
foreach ([$admin, $tech, $readonly] as $u) {
    api_fx_on_cleanup('DELETE FROM dashboard_layouts WHERE user_id = ?', [$u['user_id']]);
    api_fx_on_cleanup('DELETE FROM dashboard_user_prefs WHERE user_id = ?', [$u['user_id']]);
    api_fx_on_cleanup('DELETE FROM dashboard_favorites WHERE user_id = ?', [$u['user_id']]);
}
$tplName = api_fx_tag() . ' tpl';
api_fx_on_cleanup('DELETE v FROM dashboard_template_versions v JOIN dashboard_templates t ON t.id = v.template_id WHERE t.name LIKE ?', [api_fx_tag() . '%']);
api_fx_on_cleanup('DELETE FROM dashboard_templates WHERE name LIKE ?', [api_fx_tag() . '%']);
$dl = fn(?array $u, array $json, $csrf = API_FX_CSRF) => api_req('api/dashboard_layouts.php', $u, ['json' => $json + ['csrf' => $csrf]]);
$layout = ['lg' => [['id' => 'f1', 'type' => 'fleet', 'x' => 0, 'y' => 0, 'w' => 4, 'h' => 3]]];
T::eq(400, $dl($tech, ['action' => 'list'], 'bad')['status'], 'wrong CSRF token: 400');
T::eq(400, api_req('api/dashboard_layouts.php', $tech, ['method' => 'GET'])['status'], 'GET: 400');
T::eq(400, $dl($tech, ['action' => 'nope'])['status'], 'unknown action: 400');
$r = $dl($tech, ['action' => 'create', 'name' => 'Ops', 'layout' => $layout, 'make_default' => true]);
$lid = (int)($r['json']['id'] ?? 0);
T::ok(($r['json']['ok'] ?? false) === true && $lid > 0, 'create a layout');
$r = $dl($tech, ['action' => 'list']);
T::ok(in_array($lid, array_map('intval', array_column($r['json']['layouts'] ?? [], 'id')), true), 'it is listed');
$r = $dl($tech, ['action' => 'get', 'id' => $lid]);
T::ok(($r['json']['ok'] ?? false) === true && isset($r['json']['layout']), 'get returns it');
$r = $dl($tech, ['action' => 'duplicate', 'id' => $lid, 'name' => 'Ops copy']);
$dup = (int)($r['json']['id'] ?? 0);
T::ok(($r['json']['ok'] ?? false) === true && $dup > 0 && $dup !== $lid, 'duplicate');
T::eq(true, $dl($tech, ['action' => 'rename', 'id' => $dup, 'name' => 'Ops two'])['json']['ok'] ?? null, 'rename');
$r = $dl($tech, ['action' => 'rename', 'id' => $dup, 'name' => '<b>']);
T::ok($r['status'] === 422 && ($r['json']['ok'] ?? true) === false, 'a name with markup: 422');
T::eq(true, $dl($tech, ['action' => 'set_default', 'id' => $dup])['json']['ok'] ?? null, 'set default');
$r = $dl($tech, ['action' => 'reset', 'id' => $dup]);
T::ok(($r['json']['ok'] ?? false) === true && array_key_exists('layout', $r['json']), 'reset');
$r = $dl($readonly, ['action' => 'delete', 'id' => $dup]);
T::ok(($r['json']['ok'] ?? true) === false && (int)api2_val('SELECT COUNT(*) FROM dashboard_layouts WHERE id = ?', [$dup]) === 1, 'another user cannot delete it (rows are per user)');
T::eq(true, $dl($tech, ['action' => 'delete', 'id' => $dup])['json']['ok'] ?? null, 'the owner deletes it');
$r = $dl($tech, ['action' => 'prefs_save', 'prefs' => ['rotation' => ['interval' => 30, 'layouts' => [$lid, 2000000000]]]]);
T::ok(($r['json']['ok'] ?? false) === true && $r['json']['prefs']['rotation'] === ['layouts' => [$lid], 'interval' => 30], 'preferences are saved; rotation keeps only the user\'s own layouts');
$r = $dl($tech, ['action' => 'prefs_save', 'prefs' => ['rotation' => ['interval' => 7]]]);
T::ok($r['status'] === 422 && in_array('Unknown rotation interval', $r['json']['errors'] ?? [], true), 'an unknown rotation interval: 422 with the reason');
$r = $dl($tech, ['action' => 'template_list']);
T::ok(($r['json']['ok'] ?? false) === true && is_array($r['json']['templates']), 'a technician can list templates');
T::eq(403, $dl($tech, ['action' => 'template_create', 'name' => $tplName, 'layout' => $layout])['status'], 'a technician cannot create one (dashboard.templates)');
$r = $dl($admin, ['action' => 'template_create', 'name' => $tplName, 'description' => 'apicov', 'layout' => $layout, 'roles' => ['technician'], 'locked' => ['f1']]);
$tid = (int)($r['json']['id'] ?? 0);
T::ok(($r['json']['ok'] ?? false) === true && $tid > 0, 'an administrator creates a template');
$r = $dl($admin, ['action' => 'template_get', 'id' => $tid]);
T::ok(($r['json']['template']['name'] ?? '') === $tplName && $r['json']['template']['locked'] === ['f1'] && $r['json']['template']['roles'] === ['technician'], 'template_get returns its definition');
T::eq(404, $dl($admin, ['action' => 'template_get', 'id' => 2000000000])['status'], 'an unknown template: 404');
T::eq(true, $dl($admin, ['action' => 'template_update', 'id' => $tid, 'name' => $tplName . ' v2', 'layout' => $layout])['json']['ok'] ?? null, 'update makes a new version');
$r = $dl($admin, ['action' => 'template_versions', 'id' => $tid]);
T::ok(count($r['json']['versions'] ?? []) >= 2, 'both versions are kept');
T::eq(true, $dl($admin, ['action' => 'template_restore', 'id' => $tid, 'version' => 1])['json']['ok'] ?? null, 'restore version 1');
$r = $dl($tech, ['action' => 'template_copy', 'id' => $tid, 'name' => 'From template']);
T::ok(($r['json']['ok'] ?? false) === true && (int)$r['json']['id'] > 0, 'any user copies a template into their layouts');
$r = $dl($admin, ['action' => 'template_create', 'name' => '', 'layout' => null]);
T::ok($r['status'] === 422 && count($r['json']['errors'] ?? []) >= 1, 'an invalid template: 422 with reasons');
T::eq(true, $dl($admin, ['action' => 'template_delete', 'id' => $tid])['json']['ok'] ?? null, 'delete the template');
api2_without_table('dashboard_layouts', function () use ($dl, $tech) {
    $r = $dl($tech, ['action' => 'list']);
    T::ok($r['status'] === 500 && ($r['json']['errors'] ?? []) === ['The change could not be saved'] && !str_contains($r['body'], 'SQLSTATE'), 'database failure: 500 without detail');
});

exit(T::summary());
