<?php
/**
 * Guided MSP onboarding (onboarding.php, inc/onboarding*.php, docs/ONBOARDING.md): CSV bounds and credential refusal,
 * validation, deduplication, conflict flags, the dry run, idempotent reimport, apply, cancel, rollback that leaves
 * earlier history intact, blueprints, the read-only baseline and first-day report, permissions, customer scope and CSRF.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/onboarding_test.php
 *
 * Synthetic data only: two customers with similar names ("<tag> Acme Dental" and "<tag> Acme Dental Group") whose
 * firewalls use the identical private network 192.168.1.0/24 (normal, never a conflict), documentation addresses and
 * example.com host names. Pages run through tests/runner.php with real sessions; nothing is mocked. No firewall is
 * contacted and the suite checks that no command is ever queued.
 */

require_once __DIR__ . '/lib/api_fixtures.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/onboarding_apply.php';
require_once TEST_ROOT . '/inc/onboarding_report.php';

$T = api_fx_tag();
$like = str_replace('_', '\\_', $T) . '%';
api_fx_on_cleanup('DELETE r FROM onboarding_rows r JOIN onboarding_batches b ON b.id = r.batch_id WHERE b.created_by_username LIKE ?', [$like]);
api_fx_on_cleanup('DELETE FROM onboarding_batches WHERE created_by_username LIKE ?', [$like]);
api_fx_on_cleanup('DELETE FROM onboarding_blueprints WHERE name LIKE ?', [$like]);
api_fx_on_cleanup('DELETE m FROM firewall_group_members m JOIN firewall_groups g ON g.id = m.group_id WHERE g.name LIKE ?', [$like]);
api_fx_on_cleanup('DELETE FROM firewall_groups WHERE name LIKE ?', [$like]);
api_fx_on_cleanup('DELETE FROM exposure_assessments WHERE firewall_id IN (SELECT id FROM firewalls WHERE hostname LIKE ?)', [$like]);
api_fx_on_cleanup('DELETE FROM audit_log WHERE firewall_id IN (SELECT id FROM firewalls WHERE hostname LIKE ?)', [$like]);
api_fx_on_cleanup("DELETE FROM audit_log WHERE action = 'user.scope' AND object_id IN (SELECT CAST(id AS CHAR) FROM users WHERE username LIKE ?)", [$like]);
api_fx_on_cleanup('DELETE FROM audit_log WHERE username LIKE ? OR message LIKE ?', [$like, '%' . $T . '%']);
api_fx_on_cleanup('DELETE FROM sites WHERE customer_id IN (SELECT id FROM customers WHERE name LIKE ?)', [$like]);
api_fx_on_cleanup('DELETE FROM customers WHERE name LIKE ?', [$like]);

// --- fixtures --------------------------------------------------------------------------------------------------------
function ob_t_customer(string $name): int {
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$name]);
    return $GLOBALS['API_FX']['customers'][] = (int)db()->lastInsertId();
}
function ob_t_fw(string $label, ?int $customer, array $cols = []): array {
    return api_fx_firewall($label, $customer, $cols + ['lan_network' => '192.168.1.0', 'lan_netmask' => '24']);
}
function ob_t_count(string $sql, array $p = []): int {
    $s = db()->prepare($sql);
    $s->execute($p);
    return (int)$s->fetchColumn();
}
function ob_t_batches(): int {
    return ob_t_count('SELECT COUNT(*) FROM onboarding_batches WHERE created_by_username LIKE ?', [$GLOBALS['like']]);
}
function ob_t_latest_batch(): int {
    return ob_t_count('SELECT COALESCE(MAX(id), 0) FROM onboarding_batches WHERE created_by_username LIKE ?', [$GLOBALS['like']]);
}
function ob_t_rows(int $batch): array {
    $s = db()->prepare('SELECT line_no, status, messages_json, customer_id, site_id, firewall_id, baseline_json FROM onboarding_rows WHERE batch_id = ? ORDER BY line_no');
    $s->execute([$batch]);
    $out = [];
    foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $out[(int)$r['line_no']] = $r;
    }
    return $out;
}
function ob_t_fwcol(int $id, string $col) {
    $s = db()->prepare("SELECT {$col} FROM firewalls WHERE id = ?");
    $s->execute([$id]);
    return $s->fetchColumn();
}
function ob_t_customer_id(string $name): ?int {
    $s = db()->prepare('SELECT id FROM customers WHERE name = ?');
    $s->execute([$name]);
    $v = $s->fetchColumn();
    return $v === false ? null : (int)$v;
}
function ob_t_site_id(int $customer, string $name): ?int {
    $s = db()->prepare('SELECT id FROM sites WHERE customer_id = ? AND name = ?');
    $s->execute([$customer, $name]);
    $v = $s->fetchColumn();
    return $v === false ? null : (int)$v;
}
$commands = fn() => ob_t_count('SELECT COUNT(*) FROM firewall_commands');
$post = fn(?array $s, array $p, array $q = []) => api_req('onboarding.php', $s, ['post' => $p, 'get' => $q]);
$get = fn(?array $s, array $q = []) => api_req('onboarding.php', $s, ['method' => 'GET', 'get' => $q]);
$has = fn(array $r, string $needle) => str_contains($r['body'], $needle);
$csv = fn(array $lines) => implode("\n", $lines) . "\n";

$A = "{$T} Acme Dental";
$B = "{$T} Acme Dental Group";
$NEW = "{$T} Other New Co";
$cA = ob_t_customer($A);
$cB = ob_t_customer($B);
db()->prepare('INSERT INTO sites (customer_id, name, timezone) VALUES (?, ?, ?)')->execute([$cA, 'HQ', 'America/New_York']);
$siteHQ = (int)db()->lastInsertId();
$fwA1 = ob_t_fw('a1', $cA, ['site_id' => $siteHQ, 'lan_network' => '10.1.0.0', 'lan_netmask' => '255.255.255.0']);
$fwB1 = ob_t_fw('b1', $cB);
$fwU1 = ob_t_fw('u1', null, ['updates_available' => 1, 'current_version' => '26.7.1', 'available_version' => '26.7.9']);
$fwU2 = ob_t_fw('u2', null, ['lan_network' => '172.16.5.0/24']);
$fwU3 = ob_t_fw('u3', null, ['carp_enabled' => 1, 'carp_state' => 'MASTER', 'last_checkin' => null]);
$fwU4 = ob_t_fw('u4', null);
db()->prepare('INSERT INTO backups (firewall_id, created_at, uploaded_at, validated) VALUES (?, NOW(), NOW(), 1)')->execute([$fwU1['id']]);
db()->prepare('INSERT INTO backups (firewall_id, created_at, uploaded_at, validated, validation_error) VALUES (?, NOW(), NOW(), 0, ?)')->execute([$fwU2['id'], 'not an OPNsense config']);
db()->prepare('INSERT INTO exposure_assessments (firewall_id, score, band, coverage_pct, confidence, findings) VALUES (?, 40, "elevated", 80, "medium", ?)')
    ->execute([$fwU1['id'], json_encode(['findings' => [['key' => 'mgmt_exposed', 'title' => 'Firewall management reachable from the whole internet', 'points' => 25]]])]);
db()->prepare('INSERT INTO firewall_groups (name, customer_id) VALUES (?, ?)')->execute(["{$T} branches", $cA]);
$gA = (int)db()->lastInsertId();
$auditBeforeA = ob_t_count('SELECT COUNT(*) FROM audit_log WHERE customer_id = ?', [$cA]);

$admin = api_fx_user('admin');
$techU = api_fx_user('technician');     // no customer scope: unrestricted
$techB = api_fx_user('technician');     // limited to the Group customer
$roA = api_fx_user('readonly');
scope_set_customers($techB['user_id'], [$cB]);
scope_set_customers($roA['user_id'], [$cA]);
$cmd0 = $commands();

// ---------------------------------------------------------------------------------------------------------------------
T::group('Capabilities');
$m = opnmgr_permission_matrix();
T::eq(['admin', 'technician'], $m['onboarding.manage'] ?? null, 'onboarding.manage: administrators and technicians');
T::eq(['admin'], $m['customer.offboard'] ?? null, 'customer.offboard: administrators only');

// ---------------------------------------------------------------------------------------------------------------------
T::group('CSV bounds and credential columns');
foreach (['password', 'API_Key', 'shared secret', 'token', 'psk', 'enable_passwd', 'private_cert'] as $col) {
    $p = ob_parse_csv("customer,site,{$col}\nX,Y,z\n");
    T::ok(!$p['ok'] && str_contains($p['error'], 'credential'), "a '{$col}' column refuses the whole file");
}
$r = $post($techU, ['action' => 'import_csv', 'csv_text' => "customer,site,hostname,password\n{$A},S,h,hunter2\n"]);
T::ok($r['status'] === 422 && $has($r, 'credential') && !$has($r, 'hunter2') && ob_t_batches() === 0, 'through the page: 422, nothing stored, the value is not echoed');
$cases = [
    'an unknown column'          => "customer,site,colour\nX,Y,red\n",
    'a missing required column'  => "customer,hostname\nX,h\n",
    'a duplicated column'        => "customer,site,site\nX,Y,Z\n",
    'a header without rows'      => "customer,site\n",
    'a row with too many fields' => "customer,site\nX,Y,Z\n",
    'an empty file'              => '',
    'a file that is not UTF-8'   => "customer,site\n\xff\xfe,Y\n",
    'a file over the size limit' => "customer,site\n" . str_repeat("X,Y\n", (int)(OB_CSV_MAX_BYTES / 4) + 1),
    'too many rows'              => "customer,site\n" . str_repeat("X,Y\n", OB_CSV_MAX_ROWS + 1),
];
foreach ($cases as $what => $content) {
    T::ok(!ob_parse_csv($content)['ok'], "{$what} is refused");
}
$long = ob_validate_row(2, ['customer' => str_repeat('x', 300), 'site' => 'S'], ob_context());
T::eq('invalid', $long['status'], 'a field over 255 characters is invalid');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Dry run: validation, dedupe and conflicts');
$csv1 = $csv([
    'customer,site,hostname,hardware_id,timezone,group,wan_provider,wan_down_mbps,lan_subnet',
    "\"{$A}\",Branch 1,{$fwU1['hostname']},,America/New_York,{$T} branches,ISP One,500,10.1.0.0/24",   // 2 valid
    "\"{$A}\",Branch 1,{$fwU1['hostname']},,America/New_York,{$T} branches,ISP One,500,10.1.0.0/24",   // 3 duplicate
    "\"{$A}\",Branch 2,,{$fwU2['hardware_id']},Europe/Berlin,,,,",                                       // 4 conflict (with 5)
    "\"{$B}\",Branch 2,,{$fwU2['hardware_id']},Europe/Berlin,,,,",                                       // 5 conflict
    "\"{$T} acme dental, inc.\",X,,,,,,,",                                                              // 6 similar name
    "\"{$NEW}\",Main,{$fwU3['hostname']},,America/Chicago,,,,",                                          // 7 valid (new customer)
    "\"{$A}\",Branch 1,{$fwB1['hostname']},,,,,,",                                                      // 8 belongs to Group
    "\"{$A}\",Branch 3,,,Mars/Olympus,,,,",                                                             // 9 bad time zone
    "\"{$A}\",Branch 4,ghost.example.com,,,,,,",                                                        // 10 not enrolled
    "\"{$A}\",HQ,{$fwA1['hostname']},,,,,,",                                                            // 11 already in place
]);
$r = $post($techU, ['action' => 'import_csv', 'csv_text' => $csv1]);
$b1 = ob_t_latest_batch();
$rows = ob_t_rows($b1);
T::ok($r['status'] === 200 && $b1 > 0 && count($rows) === 10, 'the file is stored as a draft batch with one row per line');
$st = array_map(fn($x) => $x['status'], $rows);
T::eq('valid', $st[2], 'line 2: valid');
T::eq('duplicate', $st[3], 'line 3: an exact repeat is a duplicate');
T::ok($st[4] === 'conflict' && $st[5] === 'conflict', 'lines 4 and 5: one firewall claimed for two customers is a conflict on both');
T::ok($st[6] === 'invalid' && str_contains($rows[6]['messages_json'], 'very similar name'), 'line 6: a near-identical customer name is flagged, not created');
T::eq('valid', $st[7], 'line 7: a new customer is valid (created on apply)');
T::ok($st[8] === 'invalid' && str_contains($rows[8]['messages_json'], 'another customer'), 'line 8: a firewall of another customer is never moved');
T::ok($st[9] === 'invalid' && str_contains($rows[9]['messages_json'], 'time zone'), 'line 9: an unknown time zone is invalid');
T::ok($st[10] === 'valid' && str_contains($rows[10]['messages_json'], 'No enrolled firewall matches'), 'line 10: an unknown host is a warning, kept for later enrolment');
T::eq('valid', $st[11], 'line 11: a firewall already in place is valid');
T::ok(ob_customer_key($A) !== ob_customer_key($B), '"Acme Dental" and "Acme Dental Group" are different customers');
T::ok($commands() === $cmd0, 'the dry run queued no command');
T::eq(null, ob_t_customer_id($NEW), 'the dry run created no customer');
T::ok($rows[2]['baseline_json'] !== null && str_contains((string)$rows[2]['baseline_json'], 'no command sent'), 'the read-only baseline was stored from existing data');

T::group('A batch with blocking rows cannot be applied; cancel');
$r = $post($techU, ['action' => 'apply', 'batch_id' => $b1]);
T::ok($r['status'] === 422 && $has($r, 'invalid or in conflict') && ob_t_customer_id($NEW) === null, 'apply is refused while rows are invalid or in conflict; nothing created');
$r = $post($techU, ['action' => 'cancel', 'batch_id' => $b1, 'reason' => 'wrong file']);
T::ok($r['status'] === 200 && ob_t_count("SELECT COUNT(*) FROM onboarding_rows WHERE batch_id = ? AND status <> 'cancelled'", [$b1]) === 0
    && ob_t_count("SELECT COUNT(*) FROM onboarding_batches WHERE id = ? AND status = 'cancelled' AND cancel_reason = 'wrong file'", [$b1]) === 1,
    'cancel marks the batch and every row cancelled, with the reason');
T::eq(422, $post($techU, ['action' => 'apply', 'batch_id' => $b1])['status'], 'a cancelled batch cannot be applied');
T::eq(1, ob_t_count("SELECT COUNT(*) FROM audit_log WHERE action = 'onboarding.cancel' AND object_id = ?", [(string)$b1]), 'the cancellation is audited');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Corrected file: preview, reimport, apply');
$csv2 = $csv([
    'customer,site,hostname,hardware_id,timezone,group,wan_provider,wan_down_mbps,lan_subnet',
    "\"{$A}\",Branch 1,{$fwU1['hostname']},,America/New_York,{$T} branches,ISP One,500,10.1.0.0/24",
    "\"{$A}\",Branch 2,,{$fwU2['hardware_id']},Europe/Berlin,,,,",
    "\"{$NEW}\",Main,{$fwU3['hostname']},,America/Chicago,,,,",
    "\"{$B}\",Branch 9,,,,,,,192.168.77.0/24",
]);
$post($techU, ['action' => 'import_csv', 'csv_text' => $csv2]);
$b2 = ob_t_latest_batch();
$n = ob_t_batches();
$r = $post($techU, ['action' => 'import_csv', 'csv_text' => $csv2]);
T::ok($n === ob_t_batches() && $has($r, 'already imported') && ob_t_latest_batch() === $b2, 'the same file imported again by the same user returns the same batch and changes nothing');
$view = $get($techU, ['batch' => $b2]);
T::ok($view['status'] === 200 && $has($view, 'Permission preview') && $has($view, 'First-day report') && $has($view, 'ISP One'), 'the batch page shows rows, circuit, permission preview and first-day report');
$pp = ob_permission_preview(ob_batch_rows($b2));
$who = [];
foreach ($pp as $p) { $who[$p['customer']] = array_column($p['users'], 'username'); }
T::ok(in_array($techB['username'], $who[$B] ?? [], true) && !in_array($techB['username'], $who[$A] ?? [], true) && in_array($admin['username'], $who[$NEW] ?? [], true),
    'permission preview: the scoped technician appears only under their customer; administrators under every customer');

$rep = ob_first_day_report($b2);
$txt = fn(string $k) => implode("\n", array_map(fn($i) => ($i['firewall'] ?? '') . ' ' . $i['level'] . ' ' . $i['text'], $rep[$k]));
T::ok(str_contains($txt('firmware'), $fwU1['hostname'] . ' warning Updates available'), 'first-day report: stale firmware');
T::ok(str_contains($txt('backups'), $fwU1['hostname'] . ' ok') && str_contains($txt('backups'), $fwU2['hostname'] . ' danger The latest backup did not parse')
    && str_contains($txt('backups'), $fwU3['hostname'] . ' danger No configuration backup'), 'first-day report: backup quality (parsed, unparsable, none)');
T::ok(str_contains($txt('exposure'), $fwU1['hostname'] . ' danger Firewall management reachable'), 'first-day report: management exposure from the stored assessment');
T::ok(str_contains($txt('ha'), $fwU3['hostname'] . ' warning') && str_contains($txt('ha'), 'partner is not identified'), 'first-day report: HA health');
T::ok(str_contains($txt('address_conflicts'), '10.1.0.0/24 overlaps') && str_contains($txt('address_conflicts'), 'HQ'), 'first-day report: overlapping LANs between two sites of the same customer');
T::ok(!str_contains($txt('address_conflicts'), '192.168.1.0'), 'identical private networks at two different customers are not a conflict');
T::ok(str_contains($txt('missing_evidence'), $fwU3['hostname']) && str_contains($txt('missing_evidence'), 'agent check-in'), 'first-day report: missing evidence');
$dl = $get($techU, ['batch' => $b2, 'download' => 'report']);
T::ok($dl['status'] === 200 && is_array($dl['json']) && isset($dl['json']['address_conflicts']), 'the first-day report downloads as JSON');

$r = $post($techU, ['action' => 'apply', 'batch_id' => $b2]);
$cNew = ob_t_customer_id($NEW);
$s1 = ob_t_site_id($cA, 'Branch 1');
$s2 = ob_t_site_id($cA, 'Branch 2');
$s9 = ob_t_site_id($cB, 'Branch 9');
T::ok($r['status'] === 200 && $cNew !== null && $s1 && $s2 && $s9 && ob_t_site_id($cNew, 'Main'), 'apply creates the new customer and the sites');
T::ok((int)ob_t_fwcol($fwU1['id'], 'customer_id') === $cA && (int)ob_t_fwcol($fwU1['id'], 'site_id') === $s1
    && (int)ob_t_fwcol($fwU2['id'], 'site_id') === $s2 && (int)ob_t_fwcol($fwU3['id'], 'customer_id') === $cNew, 'and assigns the firewalls');
T::eq(1, ob_t_count('SELECT COUNT(*) FROM firewall_group_members WHERE group_id = ? AND firewall_id = ?', [$gA, $fwU1['id']]), 'and adds the device group membership');
T::eq('Europe/Berlin', (string)db()->query("SELECT timezone FROM sites WHERE id = {$s2}")->fetchColumn(), 'a new site takes the row\'s time zone');
T::ok($commands() === $cmd0, 'applying queued no command');
T::eq(4, ob_t_count("SELECT COUNT(*) FROM onboarding_rows WHERE batch_id = ? AND status = 'applied'", [$b2]), 'every row is applied');
T::eq(422, $post($techU, ['action' => 'apply', 'batch_id' => $b2])['status'], 'an applied batch cannot be applied twice');

T::group('Idempotent reimport by another user');
$cust0 = ob_t_count('SELECT COUNT(*) FROM customers WHERE name LIKE ?', [$like]);
$site0 = ob_t_count('SELECT COUNT(*) FROM sites s JOIN customers c ON c.id = s.customer_id WHERE c.name LIKE ?', [$like]);
$post($admin, ['action' => 'import_csv', 'csv_text' => $csv2]);
$b3 = ob_t_latest_batch();
T::ok($b3 !== $b2, 'another user gets their own draft');
$post($admin, ['action' => 'apply', 'batch_id' => $b3]);
T::ok(ob_t_count("SELECT COUNT(*) FROM onboarding_rows WHERE batch_id = ? AND status = 'unchanged'", [$b3]) === 4
    && $cust0 === ob_t_count('SELECT COUNT(*) FROM customers WHERE name LIKE ?', [$like])
    && $site0 === ob_t_count('SELECT COUNT(*) FROM sites s JOIN customers c ON c.id = s.customer_id WHERE c.name LIKE ?', [$like]),
    'applying the same content again changes nothing: every row unchanged, no customer or site added');
$r = $post($admin, ['action' => 'rollback', 'batch_id' => $b3, 'reason' => 'nothing to undo']);
T::ok($r['status'] === 200 && (int)ob_t_fwcol($fwU1['id'], 'customer_id') === $cA, 'rolling back a batch that changed nothing undoes nothing');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Inventory source');
$inv = $get($admin);
T::ok($has($inv, $fwU4['hostname']) && !$has($inv, $fwU1['hostname'] . '</td>'), 'the inventory picker lists only firewalls without a customer');
$post($admin, ['action' => 'import_inventory', 'firewalls' => [$fwU4['id']], 'customer' => $A, 'site' => 'Inventory site', 'timezone' => 'UTC']);
$b4 = ob_t_latest_batch();
$post($admin, ['action' => 'apply', 'batch_id' => $b4]);
T::ok((int)ob_t_fwcol($fwU4['id'], 'customer_id') === $cA && ob_t_site_id($cA, 'Inventory site') !== null, 'picked firewalls are onboarded the same way');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Rollback leaves earlier history intact');
T::eq(422, $post($techU, ['action' => 'rollback', 'batch_id' => $b2, 'reason' => ''])['status'], 'a rollback needs a reason');
db()->prepare('UPDATE firewalls SET site_id = ? WHERE id = ?')->execute([$siteHQ, $fwU2['id']]);      // moved by hand after the batch
$fwLater = ob_t_fw('later', $cA, ['site_id' => $s1]);                                                // added to Branch 1 after the batch
$r = $post($techU, ['action' => 'rollback', 'batch_id' => $b2, 'reason' => 'customer postponed']);
T::eq(200, $r['status'], 'the rollback runs');
T::ok(ob_t_fwcol($fwU1['id'], 'customer_id') === null && ob_t_fwcol($fwU3['id'], 'customer_id') === null, 'assignments the batch made are undone');
T::eq($siteHQ, (int)ob_t_fwcol($fwU2['id'], 'site_id'), 'a firewall moved after the batch is left where it is (kept)');
T::eq(0, ob_t_count('SELECT COUNT(*) FROM firewall_group_members WHERE group_id = ? AND firewall_id = ?', [$gA, $fwU1['id']]), 'the group membership is removed');
T::ok(ob_t_customer_id($NEW) === null && ob_t_site_id($cB, 'Branch 9') === null && ob_t_site_id($cA, 'Branch 2') === null, 'unused customer and sites the batch created are deleted');
T::ok(ob_t_site_id($cA, 'Branch 1') !== null, 'a site the batch created but that is now in use is kept');
T::ok(ob_t_customer_id($A) === $cA && ob_t_customer_id($B) === $cB && ob_t_site_id($cA, 'HQ') === $siteHQ && (int)ob_t_fwcol($fwA1['id'], 'site_id') === $siteHQ,
    'customers, sites and assignments that existed before the batch are untouched');
T::ok(ob_t_count('SELECT COUNT(*) FROM audit_log WHERE customer_id = ?', [$cA]) >= $auditBeforeA
    && ob_t_count("SELECT COUNT(*) FROM audit_log WHERE action = 'firewall.assign' AND firewall_id = ? AND message LIKE '%onboarding batch%'", [$fwU1['id']]) >= 1,
    'no audit history is removed: the original assignment entry is still there');
$rb = json_decode((string)db()->query("SELECT rollback_json FROM onboarding_batches WHERE id = {$b2}")->fetchColumn(), true);
$keptWhat = array_column($rb['kept'] ?? [], 'what');
T::ok(in_array('assignment', $keptWhat, true) && in_array('site', $keptWhat, true) && count($rb['undone'] ?? []) >= 5 && ($rb['reason'] ?? '') === 'customer postponed',
    'the rollback record lists what was undone and what was kept, with the reason');
T::eq(422, $post($techU, ['action' => 'rollback', 'batch_id' => $b2, 'reason' => 'again'])['status'], 'a batch rolls back once');
T::eq(5, ob_t_count('SELECT COUNT(*) FROM onboarding_rows WHERE batch_id IN (?, ?)', [$b2, $b4]), 'batches and their rows are kept as the record');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Blueprints (preview only)');
$bad = $post($techU, ['action' => 'blueprint_save', 'name' => "{$T} bp bad", 'customer_id' => $cA, 'addressing' => '10.{site_index}.0.0/99']);
$bad2 = $post($techU, ['action' => 'blueprint_save', 'name' => "{$T} bp bad2", 'customer_id' => $cA, 'exceptions' => 'Phones,icmp,5060,{site_lan}']);
T::ok($bad['status'] === 422 && $bad2['status'] === 422, 'an invalid LAN template or exception line is refused');
$post($techU, ['action' => 'blueprint_save', 'name' => "{$T} clinic", 'customer_id' => $cA, 'addressing' => '10.50.{site_index}.0/24',
               'exceptions' => "Phones,udp,5060,{site_lan}\nX-ray,tcp,104,any"]);
$bp = ob_t_count('SELECT id FROM onboarding_blueprints WHERE name = ?', ["{$T} clinic"]);
T::ok($bp > 0, 'a valid blueprint is saved');
$post($techU, ['action' => 'import_csv', 'blueprint_id' => $bp, 'csv_text' => $csv(['customer,site', "\"{$A}\",Clinic East", "\"{$A}\",Clinic West"])]);
$b5 = ob_t_latest_batch();
$pv = ob_blueprint_preview(ob_batch_get($b5), ob_batch_rows($b5));
T::ok(count($pv) === 2 && $pv[0]['lan'] === '10.50.1.0/24' && $pv[1]['lan'] === '10.50.2.0/24' && $pv[0]['exceptions'][0]['rendered_source'] === '10.50.1.0/24',
    'the preview renders {site_index} per site and {site_lan} in the exceptions');
T::ok($has($get($techU, ['batch' => $b5]), '10.50.2.0/24') && $commands() === $cmd0, 'the batch page shows the preview; nothing is pushed');
$r = $post($techB, ['action' => 'blueprint_delete', 'blueprint' => $bp]);
T::ok($r['status'] === 404 && ob_t_count('SELECT COUNT(*) FROM onboarding_blueprints WHERE id = ?', [$bp]) === 1, "another customer's technician cannot delete it (not found)");

// ---------------------------------------------------------------------------------------------------------------------
T::group('Permissions, scope and CSRF');
$r = $get($roA);
T::ok(in_array($r['status'], [302, 403], true) && !$has($r, 'Import a CSV'), 'a read-only user cannot open onboarding');
$n = ob_t_batches();
$r = $post($roA, ['action' => 'import_csv', 'csv_text' => $csv2]);
T::ok(in_array($r['status'], [302, 403], true) && $n === ob_t_batches(), 'nor import (refused, nothing stored)');
T::ok(ob_t_count("SELECT COUNT(*) FROM audit_log WHERE action = 'authz.denied' AND user_id = ? AND message LIKE '%onboarding.manage%'", [$roA['user_id']]) >= 1, 'the denial is audited');
$missing = $get($techB, ['batch' => 2000000000]);
$other = $get($techB, ['batch' => $b2]);
T::ok($other['status'] === 404 && $has($other, 'Batch not found.') && !$has($other, $NEW) && !$has($other, 'Branch 1'), "a scoped technician gets 404 for another customer's batch");
T::eq(preg_replace('/nonce="[^"]*"/', '', $missing['body']), preg_replace('/nonce="[^"]*"/', '', $other['body']), 'exactly like a batch that does not exist');
foreach (['apply' => $b5, 'cancel' => $b5, 'rollback' => $b4, 'baseline' => $b5] as $action => $bid) {
    $r = $post($techB, ['action' => $action, 'batch_id' => $bid, 'reason' => 'probe']);
    T::ok($r['status'] === 404 && $has($r, 'Batch not found.'), "a scoped technician cannot {$action} another customer's batch (404)");
}
T::ok(ob_t_count("SELECT COUNT(*) FROM onboarding_batches WHERE id = ? AND status = 'draft'", [$b5]) === 1, 'and the batch is unchanged');
$post($techB, ['action' => 'import_csv', 'csv_text' => $csv(['customer,site', "\"{$A}\",S1", "\"{$T} Nobody\",S2", "\"{$B}\",S3"])]);
$rowsB = ob_t_rows(ob_t_latest_batch());
$m2 = json_decode($rowsB[2]['messages_json'], true)[0]['text'] ?? '';
$m3 = json_decode($rowsB[3]['messages_json'], true)[0]['text'] ?? '';
T::ok($rowsB[2]['status'] === 'invalid' && $m2 === $m3 && $m2 === 'Customer not found in your customer scope.' && $rowsB[4]['status'] === 'valid',
    'a scoped technician can name only their customer; an out-of-scope customer reads exactly like a missing one');
T::ok(!$has($get($techB), $fwU4['hostname']) && ob_unassigned_firewalls() !== [], 'firewalls without a customer are not offered to a scoped technician');
$n = ob_t_batches();
$r = api_req('onboarding.php', $techU, ['post' => ['action' => 'import_csv', 'csv_text' => $csv(['customer,site', "\"{$A}\",Z"])], 'csrf' => false]);
T::ok($r['status'] === 403 && $n === ob_t_batches(), 'a POST without a CSRF token is refused');
$r = api_req('onboarding.php', $techU, ['post' => ['action' => 'cancel', 'batch_id' => $b5], 'csrf' => str_repeat('0', 64)]);
T::ok($r['status'] === 403 && ob_t_count("SELECT COUNT(*) FROM onboarding_batches WHERE id = ? AND status = 'draft'", [$b5]) === 1, 'a POST with a wrong CSRF token is refused');
T::ok($commands() === $cmd0, 'no command was queued by anything in this suite');

exit(T::summary());
