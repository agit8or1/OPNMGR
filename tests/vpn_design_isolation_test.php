<?php
/**
 * Saved VPN designs: customer isolation and resource limits (3.119.0, security audit 2026-12-15).
 *
 * Proves, with two customers, restricted technicians, a multi-customer technician, an unrestricted technician and an
 * administrator: a design is visible only to users whose scope covers every firewall it references and only when it
 * is theirs or explicitly shared; nobody outside the customer can list, open, overwrite, update, duplicate or delete
 * it (and the page answers exactly as for a design that does not exist); names are unique per customer set; a design
 * cannot reference (nodes, hubs, pairs, layout) a firewall outside the saver's scope; multi-customer designs need a
 * scope covering all their customers; migration 0064 backfills existing designs without widening access. Resource
 * limits: oversized node, pair and layout input is refused before any topology is generated, in bounded time and
 * memory; duplicates and malformed ids are refused.
 *
 *   DB_NAME=opnsense_fw_test php tests/vpn_design_isolation_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/vpn/designer.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}
$tag = '__vdi_' . bin2hex(random_bytes(3));
$FWS = $CUST = $U = [];
register_shutdown_function(function () use (&$FWS, &$CUST, &$U, $tag) {
    db()->exec("DELETE FROM vpn_designs WHERE name LIKE '{$tag}%'");
    if ($FWS) { db()->exec('DELETE FROM firewalls WHERE id IN (' . implode(',', $FWS) . ')'); }
    foreach ($U as $u) {
        db()->prepare('DELETE FROM user_customer_scopes WHERE user_id = ?')->execute([$u['user_id']]);
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['user_id']]);
    }
    if ($CUST) { db()->exec('DELETE FROM customers WHERE id IN (' . implode(',', $CUST) . ')'); }
});

foreach (['A', 'B'] as $c) {
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute(["{$tag} customer {$c}"]);
    $CUST[$c] = (int)db()->lastInsertId();
}
function vdi_fw(?int $customer): int {
    global $FWS;
    db()->prepare("INSERT INTO firewalls (hostname, ip_address, hardware_id, status, platform_family, customer_id) VALUES (?, '192.0.2.10', ?, 'online', 'opnsense', ?)")
        ->execute(['vdi-' . bin2hex(random_bytes(3)) . '.example', bin2hex(random_bytes(16)), $customer]);
    return $FWS[] = (int)db()->lastInsertId();
}
$a1 = vdi_fw($CUST['A']); $a2 = vdi_fw($CUST['A']); $a3 = vdi_fw($CUST['A']);
$b1 = vdi_fw($CUST['B']); $b2 = vdi_fw($CUST['B']);
$n1 = vdi_fw(null);

/** Users: role and customer scope ([] = unrestricted). */
foreach (['admin' => ['admin', []], 'techA' => ['technician', ['A']], 'techA2' => ['technician', ['A']], 'techB' => ['technician', ['B']],
          'techAB' => ['technician', ['A', 'B']], 'techAll' => ['technician', []], 'roA' => ['readonly', ['A']]] as $k => [$role, $scope]) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(["{$tag}{$k}", $role]);
    $uid = (int)db()->lastInsertId();
    foreach ($scope as $c) { db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$uid, $CUST[$c]]); }
    $U[$k] = ['user_id' => $uid, 'username' => "{$tag}{$k}", 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
              'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('d', 64)];
}
$as = function (string $who) use (&$U) { $_SESSION = $U[$who]; };
$names = fn() => array_column(vpn_design_list(), 'name');
$hs = fn(array $nodes, int $hub) => ['type' => 'hub_spoke', 'hub' => $hub, 'nodes' => $nodes];
$count = fn(int $id) => (int)db()->query("SELECT COUNT(*) FROM vpn_designs WHERE id = {$id}")->fetchColumn();
$designOf = fn(int $id) => json_decode((string)db()->query("SELECT design FROM vpn_designs WHERE id = {$id}")->fetchColumn(), true);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Ownership and customer set');
$as('techA');
$d1 = vpn_design_save("{$tag} plan", $hs([$a1, $a2], $a1), json_encode([$a1 => [10, 10]]), $U['techA']['username']);
T::ok($d1['ok'] && $d1['id'] > 0, 'a technician of customer A saves a design on A\'s firewalls');
$row = db()->query("SELECT * FROM vpn_designs WHERE id = {$d1['id']}")->fetch(PDO::FETCH_ASSOC);
T::ok((int)$row['customer_id'] === $CUST['A'] && $row['scope_key'] === (string)$CUST['A'] && (int)$row['owner_user_id'] === $U['techA']['user_id'] && $row['visibility'] === 'private',
    'it belongs to customer A and to its creator, private by default');
T::ok(in_array("{$tag} plan", $names(), true) && vpn_design_get($d1['id']) !== null, 'the owner lists and opens it');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Private designs: same customer, other user');
$as('techA2');
T::ok(!in_array("{$tag} plan", $names(), true) && vpn_design_get($d1['id']) === null, 'another technician of A does not see a private design');
T::ok(!vpn_design_delete($d1['id'])['ok'] && $count($d1['id']) === 1, '... and cannot delete it');
T::ok(!vpn_design_save("{$tag} plan", $hs([$a1, $a3], $a1), null, 'x', ['overwrite' => true])['ok'], '... nor overwrite it by name');
T::ok(!vpn_design_save("{$tag} other", $hs([$a1, $a3], $a1), null, 'x', ['design_id' => $d1['id']])['ok'], '... nor update it by id');
T::ok(!vpn_design_duplicate($d1['id'], "{$tag} stolen", 'x')['ok'], '... nor copy it');
T::eq([$a1, $a2], $designOf($d1['id'])['nodes'], 'the design is unchanged');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Explicit sharing within the customer');
$as('techA');
T::ok(vpn_design_save("{$tag} plan", $hs([$a1, $a2], $a1), null, 'x', ['design_id' => $d1['id'], 'visibility' => 'customer_read'])['ok'], 'the owner shares it read-only with the customer\'s team');
$as('techA2');
$g = vpn_design_get($d1['id']);
T::ok($g !== null && !$g['can_write'], 'another technician of A now sees it, read-only');
T::ok(!vpn_design_delete($d1['id'])['ok'] && !vpn_design_save("{$tag} plan", $hs([$a1, $a3], $a1), null, 'x', ['design_id' => $d1['id']])['ok']
      && !vpn_design_save("{$tag} plan", $hs([$a1, $a3], $a1), null, 'x', ['overwrite' => true])['ok'], '... and still cannot change, overwrite or delete it');
$copy = vpn_design_duplicate($d1['id'], "{$tag} my copy", 'x');
$crow = $copy['ok'] ? db()->query("SELECT * FROM vpn_designs WHERE id = {$copy['id']}")->fetch(PDO::FETCH_ASSOC) : [];
T::ok($copy['ok'] && (int)$crow['owner_user_id'] === $U['techA2']['user_id'] && $crow['visibility'] === 'private', '... but may copy it; the copy is their own and private');
$as('roA');
T::ok(vpn_design_get($d1['id']) !== null && !vpn_design_save("{$tag} ro", $hs([$a1, $a2], $a1), null, 'x')['ok'], 'a read-only user of A sees the shared design but cannot save');
$as('techA2');
T::ok(!vpn_design_save("{$tag} plan", $hs([$a1, $a2], $a1), null, 'x', ['design_id' => $d1['id'], 'visibility' => 'customer_edit'])['ok'], 'a non-owner cannot widen sharing on a read-only design');
$as('techA');
vpn_design_save("{$tag} plan", $hs([$a1, $a2], $a1), null, 'x', ['design_id' => $d1['id'], 'visibility' => 'customer_edit']);
$as('techA2');
T::ok(vpn_design_save("{$tag} plan", $hs([$a1, $a2, $a3], $a1), null, 'x', ['design_id' => $d1['id'], 'visibility' => 'private'])['ok'] && $designOf($d1['id'])['nodes'] === [$a1, $a2, $a3],
    'with view-and-edit sharing a team member updates it');
T::eq('customer_edit', (string)db()->query("SELECT visibility FROM vpn_designs WHERE id = {$d1['id']}")->fetchColumn(), '... but only the owner or an administrator changes who can see it');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Another customer');
$as('techB');
T::ok(!in_array("{$tag} plan", $names(), true) && vpn_design_get($d1['id']) === null, 'a technician of B neither lists nor opens A\'s shared design');
T::eq(['ok' => false, 'error' => 'Design not found'], vpn_design_delete($d1['id']), '... cannot delete it, and is told exactly what a missing design gets');
T::eq('Design not found', vpn_design_save('x', $hs([$b1, $b2], $b1), null, 'x', ['design_id' => $d1['id']])['error'], '... cannot update it by id');
T::ok(!vpn_design_duplicate($d1['id'], "{$tag} b copy", 'x')['ok'], '... cannot copy it');
$bSame = vpn_design_save("{$tag} plan", $hs([$b1, $b2], $b1), null, 'x', ['overwrite' => true]);
T::ok($bSame['ok'] && $bSame['id'] !== $d1['id'] && $designOf($d1['id'])['nodes'] === [$a1, $a2, $a3],
    'the same name for B\'s firewalls is a separate design (names are unique per customer, overwrite cannot reach A\'s)');
T::ok(!vpn_design_save("{$tag} mix", $hs([$b1, $a1], $b1), null, 'x')['ok'], 'B cannot save a design with A\'s firewall as a node');
T::ok(!vpn_design_save("{$tag} mix", $hs([$b2], $a1), null, 'x')['ok'], '... or as the hub');
T::ok(!vpn_design_save("{$tag} mix", ['type' => 'partial_mesh', 'pairs' => ["{$b1}-{$a1}"]], null, 'x')['ok'], '... or in a pair');
T::ok(!vpn_design_save("{$tag} mix", $hs([$b1, $b2], $b1), json_encode([$a1 => [5, 5]]), 'x')['ok'], '... or in the diagram layout');
T::ok(!vpn_design_save("{$tag} mix", $hs([$b1, $n1], $b1), null, 'x')['ok'], '... or a firewall that has no customer');
T::ok(!vpn_design_save("{$tag} mix", $hs([$b1, 2147480000], $b1), null, 'x')['ok'], '... or a firewall that does not exist');
$listB = call_endpoint('vpn_designer.php', ['method' => 'GET', 'session' => $U['techB']]);
T::ok($listB['status'] === 200 && str_contains($listB['body'], 'Saved designs'), 'the designer page renders for B');
$aHost = (string)db()->query("SELECT hostname FROM firewalls WHERE id = {$a1}")->fetchColumn();
T::ok(!str_contains($listB['body'], "design={$d1['id']}\"") && !str_contains($listB['body'], $aHost), 'B\'s page lists none of A\'s designs or firewalls');
$open = call_endpoint('vpn_designer.php', ['method' => 'GET', 'session' => $U['techB'], 'get' => ['design' => $d1['id']]]);
$missing = call_endpoint('vpn_designer.php', ['method' => 'GET', 'session' => $U['techB'], 'get' => ['design' => 2147480001]]);
T::ok($open['status'] === 404 && $missing['status'] === 404 && str_contains($open['body'], 'Design not found') && !str_contains($open['body'], $aHost),
    'opening A\'s design by id from B\'s session answers 404 exactly like a missing design');
$del = call_endpoint('vpn_designer.php', ['method' => 'POST', 'session' => $U['techB'], 'post' => ['csrf' => str_repeat('d', 64), 'action' => 'delete_design', 'design_id' => $d1['id']]]);
T::ok($count($d1['id']) === 1 && str_contains($del['body'], 'Design not found'), 'a delete POSTed by B for A\'s design is refused');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Multi-customer designs and unassigned firewalls');
$as('techAB');
$m = vpn_design_save("{$tag} joint", $hs([$a1, $b1], $a1), null, 'x', ['visibility' => 'customer_read']);
$mrow = $m['ok'] ? db()->query("SELECT * FROM vpn_designs WHERE id = {$m['id']}")->fetch(PDO::FETCH_ASSOC) : [];
T::ok($m['ok'] && $mrow['customer_id'] === null && $mrow['scope_key'] === min($CUST) . ',' . max($CUST), 'a technician covering A and B saves a design spanning both');
$as('techA');
T::ok(vpn_design_get($m['id']) === null && !in_array("{$tag} joint", $names(), true), 'a technician of only A cannot see it (it would reveal B\'s firewalls)');
$as('techB');
T::ok(vpn_design_get($m['id']) === null, 'nor can a technician of only B');
$as('techAll');
T::ok(vpn_design_get($m['id']) !== null, 'an unrestricted technician sees the shared multi-customer design');
$u = vpn_design_save("{$tag} unassigned", $hs([$n1, $a1], $n1), null, 'x', ['visibility' => 'customer_read']);
T::ok($u['ok'], 'an unrestricted technician may include a firewall without a customer');
$as('techAB');
T::ok(vpn_design_get($u['id']) === null, 'a scoped technician never sees a design with an unassigned firewall');
$as('admin');
T::ok(vpn_design_get($d1['id']) !== null && vpn_design_get($m['id']) !== null && vpn_design_get($u['id']) !== null, 'an administrator sees every design');

// ---------------------------------------------------------------------------------------------------------------------
T::group('A firewall moving to another customer');
$as('techA');
$mv = vpn_design_save("{$tag} moving", $hs([$a2, $a3], $a2), null, 'x', ['visibility' => 'customer_read']);
db()->prepare('UPDATE firewalls SET customer_id = ? WHERE id = ?')->execute([$CUST['B'], $a3]);
$as('techA2');
T::ok(vpn_design_get($mv['id']) === null, 'once one of its firewalls moves to B, A\'s team no longer sees the design');
$as('techB');
T::ok(vpn_design_get($mv['id']) === null, '... and B does not gain it');
$as('admin');
T::ok(vpn_design_get($mv['id']) !== null && vpn_design_delete($mv['id'])['ok'], 'an administrator can still open and delete it');
db()->prepare('UPDATE firewalls SET customer_id = ? WHERE id = ?')->execute([$CUST['A'], $a3]);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Migration 0064 backfill');
$legacy = function (string $name, array $nodes, string $by) {
    db()->prepare("INSERT INTO vpn_designs (name, design, layout, created_by, owner_user_id, customer_id, scope_key, visibility) VALUES (?, ?, NULL, ?, NULL, NULL, 'u', 'private')")
        ->execute([$name, json_encode(['type' => 'hub_spoke', 'nodes' => $nodes, 'hub' => $nodes[0], 'hub_backup' => 0, 'pairs' => [], 'spoke_to_spoke' => false]), $by]);
    return (int)db()->lastInsertId();
};
$l1 = $legacy("{$tag} legacy a", [$a1, $a2], $U['techA']['username']);
$l2 = $legacy("{$tag} legacy ab", [$a1, $b1], 'someone-gone');
$l3 = $legacy("{$tag} legacy gone", [$a1, 2147480002], $U['techA']['username']);
$sql = preg_replace('/^\s*--.*$/m', '', (string)file_get_contents(TEST_ROOT . '/database/migrations/0064_vpn_design_ownership.sql'));
foreach (array_filter(array_map('trim', explode(';', $sql))) as $stmt) { db()->exec($stmt); }
foreach (array_filter(array_map('trim', explode(';', $sql))) as $stmt) { db()->exec($stmt); }   // idempotent
$rows = db()->query("SELECT id, owner_user_id, customer_id, scope_key, visibility FROM vpn_designs WHERE id IN ({$l1},{$l2},{$l3})")->fetchAll(PDO::FETCH_UNIQUE | PDO::FETCH_ASSOC);
T::ok((int)$rows[$l1]['owner_user_id'] === $U['techA']['user_id'] && (int)$rows[$l1]['customer_id'] === $CUST['A'] && $rows[$l1]['visibility'] === 'private',
    'a legacy design on one customer\'s firewalls gets that customer and its creator as owner, private');
T::ok($rows[$l2]['owner_user_id'] === null && $rows[$l2]['customer_id'] === null && $rows[$l2]['scope_key'] === min($CUST) . ',' . max($CUST), 'a legacy multi-customer design gets both customers and no owner');
T::ok($rows[$l3]['scope_key'] === 'u' && $rows[$l3]['customer_id'] === null, 'a legacy design with a deleted firewall stays unrestricted-only');
$as('techA2');
T::ok(vpn_design_get($l1) === null, 'the migration grants nobody new access: another technician of A cannot see the legacy design');
$as('techA');
T::ok(vpn_design_get($l1) !== null && vpn_design_get($l3) === null, 'its creator still can; a design pointing at a missing firewall is hidden from scoped users');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Resource limits and malformed input');
$t0 = microtime(true); $m0 = memory_get_usage();
$big = vpn_design_pairs(['type' => 'full_mesh', 'nodes' => range(1, 20000)]);
$dt = microtime(true) - $t0; $dm = memory_get_usage() - $m0;
T::ok(!$big['ok'] && str_contains(implode(' ', $big['errors']), 'at most ' . VPN_DESIGN_MAX_NODES . ' firewalls'), 'a 20,000-firewall full mesh is refused by the node limit');
T::ok($dt < 0.5 && $dm < 4 * 1048576, sprintf('... in bounded time and memory (%.1f ms, %d KiB; 200 million pairs were never built)', $dt * 1000, intdiv(max(0, $dm), 1024)));
$seven = vpn_design_pairs(['type' => 'full_mesh', 'nodes' => range(1, 7)]);
T::ok(!$seven['ok'] && str_contains($seven['errors'][0], 'would make 21') && $seven['pairs'] === [], 'a 7-site mesh is refused from its computed link count (21) with no pairs built');
T::ok(vpn_design_pairs(['type' => 'full_mesh', 'nodes' => range(1, 6)])['ok'], 'a 6-site mesh (15 links) is accepted');
T::ok(!vpn_design_pairs(['type' => 'hub_spoke', 'hub' => 1, 'nodes' => range(2, 22)])['ok'], 'hub and spoke with 21 spokes is refused');
T::ok(!vpn_design_pairs(['type' => 'primary_backup', 'hub' => 1, 'hub_backup' => 2, 'nodes' => range(3, 13)])['ok'], 'primary/backup with 11 sites (22 links) is refused');
$pairs = []; for ($i = 1; $i <= 5000; $i++) { $pairs[] = "{$i}-" . ($i + 1); }
T::ok(!vpn_design_pairs(['type' => 'partial_mesh', 'pairs' => $pairs])['ok'], 'a partial mesh listing 5,000 pairs is refused by the pair limit');
T::ok(!vpn_design_pairs(['type' => 'hub_spoke', 'hub' => 1, 'nodes' => [2, 3, 2]])['ok'], 'a firewall listed twice is refused');
T::ok(!vpn_design_pairs(['type' => 'partial_mesh', 'pairs' => ['1-2', '2-1']])['ok'], 'the same pair in both directions is refused');
T::ok(!vpn_design_pairs(['type' => 'partial_mesh', 'pairs' => ['3-3']])['ok'], 'a self pair is refused');
foreach ([['nodes' => [['x']]], ['nodes' => ['1e3']], ['nodes' => [-4]], ['nodes' => ['99999999999']], ['pairs' => ['1-2-3']], ['pairs' => [['1-2']]], ['nodes' => 'abc'], ['hub' => 'x1']] as $bad) {
    $r = vpn_design_pairs(['type' => isset($bad['pairs']) ? 'partial_mesh' : 'hub_spoke', 'hub' => 1] + $bad);
    T::ok(!$r['ok'], 'malformed input is refused: ' . json_encode($bad));
}
$as('techA');
T::ok(!vpn_design_save("{$tag} big layout", $hs([$a1, $a2], $a1), str_repeat(' ', VPN_DESIGN_MAX_LAYOUT_BYTES + 1), 'x')['ok'], 'a layout over ' . VPN_DESIGN_MAX_LAYOUT_BYTES . ' bytes is refused');
$many = []; for ($i = 1; $i <= 30; $i++) { $many[$i] = [1, 1]; }
T::ok(!vpn_design_save("{$tag} many", $hs([$a1, $a2], $a1), json_encode($many), 'x')['ok'], 'a layout with more entries than a design can have is refused');
T::ok(!vpn_design_save("{$tag} deep", $hs([$a1, $a2], $a1), json_encode([$a1 => [[[[[1]]]], 2]]), 'x')['ok'], 'a deeply nested layout is refused');
$r = call_endpoint('vpn_designer.php', ['method' => 'POST', 'session' => $U['techA'], 'post' => ['csrf' => str_repeat('d', 64), 'action' => 'preview', 'type' => 'full_mesh', 'nodes' => range(1, 500)]]);
T::ok($r['status'] === 413 && str_contains($r['body'], 'at most ' . VPN_DESIGN_MAX_NODES . ' firewalls'), 'the page answers 413 with the reason for an oversized node list');
$r = call_endpoint('vpn_designer.php', ['method' => 'POST', 'session' => $U['techA'], 'post' => ['csrf' => str_repeat('d', 64), 'action' => 'save', 'design_name' => "{$tag} x", 'type' => 'hub_spoke', 'hub' => $a1, 'nodes' => [$a1, $a2], 'layout' => str_repeat('{', 9000)]]);
T::ok($r['status'] === 413 && !(int)db()->query("SELECT COUNT(*) FROM vpn_designs WHERE name = " . db()->quote("{$tag} x"))->fetchColumn(), 'the page answers 413 for an oversized layout and saves nothing');
$r = call_endpoint('vpn_designer.php', ['method' => 'POST', 'session' => $U['techA'], 'post' => ['csrf' => str_repeat('d', 64), 'action' => 'preview', 'type' => 'partial_mesh', 'pairs' => ['1-2', '2-1']]]);
T::ok($r['status'] === 400 && str_contains($r['body'], 'listed twice'), 'the page answers 400 for a duplicate pair');
T::ok((bool)db()->query("SELECT COUNT(*) FROM audit_log WHERE action IN ('vpn.designer.save','vpn.designer.update','vpn.designer.duplicate','vpn.designer.delete') AND object_id = '{$d1['id']}'")->fetchColumn(),
    'design changes are audited by id');

exit(T::summary());
