<?php
/**
 * Firewall groups (roadmap fleet.groups): customer scope, permission, CSRF, validation, the fleet list, dashboard and
 * bulk-operation filters, and that a group never touches the firewalls themselves.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/firewall_groups_test.php
 *
 * Two customers (Acme, Birch) and a firewall with no customer. A technician and a read-only user are limited to Acme;
 * an unrestricted technician and an admin see everything. The rules under test (inc/firewall_groups.php, SECURITY.md
 * "Customer scope"): a scoped user sees a group only when its customer is in scope and every member is; a group they
 * cannot see answers exactly like one that does not exist; a scoped user can never add an out-of-scope firewall; a
 * customer group holds only that customer's firewalls; fleet-wide groups are for unrestricted users only.
 *
 * History: an orphaned manage_groups.php deleted every firewall named temp-* when a group was added (removed in
 * 3.82.0). A temp-* fixture firewall here must survive every group operation.
 *
 * Pages are rendered through tests/runner.php with real sessions; nothing is mocked.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/scope.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/firewall_groups.php';
require_once TEST_ROOT . '/inc/dashboard/data.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$made = ['users' => [], 'customers' => [], 'firewalls' => []];
register_shutdown_function(function () use (&$made) {
    $del = function (string $sql, array $ids) { foreach ($ids as $id) { try { db()->prepare($sql)->execute([$id]); } catch (Throwable $e) {} } };
    try { db()->exec("DELETE FROM firewall_groups WHERE name LIKE '\\_\\_fg\\_%'"); } catch (Throwable $e) {}
    $del('DELETE b FROM bulk_operations b JOIN bulk_operation_targets t ON t.bulk_id = b.id WHERE t.firewall_id = ?', $made['firewalls']);
    $del('DELETE FROM bulk_operation_targets WHERE firewall_id = ?', $made['firewalls']);
    $del('DELETE FROM firewall_tags WHERE firewall_id = ?', $made['firewalls']);
    try { db()->exec("DELETE FROM tags WHERE name LIKE '\\_\\_fg\\_%'"); } catch (Throwable $e) {}
    $del('DELETE FROM audit_log WHERE firewall_id = ?', $made['firewalls']);
    $del('DELETE FROM firewalls WHERE id = ?', $made['firewalls']);
    $del('DELETE FROM user_customer_scopes WHERE user_id = ?', $made['users']);
    $del('DELETE FROM dashboard_layouts WHERE user_id = ?', $made['users']);
    $del('DELETE FROM audit_log WHERE user_id = ?', $made['users']);
    $del('DELETE FROM users WHERE id = ?', $made['users']);
    $del('DELETE FROM sites WHERE customer_id = ?', $made['customers']);
    $del('DELETE FROM customers WHERE id = ?', $made['customers']);
});

$csrf = str_repeat('f', 64);
function fg_t_user(string $role): array {
    global $made, $csrf;
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')
        ->execute(['__fg_' . $role . bin2hex(random_bytes(3)), $role]);
    $id = $made['users'][] = (int)db()->lastInsertId();
    return ['user_id' => $id, 'username' => 'u' . $id, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
}
function fg_t_customer(string $name): int {
    global $made;
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$name]);
    return $made['customers'][] = (int)db()->lastInsertId();
}
function fg_t_firewall(string $host, ?int $customer): int {
    global $made;
    db()->prepare('INSERT INTO firewalls (hostname, ip_address, wan_ip, hardware_id, status, customer_id, customer_name, platform_family, platform_verified_at, last_checkin)
                   VALUES (?, "198.51.100.81", "198.51.100.81", ?, "online", ?, ?, "opnsense", NOW(), NOW())')
        ->execute([$host, md5($host . random_bytes(4)), $customer, $host]);
    return $made['firewalls'][] = (int)db()->lastInsertId();
}
function fg_t_gid(string $name): ?int {
    $s = db()->prepare('SELECT id FROM firewall_groups WHERE name = ?');
    $s->execute([$name]);
    $v = $s->fetchColumn();
    return $v === false ? null : (int)$v;
}
function fg_t_members(int $gid): array {
    $s = db()->prepare('SELECT firewall_id FROM firewall_group_members WHERE group_id = ? ORDER BY firewall_id');
    $s->execute([$gid]);
    return array_map('intval', $s->fetchAll(PDO::FETCH_COLUMN));
}
/** Act as a user in this process (library and dashboard checks). */
function fg_t_as(array $u): void {
    $_SESSION = $u;
}
// The CSP nonce (inc/csp.php) is fresh on every request, so it is masked before pages are compared byte for byte.
$unnonce = function (array $r): array { $r['body'] = (string)preg_replace('/nonce="[^"]*"/', 'nonce="N"', $r['body']); return $r; };
$get  = fn(string $page, array $s, array $q = []) => $unnonce(call_endpoint($page, ['method' => 'GET', 'session' => $s, 'get' => $q]));
$post = fn(string $page, array $s, array $p, array $q = []) => $unnonce(call_endpoint($page, ['method' => 'POST', 'session' => $s, 'get' => $q, 'post' => $p + ['csrf' => $csrf]]));
$has  = fn(array $r, string $needle) => str_contains($r['body'], $needle);
$count = fn() => (int)db()->query("SELECT COUNT(*) FROM firewall_groups WHERE name LIKE '\\_\\_fg\\_%'")->fetchColumn();

// --- fixtures -------------------------------------------------------------------------------------------------------
$acme  = fg_t_customer('__fg_cust_Acme__');
$birch = fg_t_customer('__fg_cust_Birch__');
$fwA1 = fg_t_firewall('__fg_fw_acme1__.example', $acme);
$fwA2 = fg_t_firewall('__fg_fw_acme2__.example', $acme);
$fwA3 = fg_t_firewall('__fg_fw_acme3__.example', $acme);
$fwB  = fg_t_firewall('__fg_fw_birch__.example', $birch);
$fwU  = fg_t_firewall('__fg_fw_nocust__.example', null);
$fwTemp = fg_t_firewall('temp-__fg_keep__', $acme);

$admin = fg_t_user('admin');
$techA = fg_t_user('technician');
$roA   = fg_t_user('readonly');
$techU = fg_t_user('technician');   // unrestricted: no scope rows
scope_set_customers($techA['user_id'], [$acme]);
scope_set_customers($roA['user_id'], [$acme]);
$missing = 2000000000;

// ---------------------------------------------------------------------------------------------------------------------
T::group('Permission');
$m = opnmgr_permission_matrix();
T::eq(['admin', 'technician'], $m['group.manage'] ?? null, 'group.manage is granted to administrators and technicians only');
$r = $post('firewall_groups.php', $roA, ['action' => 'save', 'name' => '__fg_ro__', 'customer_id' => $acme]);
// require_permission() answers a browser with a redirect to the dashboard (an API caller with 403).
T::ok(in_array($r['status'], [302, 403], true) && !$has($r, 'Group added') && $count() === 0, 'a read-only user cannot create a group (refused, nothing stored)');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'authz.denied' AND user_id = {$roA['user_id']} AND message LIKE '%group.manage%'")->fetchColumn(),
    'and the denial is audited');
$r = call_endpoint('firewall_groups.php', ['method' => 'POST', 'session' => $roA, 'headers' => ['Accept' => 'application/json'],
    'post' => ['action' => 'save', 'name' => '__fg_ro__', 'customer_id' => $acme, 'csrf' => $csrf]]);
T::ok($r['status'] === 403 && $count() === 0, 'a JSON caller gets 403');
$r = $get('firewall_groups.php', $roA);
T::ok($r['status'] === 200 && !$has($r, 'Add group'), 'a read-only user can open the page but gets no Add group button');

T::group('CSRF');
$r = call_endpoint('firewall_groups.php', ['method' => 'POST', 'session' => $admin, 'post' => ['action' => 'save', 'name' => '__fg_nocsrf__', 'customer_id' => $acme]]);
T::ok($r['status'] === 403 && fg_t_gid('__fg_nocsrf__') === null, 'a POST without a CSRF token is refused');
$r = call_endpoint('firewall_groups.php', ['method' => 'POST', 'session' => $admin, 'post' => ['action' => 'save', 'name' => '__fg_badcsrf__', 'customer_id' => $acme, 'csrf' => str_repeat('0', 64)]]);
T::ok($r['status'] === 403 && fg_t_gid('__fg_badcsrf__') === null, 'a POST with a wrong CSRF token is refused');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Validation');
foreach (['an empty name' => ['name' => '   ', 'customer_id' => $acme],
          'a name over 100 characters' => ['name' => '__fg_' . str_repeat('x', 100), 'customer_id' => $acme],
          'a control character' => ['name' => "__fg_ctl\x07__", 'customer_id' => $acme],
          'a description over 255 characters' => ['name' => '__fg_desc__', 'description' => str_repeat('d', 256), 'customer_id' => $acme],
          'a non-numeric customer' => ['name' => '__fg_badcust__', 'customer_id' => '1 OR 1=1'],
          'a customer that does not exist' => ['name' => '__fg_nocust__', 'customer_id' => $missing]] as $what => $p) {
    $r = $post('firewall_groups.php', $admin, ['action' => 'save'] + $p);
    T::ok($r['status'] === 422 && $count() === 0, "{$what} is refused");
}
$r = $post('firewall_groups.php', $admin, ['action' => 'nonsense']);
T::ok($r['status'] === 422 && $has($r, 'Unknown action'), 'an unknown action is refused');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Creating groups within scope');
$r = $post('firewall_groups.php', $techA, ['action' => 'save', 'name' => '__fg_acme__', 'description' => 'Acme branches', 'customer_id' => $acme]);
$gAcme = fg_t_gid('__fg_acme__');
T::ok($r['status'] === 200 && $gAcme !== null, "Acme's technician creates an Acme group");
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'firewall_group.create' AND object_id = '{$gAcme}'")->fetchColumn(), 'the creation is audited');
$r = $post('firewall_groups.php', $techA, ['action' => 'save', 'name' => '__fg_acme__', 'customer_id' => $acme]);
T::ok($r['status'] === 422 && $has($r, 'already exists'), 'a duplicate name for the same customer is refused');
$post('firewall_groups.php', $techA, ['action' => 'save', 'name' => '__fg_tech_fleet__', 'customer_id' => 0]);
T::eq(null, fg_t_gid('__fg_tech_fleet__'), 'a scoped technician cannot create a fleet-wide group');
$r = $post('firewall_groups.php', $techA, ['action' => 'save', 'name' => '__fg_tech_birch__', 'customer_id' => $birch]);
$r2 = $post('firewall_groups.php', $techA, ['action' => 'save', 'name' => '__fg_tech_birch__', 'customer_id' => $missing]);
T::ok(fg_t_gid('__fg_tech_birch__') === null && $has($r, 'Customer not found.') && $r['body'] === $r2['body'],
    "nor a Birch group: refused with the same answer as for a customer that does not exist");

$post('firewall_groups.php', $admin, ['action' => 'save', 'name' => '__fg_acme__', 'customer_id' => $birch]);
$gBirch = (int)db()->query("SELECT id FROM firewall_groups WHERE name = '__fg_acme__' AND customer_id = {$birch}")->fetchColumn();
T::ok($gBirch > 0, 'the same name may be used by another customer (admin creates a Birch group of that name)');
$post('firewall_groups.php', $admin, ['action' => 'save', 'name' => '__fg_fleet__', 'customer_id' => 0]);
$gFleet = fg_t_gid('__fg_fleet__');
T::ok($gFleet !== null, 'an admin creates a fleet-wide group');
$r = $post('firewall_groups.php', $techU, ['action' => 'save', 'name' => '__fg_fleet__', 'customer_id' => 0]);
T::ok($r['status'] === 422 && $has($r, 'already exists'), 'fleet-wide names are unique too (a NULL customer does not escape the check)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Members stay in scope and in the customer');
$r = $post('firewall_groups.php', $techA, ['action' => 'members', 'group_id' => $gAcme, 'firewalls' => [$fwA1, $fwA2]]);
T::eq([$fwA1, $fwA2], fg_t_members($gAcme), "Acme's technician adds two Acme firewalls");
$before = fg_t_members($gAcme);
$rB = $post('firewall_groups.php', $techA, ['action' => 'members', 'group_id' => $gAcme, 'firewalls' => [$fwA1, $fwA2, $fwB]]);
$rM = $post('firewall_groups.php', $techA, ['action' => 'members', 'group_id' => $gAcme, 'firewalls' => [$fwA1, $fwA2, $missing]]);
T::eq($before, fg_t_members($gAcme), "a set including Birch's firewall is refused as a whole (Acme members unchanged)");
T::ok($has($rB, 'Firewall not found.') && $rB['status'] === $rM['status'] && $rB['body'] === $rM['body'],
    "an out-of-scope firewall answers exactly like one that does not exist");
$post('firewall_groups.php', $techA, ['action' => 'members', 'group_id' => $gAcme, 'firewalls' => [$fwA1, $fwU]]);
T::eq($before, fg_t_members($gAcme), 'a firewall with no customer cannot be added by a scoped technician');
$post('firewall_groups.php', $admin, ['action' => 'members', 'group_id' => $gAcme, 'firewalls' => [$fwA1, $fwB]]);
T::eq($before, fg_t_members($gAcme), "not even an admin can put Birch's firewall in an Acme group");
$post('firewall_groups.php', $techA, ['action' => 'members', 'group_id' => $gAcme, 'firewalls' => ['1e3', '-1']]);
T::eq($before, fg_t_members($gAcme), 'non-integer firewall ids are refused');
$post('firewall_groups.php', $admin, ['action' => 'members', 'group_id' => $gBirch, 'firewalls' => [$fwB]]);
T::eq([$fwB], fg_t_members($gBirch), 'the admin fills the Birch group');
$post('firewall_groups.php', $admin, ['action' => 'members', 'group_id' => $gFleet, 'firewalls' => [$fwA1, $fwB, $fwU]]);
T::eq([$fwA1, $fwB, $fwU], fg_t_members($gFleet), 'a fleet-wide group may span customers and unassigned firewalls');
$post('firewall_groups.php', $admin, ['action' => 'save', 'name' => '__fg_fleet_acmeonly__', 'customer_id' => 0]);
$gFleetA = (int)fg_t_gid('__fg_fleet_acmeonly__');
$post('firewall_groups.php', $admin, ['action' => 'members', 'group_id' => $gFleetA, 'firewalls' => [$fwA1]]);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Out-of-scope groups answer exactly like missing ones');
$rl = $get('firewall_groups.php', $techA);
T::ok($has($rl, '__fg_acme__') && $has($rl, 'Acme branches') && !$has($rl, '__fg_fleet__') && !$has($rl, '__fg_fleet_acmeonly__') && !$has($rl, '__fg_fw_birch__'),
    "Acme's technician lists only the Acme group (not Birch's same-named group, not fleet-wide ones)");
T::eq(1, substr_count($rl['body'], 'href="/firewall_groups.php?id='), 'exactly one group link is shown to them');
$miss = $get('firewall_groups.php', $techA, ['id' => $missing]);
T::ok($miss['status'] === 404 && $has($miss, 'Group not found.'), 'a missing group is 404 "Group not found."');
foreach (["Birch's group" => $gBirch, 'a fleet-wide group spanning customers' => $gFleet, 'a fleet-wide group holding only Acme firewalls' => $gFleetA] as $what => $gid) {
    $r = $get('firewall_groups.php', $techA, ['id' => $gid]);
    T::ok($r['status'] === 404 && $r['body'] === $miss['body'], "viewing {$what} is answered byte for byte like a missing group");
    $pm = $post('firewall_groups.php', $techA, ['action' => 'members', 'group_id' => $missing, 'firewalls' => []]);
    $pr = $post('firewall_groups.php', $techA, ['action' => 'members', 'group_id' => $gid, 'firewalls' => []]);
    T::ok($pr['status'] === 404 && $pr['body'] === $pm['body'], "emptying {$what} is refused like a missing group");
    $dm = $post('firewall_groups.php', $techA, ['action' => 'delete', 'group_id' => $missing]);
    $dr = $post('firewall_groups.php', $techA, ['action' => 'delete', 'group_id' => $gid]);
    T::ok($dr['status'] === 404 && $dr['body'] === $dm['body'], "deleting {$what} is refused like a missing group");
    $sm = $post('firewall_groups.php', $techA, ['action' => 'save', 'group_id' => $missing, 'name' => '__fg_hijack__', 'customer_id' => $acme]);
    $sr = $post('firewall_groups.php', $techA, ['action' => 'save', 'group_id' => $gid, 'name' => '__fg_hijack__', 'customer_id' => $acme]);
    T::ok($sr['status'] === 404 && $sr['body'] === $sm['body'], "renaming {$what} is refused like a missing group");
}
T::ok(fg_t_members($gBirch) === [$fwB] && fg_t_members($gFleet) === [$fwA1, $fwB, $fwU] && fg_t_members($gFleetA) === [$fwA1] && fg_t_gid('__fg_hijack__') === null,
    'and none of those groups changed');
$r = $get('firewall_groups.php', $techU);
T::ok($has($r, '__fg_fleet__') && $has($r, '__fg_fleet_acmeonly__') && substr_count($r['body'], '>__fg_acme__<') === 2, 'an unrestricted technician sees every group');

T::group('Library answers follow the same rules');
fg_t_as($techA);
T::ok(fg_get($gAcme) !== null && fg_get($gBirch) === null && fg_get($gFleet) === null && fg_get($missing) === null, 'fg_get() returns only visible groups');
T::eq([], fg_members($gBirch), "fg_members() of Birch's group is empty for Acme's technician");
T::eq([$gAcme], array_map(fn($g) => (int)$g['id'], fg_list()), 'fg_list() lists only the Acme group');
T::eq([$fwA1 => [$gAcme]], fg_groups_for_firewalls([$fwA1, $fwB]), 'fg_groups_for_firewalls() leaves out invisible groups');
fg_t_as($roA);
T::ok(!fg_save(['name' => '__fg_lib_ro__', 'customer_id' => $acme])['ok'] && fg_t_gid('__fg_lib_ro__') === null, 'the library refuses a write by a read-only user too');
$_SESSION = [];

// ---------------------------------------------------------------------------------------------------------------------
T::group('A firewall that moves customer hides the group (fail closed)');
db()->prepare('UPDATE firewalls SET customer_id = ? WHERE id = ?')->execute([$birch, $fwA2]);
$r = $get('firewall_groups.php', $techA, ['id' => $gAcme]);
T::ok($r['status'] === 404, "once a member belongs to Birch, Acme's technician can no longer see the Acme group");
$r = $get('firewall_groups.php', $admin, ['id' => $gAcme]);
T::ok($r['status'] === 200 && $has($r, 'no longer belong to this group') && $has($r, '__fg_fw_acme2__'), 'the admin sees it with a warning naming the stray member');
$r = $post('firewall_groups.php', $admin, ['action' => 'save', 'group_id' => $gFleetA, 'name' => '__fg_fleet_acmeonly__', 'customer_id' => $birch]);
T::ok($r['status'] === 422 && $has($r, 'Every member must belong'), 'a group cannot be moved to a customer its members do not belong to');
$post('firewall_groups.php', $admin, ['action' => 'members', 'group_id' => $gAcme, 'firewalls' => [$fwA1]]);
T::eq([$fwA1], fg_t_members($gAcme), 'the admin removes the stray member');
T::ok($get('firewall_groups.php', $techA, ['id' => $gAcme])['status'] === 200, 'and the group is visible to Acme again');
db()->prepare('UPDATE firewalls SET customer_id = ? WHERE id = ?')->execute([$acme, $fwA2]);
$post('firewall_groups.php', $techA, ['action' => 'members', 'group_id' => $gAcme, 'firewalls' => [$fwA1, $fwA2]]);
T::eq([$fwA1, $fwA2], fg_t_members($gAcme), 'members restored');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Fleet list filter');
$r = $get('firewalls.php', $roA, ['group' => $gAcme]);
T::ok($has($r, '__fg_fw_acme1__') && $has($r, '__fg_fw_acme2__') && !$has($r, '__fg_fw_acme3__') && !$has($r, 'temp-__fg_keep__'),
    "?group= lists exactly the group's members to Acme's read-only user");
T::ok($has($r, 'id="groupFilter"') && $has($r, '__fg_acme__'), 'the list offers the group filter');
$m1 = $get('firewalls.php', $roA, ['group' => $missing]);
foreach (["Birch's group" => $gBirch, 'a fleet-wide group' => $gFleet] as $what => $gid) {
    $r = $get('firewalls.php', $roA, ['group' => $gid]);
    // The requested id is echoed into the sort and page links; everything else must match.
    $norm = fn(array $x) => preg_replace('/group=\d+/', 'group=ID', $x['body']);
    T::ok(!$has($r, '__fg_fw_') && $r['status'] === $m1['status'] && $norm($r) === $norm($m1),
        "filtering by {$what} shows nothing, exactly like a missing group");
}
$r = $get('firewalls.php', $admin, ['group' => $gFleet]);
T::ok($has($r, '__fg_fw_acme1__') && $has($r, '__fg_fw_birch__') && $has($r, '__fg_fw_nocust__') && !$has($r, '__fg_fw_acme2__'), 'an admin filtering by the fleet-wide group sees its three members');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Dashboard filter');
fg_t_as($techA);
$v = dashboard_validate_filters(['group_id' => $gAcme]);
T::ok($v['ok'] && $v['filters'] === ['group_id' => $gAcme], 'Acme\'s technician may filter the dashboard by the Acme group');
$vb = dashboard_validate_filters(['group_id' => $gBirch]);
$vm = dashboard_validate_filters(['group_id' => $missing]);
T::ok(!$vb['ok'] && $vb === $vm, "Birch's group is refused like a missing one");
$ctx = new DashCtx(['group_id' => $gAcme], $techA['user_id']);
[$w, $p] = $ctx->where();
$q = db()->prepare("SELECT f.id FROM firewalls f WHERE {$w} ORDER BY f.id");
$q->execute($p);
T::eq([$fwA1, $fwA2], array_map('intval', $q->fetchAll(PDO::FETCH_COLUMN)), 'the dashboard query narrows to the group');
$ctx = new DashCtx(['group_id' => $gBirch], $techA['user_id']);
[$w, $p] = $ctx->where();
$q = db()->prepare("SELECT COUNT(*) FROM firewalls f WHERE {$w}");
$q->execute($p);
T::eq(0, (int)$q->fetchColumn(), 'a forged Birch group filter matches nothing even if it reaches the query');
$_SESSION = [];
$r = $get('dashboard.php', $techA);
T::ok($r['status'] === 200 && $has($r, '__fg_acme__') && !$has($r, '__fg_fleet__'), 'the dashboard offers only visible groups as filter choices');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Bulk operations target a group');
$tagged = fn(string $tag) => array_map('intval', db()->query("SELECT ft.firewall_id FROM firewall_tags ft JOIN tags t ON t.id = ft.tag_id WHERE t.name = " . db()->quote($tag) . ' ORDER BY ft.firewall_id')->fetchAll(PDO::FETCH_COLUMN));
$r = $get('bulk_operations.php', $techA, ['group' => $gAcme]);
T::ok($has($r, 'id="bulkGroup"') && $has($r, 'data-groups="' . $gAcme . '"') && !$has($r, '__fg_fleet__'), 'the bulk page offers the Acme group and marks its members');
$post('bulk_operations.php', $techA, ['run' => 1, 'operation' => 'add_tag', 'group_id' => $gAcme, 'targets' => [$fwA3], 'tag' => '__fg_tag1__']);
T::eq([$fwA1, $fwA2], $tagged('__fg_tag1__'), "a group target runs on exactly the group's members (the ticked rows are replaced)");
foreach (["Birch's group" => $gBirch, 'a fleet-wide group' => $gFleet, 'a missing group' => $missing] as $what => $gid) {
    $r = $post('bulk_operations.php', $techA, ['run' => 1, 'operation' => 'add_tag', 'group_id' => $gid, 'targets' => [$fwA1], 'tag' => '__fg_tag2__']);
    T::ok($r['status'] === 404 && $has($r, 'Group not found.') && $tagged('__fg_tag2__') === [], "targeting {$what} is refused as not found and runs on nothing");
}
$post('firewall_groups.php', $techA, ['action' => 'save', 'name' => '__fg_empty__', 'customer_id' => $acme]);
$r = $post('bulk_operations.php', $techA, ['run' => 1, 'operation' => 'add_tag', 'group_id' => (int)fg_t_gid('__fg_empty__'), 'tag' => '__fg_tag3__']);
T::ok($has($r, 'The group has no firewalls.') && $tagged('__fg_tag3__') === [], 'an empty group runs on nothing');
$post('bulk_operations.php', $admin, ['run' => 1, 'operation' => 'add_tag', 'group_id' => $gFleet, 'tag' => '__fg_tag4__']);
T::eq([$fwA1, $fwB, $fwU], $tagged('__fg_tag4__'), 'an admin can target the fleet-wide group');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Groups never touch the firewalls themselves');
$fwCount = fn() => (int)db()->query('SELECT COUNT(*) FROM firewalls WHERE id IN (' . implode(',', $made['firewalls']) . ')')->fetchColumn();
$n = $fwCount();
$post('firewall_groups.php', $admin, ['action' => 'save', 'name' => '__fg_temp_check__', 'customer_id' => $acme]);
$gT = (int)fg_t_gid('__fg_temp_check__');
$post('firewall_groups.php', $admin, ['action' => 'members', 'group_id' => $gT, 'firewalls' => [$fwTemp, $fwA3]]);
$r = $post('firewall_groups.php', $techA, ['action' => 'delete', 'group_id' => $gT]);
T::ok($r['status'] === 200 && fg_t_gid('__fg_temp_check__') === null, 'a group is deleted');
T::eq($n, $fwCount(), 'adding and deleting groups deletes no firewall');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM firewalls WHERE id = {$fwTemp} AND hostname = 'temp-__fg_keep__'")->fetchColumn(), 'the temp-* firewall survives (manage_groups.php regression)');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM firewall_group_members WHERE group_id = {$gT}")->fetchColumn(), "the deleted group's memberships are gone");
db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$fwU]);
T::eq([$fwA1, $fwB], fg_t_members($gFleet), "deleting a firewall removes it from its groups");
$src = (string)file_get_contents(TEST_ROOT . '/inc/firewall_groups.php') . (string)file_get_contents(TEST_ROOT . '/firewall_groups.php');
T::ok(!preg_match('/DELETE\s+FROM\s+firewalls\b/i', $src), 'no group code deletes from the firewalls table');

T::group('Source checks');
$gate = (string)file_get_contents(TEST_ROOT . '/tests/role_gate_test.php');
T::ok(str_contains($gate, "'firewall_groups.php'"), 'firewall_groups.php is pinned in tests/role_gate_test.php');
$ci = (string)file_get_contents(TEST_ROOT . '/.github/workflows/ci.yml');
T::ok(str_contains($ci, 'php tests/firewall_groups_test.php'), 'this suite runs in CI');

exit(T::summary());
