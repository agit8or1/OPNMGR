<?php
/**
 * Fleet pages: the firewall list (firewalls.php) and a firewall's own page (firewall_details.php).
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/pages2_fleet_test.php
 *
 * Every page is rendered through tests/runner.php as a real signed-in user (rows in `users`). Fixture firewalls are
 * named with a per-run tag and listed with a search for that tag, so other suites' rows never enter a count.
 * Addresses are documentation ranges (RFC 5737 / RFC 3849) and names are example.com.
 *
 * Regressions pinned here (fixed with this suite):
 *  - firewalls.php counted the paged query for its "Showing x-y of N" line, so from page 2 on the COUNT row was
 *    skipped by the OFFSET and the page read "of 0 firewalls".
 *  - firewalls.php: the Health column header linked to sort=health, but 'health' was not an allowed sort, so it
 *    silently sorted by name; the health branch also rebuilt the filters by hand and dropped "needs update".
 *  - firewalls.php: page=0 (or below) made a negative OFFSET and the list showed "An internal error occurred";
 *    the offset was also computed before an invalid page size was replaced.
 *  - firewall_details.php saved the check-in interval and the Web GUI list before refusing a customer outside the
 *    user's scope (or a site of another customer), so "Not saved" was shown for a half-saved form.
 *  - firewall_details.php escaped the rejected Web GUI entries twice in its notice ("<" showed as "&lt;").
 *  - firewall_view.php's edit form wrote the chosen customer's name into customer_name only, leaving customer_id
 *    (what scope, reports and policies use) on the old customer; it accepted an empty hostname and an invalid WAN IP;
 *    a repeated tag id failed the primary key after the old tags had been deleted, leaving the firewall half edited.
 */

require_once __DIR__ . '/lib/api_fixtures.php';

T::eq(1, preg_match('/^opnsense_fw_test/', (string)db()->query('SELECT DATABASE()')->fetchColumn()), 'connected to a test database');

$tag = api_fx_tag();
$page = fn(string $script, ?array $s, array $get = []) => call_endpoint($script, ['method' => 'GET', 'session' => $s, 'get' => $get]);
$postPage = fn(string $script, ?array $s, array $get, array $post) => call_endpoint($script, ['method' => 'POST', 'session' => $s, 'get' => $get, 'post' => $post]);

/** The <tr> of one firewall on firewalls.php, or '' when the row is not on the page. */
function p2_row(string $body, int $id): string {
    $start = strpos($body, '<tr id="firewall-row-' . $id . '"');
    if ($start === false) {
        return '';
    }
    $end = strpos($body, '</tr>', $start);
    return substr($body, $start, ($end === false ? strlen($body) : $end) - $start);
}
/** Firewall ids in the order firewalls.php lists them. */
function p2_order(string $body): array {
    preg_match_all('/<tr id="firewall-row-(\d+)"/', $body, $m);
    return array_map('intval', $m[1]);
}
function p2_agent(int $fwId, string $type, string $when, string $status = 'online', string $version = '1.9.3'): void {
    db()->prepare('INSERT INTO firewall_agents (firewall_id, agent_type, agent_version, status, last_checkin) VALUES (?, ?, ?, ?, ?)')
        ->execute([$fwId, $type, $version, $status, $when]);
}
function p2_set(int $id, array $cols): void {
    foreach ($cols as $c => $v) {
        db()->prepare("UPDATE firewalls SET `{$c}` = ? WHERE id = ?")->execute([$v, $id]);
    }
}

$admin = api_fx_user('admin');
$tech  = api_fx_user('technician');
$ro    = api_fx_user('readonly');
$custA = api_fx_customer('cust_a');
$custB = api_fx_customer('cust_b');
db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$tech['user_id'], $custA]);

// ---------------------------------------------------------------------------------------------------------------
T::group('firewalls.php: paging counts the filtered rows, not the page');
$fws = [];
for ($i = 1; $i <= 12; $i++) {
    $fws[$i] = api_fx_firewall(sprintf('fw%02d', $i), $i <= 3 ? $custA : $custB)['id'];
}
$hostOf = function (int $id): string {
    $s = db()->prepare('SELECT hostname FROM firewalls WHERE id = ?');
    $s->execute([$id]);
    return (string)$s->fetchColumn();
};
$r = $page('firewalls.php', $admin, ['search' => $tag, 'per_page' => '10', 'page' => '2']);
T::ok(str_contains($r['body'], 'Showing 11-12 of 12 firewalls'), 'page 2 of 12 filtered firewalls reads "Showing 11-12 of 12"');
T::eq(2, count(p2_order($r['body'])), 'page 2 lists the remaining two firewalls');
$r = $page('firewalls.php', $admin, ['search' => $tag, 'per_page' => '10']);
T::ok(str_contains($r['body'], 'Showing 1-10 of 12 firewalls'), 'page 1 reads "Showing 1-10 of 12"');
T::eq(10, count(p2_order($r['body'])), 'page 1 lists ten firewalls');
$r = $page('firewalls.php', $admin, ['search' => $tag, 'page' => '0']);
T::ok(!str_contains($r['body'], 'An internal error occurred'), 'page=0 is treated as page 1, not a database error');
T::eq(12, count(p2_order($r['body'])), 'page=0 lists the first page');
$r = $page('firewalls.php', $admin, ['search' => $tag, 'per_page' => '7', 'page' => '2']);
T::eq(0, count(p2_order($r['body'])), 'an invalid page size falls back to 25 before the offset is computed (page 2 of 12 is empty)');
T::ok(str_contains($r['body'], 'of 12 firewalls'), 'the total is still the filtered count');
$r = $page('firewalls.php', $admin, ['search' => $tag, 'sort' => 'hostname; DROP TABLE firewalls', 'order' => 'sideways']);
T::eq(12, count(p2_order($r['body'])), 'an unknown sort column and order fall back to name ascending');
$ids = p2_order($r['body']);
T::eq($fws[1], $ids[0], 'name ascending puts fw01 first');
$r = $page('firewalls.php', $admin, ['search' => $tag, 'sort' => 'hostname', 'order' => 'DESC']);
T::eq($fws[12], p2_order($r['body'])[0] ?? null, 'name descending puts fw12 first');

// ---------------------------------------------------------------------------------------------------------------
T::group('firewalls.php: status, tag and update filters');
p2_agent($fws[1], 'primary', date('Y-m-d H:i:s'));
p2_agent($fws[2], 'primary', date('Y-m-d H:i:s', time() - 7200));
p2_agent($fws[2], 'update', date('Y-m-d H:i:s', time() - 600));
p2_set($fws[3], ['updates_available' => 1, 'current_version' => json_encode(['product_version' => '24.7.3']), 'available_version' => '24.7.9',
                 'last_update_check' => date('Y-m-d H:i:s')]);
$online = p2_order($page('firewalls.php', $admin, ['search' => $tag, 'status' => 'online'])['body']);
T::eq([$fws[1]], $online, 'status=online lists only the firewall whose primary agent checked in within ten minutes');
$offline = p2_order($page('firewalls.php', $admin, ['search' => $tag, 'status' => 'offline'])['body']);
T::ok(in_array($fws[2], $offline, true) && in_array($fws[5], $offline, true) && !in_array($fws[1], $offline, true),
      'status=offline lists stale and agentless firewalls, not the online one');
$needs = p2_order($page('firewalls.php', $admin, ['search' => $tag, 'status' => 'needs_update'])['body']);
T::ok(in_array($fws[3], $needs, true) && !in_array($fws[4], $needs, true), 'status=needs_update lists the firewall with updates available');
db()->prepare('INSERT INTO tags (name, color) VALUES (?, "#3b82f6")')->execute([$tag . '-t']);
$tagId = (int)db()->lastInsertId();
api_fx_on_cleanup('DELETE FROM firewall_tags WHERE tag_id = ?', [$tagId]);
api_fx_on_cleanup('DELETE FROM tags WHERE id = ?', [$tagId]);
db()->prepare('INSERT INTO firewall_tags (firewall_id, tag_id) VALUES (?, ?)')->execute([$fws[4], $tagId]);
T::eq([$fws[4]], p2_order($page('firewalls.php', $admin, ['search' => $tag, 'tag' => $tag . '-t'])['body']), 'tag filter lists only the tagged firewall');
T::eq([], p2_order($page('firewalls.php', $admin, ['search' => $tag, 'tag' => $tag . '-none'])['body']), 'an unknown tag matches nothing');

// ---------------------------------------------------------------------------------------------------------------
T::group('firewalls.php: sorting by health');
$asc = p2_order($page('firewalls.php', $admin, ['search' => $tag, 'sort' => 'health', 'order' => 'ASC'])['body']);
$desc = p2_order($page('firewalls.php', $admin, ['search' => $tag, 'sort' => 'health', 'order' => 'DESC'])['body']);
$byName = p2_order($page('firewalls.php', $admin, ['search' => $tag, 'sort' => 'hostname'])['body']);
T::eq(12, count($desc), 'sort=health lists every filtered firewall');
T::ok($desc !== $byName, 'sort=health is not the name order (the Health header used to fall back to name)');
T::eq($fws[1], $desc[0] ?? null, 'health descending puts the online, current firewall first');
T::ok(array_search($fws[1], $asc, true) > array_search($fws[5], $asc, true), 'health ascending puts it after an agentless one');
$hNeeds = p2_order($page('firewalls.php', $admin, ['search' => $tag, 'sort' => 'health', 'status' => 'needs_update'])['body']);
T::ok(in_array($fws[3], $hNeeds, true) && !in_array($fws[4], $hNeeds, true), 'sort=health keeps the needs-update filter');
T::eq(2, count(p2_order($page('firewalls.php', $admin, ['search' => $tag, 'sort' => 'health', 'per_page' => '10', 'page' => '2'])['body'])),
      'sort=health pages its rows');
T::ok(str_contains($page('firewalls.php', $admin, ['search' => $tag, 'sort' => 'health', 'order' => 'ASC'])['body'], 'Health ↑'),
      'the Health header shows it is the active sort');

// ---------------------------------------------------------------------------------------------------------------
T::group('firewalls.php: what each row shows');
p2_set($fws[5], ['ipv6_address' => 'fd00:db8::1', 'uptime' => '3 days 04:05', 'lan_ip' => '192.168.10.1', 'lan_netmask' => '255.255.255.0',
                 'lan_network' => '192.168.10.0/24', 'wan_ip' => '198.51.100.25', 'wan_netmask' => '255.255.255.0', 'wan_gateway' => '198.51.100.1',
                 'wan_dns_primary' => '192.0.2.53', 'wan_dns_secondary' => '192.0.2.54', 'status' => 'update_pending']);
p2_set($fws[6], ['ipv6_address' => 'fe80::1', 'uptime' => '5 hours, 7 minutes', 'lan_ip' => '10.1.2.1', 'status' => 'updating']);
p2_set($fws[7], ['ipv6_address' => null, 'wan_ip' => '2001:db8::7', 'uptime' => '42 mins', 'lan_ip' => '172.16.4.1', 'reboot_required' => 1,
                 'version' => json_encode(['product_version' => '25.1.2', 'system_version' => '14.2'])]);
p2_set($fws[8], ['ipv6_address' => '2001:db8:1::8', 'uptime' => 'up 9', 'lan_ip' => null, 'current_version' => '24.7.3', 'last_update_check' => date('Y-m-d H:i:s')]);
p2_set($fws[9], ['current_version' => '25.1.2', 'last_update_check' => date('Y-m-d H:i:s'), 'uptime' => '12:34']);
p2_set($fws[10], ['hostname' => $tag . '-<b>x</b>.example.com', 'uptime' => '<i>odd</i>']);
$body = $page('firewalls.php', $admin, ['search' => $tag])['body'];
$row5 = p2_row($body, $fws[5]);
T::ok(str_contains($row5, 'Unique Local Address'), 'an fd00:: address is described as a unique local address');
T::ok(str_contains($row5, '3d 04h 05m'), '"3 days 04:05" uptime shows as 3d 04h 05m');
T::ok(str_contains($row5, 'Waiting for agent...'), 'an update_pending firewall shows it is waiting for the agent');
T::ok(str_contains($row5, 'Update Queued'), 'and its status badge says the update is queued');
T::ok(str_contains($row5, 'Secondary DNS: 192.0.2.54') && str_contains($row5, 'CURRENT DATA'), 'agent-reported WAN details are shown as current');
T::ok(str_contains($row5, 'Network: 192.168.10.0/24'), 'the reported LAN network is shown');
$row6 = p2_row($body, $fws[6]);
T::ok(str_contains($row6, 'Link-Local Address'), 'an fe80:: address is described as link-local');
T::ok(str_contains($row6, '0d 5h 7m'), '"5 hours, 7 minutes" uptime shows as 0d 5h 7m');
T::ok(str_contains($row6, 'Update in progress'), 'an updating firewall shows the update in progress');
T::ok(str_contains($row6, 'Private Class A'), 'a 10.x LAN address without reported subnet is estimated as class A');
$row7 = p2_row($body, $fws[7]);
T::ok(str_contains($row7, 'IPv6 WAN ADDRESS'), 'an IPv6 WAN address is shown in the IPv6 column');
T::ok(str_contains($row7, '0d 0h 42m'), '"42 mins" uptime shows as 0d 0h 42m');
T::ok(str_contains($row7, 'Reboot Required'), 'a firewall that needs a reboot offers the reboot badge');
T::ok(str_contains($row7, 'OPNsense: 25.1.2 (14.2)'), 'the JSON version is shown with its base system');
T::ok(str_contains($row7, 'Private Class B'), 'a 172.16.x LAN address is estimated as class B');
$row8 = p2_row($body, $fws[8]);
T::ok(str_contains($row8, 'Global Unicast Address'), 'a 2001: address is described as global unicast');
T::ok(str_contains($row8, '9d 0h 0m'), '"up 9" uptime shows as 9d 0h 0m');
T::ok(str_contains($row8, 'MAJOR UPGRADE AVAILABLE'), 'a 24.7 firewall in a fleet that has 25.1 offers the major upgrade');
T::ok(str_contains($row8, '198.51.100.20'), 'without a LAN address the management address is shown');
$row9 = p2_row($body, $fws[9]);
T::ok(str_contains($row9, 'SYSTEM UP TO DATE') || str_contains($row9, 'MAJOR UPGRADE AVAILABLE'), 'a checked firewall shows its update state');
T::ok(str_contains($row9, '0d 12h 34m'), '"12:34" uptime shows as 0d 12h 34m');
$row10 = p2_row($body, $fws[10]);
T::ok(!str_contains($row10, '<b>x</b>') && str_contains($row10, '&lt;b&gt;x&lt;/b&gt;'), 'a hostile hostname is escaped');
T::ok(!str_contains($row10, '<i>odd</i>'), 'an unparsed uptime string is escaped');
$row3 = p2_row($body, $fws[3]);
T::ok(str_contains($row3, 'SOFTWARE UPDATES AVAILABLE') && str_contains($row3, 'Available: 24.7.9'), 'updates available are described with the version');
T::ok(str_contains($row3, 'Current: 24.7.3'), 'the JSON current version is shown as its product version');
$row2 = p2_row($body, $fws[2]);
T::ok(str_contains($row2, 'UPDATE AGENT') && str_contains($row2, 'Interval: Every 5 minutes'), 'a firewall with an update agent lists both agents');
T::ok(str_contains($row2, 'Offline'), 'a primary agent two hours silent shows offline');
T::ok(str_contains(p2_row($body, $fws[1]), 'Online'), 'a primary agent that just checked in shows online');

// ---------------------------------------------------------------------------------------------------------------
T::group('firewalls.php: who sees what');
$techIds = p2_order($page('firewalls.php', $tech, ['search' => $tag])['body']);
sort($techIds);
T::eq([$fws[1], $fws[2], $fws[3]], $techIds, "a technician scoped to one customer sees only that customer's firewalls");
T::ok(str_contains($page('firewalls.php', $tech, ['search' => $tag])['body'], 'of 3 firewalls'), 'and the total counts only those');
T::eq([], p2_order($page('firewalls.php', null, ['search' => $tag])['body']), 'an anonymous visitor sees no firewall');

// ---------------------------------------------------------------------------------------------------------------
T::group('firewall_details.php: what the page shows');
$fd = api_fx_firewall('details', $custA, ['wan_ip' => '198.51.100.40', 'wan_netmask' => '255.255.255.240', 'wan_gateway' => '198.51.100.33',
    'wan_dns_primary' => '192.0.2.53', 'wan_dns_secondary' => '192.0.2.54', 'lan_netmask' => '255.255.255.0', 'lan_network' => '192.168.50.0/24',
    'alerts_enabled' => 0]);
$fdId = $fd['id'];
p2_agent($fdId, 'primary', date('Y-m-d H:i:s'), 'online', '0.0.1');
api_fx_on_cleanup('DELETE FROM firewall_wan_interfaces WHERE firewall_id = ?', [$fdId]);
db()->prepare('INSERT INTO firewall_wan_interfaces (firewall_id, interface_name, status, ip_address, rx_bytes, tx_bytes, rx_errors, tx_errors)
               VALUES (?, "igc0", "active", "198.51.100.40", 2147483648, 1073741824, 3, 0), (?, "igc1", "down", "", 0, 0, 0, 0)')
    ->execute([$fdId, $fdId]);
db()->prepare("INSERT INTO ai_scan_reports (firewall_id, scan_type, provider, overall_grade, created_at) VALUES (?, 'config_with_logs', 'test', 'B', NOW())")
    ->execute([$fdId]);
$rep = (int)db()->lastInsertId();
api_fx_on_cleanup('DELETE FROM log_analysis_results WHERE report_id = ?', [$rep]);
api_fx_on_cleanup('DELETE FROM ai_scan_reports WHERE id = ?', [$rep]);
$ins = db()->prepare('INSERT INTO log_analysis_results (report_id, log_type, lines_analyzed, active_threats, suspicious_ips, blocked_attempts,
                      failed_auth_attempts, anomaly_score, threat_level) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)');
$ins->execute([$rep, 'filter', 1200, json_encode(['Port scan from 203.0.113.9', ['kind' => 'brute force']]), json_encode(['203.0.113.9']), 5, 2, 40, 'medium']);
$ins->execute([$rep, 'system', 300, json_encode([]), json_encode([]), 5, 2, 10, 'low']);
$r = $page('firewall_details.php', $admin, ['id' => $fdId]);
$b = $r['body'];
T::ok(str_contains($b, htmlspecialchars($fd['hostname'])), 'the page renders for an administrator');
T::ok(str_contains($b, '255.255.255.240') && str_contains($b, '198.51.100.33') && str_contains($b, '192.0.2.54'), 'reported WAN mask, gateway and DNS are shown');
T::ok(str_contains($b, '192.168.50.0/24'), 'the reported LAN network is shown');
T::ok(str_contains($b, 'igc0') && str_contains($b, '2.00 GB received') && str_contains($b, 'errors 3 / 0'), 'WAN interface traffic and errors are shown');
require_once TEST_ROOT . '/inc/agent_version.php';
T::ok(str_contains($b, 'Update agent to ' . LATEST_AGENT_VERSION) && str_contains($b, LATEST_AGENT_VERSION . ' available'), 'an old primary agent is offered an update');
// 3.132.0 layout: summary first, settings on their own tab, the security profile on the overview.
T::ok(strpos($b, 'aria-label="Summary"') < strpos($b, 'id="fd-details-h"') && strpos($b, 'id="fd-details-h"') < strpos($b, 'id="trafficChart"'),
      'the overview leads with the summary and details, then the charts');
T::ok(str_contains($b, 'id="settings-tab"') && strpos($b, 'name="checkin_interval"') > strpos($b, 'id="settings" role="tabpanel"'), 'the settings form is on the Settings tab');
T::ok(str_contains($b, 'id="security-profile"') && str_contains($b, 'No security profile applies to this firewall'), 'the overview says which security profile applies (none here)');
T::ok(str_contains($b, 'Port scan from 203.0.113.9') && str_contains($b, '{&quot;kind&quot;:&quot;brute force&quot;}'), 'flagged threats are listed, structured ones as JSON');
T::ok(str_contains($b, 'report #' . $rep), 'each threat links to its report');
T::ok((bool)preg_match('#Blocked Attempts</h2>\s*<h2[^>]*>5</h2>#', $b), 'blocked attempts are counted once per scan (5, not 10 for two logs)');
T::ok(str_contains($b, '>1,500<') || str_contains($b, '1,500'), 'the lines read across both logs are added up');
T::ok(str_contains($b, 'medium/low') || str_contains($b, 'low/medium'), 'the threat levels of the scan are listed');
T::ok(str_contains($b, 'Alerts are switched off for this firewall entirely'), 'a firewall with alerts off says the policy does not apply');
$r = $page('firewall_details.php', $admin, ['id' => '999999999']);
T::ok(!str_contains($r['body'], 'page-header'), 'an unknown firewall id is not rendered');
$r = $page('firewall_details.php', $admin, ['id' => '0']);
T::eq(404, $r['status'], 'a missing id is refused');
$other = api_fx_firewall('other', $custB);
$r = $page('firewall_details.php', $tech, ['id' => $other['id']]);
T::eq(404, $r['status'], "a technician cannot open another customer's firewall");
T::ok(!str_contains($r['body'], htmlspecialchars($other['hostname'])), 'and its name is not shown');

T::group('firewall_details.php: notices after a save');
$b = $page('firewall_details.php', $admin, ['id' => $fdId, 'updated' => '1', 'policy_warn' => 'unparsed:<bogus>'])['body'];
T::ok(str_contains($b, 'could not parse &lt;bogus&gt;. No rules were changed.'), 'rejected Web GUI entries are named, escaped once');
T::ok(!str_contains($b, '&amp;lt;bogus'), 'and not escaped twice');
$b = $page('firewall_details.php', $admin, ['id' => $fdId, 'updated' => '1', 'policy_warn' => 'no_manager_address'])['body'];
T::ok(str_contains($b, 'could not determine its own address'), 'a missing manager address is explained');
$b = $page('firewall_details.php', $admin, ['id' => $fdId, 'updated' => '1', 'policy_warn' => 'queue_failed'])['body'];
T::ok(str_contains($b, 'could not be queued; no rules were changed'), 'a queueing failure is explained');
$b = $page('firewall_details.php', $admin, ['id' => $fdId, 'updated' => '1'])['body'];
T::ok(str_contains($b, 'Configuration updated successfully') && !str_contains($b, 'NOT applied'), 'a clean save says so without a warning');

// ---------------------------------------------------------------------------------------------------------------
T::group('firewall_details.php: alert policy');
api_fx_on_cleanup('DELETE FROM alert_policies WHERE firewall_id = ?', [$fdId]);
$policyRow = function (string $type) use ($fdId): ?array {
    $s = db()->prepare('SELECT enabled, threshold FROM alert_policies WHERE alert_type = ? AND firewall_id = ? AND object_key = ""');
    $s->execute([$type, $fdId]);
    return $s->fetch(PDO::FETCH_ASSOC) ?: null;
};
$b = $postPage('firewall_details.php', $admin, ['id' => $fdId], ['save_alert_policy' => 1, 'csrf_token' => 'wrong',
    'policy' => ['firewall.offline' => ['state' => 'off']]])['body'];
T::ok(str_contains($b, 'CSRF verification failed.'), 'a policy change without the CSRF token is refused');
T::eq(null, $policyRow('firewall.offline'), 'and nothing is stored');
$b = $postPage('firewall_details.php', $tech, ['id' => $fdId], ['save_alert_policy' => 1, 'csrf_token' => API_FX_CSRF,
    'policy' => ['firewall.offline' => ['state' => 'off']]])['body'];
T::ok(str_contains($b, 'You do not have permission to change alert policy.'), 'a technician cannot change alert policy');
T::eq(null, $policyRow('firewall.offline'), 'and nothing is stored for them');
$b = $postPage('firewall_details.php', $admin, ['id' => $fdId], ['save_alert_policy' => 1, 'csrf_token' => API_FX_CSRF, 'policy' => [
    'firewall.offline' => ['state' => 'off'],
    'cpu.high' => ['state' => 'on', 'threshold' => '85'],
    'disk.high' => ['state' => 'inherit', 'threshold' => 'lots'],
    'no.such.condition' => ['state' => 'off'],
]])['body'];
T::ok(str_contains($b, 'Alert policy saved (3 conditions).'), 'an administrator saves the known conditions only');
T::eq('0', (string)($policyRow('firewall.offline')['enabled'] ?? ''), '"off" stores a disabled override');
T::eq(85.0, (float)($policyRow('cpu.high')['threshold'] ?? 0), 'a numeric threshold is stored');
T::eq(null, $policyRow('disk.high'), 'inherit with a non-numeric threshold stores nothing');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM alert_policies WHERE alert_type = 'no.such.condition'")->fetchColumn(), 'an unknown condition is ignored');
$postPage('firewall_details.php', $admin, ['id' => $fdId], ['save_alert_policy' => 1, 'csrf_token' => API_FX_CSRF,
    'policy' => ['firewall.offline' => ['state' => 'inherit']]]);
T::eq(null, $policyRow('firewall.offline'), 'inherit removes the override');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'alert.policy.updated' AND firewall_id = {$fdId}")->fetchColumn() >= 2,
      'each saved policy change is audited');

// ---------------------------------------------------------------------------------------------------------------
T::group('firewall_details.php: configuration form');
$fwRow = function (int $id): array {
    $s = db()->prepare('SELECT checkin_interval, speedtest_interval_hours, allowed_webgui_ips, customer_id FROM firewalls WHERE id = ?');
    $s->execute([$id]);
    return $s->fetch(PDO::FETCH_ASSOC);
};
$tagsOf = function (int $id): array {
    $s = db()->prepare('SELECT t.name FROM firewall_tags ft JOIN tags t ON t.id = ft.tag_id WHERE ft.firewall_id = ? ORDER BY t.name');
    $s->execute([$id]);
    return $s->fetchAll(PDO::FETCH_COLUMN);
};
api_fx_on_cleanup("DELETE FROM firewall_tags WHERE tag_id IN (SELECT id FROM tags WHERE name LIKE ?)", [$tag . '%']);
api_fx_on_cleanup("DELETE FROM tags WHERE name LIKE ?", [$tag . '%']);
$before = $fwRow($fdId);
$r = $postPage('firewall_details.php', $ro, ['id' => $fdId], ['update_config' => 1, 'csrf' => API_FX_CSRF, 'checkin_interval' => '600']);
T::ok($r['status'] === 403 || !str_contains($r['body'], 'Configuration updated'), 'a read-only user cannot change the configuration');
T::eq($before['checkin_interval'], $fwRow($fdId)['checkin_interval'], 'and the interval is unchanged');
$b = $postPage('firewall_details.php', $admin, ['id' => $fdId], ['update_config' => 1, 'csrf' => 'nope', 'checkin_interval' => '600'])['body'];
T::ok(str_contains($b, 'CSRF verification failed.'), 'a configuration change without the CSRF token is refused');
T::eq($before['checkin_interval'], $fwRow($fdId)['checkin_interval'], 'and nothing is saved');
$postPage('firewall_details.php', $admin, ['id' => $fdId], ['update_config' => 1, 'csrf' => API_FX_CSRF, 'checkin_interval' => '5',
    'speedtest_interval_hours' => '7', 'tags' => $tag . '-red, ' . $tag . '-blue, ,', 'allowed_webgui_ips' => '']);
$now = $fwRow($fdId);
T::eq(30, (int)$now['checkin_interval'], 'a check-in interval below 30 s is raised to 30');
T::eq(4, (int)$now['speedtest_interval_hours'], 'an unsupported speed test interval falls back to 4 hours');
T::eq([$tag . '-blue', $tag . '-red'], $tagsOf($fdId), 'comma-separated tags are created and linked, blanks dropped');
$postPage('firewall_details.php', $admin, ['id' => $fdId], ['update_config' => 1, 'csrf' => API_FX_CSRF, 'checkin_interval' => '99999',
    'speedtest_interval_hours' => '12', 'tags' => [$tag . '-red']]);
T::eq(3600, (int)$fwRow($fdId)['checkin_interval'], 'an interval above an hour is capped at 3600 s');
T::eq(12, (int)$fwRow($fdId)['speedtest_interval_hours'], 'a supported speed test interval is kept');
T::eq([$tag . '-red'], $tagsOf($fdId), 'saving replaces the tag set (array form)');

$cmdCount = fn() => (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = {$fdId} AND action = 'policy.webgui_lockdown'")->fetchColumn();
$postPage('firewall_details.php', $admin, ['id' => $fdId], ['update_config' => 1, 'csrf' => API_FX_CSRF, 'checkin_interval' => '300',
    'allowed_webgui_ips' => '192.0.2.7, not-an-address']);
T::eq(0, $cmdCount(), 'a Web GUI list with an unparsable entry queues no rule change');
api_fx_setting('manager_fqdn', '192.0.2.10');
$postPage('firewall_details.php', $admin, ['id' => $fdId], ['update_config' => 1, 'csrf' => API_FX_CSRF, 'checkin_interval' => '300',
    'allowed_webgui_ips' => '198.51.100.0/24 192.0.2.7']);
T::eq(1, $cmdCount(), 'a valid Web GUI list queues one lockdown command through the agent');
$s = db()->prepare("SELECT description, risk_level, is_raw, command FROM firewall_commands WHERE firewall_id = ? AND action = 'policy.webgui_lockdown' ORDER BY id DESC LIMIT 1");
$s->execute([$fdId]);
$cmd = $s->fetch(PDO::FETCH_ASSOC) ?: [];
T::eq('Restrict Web GUI access to 2 address(es)', $cmd['description'] ?? null, 'the command says how many addresses it permits');
T::ok(str_contains((string)($cmd['command'] ?? ''), '192.0.2.10'), 'the lockdown keeps the manager address permitted');
T::eq('HIGH', $cmd['risk_level'] ?? null, 'and is recorded as high risk');
$postPage('firewall_details.php', $admin, ['id' => $fdId], ['update_config' => 1, 'csrf' => API_FX_CSRF, 'checkin_interval' => '300',
    'allowed_webgui_ips' => '198.51.100.0/24 192.0.2.7']);
T::eq(1, $cmdCount(), 'saving the same list again queues nothing new');
$postPage('firewall_details.php', $admin, ['id' => $fdId], ['update_config' => 1, 'csrf' => API_FX_CSRF, 'checkin_interval' => '300',
    'allowed_webgui_ips' => '']);
$s->execute([$fdId]);
T::eq('Remove Web GUI access restriction', ($s->fetch(PDO::FETCH_ASSOC) ?: [])['description'] ?? null, 'clearing the list queues the removal');
// 3.148.2: the restriction script is OPNsense only (it reloads with configctl); on pfSense nothing is queued.
db()->prepare("UPDATE firewalls SET platform_family = 'pfsense' WHERE id = ?")->execute([$fdId]);
$all = fn() => (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = {$fdId}")->fetchColumn();
$n = $all();
$r = $postPage('firewall_details.php', $admin, ['id' => $fdId], ['update_config' => 1, 'csrf' => API_FX_CSRF, 'checkin_interval' => '300',
    'allowed_webgui_ips' => '198.51.100.0/24']);
T::eq($n, $all(), 'pfSense: a Web GUI list queues no script (the restriction is OPNsense only)');
$g = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $admin, 'get' => ['id' => $fdId, 'updated' => 1, 'policy_warn' => 'unsupported_platform']]);
T::ok(str_contains($g['body'], 'available on OPNsense firewalls only') && str_contains($g['body'], 'id="lockdownPlatformNote"')
      && (bool)preg_match('/id="secure_outbound_toggle"[^>]*disabled/', $g['body']),
      'and the page says so, with the outbound lockdown switch disabled');
db()->prepare("UPDATE firewalls SET platform_family = 'opnsense', allowed_webgui_ips = '' WHERE id = ?")->execute([$fdId]);

T::group('firewall_details.php: customer assignment stays in scope');
$before = $fwRow($fdId);
$b = $postPage('firewall_details.php', $tech, ['id' => $fdId], ['update_config' => 1, 'csrf' => API_FX_CSRF, 'checkin_interval' => '900',
    'allowed_webgui_ips' => (string)$before['allowed_webgui_ips'], 'customer_id' => (string)$custB])['body'];
T::ok(str_contains($b, 'Not saved: Customer outside your scope'), "a technician cannot move a firewall to a customer outside their scope");
$after = $fwRow($fdId);
T::eq((int)$custA, (int)$after['customer_id'], 'the firewall keeps its customer');
T::eq((int)$before['checkin_interval'], (int)$after['checkin_interval'], 'and the refused form saved nothing else either');
db()->prepare('INSERT INTO sites (customer_id, name) VALUES (?, ?)')->execute([$custB, $tag . '-site-b']);
$siteB = (int)db()->lastInsertId();
api_fx_on_cleanup('UPDATE firewalls SET site_id = NULL WHERE site_id = ?', [$siteB]);
api_fx_on_cleanup('DELETE FROM sites WHERE id = ?', [$siteB]);
$b = $postPage('firewall_details.php', $admin, ['id' => $fdId], ['update_config' => 1, 'csrf' => API_FX_CSRF, 'checkin_interval' => '901',
    'customer_id' => (string)$custA, 'site_id' => (string)$siteB])['body'];
T::ok(str_contains($b, 'Not saved: That site belongs to a different customer'), "a site of another customer is refused");
T::eq((int)$before['checkin_interval'], (int)$fwRow($fdId)['checkin_interval'], 'and the interval of the refused form is not saved');
$postPage('firewall_details.php', $admin, ['id' => $fdId], ['update_config' => 1, 'csrf' => API_FX_CSRF, 'checkin_interval' => '902',
    'customer_id' => (string)$custB, 'site_id' => (string)$siteB]);
$after = $fwRow($fdId);
T::eq([(int)$custB, 902], [(int)$after['customer_id'], (int)$after['checkin_interval']], 'an administrator moves the firewall and its settings are saved');

// ---------------------------------------------------------------------------------------------------------------
T::group('firewall_view.php: viewing and the edit form');
$fv = api_fx_firewall('view', $custA, ['wan_ip' => '198.51.100.81', 'agent_version' => '1.9.3', 'reverse_proxy_url' => 'https://fw-view.example.com/']);
db()->prepare('UPDATE firewalls SET customer_name = ? WHERE id = ?')->execute([$tag . '_cust_a', $fv['id']]);
db()->prepare('INSERT INTO tags (name, color) VALUES (?, "#28a745"), (?, "#dc3545")')->execute([$tag . '-v1', $tag . '-v2']);
$v1 = (int)db()->query("SELECT id FROM tags WHERE name = " . db()->quote($tag . '-v1'))->fetchColumn();
$v2 = (int)db()->query("SELECT id FROM tags WHERE name = " . db()->quote($tag . '-v2'))->fetchColumn();
db()->prepare('INSERT INTO firewall_tags (firewall_id, tag_id) VALUES (?, ?)')->execute([$fv['id'], $v1]);
$b = $page('firewall_view.php', $ro, ['id' => $fv['id']])['body'];
T::ok(str_contains($b, 'Firewall Details - ' . htmlspecialchars($fv['hostname'])), 'a read-only user views a firewall');
T::ok(str_contains($b, 'Agent version: 1.9.3') && str_contains($b, '198.51.100.81') && str_contains($b, 'https://fw-view.example.com/'), 'with its agent, WAN address and proxy URL');
T::ok(str_contains($b, $tag . '-v1'), 'and its tags');
T::eq(404, $page('firewall_view.php', $tech, ['id' => $other['id']])['status'], "a technician cannot view another customer's firewall");
T::ok(!str_contains($page('firewall_view.php', $admin, ['id' => '999999999'])['body'], 'Firewall Details -'), 'an unknown firewall is not shown');
$fvRow = function () use ($fv): array {
    $s = db()->prepare('SELECT hostname, ip_address, wan_ip, customer_id, customer_name FROM firewalls WHERE id = ?');
    $s->execute([$fv['id']]);
    return $s->fetch(PDO::FETCH_ASSOC);
};
$fvTags = function () use ($fv): array {
    $s = db()->prepare('SELECT tag_id FROM firewall_tags WHERE firewall_id = ? ORDER BY tag_id');
    $s->execute([$fv['id']]);
    return array_map('intval', $s->fetchAll(PDO::FETCH_COLUMN));
};
$edit = fn(?array $s, array $f) => $postPage('firewall_view.php', $s, ['id' => $fv['id']], $f + ['edit_firewall' => 1, 'csrf' => API_FX_CSRF,
    'firewall_id' => (string)$fv['id'], 'hostname' => $fv['hostname'], 'ip_address' => '198.51.100.20', 'wan_ip' => '198.51.100.81',
    'customer_name' => $tag . '_cust_a', 'tags' => [(string)$v1]]);
$before = $fvRow();
$edit($ro, ['hostname' => 'renamed.example.com']);
T::eq($before, $fvRow(), 'a read-only user cannot edit a firewall');
$b = $edit($admin, ['csrf' => 'stale', 'hostname' => 'renamed.example.com'])['body'];
T::ok(str_contains($b, 'CSRF verification failed.') && $fvRow() === $before, 'an edit without the CSRF token is refused');
foreach ([
    'an empty hostname' => [['hostname' => '  '], 'Enter a hostname.'],
    'an empty address' => [['ip_address' => ''], 'Enter the firewall address.'],
    'an invalid WAN IP' => [['wan_ip' => '198.51.100.999'], 'The WAN IP address is not a valid IP address.'],
    'a customer outside the scope' => [['customer_name' => $tag . '_cust_b'], 'Unknown customer.'],
    'an unknown tag' => [['tags' => [(string)$v1, '999999999']], 'Unknown tag.'],
] as $what => [$f, $msg]) {
    $b = $edit($tech, $f)['body'];
    T::ok(str_contains($b, 'Not saved: ' . $msg), "{$what} is refused");
}
T::eq($before, $fvRow(), 'no refused edit changed the firewall');
T::eq([$v1], $fvTags(), 'nor its tags');
$b = $edit($tech, ['hostname' => $tag . '-renamed.example.com', 'tags' => [(string)$v2, (string)$v2, (string)$v1]])['body'];
T::ok(str_contains($b, 'Firewall updated successfully!'), 'a technician edits a firewall of their customer');
T::eq($tag . '-renamed.example.com', $fvRow()['hostname'], 'the hostname is saved');
T::eq([$v1, $v2], $fvTags(), 'a repeated tag is linked once, not a database error');
$b = $edit($admin, ['hostname' => $tag . '-renamed.example.com', 'customer_name' => $tag . '_cust_b', 'tags' => []])['body'];
$row = $fvRow();
T::ok(str_contains($b, 'Firewall updated successfully!'), 'an administrator moves the firewall to another customer');
T::eq([(int)$custB, $tag . '_cust_b'], [(int)$row['customer_id'], $row['customer_name']], 'the customer id moves with the name (not the name alone)');
T::eq([], $fvTags(), 'an empty tag selection removes the tags');
$edit($admin, ['hostname' => $tag . '-renamed.example.com', 'customer_name' => '', 'wan_ip' => '']);
$row = $fvRow();
T::eq([null, null], [$row['customer_id'], $row['wan_ip']], 'no customer clears the assignment, an empty WAN IP is stored as none');

exit(T::summary());
