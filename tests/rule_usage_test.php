<?php
/**
 * Rule intelligence: per-rule usage from agent-reported pf counters (roadmap rules.usage), against the disposable
 * database. Counter reports are synthetic (tests/lib/rule_usage_feeder.php) or produced by the agents' own collector
 * code (OPNsense 1.9.10, pfSense 1.0.9) run against stand-in pfctl/sysctl output. No firewall is contacted.
 *
 * Proves:
 *  - identity: uuid and tracker keys, never positions; a label is attributed only when it is the uuid or the MD5 of
 *    exactly one rule's uuid; unknown labels and a tracker two rules share are stored unattributed and never counted;
 *  - evidence: the first report is a baseline only; growth is exact; a rule set reload, a reboot or an unexplained
 *    decrease starts a new segment as a lower bound (which never proves zero); a 32-bit wrap is counted exactly;
 *    contiguous exact intervals of a day merge; an edited rule (new revision) is a new interval;
 *  - windows (30/60/90/180/365/custom): hits, observed zero only with full coverage, "no hits where observed" with
 *    gaps, "no evidence" for a rule never reported; renumbering keeps history; HA pairs per node;
 *  - a rule in both OPNsense sections under one uuid is counted for its current copy only;
 *  - ingestion through the check-in health path (identity map from the newest backup, cached), agent clock skew,
 *    malformed counters, the retention floor of 400 days;
 *  - the OPNsense (Python) and pfSense (PHP) collectors parse pfctl -vvsr, sum a rule's pf rules, use ridentifier,
 *    and report the run identity (boot time, rule set load time);
 *  - the usage tab shows evidence and gaps.
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_ru && DB_NAME=opnsense_fw_test_ru php tests/rule_usage_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/rule_optimization.php';
require_once TEST_ROOT . '/inc/firewall_health.php';
require_once TEST_ROOT . '/tests/lib/rule_usage_feeder.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}
$_SESSION = ['user_id' => 1, 'username' => 'ru-tester', 'role' => 'admin'];
$TMP = sys_get_temp_dir() . '/opnmgr-ru-' . getmypid();
@mkdir($TMP . '/bin', 0700, true);
$FWS = [];
$U = [];
register_shutdown_function(function () use (&$FWS, &$U, $TMP) {
    foreach ($FWS as $id) {
        foreach (['backups', 'audit_log', 'rule_counter_state', 'rule_usage_intervals', 'rule_usage_sources', 'rule_usage_unattributed',
                  'firewall_gateways', 'firewall_health_reports'] as $t) {
            try { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]); } catch (Throwable $e) { /* table absent */ }
        }
        db()->prepare('UPDATE firewalls SET ha_peer_firewall_id = NULL WHERE id = ?')->execute([$id]);
    }
    foreach ($FWS as $id) { db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]); }
    foreach ($U as $uu) {
        db()->prepare('DELETE FROM audit_log WHERE user_id = ?')->execute([$uu['user_id']]);
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$uu['user_id']]);
    }
    exec('rm -rf ' . escapeshellarg($TMP));
});
function ru_fw(string $xml): int {
    global $FWS, $TMP;
    $cols = ['hostname' => 'ru-' . bin2hex(random_bytes(3)) . '.example', 'ip_address' => '203.0.113.9', 'hardware_id' => bin2hex(random_bytes(16)),
             'status' => 'online', 'platform_family' => 'pfsense', 'platform_edition' => 'community', 'platform_os_version' => '2.7.2-RELEASE',
             'platform_detection_confidence' => 'high', 'platform_verified_at' => date('Y-m-d H:i:s')];
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')->execute(array_values($cols));
    $id = $FWS[] = (int)db()->lastInsertId();
    $path = "{$TMP}/fw{$id}-" . bin2hex(random_bytes(4)) . '.xml';
    file_put_contents($path, $xml);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,NOW(),NOW())')->execute([$id, basename($path), 'test', strlen($xml), $path, hash('sha256', $xml)]);
    return $id;
}
function ru_rows(int $fw, string $key): array {
    $q = db()->prepare('SELECT * FROM rule_usage_intervals WHERE firewall_id = ? AND rule_key = ? ORDER BY period_start, id');
    $q->execute([$fw, $key]);
    return $q->fetchAll(PDO::FETCH_ASSOC);
}
$D = fn(int $t) => date('Y-m-d H:i:s', $t);

$PF = file_get_contents(TEST_ROOT . '/tests/fixtures/rule_analysis/pfsense-analysis.xml');
$snap = provider_snapshot_build($PF, []);
$map = rule_usage_identity_map($snap);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Identity and attribution');
T::ok(isset($map['revisions']['tracker:9001'], $map['trackers']['9001']) && $map['trackers']['9001'] === ['tracker:9001'], 'pfSense rules are keyed by tracker');
T::ok(rule_usage_resolve(['tracker' => '9001'], $map) === ['key' => 'tracker:9001', 'via' => 'tracker'], 'a tracker (pf ridentifier) resolves to its rule');
T::ok(rule_usage_resolve(['label' => 'USER_RULE: Web 443'], $map)['key'] === '' && rule_usage_resolve(['label' => 'USER_RULE: Web 443'], $map)['reason'] === 'unknown_label',
      'a descriptive label is never attributed');
$OX = file_get_contents(TEST_ROOT . '/tests/fixtures/rule_analysis/opnsense-analysis.xml');
$omap = rule_usage_identity_map(provider_snapshot_build($OX, []));
$C1 = 'cc0c0de0-0000-4000-8000-0000000000c1';
T::ok(rule_usage_resolve(['label' => md5($C1)], $omap) === ['key' => 'uuid:' . $C1, 'via' => 'label_md5_uuid'], 'an OPNsense label equal to the MD5 of exactly one rule uuid is attributed');
T::ok(rule_usage_resolve(['label' => md5('something else')], $omap)['key'] === '' && rule_usage_resolve(['uuid' => $C1], $omap)['key'] === 'uuid:' . $C1,
      'any other 32-hex label is not; a uuid is');
$dupXml = str_replace('<tracker>9002</tracker>', '<tracker>9001</tracker>', $PF);
$dmap = rule_usage_identity_map(provider_snapshot_build($dupXml, []));
T::ok(rule_usage_resolve(['tracker' => '9001'], $dmap)['reason'] === 'ambiguous', 'a tracker two rules share is ambiguous and never attributed');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Evidence: baseline, growth, reset, reboot, decrease, wrap, merge, revision');
$fw = ru_fw($PF);
$t0 = strtotime(date('Y-m-d 01:00:00', time() - 40 * 86400));
$r = rule_usage_feed($fw, [['t' => $t0, 'boot' => 100, 'loaded' => $t0 - 600, 'rules' => ['tracker:9001' => 1000]]], $map);
T::ok($r[0]['ok'] && $r[0]['attributed'] === 1 && $r[0]['intervals'] === 0 && !ru_rows($fw, 'tracker:9001'), 'the first report is a baseline only (traffic before OPNManager saw the rule is not placed in time)');
rule_usage_feed($fw, [['t' => $t0 + 3600, 'boot' => 100, 'loaded' => $t0 - 600, 'rules' => ['tracker:9001' => 1025]],
                      ['t' => $t0 + 7200, 'boot' => 100, 'loaded' => $t0 - 600, 'rules' => ['tracker:9001' => 1030]]], $map);
$rows = ru_rows($fw, 'tracker:9001');
T::ok(count($rows) === 1 && (int)$rows[0]['packets'] === 30 && $rows[0]['evidence'] === 'exact' && $rows[0]['period_start'] === $D($t0) && $rows[0]['period_end'] === $D($t0 + 7200)
      && (int)$rows[0]['bytes'] === 3000 && $rows[0]['revision'] === $map['revisions']['tracker:9001'], 'growth is exact; contiguous intervals of a day merge (30 packets, bytes, revision)');
rule_usage_feed($fw, [['t' => $t0 + 10800, 'boot' => 100, 'loaded' => $t0 + 9000, 'rules' => ['tracker:9001' => 4]]], $map);
$rows = ru_rows($fw, 'tracker:9001');
T::ok(count($rows) === 2 && $rows[1]['evidence'] === 'lower_bound' && $rows[1]['reset_reason'] === 'ruleset_reload' && (int)$rows[1]['packets'] === 4 && (int)$rows[1]['segment_no'] === 2,
      'a rule set reload starts a new segment: 4 packets known after it, a lower bound');
rule_usage_feed($fw, [['t' => $t0 + 14400, 'boot' => 200, 'loaded' => $t0 + 9000, 'rules' => ['tracker:9001' => 0]]], $map);
$rows = ru_rows($fw, 'tracker:9001');
T::ok(count($rows) === 3 && $rows[2]['reset_reason'] === 'reboot' && (int)$rows[2]['packets'] === 0 && $rows[2]['evidence'] === 'lower_bound' && (int)$rows[2]['segment_no'] === 3,
      'a reboot (boot time changed) is a reset; a lower bound of 0 is not evidence of no traffic');
rule_usage_feed($fw, [['t' => $t0 + 18000, 'boot' => 200, 'loaded' => $t0 + 9000, 'rules' => ['tracker:9001' => 50]],
                      ['t' => $t0 + 21600, 'boot' => 200, 'loaded' => $t0 + 9000, 'rules' => ['tracker:9001' => 20]]], $map);
$rows = ru_rows($fw, 'tracker:9001');
T::ok(end($rows)['reset_reason'] === 'counter_decrease' && (int)end($rows)['packets'] === 20 && (int)end($rows)['segment_no'] === 4,
      'an unexplained decrease (same run) is treated as a reset, never as a negative count');
$fw32 = ru_fw($PF);
$max = 2 ** 32;
rule_usage_feed($fw32, [['t' => $t0, 'boot' => 1, 'loaded' => $t0 - 60, 'bits' => 32, 'rules' => ['tracker:9001' => $max - 10]],
                        ['t' => $t0 + 600, 'boot' => 1, 'loaded' => $t0 - 60, 'bits' => 32, 'rules' => ['tracker:9001' => 5]]], $map);
$w = ru_rows($fw32, 'tracker:9001');
T::ok(count($w) === 1 && (int)$w[0]['packets'] === 15 && $w[0]['evidence'] === 'exact' && $w[0]['reset_reason'] === null, 'a 32-bit counter that wraps in the same run is counted exactly (15)');
rule_usage_feed($fw32, [['t' => $t0 + 1200, 'boot' => 1, 'loaded' => $t0 - 60, 'bits' => 32, 'rules' => ['tracker:9001' => 3]]], $map);
$rw = ru_rows($fw32, 'tracker:9001');
T::ok(end($rw)['reset_reason'] === 'counter_decrease', 'a small value going down is a reset, not a wrap');
$editedMap = $map;
$editedMap['revisions']['tracker:9001'] = 'ffffffffffffffff';
$fwRev = ru_fw($PF);
rule_usage_feed($fwRev, [['t' => $t0, 'boot' => 1, 'loaded' => $t0 - 60, 'rules' => ['tracker:9001' => 0]], ['t' => $t0 + 60, 'boot' => 1, 'loaded' => $t0 - 60, 'rules' => ['tracker:9001' => 1]]], $map);
rule_usage_feed($fwRev, [['t' => $t0 + 120, 'boot' => 1, 'loaded' => $t0 - 60, 'rules' => ['tracker:9001' => 2]]], $editedMap);
$rv = ru_rows($fwRev, 'tracker:9001');
T::ok(count($rv) === 2 && $rv[0]['revision'] !== $rv[1]['revision'], 'an edited rule (new revision) starts a new interval instead of merging');
T::ok(count(rule_usage_window($fwRev, ['tracker:9001'], $D($t0 - 10), $D($t0 + 200))['tracker:9001']['revisions']) === 2, 'the window shows both revisions');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Windows: hits, observed zero, gaps, no evidence, renumbering, HA');
$fw2 = ru_fw($PF);
// A noon sample lies strictly inside each calendar day, even when CI runs at midnight.
$now = strtotime('yesterday 12:00:00');
$series = [];
for ($d = 32; $d >= 0; $d--) {
    $t = $now - $d * 86400;
    // 9001 used now and then; 9044 (the quarterly batch) never in this period; 9040 reported only in the last 10 days.
    $rules = ['tracker:9001' => 100 * (33 - $d), 'tracker:9044' => 7];
    if ($d <= 10) { $rules['tracker:9040'] = 0; }
    $series[] = ['t' => $t, 'boot' => 1, 'loaded' => $now - 40 * 86400, 'rules' => $rules];
}
rule_usage_feed($fw2, $series, $map);
[$wf, $wt] = rule_usage_window_bounds('30', '', '', $now);
$win = rule_usage_window($fw2, ['tracker:9001', 'tracker:9044', 'tracker:9040', 'tracker:9042'], $wf, $wt);
T::ok($win['tracker:9001']['status'] === 'hits' && $win['tracker:9001']['hits_min'] === 3000 && $win['tracker:9001']['first_hit_at'] !== null, 'hits in the 30-day window (3000 packets)');
T::ok($win['tracker:9044']['status'] === 'observed_zero' && $win['tracker:9044']['coverage'] === 1.0 && $win['tracker:9044']['hits_max'] === 0,
      'observed zero only with counters covering the whole window');
T::ok($win['tracker:9040']['status'] === 'zero_in_covered' && $win['tracker:9040']['coverage'] < 0.4, 'reported for part of the window only: no hits where observed, gaps elsewhere (not zero)');
T::ok($win['tracker:9042']['status'] === 'no_evidence' && $win['tracker:9042']['coverage'] === 0.0, 'a rule never reported has no evidence, which is not zero');
$w365 = rule_usage_window($fw2, ['tracker:9044'], ...rule_usage_window_bounds('365', '', '', $now));
T::ok($w365['tracker:9044']['status'] === 'zero_in_covered', 'the same rule over 365 days: only 33 days observed, so not "observed zero"');
$fwR = ru_fw($PF);
rule_usage_feed($fwR, [['t' => $now - 7200, 'boot' => 1, 'loaded' => $now - 9000, 'rules' => ['tracker:9001' => 5]],
                       ['t' => $now - 3600, 'boot' => 1, 'loaded' => $now - 9000, 'rules' => ['tracker:9001' => 0]]], $map);
$lb = rule_usage_window($fwR, ['tracker:9001'], $D($now - 8000), $D($now));
T::ok($lb['tracker:9001']['status'] === 'no_evidence' && $lb['tracker:9001']['hits_max'] === null && $lb['tracker:9001']['lower_bound'],
      'a window holding only a reset interval with 0 after the reset is no evidence, never zero');
foreach (['30', '60', '90', '180', '365'] as $p) {
    $b = rule_usage_window_bounds($p, '', '', $now);
    T::ok($b !== null && strtotime($b[1]) - strtotime($b[0]) === (int)$p * 86400, "window preset {$p} days");
}
$cw = rule_usage_window_bounds('custom', date('Y-m-d', $now - 20 * 86400), date('Y-m-d', $now - 10 * 86400), $now);
T::ok($cw !== null && substr($cw[0], 11) === '00:00:00' && substr($cw[1], 11) === '00:00:00', 'custom dates include the entire end day');
$customUsage = rule_usage_window($fw2, ['tracker:9001'], ...$cw)['tracker:9001'];
T::ok($customUsage['hits_min'] === 1000 && $customUsage['hits_max'] === 1200,
      'a custom window over noon samples has 10 complete intervals and 2 partial ones');
// The same date window with exactly aligned midnight samples includes all eleven daily intervals.
$fwMidnight = ru_fw($PF);
$midnightSeries = [];
$start = strtotime($cw[0]) - 86400;
for ($i = 0; $i <= 13; $i++) {
    $midnightSeries[] = ['t' => $start + $i * 86400, 'boot' => 1, 'loaded' => $start - 86400,
                         'rules' => ['tracker:9001' => $i * 100]];
}
rule_usage_feed($fwMidnight, $midnightSeries, $map);
$midnightUsage = rule_usage_window($fwMidnight, ['tracker:9001'], ...$cw)['tracker:9001'];
T::ok($midnightUsage['hits_min'] === 1100 && $midnightUsage['hits_max'] === 1100,
      'a custom window with midnight-aligned evidence counts all eleven inclusive dates exactly');
T::ok(rule_usage_window_bounds('custom', '2026-02-30', '2026-03-01') === null && rule_usage_window_bounds('custom', '2026-03-02', '2026-03-01') === null
      && rule_usage_window_bounds('7') === null && rule_usage_window_bounds('custom', '2020-01-01', '2026-01-01') === null, 'invalid windows are refused');
// Renumbering: the rule moves to another position in a newer backup; its key, and so its history, stays.
$movedXml = str_replace('<rule><tracker>9001</tracker>', '<rule><tracker>9001</tracker>', preg_replace('#(<rule><tracker>9044</tracker>.*?</rule>)#s', '', $PF));
$movedXml = preg_replace('#(<filter>)#', '$1' . "\n    " . (preg_match('#<rule><tracker>9044</tracker>.*?</rule>#s', $PF, $m) ? $m[0] : ''), $movedXml, 1);
$ms = provider_snapshot_build($movedXml, []);
$pos = array_column(array_map(fn($r) => ['id' => $r['native_id'], 'p' => $r['position']], $ms['rules']['items']), 'p', 'id');
$posOld = array_column(array_map(fn($r) => ['id' => $r['native_id'], 'p' => $r['position']], $snap['rules']['items']), 'p', 'id');
T::ok($pos['9044'] !== $posOld['9044'] && rule_usage_key(array_values(array_filter($ms['rules']['items'], fn($r) => $r['native_id'] === '9044'))[0]) === 'tracker:9044'
      && rule_usage_window($fw2, ['tracker:9044'], $wf, $wt)['tracker:9044']['status'] === 'observed_zero', 'renumbering: the rule moved (position ' . $posOld['9044'] . ' to ' . $pos['9044'] . '), its key and history stay');
// HA: per node; observed zero only when every node observed zero.
$fwB = ru_fw($PF);
db()->prepare('UPDATE firewalls SET ha_peer_firewall_id = ? WHERE id = ?')->execute([$fwB, $fw2]);
db()->prepare('UPDATE firewalls SET ha_peer_firewall_id = ? WHERE id = ?')->execute([$fw2, $fwB]);
$ha = rule_usage_window_nodes([$fw2, $fwB], ['tracker:9044', 'tracker:9001'], $wf, $wt);
T::ok($ha['combined']['tracker:9044']['status'] === 'zero_in_covered' && $ha['nodes'][$fwB]['tracker:9044']['status'] === 'no_evidence',
      'HA: the partner has no counters, so the pair is not "observed zero" although one node is');
rule_usage_feed($fwB, [['t' => $now - 86400, 'boot' => 1, 'loaded' => $now - 90000, 'rules' => ['tracker:9044' => 0]],
                       ['t' => $now - 3600, 'boot' => 1, 'loaded' => $now - 90000, 'rules' => ['tracker:9044' => 9]]], $map);
$ha = rule_usage_window_nodes([$fw2, $fwB], ['tracker:9044'], $wf, $wt);
T::ok($ha['combined']['tracker:9044']['status'] === 'hits' && $ha['combined']['tracker:9044']['hits_min'] === 9 && $ha['nodes'][$fw2]['tracker:9044']['status'] === 'observed_zero',
      'HA failover: traffic on the other node makes the rule used for the pair');
T::ok(rule_usage_ha_peer($fw2) === $fwB, 'the recorded HA partner is found');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Ingestion through the check-in, unattributed traffic, malformed counters, retention');
$fw3 = ru_fw($PF);
$rep = ['source' => 'pf_counters', 'agent_time' => time() - 300, 'boot_time' => 1700000000, 'ruleset_loaded_at' => time() - 1000, 'counter_bits' => 64,
        'rules' => [['tracker' => '9001', 'packets' => 10, 'bytes' => 100], ['tracker' => '9001', 'packets' => 5, 'bytes' => 50],
                    ['label' => 'USER_RULE: anything', 'packets' => 999, 'bytes' => 1], ['tracker' => '9002', 'packets' => -4],
                    ['tracker' => '9003', 'packets' => 1.5]]];
$stored = health_ingest($fw3, ['rule_counters' => $rep]);
$st = db()->query("SELECT packets, ruleset_loaded_at FROM rule_counter_state WHERE firewall_id = {$fw3} AND rule_key = 'tracker:9001'")->fetch(PDO::FETCH_ASSOC);
T::ok(($stored['rule_counters'] ?? null) === 1 && (int)$st['packets'] === 15, 'through the check-in health path: two pf rules of one tracker are summed (15)');
T::ok(abs(strtotime((string)$st['ruleset_loaded_at']) - (time() - 700)) <= 5, 'the agent clock is 300 s behind; its rule set load time is moved onto the manager clock');
$un = db()->query("SELECT label, reason FROM rule_usage_unattributed WHERE firewall_id = {$fw3} ORDER BY label")->fetchAll(PDO::FETCH_KEY_PAIR);
T::ok(($un['USER_RULE:anything'] ?? '') === 'unknown_label' && ($un['9002'] ?? '') === 'bad_counter' && ($un['9003'] ?? '') === 'bad_counter'
      && (int)db()->query("SELECT COUNT(*) FROM rule_counter_state WHERE firewall_id = {$fw3}")->fetchColumn() === 1,
      'an unknown label and malformed counters are stored unattributed and never counted for a rule');
$src = db()->query("SELECT rules_reported, rules_attributed, revisions_backup_id FROM rule_usage_sources WHERE firewall_id = {$fw3}")->fetch(PDO::FETCH_ASSOC);
T::ok((int)$src['rules_attributed'] === 1 && (int)$src['rules_reported'] === 4 && (int)$src['revisions_backup_id'] > 0, 'the report and the identity map of the newest backup are recorded (cached per backup)');
T::ok(!rule_usage_ingest($fw3, ['source' => 'filterlog', 'rules' => []])['ok'], 'log-based counts are refused (they depend on each rule\'s log setting)');
db()->prepare('INSERT INTO rule_usage_intervals (firewall_id, rule_key, segment_no, period_start, period_end, packets, evidence) VALUES (?,?,?,?,?,?,?), (?,?,?,?,?,?,?)')
    ->execute([$fw3, 'tracker:1', 1, $D(time() - 500 * 86400), $D(time() - 499 * 86400), 1, 'exact', $fw3, 'tracker:1', 1, $D(time() - 300 * 86400), $D(time() - 299 * 86400), 1, 'exact']);
rule_usage_prune(30);
T::ok(count(ru_rows($fw3, 'tracker:1')) === 1, 'pruning keeps at least 400 days, so a 365-day window stays answerable');
$cron = (string)file_get_contents(TEST_ROOT . '/cron/prune_telemetry.php');
T::ok(str_contains($cron, "'rule_usage_intervals'    => ['period_end', max(400"), 'the telemetry prune job covers usage intervals with the 400-day floor');

T::group('Seen on a real pfSense (2026-12-30): load time jitter, trackers with a leading zero');
$fwJ = ru_fw($PF);
$tJ = time() - 7200;
$loadJ = $tJ - 5 * 86400;
$jit = fn(int $n, int $shift, int $p, array $o = []) => $o + ['t' => $tJ + $n * 180, 'boot' => 1700000000, 'loaded' => $loadJ + $shift, 'rules' => ['tracker:9001' => $p]];
rule_usage_feed($fwJ, [$jit(0, 0, 220721398), $jit(1, 1, 220721457), $jit(2, -1, 220721500), $jit(3, 0, 220721510, ['boot' => 1700000002])], $map);
$rj = ru_rows($fwJ, 'tracker:9001');
T::ok(count($rj) >= 1 && array_sum(array_column($rj, 'packets')) === 112 && array_unique(array_column($rj, 'evidence')) === ['exact'] && array_filter(array_column($rj, 'reset_reason')) === [],
      'a load or boot time off by a second is the same rule set: 112 new packets, not the 220 million counted since it was loaded');
rule_usage_feed($fwJ, [$jit(4, 3600, 220721520)], $map);
T::ok(array_filter(array_column(ru_rows($fwJ, 'tracker:9001'), 'reset_reason')) === [], 'the firewall clock is corrected by an hour: a load time before the previous sample is not a reload');
rule_usage_feed($fwJ, [$jit(5, 0, 7, ['loaded' => $tJ + 4 * 180 + 60])], $map);
$rj = ru_rows($fwJ, 'tracker:9001');
T::ok(end($rj)['reset_reason'] === 'ruleset_reload' && (int)end($rj)['packets'] === 7, 'a real reload between two reports is still a reset');
$zmap = rule_usage_identity_map(provider_snapshot_build(str_replace('<tracker>9001</tracker>', '<tracker>0100000101</tracker>', $PF), []));
T::ok(rule_usage_resolve(['tracker' => '100000101'], $zmap)['key'] === 'tracker:0100000101' && rule_usage_resolve(['tracker' => '0100000101'], $zmap)['key'] === 'tracker:0100000101',
      'pfSense default LAN rule: pf reports tracker 0100000101 as 100000101, and it is attributed to the configured rule');

T::group('Seen on a real OPNsense (2026-12-30): one rule in both sections under the same uuid');
$legacyId = 'aa0c0de0-0000-4000-8000-0000000000d1';
$both = str_replace($legacyId, $C1, $OX);
$bothSnap = provider_snapshot_build($both, []);
$bmap = rule_usage_identity_map($bothSnap);
$copies = array_values(array_filter($bothSnap['rules']['items'], fn($r) => $r['native_id'] === $C1));
T::ok(array_column($copies, 'section') === ['mvc', 'legacy'] && rule_usage_revision($copies[0]) !== rule_usage_revision($copies[1]), 'the configuration holds two different copies of the rule');
T::ok(rule_usage_resolve(['uuid' => $C1], $bmap) === ['key' => 'uuid:' . $C1, 'via' => 'uuid'] && $bmap['revisions']['uuid:' . $C1] === rule_usage_revision($copies[0]),
      'its uuid counter belongs to the current (MVC) copy, with that copy\'s revision');
$rmap = rule_usage_identity_map(['rules' => ['items' => array_reverse($bothSnap['rules']['items'])]]);
T::ok($rmap['revisions']['uuid:' . $C1] === rule_usage_revision($copies[0]) && $rmap['dupes'] === [], 'whichever copy is read first');
$C2 = 'cc0c0de0-0000-4000-8000-0000000000c2';
T::ok(rule_usage_resolve(['uuid' => $C1], rule_usage_identity_map(provider_snapshot_build(str_replace($C2, $C1, $OX), [])))['reason'] === 'ambiguous',
      'two rules of one section with the same uuid are still ambiguous');
$fwD = ru_fw($both);
db()->prepare("UPDATE firewalls SET platform_family = 'opnsense', platform_os_version = '26.7' WHERE id = ?")->execute([$fwD]);
rule_usage_firewall_map($fwD);
$old = ['revisions' => [], 'trackers' => [], 'md5' => [], 'enabled' => [], 'dupes' => ['uuid:' . $C1 => true]];   // as 3.151.1 cached it
db()->prepare('UPDATE rule_usage_sources SET revisions_json = ? WHERE firewall_id = ?')->execute([json_encode($old), $fwD]);
$repD = fn(int $t, int $p) => ['source' => 'pf_counters', 'agent_time' => $t, 'boot_time' => 1700000000, 'ruleset_loaded_at' => $t0, 'counter_bits' => 64,
                               'rules' => [['uuid' => $C1, 'packets' => $p, 'bytes' => $p * 10], ['label' => md5('content of the old copy'), 'packets' => 7, 'bytes' => 70]]];
$tD = time() - 600;
$r1 = rule_usage_ingest($fwD, $repD($tD, 100), ['now' => $tD]);
rule_usage_ingest($fwD, $repD($tD + 120, 130), ['now' => $tD + 120]);
$rd = ru_rows($fwD, 'uuid:' . $C1);
T::ok($r1['attributed'] === 1 && $r1['unattributed'] === 1 && count($rd) === 1 && (int)$rd[0]['packets'] === 30 && $rd[0]['revision'] === rule_usage_revision($copies[0]),
      'a map cached before this version is rebuilt; the current copy gets its 30 packets, the old copy\'s hash label stays unattributed');
$dd = rule_analysis_load($fwD, ['window' => rule_usage_window_bounds('30')]);
T::ok(rule_usage_for_rule($dd['usage'], $copies[0])['combined']['hits_min'] === 30 && rule_usage_for_rule($dd['usage'], $copies[1]) === null
      && rule_usage_for_rule($dd['usage'], ['native_id' => $C2, 'section' => 'mvc']) !== null, 'the old copy never shows the current copy\'s usage');

T::group('A report is stored whole or not at all');
$fwT = ru_fw($PF);
$tT = time() - 7200;
$repT = fn(int $t, int $p) => rule_usage_feed_report(['t' => $t, 'loaded' => $tT - 60, 'rules' => ['tracker:1' => $p, 'tracker:2' => $p]]);
rule_usage_ingest($fwT, $repT($tT, 10), ['now' => $tT]);
$stateT = fn() => db()->query("SELECT GROUP_CONCAT(packets ORDER BY rule_key) FROM rule_counter_state WHERE firewall_id = {$fwT}")->fetchColumn();
$beforeT = $stateT();
db()->exec("CREATE TRIGGER ru_fail BEFORE INSERT ON rule_usage_sources FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'test'");
$threw = false;
try { rule_usage_ingest($fwT, $repT($tT + 120, 20), ['now' => $tT + 120]); } catch (Throwable $e) { $threw = true; } finally { db()->exec('DROP TRIGGER ru_fail'); }
T::ok($threw && !db()->inTransaction() && $beforeT === '10,10' && $stateT() === $beforeT && ru_rows($fwT, 'tracker:1') === [], 'a failure at the end of a report leaves no counters or intervals behind');
rule_usage_ingest($fwT, $repT($tT + 240, 30), ['now' => $tT + 240]);
T::ok((int)(ru_rows($fwT, 'tracker:1')[0]['packets'] ?? 0) === 20, 'and the next report covers the whole period (20 packets)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Agent collectors (OPNsense 1.9.10, pfSense 1.0.9)');
$pfctl = implode("\n", [
    '@0 pass in quick on lo0 all label "aaaa"', '  [ Evaluations: 5 Packets: 5 Bytes: 50 States: 0 ]',
    '@10 pass in quick on vtnet0 inet proto tcp from any to <WebServers> port = https ridentifier 9001 label "USER_RULE: Web 443"',
    '  [ Evaluations: 900       Packets: 10        Bytes: 600         States: 0     ]', '  [ Inserted: uid 0 pid 1 State Creations: 0 ]',
    '@11 pass in quick on vtnet0 inet6 proto tcp from any to <WebServers> port = https ridentifier 9001 label "USER_RULE: Web 443"',
    '  [ Evaluations: 800 Packets: 5 Bytes: 300 States: 0 ]',
    '@12 pass in quick on vtnet1 inet from any to any label "' . $C1 . '"', '  [ Evaluations: 7 Packets: 7 Bytes: 70 States: 0 ]',
]);
file_put_contents("{$TMP}/pfctl.txt", $pfctl . "\n");
$py = trim((string)shell_exec('command -v python3'));
$collector = TEST_ROOT . '/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/health_collect.py';
$harness = <<<'PY'
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("hc", sys.argv[1]); hc = importlib.util.module_from_spec(spec); spec.loader.exec_module(hc)
d = sys.argv[2]
hc.RULES_DEBUG = d + "/pfctl.txt"
calls = []
def fake(cmd, timeout=10):
    if cmd[0].endswith("pfctl"):
        calls.append(cmd)
        return open(d + "/pfctl.txt").read()
    if cmd[0].endswith("sysctl"):
        return "{ sec = 1700000123, usec = 5 } Tue Nov 14 22:15:23 2023"
    return None
hc.run = fake
blocks = hc.rule_counters({"aaaa": {}})
out = hc.collect_rule_counters()
print(json.dumps(dict(out, pfctl_calls=len(calls), block_counters=blocks)))
PY;
file_put_contents("{$TMP}/harness.py", $harness);
if ($py === '') {
    T::ok(false, 'python3 is available (needed to run the agent collector)');
} else {
    $hadCache = is_dir(dirname($collector) . '/__pycache__');   // another suite may have left one
    $out = json_decode((string)shell_exec(escapeshellarg($py) . ' -I -B ' . escapeshellarg("{$TMP}/harness.py") . ' ' . escapeshellarg($collector) . ' ' . escapeshellarg($TMP) . ' 2>&1'), true);
    T::ok(($out['pfctl_calls'] ?? 0) === 1 && ($out['block_counters'] ?? null) === ['aaaa' => [5, 50]], 'OPNsense collector: block counters and rule counters share one pfctl run');
    $byId = [];
    foreach ((array)($out['rules'] ?? []) as $r) { $byId[$r['tracker'] ?? $r['uuid'] ?? $r['label']] = $r; }
    T::ok(($out['source'] ?? '') === 'pf_counters' && $out['boot_time'] === 1700000123 && is_int($out['ruleset_loaded_at']) && $out['counter_bits'] === 64,
          'OPNsense collector: source, boot time (kern.boottime), rule set load time');
    T::ok(($byId['9001']['packets'] ?? 0) === 15 && ($byId['9001']['bytes'] ?? 0) === 900, 'OPNsense collector: ridentifier wins over the label; one rule on two families is summed');
    T::ok(isset($byId[$C1]['uuid']) && ($byId['aaaa']['label'] ?? '') === 'aaaa', 'OPNsense collector: a uuid label is a uuid; anything else stays a label');
    $res = rule_usage_ingest($fw3, $out, ['map' => $omap + ['trackers' => $map['trackers']]]);
    T::ok($res['ok'] && $res['attributed'] === 2 && $res['unattributed'] === 1, 'the collector output is accepted by the manager: 2 rules attributed, the plain label not');
    T::ok(is_dir(dirname($collector) . '/__pycache__') === $hadCache, 'running the collector left no bytecode in the source tree');
}
// pfSense collector, run with stand-in tools on PATH (as tests/pfsense_collector_test.php does).
file_put_contents("{$TMP}/bin/pfctl", "#!/bin/sh\ncat " . escapeshellarg("{$TMP}/pfctl.txt") . "\n");
file_put_contents("{$TMP}/bin/sysctl", "#!/bin/sh\ncase \"\$*\" in\n  '-n kern.boottime') echo '{ sec = 1700000456, usec = 0 } x' ;;\nesac\n");
chmod("{$TMP}/bin/pfctl", 0755);
chmod("{$TMP}/bin/sysctl", 0755);
@mkdir("{$TMP}/inc", 0700, true);
$p = proc_open([PHP_BINARY, '-d', 'include_path=' . $TMP . '/inc', '-f', TEST_ROOT . '/agent/pfsense/opnmgr_collect.php', '--'], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $TMP,
               array_merge(getenv(), ['PATH' => $TMP . '/bin:/usr/bin:/bin', 'OPNMGR_STATE_DIR' => $TMP . '/state', 'OPNMGR_NO_BG_REFRESH' => '1']));
$raw = stream_get_contents($pipes[1]);
fclose($pipes[1]);
stream_get_contents($pipes[2]);
fclose($pipes[2]);
proc_close($p);
$pd = json_decode((string)$raw, true);
$rc = $pd['health']['rule_counters'] ?? null;
$pById = [];
foreach ((array)($rc['rules'] ?? []) as $r) { $pById[$r['tracker'] ?? $r['uuid'] ?? $r['label']] = $r; }
T::ok(is_array($rc) && $rc['boot_time'] === 1700000456 && ($pById['9001']['packets'] ?? 0) === 15 && isset($pById[$C1]['uuid']),
      'pfSense collector: health.rule_counters with the summed tracker counters and the boot time');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Usage tab');
db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", "readonly", 1, "JBSWY3DPEHPK3PXP")')->execute(['__ru_ro' . bin2hex(random_bytes(3))]);
$uid = (int)db()->lastInsertId();
$U[] = ['user_id' => $uid];
$sess = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => 'readonly', 'session_version' => 0, 'twofa_verified' => true,
         'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('k', 64)];
$pg = call_endpoint('rule_analysis.php', ['method' => 'GET', 'session' => $sess, 'get' => ['id' => $fw2, 'tab' => 'usage', 'window' => '30']]);
T::ok($pg['status'] === 200 && str_contains($pg['body'], '>used<') && str_contains($pg['body'], 'no hits where observed (gaps)')
      && str_contains($pg['body'], '>no evidence<') && str_contains($pg['body'], 'HA pair'), 'the usage tab shows used (the pair: traffic on the partner), gaps, no evidence and the HA note');
$pd2 = call_endpoint('rule_analysis.php', ['method' => 'GET', 'session' => $sess, 'get' => ['id' => $fwD, 'tab' => 'usage', 'window' => '30']]);
T::ok($pd2['status'] === 200 && substr_count($pd2['body'], 'Copy in the old rules section') === 1 && str_contains($pd2['body'], '>used<'), 'the usage tab says which copy has no counters of its own');
$bad = call_endpoint('rule_analysis.php', ['method' => 'GET', 'session' => $sess, 'get' => ['id' => $fw2, 'tab' => 'usage', 'window' => 'custom', 'from' => '2026-05-09', 'to' => '2026-01-01']]);
T::ok($bad['status'] === 200 && str_contains($bad['body'], 'The custom window needs'), 'an invalid custom window is explained, the default window is used');

exit(T::summary());
