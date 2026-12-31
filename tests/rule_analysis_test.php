<?php
/**
 * Static rule analysis and Preview Optimization (roadmap rules.analysis, rules.optimize), against the disposable database
 * and the synthetic configurations tests/fixtures/rule_analysis/{pfsense,opnsense}-analysis.xml (documentation and
 * private addresses only). No firewall is contacted.
 *
 * Proves, with the real code paths (inc/rule_analysis.php, inc/rule_optimization.php, the policy pipeline):
 *  - set arithmetic (ranges, CIDR, complement, symbols);
 *  - shadowing true and false cases: negation, aliases nested in aliases, a cycle, address family (inet/inet6/inet46),
 *    floating rules first on pfSense even when written last, quick against non-quick, interface groups before
 *    interfaces, a combination of rules, duplicates, a rule that matches nothing;
 *  - what cannot be proven is reported as uncertain: URL tables, a DHCP interface network, schedules (time-dependent),
 *    the order between OPNsense's current and legacy sections;
 *  - broad permits, unused aliases and port aliases (and one used elsewhere in the configuration), redundant NAT,
 *    missing descriptions, long-disabled rules (change stamp and backup history), safe consolidations, the alias
 *    dependency graph (reverse references, nesting impact, cycles);
 *  - proposals only from structural findings: a legitimate rarely used rule is never proposed, whatever its usage;
 *    counters that contradict a proof make the outcome uncertain; a rule another proposal relies on is not selectable
 *    with it; uncertain outcomes need an acknowledgement;
 *  - the page: readonly can view and export but not suppress or plan; another customer's firewall is 404; CSRF;
 *    suppressions with owner, reason, review date and expiry; a plan is a draft deployment in the policy pipeline
 *    (filter_rule_edit toggles), deletion only as a separate later plan for rules a succeeded plan disabled; audit log.
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_ra && DB_NAME=opnsense_fw_test_ra php tests/rule_analysis_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/rule_optimization.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}
require_once TEST_ROOT . '/inc/export_attachment.php';
$sample = ['text' => '<b>Q & "A"</b>', 'count' => 0, 'active' => false];
$encoded = report_attachment_json($sample);
T::ok(!str_contains($encoded, '<') && !str_contains($encoded, '&')
    && json_decode($encoded, true) === $sample, 'attachment JSON escapes markup without changing the data');
T::ok(report_attachment_type('rule-analysis-fw.example-1.json') === 'application/json'
    && report_attachment_type('rule-lifecycle-records-1.csv') === 'text/csv', 'only known report types');
foreach (["a.json\r\nX-Bad: x", "a.csv\n", '../a.json', 'a.html', 'a".json', 'a.json.php'] as $unsafe) {
    $rejected = false;
    try { report_attachment_type($unsafe); } catch (InvalidArgumentException $e) { $rejected = true; }
    T::ok($rejected, 'unsafe download name refused before headers');
}
$_SESSION = ['user_id' => 1, 'username' => 'ra-tester', 'role' => 'admin'];
$TMP = sys_get_temp_dir() . '/opnmgr-ra-' . getmypid();
@mkdir($TMP, 0700, true);
$FWS = [];
$CUST = [];
$U = [];
$savedSettings = db()->query("SELECT name, value FROM settings WHERE name IN ('policy_apply_lab_firewall_ids','policy_manager_source_ips','policy_max_backup_age_minutes','policy_two_person')")
    ->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$FWS, &$CUST, &$U, $TMP, $savedSettings) {
    foreach ($FWS as $id) {
        $tids = db()->prepare("SELECT id FROM policy_templates WHERE managed_by = 'rule_optimization' AND name = ?");
        $tids->execute(['Rule optimisation: firewall #' . $id]);
        foreach ($tids->fetchAll(PDO::FETCH_COLUMN) as $t) {
            foreach (['policy_deployments', 'policy_template_revisions'] as $tb) {
                db()->prepare("DELETE FROM {$tb} WHERE template_id = ?")->execute([$t]);
            }
            db()->prepare('DELETE FROM policy_templates WHERE id = ?')->execute([$t]);
        }
        foreach (['firewall_commands', 'backups', 'audit_log', 'policy_deployment_targets', 'policy_firewall_locks', 'policy_firewall_state',
                  'rule_analysis_suppressions', 'rule_optimization_plans', 'rule_counter_state', 'rule_usage_intervals', 'rule_usage_sources',
                  'rule_usage_unattributed'] as $t) {
            db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]);
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    foreach ($U as $uu) {
        foreach (['user_customer_scopes', 'audit_log'] as $t) { db()->prepare("DELETE FROM {$t} WHERE user_id = ?")->execute([$uu['user_id']]); }
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$uu['user_id']]);
    }
    foreach ($CUST as $c) { db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$c]); }
    db()->exec("DELETE FROM settings WHERE name IN ('policy_apply_lab_firewall_ids','policy_manager_source_ips','policy_max_backup_age_minutes','policy_two_person')");
    foreach ($savedSettings as $k => $v) { db()->prepare('INSERT INTO settings (name, value) VALUES (?,?)')->execute([$k, $v]); }
    exec('rm -rf ' . escapeshellarg($TMP));
});
function rat_setting(string $k, string $v): void {
    db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
}
function rat_backup(int $id, string $xml, int $secondsAgo = 0): int {
    global $TMP;
    $path = "{$TMP}/fw{$id}-" . bin2hex(random_bytes(4)) . '.xml';
    file_put_contents($path, $xml);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,NOW() - INTERVAL ? SECOND,NOW() - INTERVAL ? SECOND)')
        ->execute([$id, basename($path), 'test', strlen($xml), $path, hash('sha256', $xml), $secondsAgo, $secondsAgo]);
    return (int)db()->lastInsertId();
}
function rat_fw(string $xml, string $family, ?int $customer = null): int {
    global $FWS;
    $wan = '203.0.113.' . random_int(20, 40);
    $cols = ['hostname' => 'ra-' . bin2hex(random_bytes(3)) . '.example', 'ip_address' => $wan, 'wan_ip' => $wan, 'hardware_id' => bin2hex(random_bytes(16)),
             'status' => 'online', 'update_ring' => 'production', 'platform_family' => $family, 'platform_edition' => $family === 'pfsense' ? 'community' : null,
             'platform_os_version' => $family === 'pfsense' ? '2.7.2-RELEASE' : '26.7.8', 'platform_detection_confidence' => 'high',
             'platform_verified_at' => date('Y-m-d H:i:s'), 'platform_probe' => json_encode(['opnsense_config_api' => true, 'pfsense_config_restore' => true]),
             'last_checkin' => date('Y-m-d H:i:s', time() - 60), 'customer_id' => $customer, 'agent_version' => $family === 'pfsense' ? '1.0.8' : '1.9.9'];
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')->execute(array_values($cols));
    $id = $FWS[] = (int)db()->lastInsertId();
    rat_backup($id, $xml, 60);
    return $id;
}
/** Findings indexed by type and the native id of the first rule (or the first object). */
function rat_index(array $an): array {
    $ix = [];
    foreach ($an['findings'] as $f) {
        $who = $f['rules'][0]['native_id'] ?? ($f['objects'][0] ?? '');
        $ix[$f['type'] . ':' . $who][] = $f;
    }
    return $ix;
}
function rat_has(array $ix, string $type, string $who, ?string $coveredBy = null, ?string $confidence = null): bool {
    foreach ($ix[$type . ':' . $who] ?? [] as $f) {
        $cov = array_map(fn($c) => $c['native_id'], $f['covering']);
        if (($coveredBy === null || in_array($coveredBy, $cov, true)) && ($confidence === null || $f['confidence'] === $confidence)) {
            return true;
        }
    }
    return false;
}
function rat_any_about(array $an, string $native, array $types): array {
    return array_values(array_filter($an['findings'], fn($f) => in_array($f['type'], $types, true) && in_array($native, array_map(fn($r) => $r['native_id'], $f['rules']), true)));
}

// ---------------------------------------------------------------------------------------------------------------------
T::group('Set arithmetic');
$p = ra_parse_ip_token('192.0.2.10/24');
T::ok($p !== null && $p[0] === 4 && inet_ntop($p[1]) === '192.0.2.0' && inet_ntop($p[2]) === '192.0.2.255', 'a CIDR with host bits is the network pf loads');
$r = ra_parse_ip_token('2001:db8::1-2001:db8::ff');
T::ok($r !== null && $r[0] === 6 && ra_range_text([$r[1], $r[2]]) === '2001:db8::1-2001:db8::ff', 'an IPv6 range');
T::ok(ra_parse_ip_token('192.0.2.300') === null && ra_parse_ip_token('lan') === null && ra_parse_ip_token('10.0.0.0/33') === null, 'malformed addresses are not ranges');
$c = ra_ranges_complement(ra_ranges_norm([[inet_pton('10.0.0.0'), inet_pton('10.255.255.255')]]), 4);
T::ok(count($c) === 2 && ra_range_text($c[0]) === '0.0.0.0-9.255.255.255' && ra_range_text($c[1]) === '11.0.0.0-255.255.255.255', 'complement of 10.0.0.0/8');
$dummy = ['aliases' => [], 'interfaces' => [], 'groups' => [], 'cycles' => []];
$a = ra_addr_negate(ra_resolve_addr('203.0.113.0/24', $dummy));
$in = ra_resolve_addr('198.51.100.0/24', $dummy);
$out = ra_resolve_addr('203.0.113.5', $dummy);
T::ok(ra_addr_subset($in, $a, 4) === 'yes' && ra_addr_subset($out, $a, 4) === 'no', 'negation: a network outside the negated one is within it, an address inside is not');
$s1 = ra_resolve_addr('Unknown', $dummy);
T::ok(ra_addr_subset(ra_resolve_addr('192.0.2.7', $dummy), $s1, 4) === 'unknown' && ra_addr_subset($s1, $s1, 4) === 'yes', 'a symbol proves only itself');
T::ok(ra_ports_subset(['r' => [[443, 443]], 'sym' => []], ['r' => [[80, 80], [443, 443]], 'sym' => []]) === 'yes'
      && ra_ports_subset(null, ['r' => [[80, 80]], 'sym' => []]) === 'no' && ra_ports_subset(['r' => [[22, 22]], 'sym' => []], null) === 'yes', 'port sets');
$n = ra_ranges_norm([[80, 80], [81, 90], [100, 110]]);
T::ok($n === [[80, 90], [100, 110]], 'adjacent port ranges merge');

// ---------------------------------------------------------------------------------------------------------------------
T::group('pfSense: shadowing, order, negation, aliases, families');
$PF = file_get_contents(TEST_ROOT . '/tests/fixtures/rule_analysis/pfsense-analysis.xml');
$snap = provider_snapshot_build($PF, ['firewall_id' => 1]);
$an = rule_analysis_run($snap, ['raw_xml' => $PF, 'now' => strtotime('2026-12-29 12:00:00')]);
$ix = rat_index($an);
T::ok($an['ok'] && $an['family'] === 'pfsense' && $an['stats']['rules'] === 42 && $an['stats']['enabled'] === 40, 'the fixture is analysed: 42 rules, 40 enabled');
foreach ($an['findings'] as $f) {
    if (!isset($f['id'], $f['type'], $f['severity'], $f['confidence'], $f['proof'], $f['counterexamples'], $f['scope'], $f['uncertainty'], $f['objects'], $f['rules'], $f['covering'])
        || !in_array($f['confidence'], ['proven', 'likely', 'uncertain'], true)) {
        T::ok(false, 'finding carries proof, objects, confidence, counterexamples, scope and uncertainty: ' . json_encode($f));
        break;
    }
}
T::ok(true, 'every finding carries proof, objects, confidence, counterexamples, scope and uncertainty');
T::ok(rat_has($ix, 'redundant', '9003', '9001', 'proven'), 'wholly shadowed, same action: 9003 (.11:443) within the earlier quick 9001 (WebServers:443)');
$f3 = $ix['redundant:9003'][0];
$dst = array_values(array_filter($f3['proof'], fn($p) => $p['field'] === 'destination'))[0];
T::ok($dst['covered'] === '10.20.0.11' && $dst['covering'] === 'WebServers' && $dst['relation'] === 'within' && $f3['proposal']['outcome'] === 'unchanged',
      'the proof names the matching fields (destination 10.20.0.11 within WebServers) and the proposal outcome is unchanged');
T::ok(rat_has($ix, 'shadowed_conflict', '9004', '9002', 'proven'), 'conflict: the block 9004 (.10:80) never takes effect, 9002 passes WebServers:WebPorts first (port alias resolved)');
T::ok(rat_has($ix, 'redundant', '9006', '9005', 'proven'), 'negation, true case: 198.51.100.0/24 is within "not 203.0.113.0/24"');
T::ok(!rat_any_about($an, '9007', ['redundant', 'shadowed_conflict', 'duplicate', 'possibly_shadowed']), 'negation, false case: 203.0.113.5 is inside the negated network, so 9007 is not shadowed by 9005');
T::ok(rat_has($ix, 'possibly_shadowed', '9009', '9008', 'uncertain') && $ix['possibly_shadowed:9009'][0]['proposal'] === null
      && !rat_has($ix, 'redundant', '9009'), 'a URL table cannot be compared with an address: uncertain, never proposed');
$sched = $ix['possibly_shadowed:9011'][0] ?? null;
T::ok($sched !== null && $sched['confidence'] === 'uncertain' && str_contains(implode(' ', $sched['uncertainty']), 'schedule') && str_contains(implode(' ', $sched['uncertainty']), 'time-dependent'),
      'schedule on the covering rule: time-dependent, uncertain');
T::ok(rat_has($ix, 'redundant', '9014', '9013', 'proven'), 'address family: an inet rule within an inet46 rule');
T::ok(!rat_any_about($an, '9012', ['redundant', 'shadowed_conflict', 'possibly_shadowed']) || rat_has($ix, 'redundant', '9012', '9022'),
      'address family: the IPv6 rule is not covered by an IPv4 rule');
T::ok(rat_has($ix, 'matches_nothing', '9015', null, 'proven') && $ix['matches_nothing:9015'][0]['proposal']['outcome'] === 'unchanged',
      'an inet6 rule to an IPv4 host matches nothing');
T::ok(rat_has($ix, 'shadowed_conflict', '9016', '9070', 'proven') && str_contains($ix['shadowed_conflict:9016'][0]['summary'], 'in floating'),
      'pfSense floating first: the floating quick telnet block (written last) decides before the WAN pass');
T::ok(rat_has($ix, 'shadowed_conflict', '9072', '9033', 'proven') && str_contains($ix['shadowed_conflict:9072'][0]['summary'], 'not quick'),
      'non-quick: the floating non-quick IRC block is overridden by the later LAN pass (last match wins)');
T::ok(rat_has($ix, 'shadowed_conflict', '9034', '9073', 'proven') && !rat_any_about($an, '9073', ['redundant', 'shadowed_conflict', 'duplicate']),
      'quick: the floating quick block wins over the LAN pass; the quick block itself is not shadowed');
T::ok(rat_has($ix, 'redundant', '9021', '9020', 'proven') && in_array('AllServers', $ix['redundant:9021'][0]['objects'] ?: ['AllServers'], true),
      'nested aliases: 10.20.0.50 is within AllServers (WebServers nested plus 10.20.0.50)');
T::ok(rat_has($ix, 'shadowed_conflict', '9032', '9060', 'proven'), 'interface group rules are evaluated before interface rules');
T::ok(rat_has($ix, 'redundant', '9047', '9045') && rat_has($ix, 'redundant', '9047', '9046'), 'wholly shadowed by a combination: .80/31 within .80 plus .81');
T::ok(rat_has($ix, 'duplicate', '9043', '9042', 'proven'), 'duplicate rules');
T::ok(rat_has($ix, 'possibly_shadowed', '9051', '9050', 'uncertain'), 'the network of a DHCP interface is unknown: uncertain');
T::ok(!isset($ix['redundant:9001']) && empty(array_filter(rule_optimization_proposals($an), fn($p) => $p['rule']['native_id'] === '9001')),
      'a rule another finding relies on (9001 covers 9003) is not proposed in the same analysis');

T::group('pfSense: cycle, graph, broad permits, unused, NAT, descriptions, disabled, consolidation');
$cyc = array_values(array_filter($an['findings'], fn($f) => $f['type'] === 'alias_cycle'));
T::ok(count($cyc) === 1 && $cyc[0]['objects'] === ['CycA', 'CycB'] && $an['graph']['cycles'] === [['CycA', 'CycB', 'CycA']], 'one alias cycle CycA > CycB > CycA, detected once');
T::ok(rat_has($ix, 'possibly_shadowed', '9017') && !rat_has($ix, 'redundant', '9017', '9001'), 'a rule using the cycle is never proven covered by an exact rule');
$g = $an['graph']['aliases'];
$ruleIds = fn(array $refs) => array_map(fn($r) => $r['native_id'], $refs);
T::ok(in_array('9001', $ruleIds($g['WebServers']['rules']), true) && $g['WebServers']['member_of'] === ['AllServers']
      && in_array('9020', $ruleIds($g['WebServers']['impact_rules']), true) && !in_array('9020', $ruleIds($g['WebServers']['rules']), true),
      'dependency graph: WebServers is used directly by 9001, and through AllServers by 9020 (impact of a change)');
T::ok($g['WebPorts']['rules'] && count($g['WebServers']['nat']) === 0 && $g['CycA']['in_cycle'] && $g['CycB']['in_cycle'], 'port alias references, cycle flags');
T::ok(rat_has($ix, 'broad_permit', '9022') && $ix['broad_permit:9022'][0]['severity'] === 'high', 'any to any on the internet-facing interface (it has the gateway) is high');
T::ok(rat_has($ix, 'unused_alias', 'UnusedHosts', null, 'likely') && rat_has($ix, 'unused_service', 'UnusedPorts', null, 'likely'), 'unused alias and unused port alias, likely (consumers outside the configuration are unseen)');
T::ok(!isset($ix['unused_alias:DnsSrv']) && $g['DnsSrv']['elsewhere'] && !isset($ix['unused_alias:BadIPs']), 'an alias referenced elsewhere in the configuration is not unused');
$nat = array_values(array_filter($an['findings'], fn($f) => $f['type'] === 'redundant_nat'));
T::ok(count($nat) === 2 && array_filter($nat, fn($f) => str_contains($f['summary'], 'automatic')) && array_filter($nat, fn($f) => str_contains($f['summary'], 'Port forward #2')),
      'redundant NAT: a duplicate port forward, outbound rules in automatic mode');
T::ok(!array_filter($nat, fn($f) => $f['proposal'] !== null), 'NAT findings are export only (no proposal)');
T::ok(rat_has($ix, 'missing_description', '9007'), 'a rule without a description');
T::ok(rat_has($ix, 'long_disabled', '9018', null, 'proven') && str_contains($ix['long_disabled:9018'][0]['title'], 'at least')
      && rat_has($ix, 'long_disabled', '9019', null, 'uncertain'), 'long disabled: proven from the change stamp; no stamp is uncertain');
T::ok($ix['long_disabled:9018'][0]['proposal'] === null && $ix['long_disabled:9019'][0]['proposal'] === null, 'age alone never makes a proposal');
$an2 = rule_analysis_run($snap, ['now' => strtotime('2026-12-29 12:00:00'), 'disabled_since' => ['legacy:9019' => '2026-01-01 00:00:00']]);
T::ok(rat_has(rat_index($an2), 'long_disabled', '9019', null, 'proven'), 'backup history gives a lower bound for a rule without a change stamp');
T::ok(rat_has($ix, 'consolidation', '9040') && $ix['consolidation:9040'][0]['proposal'] === null && str_contains(implode(' ', $ix['consolidation:9040'][0]['uncertainty']), 'Export only'),
      'safe consolidation candidate (RDP to .5 and .6), export only');
T::ok(!array_filter($an['findings'], fn($f) => $f['type'] === 'consolidation' && in_array('9008', array_map(fn($r) => $r['native_id'], $f['rules']), true)),
      'no consolidation with a value that is not exact (URL table)');
T::ok(!rat_any_about($an, '9044', ['redundant', 'shadowed_conflict', 'duplicate', 'possibly_shadowed', 'matches_nothing']), 'the legitimate quarterly batch rule has no structural finding');

// ---------------------------------------------------------------------------------------------------------------------
T::group('OPNsense: current and legacy sections');
$OX = file_get_contents(TEST_ROOT . '/tests/fixtures/rule_analysis/opnsense-analysis.xml');
$oan = rule_analysis_run(provider_snapshot_build($OX, []), ['raw_xml' => $OX]);
$oix = rat_index($oan);
$D1 = 'aa0c0de0-0000-4000-8000-0000000000d1';
$D2 = 'aa0c0de0-0000-4000-8000-0000000000d2';
$C1 = 'cc0c0de0-0000-4000-8000-0000000000c1';
$C2 = 'cc0c0de0-0000-4000-8000-0000000000c2';
$C5 = 'cc0c0de0-0000-4000-8000-0000000000c5';
T::ok(rat_has($oix, 'redundant', $C2, $C1, 'proven'), 'within the MVC section: the order is known, shadowing is proven');
$pos = $oix['possibly_shadowed:' . $D2][0] ?? null;
T::ok($pos !== null && $pos['confidence'] === 'uncertain' && str_contains(implode(' ', $pos['uncertainty']), 'order between the current (MVC) and legacy sections'),
      'between sections the order is unknown: the legacy block against the MVC pass is uncertain, not guessed');
T::ok(rat_has($oix, 'duplicate', $D1, $C5, 'proven') && $oix['duplicate:' . $D1][0]['proposal']['outcome'] === 'unchanged',
      'identical rules in the two sections: a duplicate whichever runs first');
T::ok(str_contains(implode(' ', $oan['limits']), 'both current (MVC) and legacy rules'), 'the limit is stated');

T::group('OPNsense: one rule in both sections under the same uuid');
// The legacy section holds a copy of the web rule (C1), as an upgrade leaves it: identical, so the copy decides nothing.
$copyXml = fn(string $id, string $port, string $extra = '') => '<rule uuid="' . $id . '"><type>pass</type><interface>wan</interface><ipprotocol>inet</ipprotocol><protocol>tcp</protocol>'
    . '<source><any/></source><destination><address>' . ($port === 'WebPorts' ? 'WebServers' : '192.0.2.60') . '</address><port>' . $port . '</port></destination>' . $extra . '<descr>Old copy</descr></rule>';
$BX = str_replace('</filter>', $copyXml($C1, 'WebPorts') . '</filter>', $OX);
$ban = rule_analysis_run(provider_snapshot_build($BX, []), ['raw_xml' => $BX]);
$bix = rat_index($ban);
$dupC1 = $bix['duplicate:' . $C1] ?? [];
T::ok(count($dupC1) === 1 && $dupC1[0]['proposal']['rule']['section'] === 'legacy' && $dupC1[0]['covering'][0]['section'] === 'mvc',
      'the old copy is the duplicate, and the current copy is the rule that stays');
T::ok(rat_has($bix, 'redundant', $C2, $C1, 'proven'), 'the current copy still covers the rule after it: the old copy deciding nothing says nothing about it');
T::ok($ban['stats']['decide_nothing'] === $oan['stats']['decide_nothing'] + 1, 'one more rule decides nothing, not two rules counted as one');
// The current copy was disabled recently, its old copy long ago: each has its own history.
$C6 = 'cc0c0de0-0000-4000-8000-0000000000c6';
$nowX = str_replace('</filter>', $copyXml($C6, '8443', '<disabled>1</disabled>') . '</filter>', $OX);
$thenX = str_replace('<rule uuid="' . $C6 . "\">\n            <enabled>0</enabled>", '<rule uuid="' . $C6 . "\">\n            <enabled>1</enabled>", $nowX);
$fwC = rat_fw($nowX, 'opnsense');
rat_backup($fwC, $thenX, 200 * 86400);
$long = [];
foreach (rule_analysis_load($fwC)['analysis']['findings'] as $f) {
    if ($f['type'] === 'long_disabled' && $f['rules'][0]['native_id'] === $C6) { $long[$f['rules'][0]['section']] = $f['confidence']; }
}
T::ok($thenX !== $nowX && $long === ['legacy' => 'proven'], 'only the old copy is reported as disabled for at least 200 days, not the current copy disabled since');
$states = rule_analysis_enabled_states($thenX);
T::ok(($states['mvc:' . $C6] ?? null) === true && ($states['legacy:' . $C6] ?? null) === false, 'the backup history keeps the two copies apart');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Proposals: structural only, selection rules');
$props = rule_optimization_proposals($an);
$ids = array_map(fn($p) => $p['rule']['native_id'], $props);
T::ok(in_array('9003', $ids, true) && in_array('9004', $ids, true) && in_array('9015', $ids, true) && !in_array('9044', $ids, true) && !in_array('9018', $ids, true),
      'proposals come from structural findings; the rarely used rule and the long-disabled rule are not proposed');
$fakeUsage = ['9044' => ['key' => 'tracker:9044', 'combined' => ['status' => 'observed_zero', 'hits_min' => 0, 'nodes' => []], 'node' => []],
              '9003' => ['key' => 'tracker:9003', 'combined' => ['status' => 'hits', 'hits_min' => 12, 'nodes' => []], 'node' => []]];
$props2 = rule_optimization_proposals($an, $fakeUsage);
$byRule = [];
foreach ($props2 as $p) { $byRule[$p['rule']['native_id']] = $p; }
T::ok(!isset($byRule['9044']), 'a rule with observed zero usage over the window is still never proposed (counters alone are not grounds)');
T::ok($byRule['9003']['outcome'] === 'uncertain' && str_contains(implode(' ', $byRule['9003']['exceptions']), 'Counters show traffic'),
      'counters that contradict a proof make the outcome uncertain');
T::ok($byRule['9071']['outcome'] === 'uncertain', 'a non-quick logging rule: the logging side effect is not modelled, so uncertain');
$p9003 = $byRule['9003']['id'];
$p9071 = $byRule['9071']['id'];
$sel = rule_optimization_check_selection($props, [$p9071], false);
T::ok($sel && str_contains($sel[0], 'uncertain'), 'an uncertain outcome needs the acknowledgement');
T::ok(rule_optimization_check_selection($props, [$p9071], true) === [], 'with the acknowledgement it is accepted');
$dupDep = array_values(array_filter($props, fn($p) => $p['rule']['native_id'] === '9021'))[0];
$fakeProps = $props + ['x' => ['id' => 'x', 'rule' => ['section' => 'legacy', 'native_id' => '9020', 'label' => '#x'], 'outcome' => 'unchanged', 'depends_on' => [], 'finding' => []]];
$sel2 = rule_optimization_check_selection($fakeProps, [$dupDep['id'], 'x'], true);
T::ok($sel2 && str_contains($sel2[0], 'relies on'), 'a proposal and the rule its proof relies on cannot be selected together');
T::ok(rule_optimization_check_selection($props, ['nope'], true) !== [] && rule_optimization_check_selection($props, [], true) === ['Select at least one proposal'],
      'unknown or empty selections are refused');
$sum = rule_optimization_summary($an, array_intersect_key($props, [$p9003 => 1]));
T::ok($sum['reduction']['rules'] === 1 && $sum['reduction']['of_enabled'] === 40 && str_contains($sum['reduction']['text'], '1 of 40 enabled filter rules') && count($sum['recovery']) === 3,
      'estimated reduction with its denominator, and a recovery plan');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Page: scope, roles, CSRF, export, suppressions');
rat_setting('policy_manager_source_ips', '192.0.2.50');
rat_setting('policy_max_backup_age_minutes', '60');
rat_setting('policy_apply_lab_firewall_ids', '');
rat_setting('policy_two_person', 'off');
$mk = function (string $name) use (&$CUST): int {
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$name . getmypid()]);
    return $CUST[] = (int)db()->lastInsertId();
};
$cA = $mk('__ra_a_');
$cB = $mk('__ra_b_');
$fwA = rat_fw(str_replace('Web .11 443 (redundant)', 'Web .11 443 (redundant) <script>alert(1)</script>', $PF), 'pfsense', $cA);
$fwB = rat_fw($PF, 'pfsense', $cB);
foreach (['admin', 'technician', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__ra_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('k', 64)];
}
db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$U['technician']['user_id'], $cA]);
$deps = fn() => (int)db()->query('SELECT COUNT(*) FROM policy_deployments')->fetchColumn();

$ro = call_endpoint('rule_analysis.php', ['method' => 'GET', 'session' => $U['readonly'], 'get' => ['id' => $fwA]]);
T::ok($ro['status'] === 200 && str_contains($ro['body'], 'Wholly shadowed rule with the opposite outcome') && !str_contains($ro['body'], 'name="action" value="suppress"')
      && !str_contains($ro['body'], '<script>alert(1)</script>') && str_contains($ro['body'], '&lt;script&gt;'), 'readonly views the findings, escaped, without suppress forms');
$roOpt = call_endpoint('rule_analysis.php', ['method' => 'GET', 'session' => $U['readonly'], 'get' => ['id' => $fwA, 'tab' => 'optimize']]);
T::ok($roOpt['status'] === 200 && !str_contains($roOpt['body'], 'name="ids[]"') && str_contains($roOpt['body'], 'needs the rules.optimize permission'), 'readonly sees proposals but cannot select them');
foreach (['graph' => 'CycA &gt; CycB &gt; CycA', 'usage' => 'no evidence'] as $t => $needle) {
    $pg = call_endpoint('rule_analysis.php', ['method' => 'GET', 'session' => $U['readonly'], 'get' => ['id' => $fwA, 'tab' => $t]]);
    T::ok($pg['status'] === 200 && str_contains($pg['body'], $needle), "the {$t} tab renders ({$needle})");
}
$n0 = $deps();
$roPost = call_endpoint('rule_analysis.php', ['session' => $U['readonly'], 'post' => ['id' => $fwA, 'action' => 'plan', 'csrf' => str_repeat('k', 64), 'ids' => [$p9003]]]);
T::ok(in_array($roPost['status'], [302, 403], true) && $deps() === $n0, 'readonly cannot create a plan (403), nothing planned');
$roSup = call_endpoint('rule_analysis.php', ['session' => $U['readonly'], 'post' => ['id' => $fwA, 'action' => 'suppress', 'csrf' => str_repeat('k', 64), 'finding' => $p9003,
    'owner' => 'x', 'reason' => 'long enough reason', 'review_at' => date('Y-m-d'), 'expires_at' => date('Y-m-d', strtotime('+30 days'))]]);
T::ok(in_array($roSup['status'], [302, 403], true) && !rule_analysis_suppressions($fwA), 'readonly cannot suppress');
$scG = call_endpoint('rule_analysis.php', ['method' => 'GET', 'session' => $U['technician'], 'get' => ['id' => $fwB]]);
$scP = call_endpoint('rule_analysis.php', ['session' => $U['technician'], 'post' => ['id' => $fwB, 'action' => 'plan', 'csrf' => str_repeat('k', 64), 'ids' => [$p9003]]]);
$scE = call_endpoint('rule_analysis.php', ['method' => 'GET', 'session' => $U['technician'], 'get' => ['id' => $fwB, 'export' => 'csv']]);
T::ok($scG['status'] === 404 && $scP['status'] === 404 && $scE['status'] === 404 && $deps() === $n0 && !str_contains($scG['body'], 'Rule analysis'),
      "another customer's firewall is 404 for the page, the export and a plan");
$bad = call_endpoint('rule_analysis.php', ['session' => $U['technician'], 'post' => ['id' => $fwA, 'action' => 'plan', 'csrf' => 'wrong', 'ids' => [$p9003]]]);
T::ok($bad['status'] === 403 && $deps() === $n0 && str_contains($bad['body'], 'CSRF'), 'a wrong CSRF token plans nothing');
$csv = call_endpoint('rule_analysis.php', ['method' => 'GET', 'session' => $U['readonly'], 'get' => ['id' => $fwA, 'export' => 'csv']]);
$aud = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action = 'config.rules_analysis_export' AND firewall_id = ?");
$aud->execute([$fwA]);
T::ok($csv['status'] === 200 && str_contains($csv['body'], '"shadowed_conflict"') && str_contains($csv['body'], 'export only') && (int)$aud->fetchColumn() === 1,
      'readonly can export CSV (consolidations as export only); the export is audited');
$json = call_endpoint('rule_analysis.php', ['method' => 'GET', 'session' => $U['readonly'], 'get' => ['id' => $fwA, 'export' => 'json']]);
$jd = json_decode($json['body'], true);
T::ok(is_array($jd) && $jd['version'] === RULE_ANALYSIS_VERSION && isset($jd['graph']['aliases']['WebServers']) && !str_contains($json['body'], '<script>'), 'JSON export with the dependency graph, tags escaped');
T::ok(str_contains(rule_analysis_csv_cell('=cmd()'), "'=cmd()"), 'CSV cells that start a formula are neutralised');

$loaded = rule_analysis_load($fwA);
$fid9004 = array_values(array_filter($loaded['analysis']['findings'], fn($f) => $f['type'] === 'shadowed_conflict' && $f['rules'][0]['native_id'] === '9004'))[0]['id'];
$supBad = call_endpoint('rule_analysis.php', ['session' => $U['technician'], 'post' => ['id' => $fwA, 'action' => 'suppress', 'csrf' => str_repeat('k', 64), 'finding' => $fid9004,
    'owner' => 'Ops', 'reason' => 'short', 'review_at' => date('Y-m-d'), 'expires_at' => date('Y-m-d', strtotime('+30 days'))]]);
T::ok(str_contains($supBad['body'], '10 to 500') && !rule_analysis_suppressions($fwA), 'a suppression needs a real reason');
$supLate = call_endpoint('rule_analysis.php', ['session' => $U['technician'], 'post' => ['id' => $fwA, 'action' => 'suppress', 'csrf' => str_repeat('k', 64), 'finding' => $fid9004,
    'owner' => 'Ops', 'reason' => 'Kept on purpose for the audit', 'review_at' => date('Y-m-d'), 'expires_at' => date('Y-m-d', strtotime('+500 days'))]]);
T::ok(str_contains($supLate['body'], 'within a year') && !rule_analysis_suppressions($fwA), 'a suppression expires within a year');
$supOk = call_endpoint('rule_analysis.php', ['session' => $U['technician'], 'post' => ['id' => $fwA, 'action' => 'suppress', 'csrf' => str_repeat('k', 64), 'finding' => $fid9004,
    'owner' => 'Network team', 'reason' => 'Kept on purpose for the audit', 'review_at' => date('Y-m-d'), 'expires_at' => date('Y-m-d', strtotime('+30 days'))]]);
$supRows = rule_analysis_suppressions($fwA);
$after = rule_analysis_load($fwA);
$f4 = array_values(array_filter($after['analysis']['findings'], fn($f) => $f['id'] === $fid9004))[0];
T::ok(str_contains($supOk['body'], 'Finding suppressed') && isset($supRows[$fid9004]) && $supRows[$fid9004]['owner'] === 'Network team'
      && !empty($f4['suppressed']) && !empty($f4['suppression_review_due']), 'suppressed with owner, reason, review date and expiry; the finding stays listed, marked, review due');
T::ok(!array_filter(rule_optimization_proposals($after['analysis']), fn($p) => $p['id'] === $fid9004), 'a suppressed finding is not proposed');
$wd = call_endpoint('rule_analysis.php', ['session' => $U['technician'], 'post' => ['id' => $fwA, 'action' => 'unsuppress', 'csrf' => str_repeat('k', 64), 'suppression' => (int)$supRows[$fid9004]['id']]]);
T::ok(str_contains($wd['body'], 'Suppression withdrawn') && !rule_analysis_suppressions($fwA) && count(rule_analysis_suppressions($fwA, false)) === 1, 'withdrawn, kept as the record');
db()->prepare("INSERT INTO rule_analysis_suppressions (firewall_id, finding_id, finding_type, owner, reason, review_at, expires_at, created_by) VALUES (?,?,?,?,?,?,?,?)")
    ->execute([$fwA, $fid9004, 'shadowed_conflict', 'Old', 'An expired suppression', date('Y-m-d', strtotime('-40 days')), date('Y-m-d', strtotime('-1 day')), 'x']);
T::ok(!rule_analysis_suppressions($fwA), 'an expired suppression no longer applies');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Plans through the policy pipeline');
$planIds = fn(array $an) => array_column(rule_optimization_proposals($an), 'id', 'rule');
$cur = rule_analysis_load($fwA)['analysis'];
$pid = null;
$pid9071 = null;
foreach (rule_optimization_proposals($cur) as $p) {
    if ($p['rule']['native_id'] === '9003') { $pid = $p['id']; }
    if ($p['rule']['native_id'] === '9071') { $pid9071 = $p['id']; }
}
$unc = call_endpoint('rule_analysis.php', ['session' => $U['technician'], 'post' => ['id' => $fwA, 'action' => 'plan', 'csrf' => str_repeat('k', 64), 'ids' => [$pid9071]]]);
T::ok($deps() === $n0 && str_contains($unc['body'], 'uncertain'), 'an uncertain proposal is not planned without the acknowledgement');
$pl = call_endpoint('rule_analysis.php', ['session' => $U['technician'], 'post' => ['id' => $fwA, 'action' => 'plan', 'csrf' => str_repeat('k', 64), 'ids' => [$pid]]]);
$depId = (int)db()->query('SELECT MAX(id) FROM policy_deployments')->fetchColumn();
T::ok($deps() === $n0 + 1 && str_contains($pl['body'], 'Draft plan created') && str_contains($pl['body'], '/policy_deploy.php?id=' . $depId), 'a technician plans the proposal: a draft deployment');
$rev = db()->query('SELECT r.content AS content_json, t.managed_by FROM policy_deployments d JOIN policy_template_revisions r ON r.id = d.revision_id JOIN policy_templates t ON t.id = d.template_id WHERE d.id = ' . $depId)->fetch(PDO::FETCH_ASSOC);
$content = json_decode((string)($rev['content_json'] ?? ''), true);
$comp = $content['components'][0] ?? [];
T::ok($rev['managed_by'] === 'rule_optimization' && count($content['components']) === 1 && $comp['type'] === 'filter_rule_edit' && $comp['operation'] === 'toggle'
      && $comp['rule_ref'] === 'tracker:9003' && empty($comp['enabled']) && preg_match('/^[0-9a-f]{64}$/', $comp['fingerprint']),
      'the plan is one filter_rule_edit toggle (disable) for tracker 9003 in the firewall\'s optimisation template');
$tgt = db()->query('SELECT status, plan_json FROM policy_deployment_targets WHERE deployment_id = ' . $depId)->fetch(PDO::FETCH_ASSOC);
T::ok(in_array($tgt['status'], ['planned', 'blocked'], true) && str_contains((string)$tgt['plan_json'], '9003') && (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = {$fwA}")->fetchColumn() === 0,
      'the deployment target holds the plan; nothing is queued to the firewall before approval: ' . $tgt['status']);
$prow = db()->query('SELECT * FROM rule_optimization_plans WHERE firewall_id = ' . $fwA)->fetch(PDO::FETCH_ASSOC);
$psum = json_decode((string)$prow['summary_json'], true);
T::ok($prow['kind'] === 'disable' && (int)$prow['deployment_id'] === $depId && str_contains($psum['reduction']['text'], '1 of 40'), 'the plan is recorded with its reduction estimate');
$au = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action = 'policy.rule_optimization' AND object_id = ? AND success = 1");
$au->execute([(string)$fwA]);
T::ok((int)$au->fetchColumn() === 1, 'the plan is in the audit log');

// The rule editor's planner applied to the plan's own components disables exactly that rule.
$fwRow = platform_firewall($fwA);
$pp = policy_plan(policy_base_config($fwA)['xml'], policy_context($fwRow, (int)db()->query('SELECT revision_id FROM policy_deployments WHERE id = ' . $depId)->fetchColumn())['ctx']);
$px = new DOMXPath((function ($x) { $d = new DOMDocument(); $d->loadXML($x); return $d; })($pp['xml']));
T::ok($pp['ok'] && !$pp['blockers'] && $pp['change_count'] === 1 && $px->query('/pfsense/filter/rule[tracker="9003"]/disabled')->length === 1
      && $px->query('/pfsense/filter/rule[tracker="9001"]/disabled')->length === 0, 'the planner disables exactly rule 9003: ' . json_encode([$pp['errors'] ?? null, $pp['blockers'] ?? null]));
$again = policy_plan($pp['xml'], policy_context($fwRow, (int)db()->query('SELECT revision_id FROM policy_deployments WHERE id = ' . $depId)->fetchColumn())['ctx']);
T::ok($again['ok'] && $again['change_count'] === 0, 'planning again on the result changes nothing (read-back verification)');

T::group('Deletion: a separate, later plan');
$candidates = rule_optimization_delete_candidates($fwA, rule_analysis_load($fwA)['snapshot']);
T::ok($candidates === [], 'nothing can be deleted before the disable plan has succeeded and a backup shows the rule disabled');
db()->prepare("UPDATE policy_deployment_targets SET status = 'succeeded', finished_at = NOW() WHERE deployment_id = ?")->execute([$depId]);
$disabledXml = str_replace('<rule><tracker>9003</tracker><type>pass</type>', '<rule><tracker>9003</tracker><disabled/><type>pass</type>', $PF);
rat_backup($fwA, $disabledXml, 0);
$candidates = rule_optimization_delete_candidates($fwA, rule_analysis_load($fwA)['snapshot']);
T::ok(array_keys($candidates) === ['legacy:9003'], 'after success, the rule the plan disabled is a deletion candidate; rules disabled otherwise (9018) are not');
$delBad = call_endpoint('rule_analysis.php', ['session' => $U['technician'], 'post' => ['id' => $fwA, 'action' => 'plan_delete', 'csrf' => str_repeat('k', 64), 'ids' => ['legacy:9018']]]);
T::ok($deps() === $n0 + 1 && str_contains($delBad['body'], 'cannot be deleted here'), 'a rule not disabled by a succeeded plan cannot be deleted from here');
$del = call_endpoint('rule_analysis.php', ['session' => $U['technician'], 'post' => ['id' => $fwA, 'action' => 'plan_delete', 'csrf' => str_repeat('k', 64), 'ids' => ['legacy:9003']]]);
$delDep = (int)db()->query('SELECT MAX(id) FROM policy_deployments')->fetchColumn();
$delC = json_decode((string)db()->query('SELECT r.content FROM policy_deployments d JOIN policy_template_revisions r ON r.id = d.revision_id WHERE d.id = ' . $delDep)->fetchColumn(), true);
T::ok($deps() === $n0 + 2 && $delDep !== $depId && ($delC['components'][0]['operation'] ?? '') === 'delete' && str_contains($del['body'], 'Draft plan created'),
      'the deletion is its own deployment (its own approval), one delete component');

exit(T::summary());
