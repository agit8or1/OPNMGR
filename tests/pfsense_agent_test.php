<?php
/**
 * The pfSense agent, run rather than read.
 *
 * Same principle as agent_request_signing_test.php: the agent's own shell
 * functions are extracted and executed, and their output goes through the
 * server's rules. No pfSense device is involved, so this proves the protocol
 * and the shell, not behaviour on pfSense itself (see docs/PLATFORMS.md for
 * the live-validation gap).
 *
 * No database is used.
 */

$passed = 0;
$failed = 0;
function check(string $what, bool $ok, string $detail = ''): void {
    global $passed, $failed;
    if ($ok) { $passed++; return; }
    $failed++;
    echo "FAIL: {$what}\n";
    if ($detail !== '') { echo "      {$detail}\n"; }
}

$root  = dirname(__DIR__);
$agent = $root . '/agent/pfsense/opnmgr_agent.sh';
$src   = (string)file_get_contents($agent);
$php   = PHP_BINARY;

check('the agent never uses configctl', strpos($src, 'configctl') === false);
check('the agent never runs python', preg_match('/python3?\s|\/python/', $src) !== 1);
check('the agent never edits config.xml', !preg_match('/sed[^\n]*config\.xml/', $src));
check('every POST goes through post_to_manager', substr_count($src, '-X POST') === 2,
    'one in post_to_manager, one in enrollment (which has no credentials yet)');
check('the agent shares the OPNsense agent credential file names',
    strpos($src, '/usr/local/etc/opnmanager_api_key') !== false
    && strpos($src, '/usr/local/etc/opnmanager_hardware_id') !== false);

$dir = sys_get_temp_dir() . '/opnmgr-pfagent-test-' . getmypid();
@mkdir($dir . '/bin', 0700, true);
$helpers = $dir . '/helpers.sh';
shell_exec(sprintf(
    "sed -n '/^agent_tmp()/p;/^store_credential()/,/^}/p;/^signing_headers()/,/^}/p;/^post_to_manager()/,/^}/p;/^json_get()/,/^}/p;/^run_queued_commands()/,/^}/p' %s > %s",
    escapeshellarg($agent), escapeshellarg($helpers)));
check('helpers extracted', filesize($helpers) > 1000);

// curl stub (1.0.2): record its arguments, the header file it is given (-H @file) and the body on stdin, answer success.
file_put_contents($dir . '/bin/curl', "#!/bin/sh\nprintf '%s\\n' \"\$@\" > {$dir}/curl.args\n"
    . "for a in \"\$@\"; do case \"\$a\" in @-) ;; @*) cp \"\${a#@}\" {$dir}/curl.headers ;; esac; done\n"
    . "cat >> {$dir}/curl.bodies; printf '\\n' >> {$dir}/curl.bodies\n"
    . "printf '%s' '{\"success\":true}'\n");
chmod($dir . '/bin/curl', 0700);

$secret = 'pf-suite-' . bin2hex(random_bytes(6));
@mkdir($dir . '/state', 0700);
$prelude = "log_message() { :; }\nPHP=" . escapeshellarg($php) . "\nAGENT_STATE_DIR={$dir}/state\n"
    . "API_KEY_FILE={$dir}/key\nAPI_SECRET_FILE={$dir}/secret\nHARDWARE_ID=hw-pf-test\n"
    . "SERVER_URL=https://manager.test\nCURL=\"{$dir}/bin/curl -s\"\n. {$helpers}\n";
$run = function (string $body) use ($dir, $prelude): string {
    file_put_contents($dir . '/run.sh', $prelude . $body);
    return (string)shell_exec('PATH=/usr/bin:/bin sh ' . escapeshellarg($dir . '/run.sh') . ' 2>&1');
};

// --- credential adoption via json_get --------------------------------------
$resp = '{"success":true,"agent_credentials":{"api_key":"KEY-PF","api_secret":"' . $secret . '"}}';
// The exact adoption lines from the shipped agent, run against a real
// response shape (agent_credentials_payload() nests the values).
preg_match_all('/^\s*(store_credential "\$API_(?:KEY|SECRET)_FILE".*)$/m', $src, $adopt);
check('the agent has both adoption lines', count($adopt[1]) === 2);
$out = $run('resp=' . escapeshellarg($resp) . "\n" . implode("\n", $adopt[1]) . "\n"
    . 'printf "%s|%s" "$(cat $API_KEY_FILE)" "$(cat $API_SECRET_FILE)"');
check('credentials adopted from the check-in response', trim($out) === 'KEY-PF|' . $secret, $out);
check('the secret file is not group/world readable', (fileperms($dir . '/secret') & 0077) === 0);
check('json_get reads nested keys', trim($run('json_get ' . escapeshellarg('{"a":{"b":"c"}}') . ' a.b')) === 'c');
check('json_get renders booleans', trim($run('json_get ' . escapeshellarg('{"x":true}') . ' x')) === 'true');

// --- signature accepted by the server's canonical form ---------------------
$body = '{"hardware_id":"hw-pf-test","agent_version":"1.0.0","platform":{"family":"pfsense"}}';
$sig = $run('signing_headers POST /agent_checkin.php ' . escapeshellarg($body));
$h = [];
foreach (explode("\n", $sig) as $line) {
    if (preg_match('/^X-OPNMGR-(\w+):\s*(.+)$/', trim($line), $m)) { $h[strtolower($m[1])] = $m[2]; }
}
check('three signing headers', count($h) === 3, $sig);
if (count($h) === 3) {
    $expected = hash_hmac('sha256', implode("\n", ['POST', '/agent_checkin.php', $h['timestamp'], $h['nonce'], hash('sha256', $body)]), $secret);
    check('pfSense agent signature matches the server computation', hash_equals($expected, $h['signature']));
    check('nonce satisfies the server format', preg_match('/^[A-Za-z0-9_\-]{8,128}$/', $h['nonce']) === 1);
}

// --- post_to_manager carries key and signature -----------------------------
@unlink($dir . '/curl.args');
$run('post_to_manager /agent_checkin.php ' . escapeshellarg($body) . ' >/dev/null');
$args = (string)@file_get_contents($dir . '/curl.args');
$hdrs = (string)@file_get_contents($dir . '/curl.headers');
check('post_to_manager sends the API key header', strpos($hdrs, 'X-OPNMGR-API-Key: KEY-PF') !== false, $hdrs);
check('post_to_manager sends the signature header', strpos($hdrs, 'X-OPNMGR-Signature:') !== false, $hdrs);
check('neither the key, the signature nor the body is on curl\'s command line (1.0.2)',
      $args !== '' && strpos($args, 'KEY-PF') === false && strpos($args, 'X-OPNMGR-Signature') === false && strpos($args, 'hw-pf-test') === false, $args);
check('the header file is removed afterwards', (glob($dir . '/state/tmp.*') ?: []) === []);
check('post_to_manager targets the configured server path', strpos($args, 'https://manager.test/agent_checkin.php') !== false);

// --- queued command round trip ---------------------------------------------
@unlink($dir . '/curl.bodies');
// Records its arguments so the test can prove --foreground is passed (1.0.1), then runs the command.
file_put_contents($dir . '/bin/timeout', "#!/bin/sh\necho \"\$*\" >> \"\$(dirname \"\$0\")/timeout.args\"\n[ \"\$1\" = --foreground ] && shift\nshift\nexec \"\$@\"\n");
chmod($dir . '/bin/timeout', 0700);
$cmdText = "echo hello-from-pfsense; echo second line";
$queued = json_encode(['success' => true, 'queued_commands' => [['id' => 77, 'command' => $cmdText]]]);
file_put_contents($dir . '/run.sh', $prelude . 'run_queued_commands ' . escapeshellarg($queued));
shell_exec('PATH=' . escapeshellarg($dir . '/bin') . ':/usr/bin:/bin sh ' . escapeshellarg($dir . '/run.sh') . ' 2>&1');
$bodies = array_values(array_filter(explode("\n", (string)@file_get_contents($dir . '/curl.bodies'))));
$report = $bodies ? json_decode(end($bodies), true) : null;
check('a command result was reported', is_array($report) && ($report['command_id'] ?? 0) === 77, implode("\n", $bodies));
if (is_array($report)) {
    $decoded = base64_decode((string)$report['result'], true);
    check('the result is base64 the server can decode', $decoded !== false
        && strpos($decoded, 'hello-from-pfsense') !== false && strpos($decoded, 'second line') !== false, (string)$decoded);
    check('status completed', ($report['status'] ?? '') === 'completed');
}
check('commands run under timeout --foreground (a reaping timeout killed policy recovery timers)',
      str_starts_with(trim((string)@file_get_contents($dir . '/bin/timeout.args')), '--foreground 300 sh -c'), (string)@file_get_contents($dir . '/bin/timeout.args'));

// --- speed test and latency (1.0.6) -----------------------------------------
// Until 1.0.6 the manager's "run_speedtest" word ran as a shell command ("run_speedtest: not found") and was reported
// as completed, and no check-in carried latency_stats, so the pfSense firewall showed neither.
$st = $dir . '/speedtest_fns.sh';
shell_exec(sprintf('sed -n %s %s | sed %s > %s', escapeshellarg('/^latency_stats()/,/^run_queued_commands()/p'), escapeshellarg($agent), escapeshellarg('$d'), escapeshellarg($st)));
check('speed test and latency functions extracted', filesize($st) > 2000 && str_contains((string)file_get_contents($st), 'run_speedtest()'));
$stPrelude = $prelude . "AGENT_DIR={$dir}/agentdir\nOPNMGR_OOKLA_BIN={$dir}/agentdir/bin/speedtest\n. {$st}\n";
$stRun = function (string $body) use ($dir, $stPrelude): string {
    file_put_contents($dir . '/run.sh', $stPrelude . $body);
    return (string)shell_exec('PATH=' . escapeshellarg($dir . '/bin') . ':/usr/bin:/bin sh ' . escapeshellarg($dir . '/run.sh') . ' 2>&1');
};
file_put_contents($dir . '/bin/ping', "#!/bin/sh\necho \"\$*\" >> {$dir}/ping.args\ncase \"\$*\" in *manager.test*) [ -f {$dir}/ping.manager.down ] && exit 2 ;; esac\n"
    . "case \"\$*\" in *1.1.1.1*) v=20.000 ;; *8.8.8.8*) v=10.000 ;; *) v=0.447 ;; esac\necho \"round-trip min/avg/max/stddev = 0.1/\$v/0.9/0.1 ms\"\n");
chmod($dir . '/bin/ping', 0700);
$lat = json_decode(trim($stRun('latency_stats')), true);
check('latency: the round trip to the manager, as the OPNsense agent reports it', is_array($lat) && ($lat['average_latency'] ?? null) == 0.447 && ($lat['target3'] ?? '') === 'manager.test', json_encode($lat));
touch($dir . '/ping.manager.down');
$lat = json_decode(trim($stRun('latency_stats')), true);
check('latency: when the manager does not answer ICMP, the average of 8.8.8.8 and 1.1.1.1', is_array($lat) && (float)($lat['average_latency'] ?? 0) === 15.0, json_encode($lat));
unlink($dir . '/ping.manager.down');
check('every check-in carries latency_stats', str_contains($src, 'latency=$(latency_stats)') && str_contains($src, '$d["latency_stats"]=$l'));

$ooklaOut = "{\"type\":\"log\",\"message\":\"ok\"}\n" . json_encode(['type' => 'result', 'ping' => ['latency' => 0.41, 'jitter' => 0.03],
    'download' => ['bandwidth' => 281976873], 'upload' => ['bandwidth' => 284476769], 'packetLoss' => 0,
    'server' => ['id' => 69174, 'name' => 'Fiber <x>', 'location' => 'Jacksonville, FL'], 'result' => ['url' => 'https://www.speedtest.net/result/c/abc']]);
file_put_contents($dir . '/ookla.json', $ooklaOut);
$o = json_decode(trim($stRun('"$PHP" -r "$OOKLA_PARSE" < ' . escapeshellarg($dir . '/ookla.json'))), true);
check('Ookla result: bytes per second to Mbps, the fields the manager stores', is_array($o) && $o['download_mbps'] === 2255 && $o['upload_mbps'] === 2275
      && $o['ping_ms'] == 0.41 && $o['engine'] === 'ookla' && $o['server'] === 'OOKLA-Fiber <x> (Jacksonville, FL) #69174', json_encode($o));
file_put_contents($dir . '/ookla.json', "Error: [0] Cannot open socket\n");
$o = json_decode(trim($stRun('"$PHP" -r "$OOKLA_PARSE" < ' . escapeshellarg($dir . '/ookla.json'))), true);
check('a failed Ookla run reports an error, not zeros', is_array($o) && str_contains($o['error'] ?? '', 'Cannot open socket') && !isset($o['download_mbps']), json_encode($o));
file_put_contents($dir . '/bin/fetch', "#!/bin/sh\necho \"\$*\" >> {$dir}/fetch.args\nexit 1\n");
chmod($dir . '/bin/fetch', 0700);
$o = json_decode(trim($stRun('run_speedtest engine=ookla')), true);
check('no CLI and no download: an honest error', ($o['error'] ?? '') === 'Ookla CLI unavailable: download failed', json_encode($o));
check('the CLI comes only from the pinned Ookla URL', str_contains((string)@file_get_contents($dir . '/fetch.args'), 'https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-freebsd13-x86_64.pkg'));
check('both checksums are pinned', str_contains($src, 'OOKLA_PKG_SHA256="23b20119066df5b08c4f3a8920334ccaab0783780f9b2494629394d1ef33e6f8"')
      && str_contains($src, 'OOKLA_BIN_SHA256="a3a65ac2a40ab28061af3fa803afabe8f3a3d58bf3fc58041c2c1be84dd43997"'));
$o = json_decode(trim($stRun('( PATH=' . $dir . '/bin; run_speedtest streams=4 duration=5 )')), true);   // no iperf3 on the PATH
check('iperf3 not installed: it says so and points at the Ookla engine (nothing is installed)', str_contains($o['error'] ?? '', 'choose the Ookla engine'), json_encode($o));
check('the agent never installs packages', !preg_match('/pkg\s+install/', $src));

@unlink($dir . '/curl.bodies');
$pwn = $dir . '/pwned';
$queued = json_encode(['success' => true, 'queued_commands' => [['id' => 78, 'command' => 'run_speedtest engine=ookla ; touch ' . $pwn . ' $(touch ' . $pwn . '2) * `touch ' . $pwn . '3`']]]);
$stRun('run_queued_commands ' . escapeshellarg($queued));
$bodies = array_values(array_filter(explode("\n", (string)@file_get_contents($dir . '/curl.bodies'))));
$report = $bodies ? json_decode(end($bodies), true) : null;
$res = is_array($report) ? (string)base64_decode((string)$report['result'], true) : '';
check('run_speedtest is handled by the agent, never run as shell', !file_exists($pwn) && !file_exists($pwn . '2') && !file_exists($pwn . '3') && str_contains($res, 'Ookla CLI unavailable') && !str_contains($res, 'not found'), $res);
check('a failed speed test is reported as failed', ($report['status'] ?? '') === 'failed', json_encode($report));

// --- emergency blocks survive filter reloads (1.0.7) ---------------------------
// pfSense empties the OPNMGR_EMERGENCY table on every filter reload; each check-in sets it to the unexpired entries
// of the list and drops expired lines.
$em = $dir . '/emergency_fns.sh';
shell_exec(sprintf('sed -n %s %s > %s', escapeshellarg('/^EMERGENCY_LIST=/,/^}/p'), escapeshellarg($agent), escapeshellarg($em)));
check('emergency re-apply extracted', str_contains((string)@file_get_contents($em), 'emergency_reapply()'));
check('the agent re-applies after every check-in', str_contains($src, "write_status\n        emergency_reapply"));
file_put_contents($dir . '/bin/pfctl', "#!/bin/sh\necho \"\$*\" >> {$dir}/pfctl.args\n"
    . "case \"\$*\" in *'-T show'*) [ -f {$dir}/table.loaded ] || exit 1; exit 0 ;; esac\n"
    . "case \"\$*\" in *'-T replace -f '*) f=\$(echo \"\$*\" | sed 's/.*-f //'); cp \"\$f\" {$dir}/table.now ;; *'-T flush'*) : > {$dir}/table.now ;; esac\nexit 0\n");
chmod($dir . '/bin/pfctl', 0700);
$now = time();
$list = $dir . '/emergency.list';
$emRun = function () use ($dir, $prelude, $em, $list): string {
    file_put_contents($dir . '/run.sh', $prelude . "EMERGENCY_LIST_OVERRIDE=1\n. {$em}\nEMERGENCY_LIST={$list}\nemergency_reapply\n");
    return (string)shell_exec('PATH=' . escapeshellarg($dir . '/bin') . ':/usr/bin:/bin sh ' . escapeshellarg($dir . '/run.sh') . ' 2>&1');
};
file_put_contents($list, "203.0.113.9/32 0 id=1\n198.51.100.0/24 " . ($now + 3600) . " id=2\n192.0.2.5/32 " . ($now - 60) . " id=3\n"
    . "bad;rm -rf / 0 id=4\n203.0.113.9/32 " . ($now + 60) . " id=5\n");
@unlink($dir . '/pfctl.args'); @unlink($dir . '/table.now');
$emRun();
check('no table loaded (no profile with emergency blocking): nothing is changed', !is_file($dir . '/table.now') && str_contains((string)file_get_contents($list), '192.0.2.5/32'));
touch($dir . '/table.loaded');
$emRun();
$tbl = array_values(array_filter(explode("\n", (string)@file_get_contents($dir . '/table.now'))));
check('the table is set to exactly the unexpired addresses, once each', $tbl === ['198.51.100.0/24', '203.0.113.9/32'], implode(',', $tbl));
$kept = (string)file_get_contents($list);
check('expired and malformed lines are dropped from the list; the rest is kept', !str_contains($kept, '192.0.2.5/32') && !str_contains($kept, 'rm -rf') && substr_count($kept, "\n") === 3, $kept);
file_put_contents($list, "192.0.2.5/32 " . ($now - 5) . " id=3\n");
$emRun();
check('when everything has expired the table is emptied', (string)@file_get_contents($dir . '/table.now') === '' && str_contains((string)file_get_contents($dir . '/pfctl.args'), '-T flush'));

// --- quick check-ins after commands (1.0.8) -----------------------------------
// A push is a chain of steps that each need a check-in; after commands the agent checks in every FOLLOWUP_DELAY
// seconds until FOLLOWUP_WINDOW pass without a command, bounded by FOLLOWUP_CAP, and failures always back off.
$fs = $dir . '/followup_fns.sh';
shell_exec(sprintf('sed -n %s %s > %s', escapeshellarg('/^plan_next_sleep()/,/^}/p'), escapeshellarg($agent), escapeshellarg($fs)));
preg_match_all('/^(FOLLOWUP_[A-Z]+)=(\d+)$/m', $src, $fm);
$fv = array_combine($fm[1], array_map('intval', $fm[2]));
check('follow-up settings are declared', isset($fv['FOLLOWUP_DELAY'], $fv['FOLLOWUP_WINDOW'], $fv['FOLLOWUP_CAP']) && $fv['FOLLOWUP_DELAY'] >= 10, json_encode($fv));
check('the main loop sleeps for what plan_next_sleep decides', str_contains($src, "plan_next_sleep\n        sleep \"\$SLEEP_FOR\""));
// Run a sequence of check-ins: each item is "<commands>:<errors>"; returns the sleeps.
$fuRun = function (array $seq) use ($dir, $fs, $fv): array {
    $sh = "CHECKIN_INTERVAL=120\nFOLLOWUP_DELAY={$fv['FOLLOWUP_DELAY']}\nFOLLOWUP_WINDOW={$fv['FOLLOWUP_WINDOW']}\nFOLLOWUP_CAP={$fv['FOLLOWUP_CAP']}\n"
        . ". {$fs}\nfollowups=0\nquiet=\$FOLLOWUP_WINDOW\n";
    foreach ($seq as $step) {
        [$n, $e] = explode(':', $step);
        $sh .= "ncmd={$n}; errors={$e}; plan_next_sleep; echo \$SLEEP_FOR\n";
    }
    file_put_contents($dir . '/fu.sh', $sh);
    return array_map('intval', array_filter(explode("\n", (string)shell_exec('sh ' . escapeshellarg($dir . '/fu.sh') . ' 2>&1')), 'strlen'));
};
$d = $fv['FOLLOWUP_DELAY'];
check('idle check-ins keep the normal interval', $fuRun(['0:0', '0:0', '0:0']) === [120, 120, 120]);
$after = $fuRun(array_merge(['1:0'], array_fill(0, $fv['FOLLOWUP_WINDOW'] + 1, '0:0')));
check('after a command: quick check-ins for the window, then the normal interval',
      $after === array_merge(array_fill(0, $fv['FOLLOWUP_WINDOW'], $d), [120, 120]), implode(',', $after));
$re = $fuRun(['1:0', '0:0', '0:0', '2:0', '0:0']);
check('a new command reopens the window', $re === [$d, $d, $d, $d, $d], implode(',', $re));
$busy = $fuRun(array_fill(0, $fv['FOLLOWUP_CAP'] + 2, '1:0'));
check('a manager that keeps queueing cannot hold the agent in quick check-ins past the cap',
      count(array_filter($busy, fn($x) => $x === $d)) === $fv['FOLLOWUP_CAP'] + 1 && $busy[$fv['FOLLOWUP_CAP']] === 120, implode(',', $busy));
$err = $fuRun(['1:0', '0:2']);
check('a failed check-in backs off instead of retrying quickly', $err === [$d, 120 + 60], implode(',', $err));
check('garbage command counts are treated as none', $fuRun(['x:0']) === [120]);

// --- installer refuses anything that is not pfSense -------------------------
file_put_contents($dir . '/bin/id', "#!/bin/sh\necho 0\n");
chmod($dir . '/bin/id', 0700);
$inst = (string)shell_exec('PATH=' . escapeshellarg($dir . '/bin') . ':/usr/bin:/bin OPNMGR_BASE_URL=https://manager.test sh '
    . escapeshellarg($root . '/downloads/pfsense/install_opnmgr_agent_pfsense.sh') . ' 2>&1; echo "rc=$?"');
check('installer refuses a host without pfSense globals', strpos($inst, 'does not look like pfSense') !== false
    && strpos($inst, 'rc=1') !== false, $inst);
// The URL is checked once the host is known to be pfSense: a fake root (OPNMGR_PREFIX) with pfSense's globals.inc.
@mkdir($dir . '/fakeroot/etc/inc', 0700, true);
file_put_contents($dir . '/fakeroot/etc/inc/globals.inc', "'xml_rootobj' => 'pfsense',\n");
$inst = (string)shell_exec('PATH=' . escapeshellarg($dir . '/bin') . ':/usr/bin:/bin OPNMGR_PREFIX=' . escapeshellarg($dir . '/fakeroot') . ' OPNMGR_BASE_URL=ftp://x sh '
    . escapeshellarg($root . '/downloads/pfsense/install_opnmgr_agent_pfsense.sh') . ' 2>&1');
check('installer refuses a non-http manager URL', strpos($inst, 'must start with https://') !== false, $inst);

// --- collector on a host that is not pfSense --------------------------------
$json = (string)shell_exec(escapeshellarg($php) . ' -f ' . escapeshellarg($root . '/agent/pfsense/opnmgr_collect.php') . ' -- --platform-only 2>/dev/null');
$c = json_decode($json, true);
check('collector emits JSON with a platform block', is_array($c['platform'] ?? null), substr($json, 0, 200));
check('collector reports the pfSense marker false off-pfSense', ($c['platform']['markers']['pfsense_globals'] ?? null) === false);

require_once $root . '/inc/platform/platform.php';
$d = platform_detect(['agent_platform' => $c['platform'] ?? []]);
check('the server does not accept a self-declared pfSense with no markers as high confidence',
    $d['confidence'] !== 'high', json_encode($d));

exec('rm -rf ' . escapeshellarg($dir));

echo "\n{$passed} passed, {$failed} failed\n";
exit($failed === 0 ? 0 : 1);
