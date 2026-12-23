<?php
/**
 * pfSense agent 1.0.5: the status the agent records, and the dashboard widget and Status: OPNManager Agent page that
 * show it on the firewall.
 *
 * The agent's write_status() is extracted and run; opnmgr_status.php reads a fixture tree (OPNMGR_STATUS_ROOT); the
 * widget and page run against stubs of pfSense's guiconfig.inc / head.inc / foot.inc. No pfSense device and no
 * database are involved.
 *
 *   php tests/pfsense_status_page_test.php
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

$root = dirname(__DIR__);
$src = $root . '/agent/pfsense';
$agent = (string)file_get_contents("{$src}/opnmgr_agent.sh");
$dir = sys_get_temp_dir() . '/opnmgr-pfstatus-test-' . getmypid();
@mkdir($dir, 0700, true);
register_shutdown_function(fn() => shell_exec('rm -rf ' . escapeshellarg($dir)));
$put = function (string $path, string $data) { @mkdir(dirname($path), 0700, true); file_put_contents($path, $data); };

// ---------------------------------------------------------------------------------------------------------------------
// The agent records each check-in
// ---------------------------------------------------------------------------------------------------------------------
check('agent 1.0.5 or later (the status file)', (bool)preg_match('/^AGENT_VERSION="1\.0\.([5-9]|[1-9][0-9])"$/m', $agent));
check('the agent writes the status after every check-in, success or failure',
    (bool)preg_match('/log_message "Check-in failed:[^\n]*\n(?:[^\n]*\n){0,3}\s*fi\n\s*write_status\n/', $agent));
$helpers = "{$dir}/helpers.sh";
shell_exec(sprintf("sed -n '/^agent_tmp()/p;/^write_status()/,/^}/p' %s > %s", escapeshellarg("{$src}/opnmgr_agent.sh"), escapeshellarg($helpers)));
check('write_status extracted', str_contains((string)file_get_contents($helpers), 'mv -f "$_st" "$STATUS_FILE"'));
preg_match('/^LAST_OK=\$\(sed .*$/m', $agent, $lastOkLine);
preg_match('/^\s*LAST_ERR_MSG=.*$/m', $agent, $errLine);
check('the agent keeps the last success across restarts and sanitises the error', isset($lastOkLine[0], $errLine[0]));

@mkdir("{$dir}/state", 0700);
$run = function (string $body) use ($dir, $helpers): string {
    file_put_contents("{$dir}/run.sh", "AGENT_STATE_DIR={$dir}/state\nSTATUS_FILE={$dir}/state/status\n. {$helpers}\n" . $body);
    return (string)shell_exec('PATH=/usr/bin:/bin sh ' . escapeshellarg("{$dir}/run.sh") . ' 2>&1');
};
$run("LAST_OK=1797990000; errors=0; CHECKIN_INTERVAL=120; LAST_ERR_AT=''; LAST_ERR_MSG=''; SERVER_URL=https://manager.test\nwrite_status\n");
$st = (string)@file_get_contents("{$dir}/state/status");
check('a successful check-in is recorded', str_contains($st, "last_success=1797990000\n") && str_contains($st, "consecutive_failures=0\n")
    && str_contains($st, "interval=120\n") && str_contains($st, "server=https://manager.test\n") && preg_match('/^last_attempt=\d{10}$/m', $st) === 1, $st);
check('written whole and renamed into place: no temporary file left', glob("{$dir}/state/tmp.*") === []);
$restart = $run($lastOkLine[0] . "\necho \"\$LAST_OK\"\n");
check('a restarted agent keeps the last success from the file', trim($restart) === '1797990000', $restart);

// A failure: the manager's reply goes into the file, cut and on one line, never executed.
$marker = "{$dir}/pwned";
$resp = "<html>\n\$(touch {$marker})\r\n`touch {$marker}` " . str_repeat('x', 400);
$run('resp=' . escapeshellarg($resp) . "\n" . trim($errLine[0]) . "\nLAST_ERR_AT=1797990100; errors=3; CHECKIN_INTERVAL=120; SERVER_URL=https://manager.test\nwrite_status\n");
$st = (string)@file_get_contents("{$dir}/state/status");
preg_match('/^last_error_message=(.*)$/m', $st, $em);
check('a failure is recorded with the manager\'s reply on one line, at most 200 characters',
    isset($em[1]) && strlen($em[1]) <= 200 && str_contains($em[1], '<html>') && !str_contains($st, "\r") && substr_count($st, "\n") === 8, $st);
check('the reply is data: nothing in it runs', !file_exists($marker));
check('consecutive failures are recorded', str_contains($st, "consecutive_failures=3\n") && str_contains($st, "last_error=1797990100\n"));

// ---------------------------------------------------------------------------------------------------------------------
// opnmgr_status.php reads the agent's files
// ---------------------------------------------------------------------------------------------------------------------
require "{$src}/opnmgr_status.php";
$fx = "{$dir}/fw";
$put("{$fx}/usr/local/opnmgr/opnmgr_agent.sh", "#!/bin/sh\nAGENT_VERSION=\"1.0.5\"\n");
$put("{$fx}/usr/local/etc/opnmgr_agent.conf", "SERVER_URL=\"https://manager.test\"\nVERIFY_SSL=0\nENROLL_TOKEN=\"" . str_repeat('ab', 32) . "\"\nSERVER_URL_EXTRA=\$(reboot)\n");
$put("{$fx}/usr/local/etc/opnmanager_hardware_id", str_repeat('0f', 16) . "\n");
$put("{$fx}/var/run/opnmgr_agent.pid", getmypid() . "\n");
$put("{$fx}/var/run/opnmgr_agent.child.pid", "4242\n");
$now = time();
$put("{$fx}/var/db/opnmgr_agent/status", "last_attempt={$now}\nlast_success=" . ($now - 30) . "\nconsecutive_failures=0\ninterval=120\n"
    . "last_error=\nlast_error_message=\nserver=https://manager.test\npid=1\nlast_success_evil=\$(id)\nconsecutive_failures=\$(id)\n");
$put("{$fx}/var/log/opnmgr_agent.log", implode("\n", array_map(fn($i) => "2026-12-22 10:00:00 [1.0.5] line {$i}", range(1, 100))) . "\n");
putenv("OPNMGR_STATUS_ROOT={$fx}");
$s = opnmgr_agent_status(60);
check('version, manager, certificate setting and hardware id', $s['installed'] && $s['version'] === '1.0.5' && $s['server'] === 'https://manager.test'
    && $s['verify_ssl'] === false && $s['hardware_id'] === str_repeat('0f', 16), json_encode($s));
check('a configured enrolment key is reported as pending, never returned', $s['enroll_pending'] === true && !$s['enrolled']
    && !str_contains(json_encode($s), str_repeat('ab', 32)));
check('running: the supervisor pid is alive; the agent pid is shown', $s['running'] && $s['pid'] === 4242);
check('check-in times and interval from the status file', $s['last_success'] === $now - 30 && $s['last_attempt'] === $now && $s['interval'] === 120);
check('a non-numeric value never replaces a number (the file is parsed, never sourced)', $s['consecutive_failures'] === 0);
check('the log: its last 60 lines', count($s['log']) === 60 && str_ends_with($s['log'][59], 'line 100') && str_ends_with($s['log'][0], 'line 41'));
check('waiting for enrolment while no API key exists', opnmgr_agent_health($s) === ['warning', 'Waiting for enrolment']);
$put("{$fx}/usr/local/etc/opnmanager_api_key", 'KEY');
$s = opnmgr_agent_status();
check('enrolled once the API key exists; connected after a recent check-in', $s['enrolled'] && opnmgr_agent_health($s) === ['success', 'Connected'] && $s['log'] === []);
$s['last_success'] = $now - 3600;
check('late after three missed intervals', opnmgr_agent_health($s)[0] === 'warning' && str_contains(opnmgr_agent_health($s)[1], '60 min ago'));
$s['consecutive_failures'] = 4;
check('failing check-ins are an error', opnmgr_agent_health($s) === ['danger', 'Check-ins are failing (4 in a row)']);
$put("{$fx}/var/run/opnmgr_agent.pid", "999999\n");
check('a dead supervisor is "not running"', !opnmgr_agent_status()['running'] && opnmgr_agent_health(opnmgr_agent_status()) === ['danger', 'The agent is not running']);
putenv("OPNMGR_STATUS_ROOT={$dir}/empty");
check('nothing installed', opnmgr_agent_health(opnmgr_agent_status()) === ['danger', 'The agent is not installed'] && opnmgr_agent_status()['version'] === '');
check('times read as "never" or an age', opnmgr_agent_when(0, $now) === 'never' && str_ends_with(opnmgr_agent_when($now - 90, $now), '(90 s ago)'));

// ---------------------------------------------------------------------------------------------------------------------
// The widget and the page, against stubs of pfSense's GUI includes
// ---------------------------------------------------------------------------------------------------------------------
$gui = "{$dir}/gui";
$put("{$gui}/guiconfig.inc", "<?php if (!function_exists('gettext')) { function gettext(\$s) { return \$s; } }\n"
    . "function print_info_box(\$m, \$c = 'info', \$b = true) { return '<div class=\"alert alert-' . \$c . '\">' . \$m . '</div>'; }\n");
$put("{$gui}/head.inc", "<?php echo '<html><title>' . htmlspecialchars(implode(': ', \$pgtitle)) . '</title><body>';\n");
$put("{$gui}/foot.inc", "<?php echo '</body></html>';\n");
$evil = '<script>alert(1)</script>';
putenv("OPNMGR_STATUS_ROOT={$fx}");
$put("{$fx}/var/run/opnmgr_agent.pid", getmypid() . "\n");
$put("{$fx}/var/db/opnmgr_agent/status", "last_attempt={$now}\nlast_success=" . ($now - 900) . "\nconsecutive_failures=2\ninterval=120\nlast_error={$now}\nlast_error_message={$evil}\n");
file_put_contents("{$fx}/var/log/opnmgr_agent.log", "2026-12-22 10:00:00 [1.0.5] Check-in failed: {$evil}\n", FILE_APPEND);
$render = function (string $file) use ($src, $gui, $dir): string {
    $code = str_replace(['/usr/local/opnmgr/opnmgr_status.php', '/usr/local/www/widgets/include/opnmanager_agent.inc'],
                        ["{$src}/opnmgr_status.php", "{$src}/opnmanager_agent.inc"], (string)file_get_contents("{$src}/{$file}"));
    file_put_contents("{$dir}/render.php", $code);
    return (string)shell_exec(escapeshellarg(PHP_BINARY) . ' -d include_path=' . escapeshellarg($gui) . ' ' . escapeshellarg("{$dir}/render.php") . ' 2>&1');
};
$w = $render('opnmanager_agent.widget.php');
check('the widget renders the state, version, manager host and last check-in', str_contains($w, 'Check-ins are failing (2 in a row)') && str_contains($w, '1.0.5 (running)')
    && str_contains($w, '<td>manager.test</td>') && str_contains($w, '(15 min ago)') && !preg_match('/(Warning|Fatal|Notice|Deprecated):/', $w), $w);
check('the widget escapes the manager\'s reply', str_contains($w, '&lt;script&gt;alert(1)&lt;/script&gt;') && !str_contains($w, $evil));
$p = $render('status_opnmanager_agent.php');
check('the page renders: title, state, every field and the log', str_contains($p, '<title>Status: OPNManager Agent</title>') && str_contains($p, 'alert-danger')
    && str_contains($p, 'Hardware ID') && str_contains($p, '(certificate not verified)') && str_contains($p, 'line 100')
    && !preg_match('/(Warning|Fatal|Notice|Deprecated):/', $p), substr($p, 0, 600));
check('the page escapes the reply and the log', substr_count($p, '&lt;script&gt;alert(1)&lt;/script&gt;') === 2 && !str_contains($p, $evil));
check('the page never shows the enrolment key', !str_contains($p, str_repeat('ab', 32)) && !str_contains($w, str_repeat('ab', 32)));

// Read-only by construction, and covered by its own pfSense privilege.
$pageSrc = '';
foreach (['opnmgr_status.php', 'opnmanager_agent.widget.php', 'opnmanager_agent.inc', 'status_opnmanager_agent.php'] as $f) {
    $pageSrc .= (string)file_get_contents("{$src}/{$f}");
}
check('the page files write nothing and run nothing (no config write, exec, file writes, POST handling)',
    !preg_match('/write_config|config_set_path|mwexec|shell_exec|\bexec\(|passthru|proc_open|popen|system\(|file_put_contents|unlink|\$_POST|\$_GET|\$_REQUEST/', $pageSrc));
check('the page declares its privilege', str_contains($pageSrc, '##|*IDENT=page-status-opnmanager-agent') && str_contains($pageSrc, '##|*MATCH=status_opnmanager_agent.php*'));
check('the widget title and link', str_contains($pageSrc, '$opnmanager_agent_title = gettext("OPNManager Agent")') && str_contains($pageSrc, '$opnmanager_agent_title_link = "status_opnmanager_agent.php"'));

echo "\n{$passed} passed, {$failed} failed\n";
exit($failed === 0 ? 0 : 1);
