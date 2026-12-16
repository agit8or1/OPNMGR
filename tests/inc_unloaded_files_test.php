<?php
/**
 * Library files under inc/ that no suite loaded before (docs/COVERAGE_GAPS.md, "other inc/" and "enrolment"):
 * inc/enrollment_key.php, inc/ssh_options.php, inc/opnsense_api.php, inc/agent_scheduler.php, inc/doc_auto_update.php,
 * inc/ai_scan_widget.php and the two retired includes inc/sidebar.php and inc/navigation.php.
 *
 * Nothing here touches the host's real key directory or known_hosts: both have overrides (OPNMGR_KEY_DIR, the
 * OPNMGR_KNOWN_HOSTS constant) pointed at a temporary directory. OPNsenseAPI talks to a local php -S endpoint.
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_covint && DB_NAME=opnsense_fw_test_covint php tests/inc_unloaded_files_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "refusing: not a test database\n");
    exit(2);
}

$tmp = sys_get_temp_dir() . '/opn_incu_' . bin2hex(random_bytes(4));
mkdir($tmp, 0700);
$errLog = $tmp . '/php_error.log';
ini_set('error_log', $errLog);
$made = ['firewalls' => [], 'change_log' => 0, 'bugs' => [], 'todos' => [], 'ai_settings' => [], 'platform_versions' => []];
$changeLogMax = (int)db()->query('SELECT COALESCE(MAX(id), 0) FROM change_log')->fetchColumn();
register_shutdown_function(function () use (&$made, $tmp, $changeLogMax) {
    exec('rm -rf ' . escapeshellarg($tmp));
    try {
        db()->prepare('DELETE FROM change_log WHERE id > ?')->execute([$changeLogMax]);
        foreach (['bugs', 'todos', 'ai_settings', 'platform_versions'] as $t) {
            foreach ($made[$t] as $id) { db()->prepare("DELETE FROM {$t} WHERE id = ?")->execute([$id]); }
        }
        foreach ($made['firewalls'] as $id) {
            db()->prepare('DELETE FROM ai_scan_reports WHERE firewall_id = ?')->execute([$id]);
            db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
        }
    } catch (Throwable $e) {
        fwrite(STDERR, 'cleanup: ' . $e->getMessage() . "\n");
    }
});
function incu_log_since(int $offset): string { global $errLog; clearstatcache(); return (string)@file_get_contents($errLog, false, null, $offset); }
function incu_log_size(): int { global $errLog; clearstatcache(); return is_file($errLog) ? (int)filesize($errLog) : 0; }
function incu_fw(string $host): int {
    global $made;
    db()->prepare('INSERT INTO firewalls (hostname, ip_address, hardware_id, status) VALUES (?, "198.51.100.71", ?, "online")')->execute([$host, md5($host . random_bytes(4))]);
    return $made['firewalls'][] = (int)db()->lastInsertId();
}

// =================================================================================================================
T::group('inc/enrollment_key.php: the installation\'s own enrollment key');
require_once TEST_ROOT . '/inc/enrollment_key.php';
$keyDir = $tmp . '/keys';
mkdir($keyDir, 0700);
putenv('OPNMGR_KEY_DIR=' . $keyDir . '/');
T::eq($keyDir, opnmgr_enrollment_key_dir(), 'OPNMGR_KEY_DIR wins, trailing slash removed');
$pub = opnmgr_enrollment_public_key();
T::ok(preg_match('#^ssh-ed25519 [A-Za-z0-9+/=]+ opnmgr-enrollment$#', $pub) === 1, 'first use generates an ed25519 key labelled opnmgr-enrollment');
T::eq('0600', substr(sprintf('%o', fileperms($keyDir . '/opnmgr_enrollment')), -4), 'the private key is 0600');
T::eq($pub, opnmgr_enrollment_public_key(), 'the second call returns the same key, nothing regenerated');
// A half-written pair (empty public key) is replaced, not trusted.
file_put_contents($keyDir . '/opnmgr_enrollment.pub', "\n");
$pub2 = opnmgr_enrollment_public_key();
T::ok($pub2 !== '' && $pub2 !== $pub && str_starts_with($pub2, 'ssh-ed25519 '), 'an empty public key file is replaced by a fresh pair');
$ro = $tmp . '/ro';
mkdir($ro, 0500);
putenv('OPNMGR_KEY_DIR=' . $ro);
if (is_writable($ro)) {
    echo "  SKIP  unwritable key directory: running as root, every directory is writable\n";
} else {
    $off = incu_log_size();
    T::eq('', opnmgr_enrollment_public_key(), 'an unwritable key directory yields no key (callers refuse to enroll)');
    T::ok(str_contains(incu_log_since($off), 'enrollment key directory is not writable'), 'and says why in the error log');
}
putenv('OPNMGR_KEY_DIR=' . $tmp . '/does-not-exist');
T::eq('', opnmgr_enrollment_public_key(), 'a missing key directory yields no key');
putenv('OPNMGR_KEY_DIR');
chmod($ro, 0700);

// =================================================================================================================
T::group('inc/ssh_options.php: host key policy');
define('OPNMGR_KNOWN_HOSTS', $tmp . '/opnmgr/known_hosts');
require_once TEST_ROOT . '/inc/ssh_options.php';
$opts = opnmgr_ssh_options();
T::ok(str_contains($opts, '-o StrictHostKeyChecking=accept-new') && !str_contains($opts, 'StrictHostKeyChecking=no'), 'unknown hosts are accepted once, changed keys refused (never "no")');
T::ok(str_contains($opts, '-o BatchMode=yes'), 'never prompts');
T::ok(is_file(OPNMGR_KNOWN_HOSTS) && str_contains($opts, '-o UserKnownHostsFile=' . escapeshellarg(OPNMGR_KNOWN_HOSTS)), 'the managed known_hosts file is created and used');
T::eq('0640', substr(sprintf('%o', fileperms(OPNMGR_KNOWN_HOSTS)), -4), 'known_hosts is 0640');
T::ok(str_ends_with(opnmgr_ssh_options(['-o ConnectTimeout=5']), ' -o ConnectTimeout=5'), 'extra options are appended');
T::ok(!opnmgr_host_key_pinned('192.0.2.10'), 'a host not in known_hosts is not pinned');
$hostKey = trim((string)file_get_contents($keyDir . '/opnmgr_enrollment.pub'));
[$kt, $kb] = explode(' ', $hostKey);
file_put_contents(OPNMGR_KNOWN_HOSTS, "192.0.2.10 {$kt} {$kb}\n");
T::ok(opnmgr_host_key_pinned('192.0.2.10'), 'a host with a known_hosts entry is pinned');
T::ok(!opnmgr_host_key_pinned('192.0.2.11'), 'and only that host');
T::ok(!opnmgr_host_key_pinned("192.0.2.10'; touch {$tmp}/pwned; '"), 'a hostile host string is passed as one argument');
T::ok(!file_exists($tmp . '/pwned'), 'and runs nothing');
chmod(OPNMGR_KNOWN_HOSTS, 0000);
$readable = is_readable(OPNMGR_KNOWN_HOSTS);
T::ok($readable || (opnmgr_known_hosts_file() === '' && !str_contains(opnmgr_ssh_options(), 'UserKnownHostsFile')),
    'an unreadable known_hosts falls back to the ssh default instead of failing');
chmod(OPNMGR_KNOWN_HOSTS, 0640);

// =================================================================================================================
T::group('inc/opnsense_api.php: the firmware API client');
require_once TEST_ROOT . '/inc/opnsense_api.php';
$mock = $tmp . '/fwapi';
mkdir($mock);
file_put_contents($mock . '/router.php', <<<'PHP'
<?php
$uri = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
file_put_contents(__DIR__ . '/log.jsonl', json_encode(['path' => $uri, 'method' => $_SERVER['REQUEST_METHOD'],
    'auth' => $_SERVER['HTTP_AUTHORIZATION'] ?? '', 'body' => file_get_contents('php://input')]) . "\n", FILE_APPEND | LOCK_EX);
header('Content-Type: application/json');
$mode = trim((string)@file_get_contents(__DIR__ . '/mode'));
if ($mode === 'http500') { http_response_code(500); echo '{"status":"error"}'; exit; }
if ($mode === 'notjson') { echo '<html>login</html>'; exit; }
if ($uri === '/api/core/firmware/reboot' && $_SERVER['REQUEST_METHOD'] === 'GET') { echo $mode === 'noflag' ? '{}' : '{"reboot_required":true}'; exit; }
echo json_encode(['status' => 'ok', 'path' => $uri]);
PHP);
// A free port from the kernel (a random one can be taken on a busy runner), up to 20 s to start (the coverage job
// runs it under pcov), and its stderr kept: if it never answers, say so once with the reason instead of failing
// every check below with NULL.
$apiPort = (function () { $s = stream_socket_server('tcp://127.0.0.1:0'); $n = (int)substr(strrchr(stream_socket_get_name($s, false), ':'), 1); fclose($s); return $n; })();
$apiErr = $mock . '/server.err';
$apiSrv = proc_open([PHP_BINARY, '-S', "127.0.0.1:$apiPort", $mock . '/router.php'], [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', $apiErr, 'w']], $p, $mock);
register_shutdown_function(fn() => proc_terminate($apiSrv));
$apiUp = false;
for ($i = 0; $i < 200 && !$apiUp; $i++) { $apiUp = (bool)@fsockopen('127.0.0.1', $apiPort, $e, $es, 0.1); if (!$apiUp) { usleep(100000); } }
T::ok($apiUp, 'the stand-in firmware API server started' . ($apiUp ? '' : ': ' . trim((string)@file_get_contents($apiErr))));
$apiLog = function () use ($mock): array { $r = array_map(fn($l) => json_decode($l, true), @file($mock . '/log.jsonl', FILE_IGNORE_NEW_LINES) ?: []); @unlink($mock . '/log.jsonl'); return $r; };
$apiMode = fn(string $m) => file_put_contents($mock . '/mode', $m);

$c = new OPNsenseAPI("http://127.0.0.1:$apiPort/", 'ipg-key', 'ipg-secret');
$r = $c->checkUpdates();
$l = $apiLog();
T::eq('/api/core/firmware/check', $r['path'] ?? null, 'checkUpdates calls /api/core/firmware/check (trailing slash on the host is tolerated)');
T::ok(count($l) === 1 && $l[0]['method'] === 'GET' && $l[0]['auth'] === 'Basic ' . base64_encode('ipg-key:ipg-secret'), 'with HTTP basic auth from the API key and secret');
T::eq('/api/core/firmware/status', $c->getFirmwareStatus()['path'] ?? null, 'getFirmwareStatus calls /api/core/firmware/status');
T::eq('/api/core/firmware/info', $c->getSystemInfo()['path'] ?? null, 'getSystemInfo calls /api/core/firmware/info');
$apiLog();
$c->updateFirmware();
$c->upgradeFirmware();
$l = $apiLog();
T::ok(count($l) === 2 && $l[0]['method'] === 'POST' && json_decode($l[0]['body'], true) === ['type' => 'update'] && json_decode($l[1]['body'], true) === ['type' => 'upgrade'],
    'updateFirmware / upgradeFirmware POST {"type":"update"} / {"type":"upgrade"}');
T::eq(true, $c->isRebootRequired(), 'isRebootRequired reads reboot_required');
$apiMode('noflag');
T::eq(false, $c->isRebootRequired(), 'a missing reboot_required means no reboot');
$apiMode('');
$apiLog();
T::eq('/api/core/firmware/reboot', $c->reboot()['path'] ?? null, 'reboot POSTs to /api/core/firmware/reboot');
T::eq('POST', $apiLog()[0]['method'] ?? null, 'as a POST');
$apiMode('http500');
$off = incu_log_size();
T::eq(false, $c->checkUpdates(), 'an HTTP error answers false');
T::ok(str_contains(incu_log_since($off), 'HTTP error: 500'), 'and is logged with the status');
$apiMode('notjson');
T::eq(false, $c->getFirmwareStatus(), 'a non-JSON answer (a login page) answers false');
$apiMode('');
$dead = new OPNsenseAPI('http://127.0.0.1:1', 'k', 's');
$off = incu_log_size();
T::eq(false, $dead->getSystemInfo(), 'an unreachable firewall answers false instead of throwing');
T::ok(str_contains(incu_log_since($off), 'cURL error'), 'and logs the transport error');
foreach ([$dead->updateFirmware(), $dead->isRebootRequired(), $dead->reboot()] as $v) { T::eq(false, $v, 'every call fails closed when unreachable'); }
$prop = (new ReflectionClass(OPNsenseAPI::class))->getProperty('verify_ssl');
T::eq(false, $prop->getValue($c), 'certificate verification is off by default (firewall certificates are not connectivity)');

// =================================================================================================================
T::group('inc/agent_scheduler.php: staggered speed tests');
require_once TEST_ROOT . '/inc/agent_scheduler.php';
$f1 = incu_fw('__incu_fw1__');
$f2 = incu_fw('__incu_fw2__');
$s = new AgentScheduler(db());
$sched = $s->getSpeedtestSchedule();
$m1 = abs(crc32('speedtest_' . $f1)) % 60;
T::ok(isset($sched[$f1], $sched[$f2]), 'every firewall gets a schedule');
T::eq([sprintf('06:%02d', $m1), sprintf('18:%02d', $m1)], array_column($sched[$f1]['times'], 'time'), 'two runs a day, 12 hours apart, at a per-firewall minute');
T::eq($sched[$f1], (new AgentScheduler(db()))->getSpeedtestSchedule()[$f1], 'the minute is deterministic (same on every call)');
$cfg = $s->getSpeedtestConfigForAgent($f2);
T::ok($cfg['enabled'] === true && $cfg['firewall_id'] === $f2 && $cfg['timezone'] === 'UTC' && $cfg['data_endpoint'] === '/api/agent_speedtest_result.php'
    && $cfg['scheduled_times'] === $sched[$f2]['times'], 'agent config carries the firewall\'s own times and the result endpoint');
T::eq(['error' => 'Firewall not found'], $s->getSpeedtestConfigForAgent(987654321), 'an unknown firewall gets an error, not a schedule');
$ping = $s->getPingConfiguration();
T::ok($ping['ping_count'] === 4 && $ping['data_endpoint'] === '/api/agent_ping_data.php', 'ping protocol: 4 pings, posted to agent_ping_data');
// A connection whose server has gone away: every statement fails with a PDOException.
$broken = new class extends PDO {
    public function __construct() {}
    public function prepare(string $query, array $options = []): PDOStatement|false { throw new PDOException('SQLSTATE[HY000]: General error: 2006 MySQL server has gone away'); }
};
$off = incu_log_size();
T::eq(['error' => 'Internal server error'], (new AgentScheduler($broken))->getSpeedtestSchedule(), 'a database error is answered generically, not leaked');
T::ok(str_contains(incu_log_since($off), 'gone away'), 'and the cause is logged');

// =================================================================================================================
T::group('inc/doc_auto_update.php: documentation change records');
require_once TEST_ROOT . '/inc/doc_auto_update.php';
$clRows = fn() => db()->query('SELECT * FROM change_log WHERE id > ' . $changeLogMax . ' ORDER BY id')->fetchAll(PDO::FETCH_ASSOC);
$_SESSION['username'] = 'incu-doc';
T::eq(true, log_documentation_update('Manual note', 'Explained the incu fixture'), 'a documentation update is recorded');
$row = $clRows()[0] ?? null;
T::ok($row && $row['title'] === 'Manual note' && $row['description'] === 'Explained the incu fixture' && $row['component'] === 'documentation' && $row['author'] === 'incu-doc',
    'with title, description, component and the signed-in user as author');
T::eq('dev', $row['version'] ?? null, 'without a development version it is filed under "dev"');
db()->prepare("INSERT INTO platform_versions (version, release_date, status) VALUES ('99.1.0', CURDATE(), 'development')")->execute();
$made['platform_versions'][] = (int)db()->lastInsertId();
log_documentation_update('Second', 'With a version', 'explicit-author');
$rows = $clRows();
T::ok(end($rows)['version'] === '99.1.0' && end($rows)['author'] === 'explicit-author', 'otherwise under the current development version, with an explicit author');
db()->prepare("INSERT INTO bugs (title, severity, status, component, resolved_at) VALUES ('incu crash', 'high', 'resolved', 'ui', NOW())")->execute();
$bug = $made['bugs'][] = (int)db()->lastInsertId();
db()->prepare("INSERT INTO todos (title, status, component, completed_at) VALUES ('incu feature', 'completed', 'api', NOW())")->execute();
$todo = $made['todos'][] = (int)db()->lastInsertId();
T::eq(true, update_changelog_for_bug($bug), 'a resolved bug is documented');
T::ok(str_contains(end($clRows())['description'] ?? '', 'high severity bug: incu crash (ui)'), 'naming its severity, title and component');
T::eq(false, update_changelog_for_bug(987654321), 'an unknown bug documents nothing');
T::eq(true, update_features_documentation($todo), 'a completed feature is documented');
T::ok(str_contains(end($clRows())['description'] ?? '', 'incu feature (api)'), 'naming the feature and component');
T::eq(false, update_features_documentation(987654321), 'an unknown feature documents nothing');
T::eq(true, regenerate_documentation(), 'a regeneration is recorded');
T::eq('Documentation Regenerated', end($clRows())['title'] ?? null, 'under its own title');
$n = count($clRows());
on_version_management_change('bug_resolved', 'bug', $bug);
on_version_management_change('todo_completed', 'todo', $todo);
on_version_management_change('version_released', 'version', 1);
on_version_management_change('renamed', 'todo', $todo);
$rows = $clRows();
T::eq($n + 4, count($rows), 'each version-management hook records one entry');
T::ok(str_contains(end($rows)['description'], 'Version management change: renamed on todo #' . $todo), 'an unknown action is recorded as a general update');
$n = count($rows);
T::eq(true, scheduled_documentation_update(), 'the scheduled run succeeds');
T::eq($n + 3, count($clRows()), 'it records a summary plus one entry per bug or feature finished in the last day');
db()->prepare('UPDATE bugs SET resolved_at = DATE_SUB(NOW(), INTERVAL 3 DAY) WHERE id = ?')->execute([$bug]);
db()->prepare('UPDATE todos SET completed_at = DATE_SUB(NOW(), INTERVAL 3 DAY) WHERE id = ?')->execute([$todo]);
$n = count($clRows());
scheduled_documentation_update();
T::eq($n, count($clRows()), 'older changes are not documented again');

// =================================================================================================================
T::group('inc/ai_scan_widget.php: firewall page widget');
$fwAi = incu_fw('__incu_ai__');
db()->prepare("INSERT INTO ai_settings (provider, api_key, model, is_active) VALUES ('incu<prov>', 'sk-incu-not-real', 'model \"x\"', 1), ('incu-off', 'k', 'm', 0)")->execute();
$aiId = (int)db()->lastInsertId();
array_push($made['ai_settings'], $aiId, $aiId + 1);
require_once TEST_ROOT . '/inc/csp.php';
$render = function ($firewall_id): string { ob_start(); include TEST_ROOT . '/inc/ai_scan_widget.php'; return (string)ob_get_clean(); };
$html = $render($fwAi);
T::ok(str_contains($html, 'id="aiScanOpenBtn" data-firewall-id="' . $fwAi . '"') && !str_contains($html, 'Last Scan:'), 'a firewall with no scan: the Run button, no last-scan line');
T::ok(str_contains($html, 'Incu&lt;prov&gt; (model &quot;x&quot;)') && !str_contains($html, 'incu-off'), 'only active providers are offered, escaped');
T::ok(!str_contains($html, 'sk-incu-not-real'), 'a provider API key never reaches the page');
db()->prepare("INSERT INTO ai_scan_reports (firewall_id, provider, overall_grade, security_score, created_at) VALUES (?, 'incu', '<B>', 73, '2026-11-02 10:00:00')")->execute([$fwAi]);
$rep = (int)db()->lastInsertId();
$html = $render($fwAi);
T::ok(str_contains($html, 'Last Scan:</strong> Nov 2, 2026') && str_contains($html, '&lt;B&gt;') && str_contains($html, '73/100')
    && str_contains($html, '/ai_reports.php?report_id=' . $rep), 'the last scan shows date, escaped grade, score and a report link');
$html = $render("1);alert(document.domain);//");
T::ok(!str_contains($html, 'alert(document.domain)'), 'a non-numeric firewall id is not written into the Run button');

// =================================================================================================================
T::group('Retired includes render nothing');
foreach (['inc/sidebar.php', 'inc/navigation.php'] as $f) {
    ob_start(); include TEST_ROOT . '/' . $f; $o = (string)ob_get_clean();
    T::eq('', $o, "{$f} renders nothing (kept so an old include does not fail)");
}

exit(T::summary());
