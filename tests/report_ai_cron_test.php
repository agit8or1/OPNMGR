<?php
/**
 * A scheduled report with an AI summary, made by the real cron/report_run.php in its own process.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/report_ai_cron_test.php
 *
 * Until 3.148.2 inc/reports/ai.php reached the AI credentials and the redaction through function_exists() guards,
 * and the cron job (the only place summaries are made) loads neither file: every report said "No AI provider is
 * configured" (found on production 2026-12-25). tests/report_jobs_test.php loads both itself, so it could not see
 * this. Here the cron script runs as cron runs it, with a local stand-in for the OpenAI API
 * (OPNMGR_OPENAI_API_URL, defined only in the driver below).
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/crypto.php';
require_once TEST_ROOT . '/tests/lib/cli_jobs.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$tmp = sys_get_temp_dir() . '/opnmgr_report_ai_' . bin2hex(random_bytes(4));
mkdir($tmp . '/mock', 0700, true);
mkdir($tmp . '/storage', 0750, true);
$names = ['report_storage_path', 'report_schedules_enabled', 'report_delivery_enabled', 'report_share_enabled', 'report_ai_enabled',
          'ai_enabled', 'report_ai_monthly_token_budget'];
$in = implode(',', array_fill(0, count($names), '?'));
$q = db()->prepare("SELECT `name`, `value` FROM settings WHERE `name` IN ({$in})");
$q->execute($names);
$savedSettings = $q->fetchAll(PDO::FETCH_KEY_PAIR);
$savedAi = db()->query('SELECT * FROM ai_settings')->fetchAll(PDO::FETCH_ASSOC);
$tables = ['report_deliveries', 'report_shares', 'reports', 'report_jobs', 'report_schedules', 'report_ai_summaries'];
$fwIds = [];
register_shutdown_function(function () use ($tmp, $names, $savedSettings, $savedAi, $tables, &$fwIds) {
    foreach ($tables as $t) { db()->exec("DELETE FROM `{$t}`"); }
    foreach ($fwIds as $id) { db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]); }
    foreach ($names as $n) { db()->prepare('DELETE FROM settings WHERE `name` = ?')->execute([$n]); }
    foreach ($savedSettings as $n => $v) { db()->prepare('INSERT INTO settings (`name`, `value`) VALUES (?, ?)')->execute([$n, $v]); }
    db()->exec('DELETE FROM ai_settings');
    foreach ($savedAi as $r) {
        db()->prepare('INSERT INTO ai_settings (' . implode(',', array_keys($r)) . ') VALUES (' . implode(',', array_fill(0, count($r), '?')) . ')')->execute(array_values($r));
    }
    exec('rm -rf ' . escapeshellarg($tmp));
});

// --- the OpenAI stand-in --------------------------------------------------------------------------------------------
file_put_contents($tmp . '/mock/router.php', <<<'PHP'
<?php
$req = json_decode((string)file_get_contents('php://input'), true) ?: [];
file_put_contents(__DIR__ . '/log.jsonl', json_encode($req) . "\n", FILE_APPEND | LOCK_EX);
header('Content-Type: application/json');
echo json_encode(['choices' => [['message' => ['content' => 'The fleet was monitored throughout the reporting period.']]],
                  'usage' => ['prompt_tokens' => 120, 'completion_tokens' => 12, 'total_tokens' => 132]]);
PHP);
$srv = null;
$port = 0;
for ($try = 0; $try < 5 && $srv === null; $try++) {
    $port = random_int(20000, 40000);
    $p = proc_open([PHP_BINARY, '-S', "127.0.0.1:{$port}", $tmp . '/mock/router.php'],
        [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, $tmp . '/mock');
    for ($i = 0; $i < 50; $i++) {
        $fp = @fsockopen('127.0.0.1', $port);
        if ($fp) { fclose($fp); $srv = $p; break; }
        usleep(100000);
    }
    if ($srv === null && is_resource($p)) { proc_terminate($p); }
}
register_shutdown_function(function () use (&$srv) { if (is_resource($srv)) { proc_terminate($srv); } });
T::ok($srv !== null, 'the simulated OpenAI API is listening on 127.0.0.1');

// The cron job as cron runs it, except that the OpenAI URL points at the stand-in.
$driver = $tmp . '/report_run_driver.php';
file_put_contents($driver, "<?php\n"
    . 'define(\'OPNMGR_OPENAI_API_URL\', ' . var_export("http://127.0.0.1:{$port}/v1/chat/completions", true) . ");\n"
    . '$argv = [' . var_export(TEST_ROOT . '/cron/report_run.php', true) . ", '--verbose'];\n"
    . 'require ' . var_export(TEST_ROOT . '/cron/report_run.php', true) . ";\n");

// --- fixtures ---------------------------------------------------------------------------------------------------------
foreach ($tables as $t) { db()->exec("DELETE FROM `{$t}`"); }
$set = function (string $n, string $v) {
    db()->prepare('INSERT INTO settings (`name`, `value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)')->execute([$n, $v]);
};
$set('report_storage_path', $tmp . '/storage');
foreach (['report_schedules_enabled', 'report_ai_enabled', 'ai_enabled'] as $k) { $set($k, '1'); }
$set('report_delivery_enabled', '0');
$set('report_share_enabled', '0');
$set('report_ai_monthly_token_budget', '200000');
db()->exec('DELETE FROM ai_settings');
db()->prepare('INSERT INTO ai_settings (provider, api_key, model, is_active) VALUES (?, ?, ?, 1)')
    ->execute(['openai', opnmgr_encrypt('sk-test-not-real'), 'gpt-5.4']);
db()->prepare("INSERT INTO firewalls (hostname, ip_address, hardware_id, status, last_checkin) VALUES (?, '198.51.100.77', ?, 'online', NOW())")
    ->execute(['__rai-secret-host.example', bin2hex(random_bytes(8))]);
$fwIds[] = (int)db()->lastInsertId();
$schedule = function () {
    db()->prepare("INSERT INTO report_schedules (name, report_type, scope_id, customer_id, cadence, run_day, run_hour, sections, include_ai, deliver, next_run_at, created_by, enabled)
                   VALUES ('__rai fleet', 'fleet', NULL, NULL, 'weekly', 1, 6, NULL, 1, 0, DATE_SUB(NOW(), INTERVAL 1 MINUTE), 'tester', 1)")->execute();
};

T::group('A due schedule with an AI summary, through cron/report_run.php');
$schedule();
$r = job_run($driver);
T::ok($r['code'] === 0 && str_contains($r['out'], 'jobs processed=1 ok=1'), 'the cron job makes the report' . ($r['code'] === 0 ? '' : ': ' . $r['out'] . $r['err']));
$rep = db()->query('SELECT id, ai_status, snapshot_json FROM reports ORDER BY id DESC LIMIT 1')->fetch(PDO::FETCH_ASSOC) ?: [];
$snap = json_decode((string)($rep['snapshot_json'] ?? ''), true) ?: [];
T::eq('ok', $rep['ai_status'] ?? null, 'the report has its AI summary (it said "No AI provider is configured")' . (($rep['ai_status'] ?? '') === 'ok' ? '' : ': ' . json_encode($snap['ai'] ?? null)));
T::eq('The fleet was monitored throughout the reporting period.', $snap['ai']['narrative'] ?? null, 'the narrative is the provider\'s reply');
$sum = db()->query('SELECT provider, model, status, prompt_tokens, completion_tokens FROM report_ai_summaries ORDER BY id DESC LIMIT 1')->fetch(PDO::FETCH_ASSOC) ?: [];
T::ok(($sum['provider'] ?? '') === 'openai' && ($sum['model'] ?? '') === 'gpt-5.4' && ($sum['status'] ?? '') === 'ok' && (int)($sum['prompt_tokens'] ?? 0) === 120,
      'the configured provider and model were used, and the usage was recorded');
$reqs = array_map(fn($l) => json_decode($l, true), @file($tmp . '/mock/log.jsonl', FILE_IGNORE_NEW_LINES) ?: []);
$body = json_encode($reqs);
T::eq(1, count($reqs), 'exactly one request reached the provider');
T::ok(($reqs[0]['max_completion_tokens'] ?? null) === 600 && ($reqs[0]['model'] ?? '') === 'gpt-5.4', 'with the summary\'s token limit (600) and the configured model');
T::ok(str_contains($body, 'FACTS') && !str_contains($body, '__rai-secret-host') && !str_contains($body, '198.51.100.77'),
      'only the aggregated facts are sent: no firewall name or address');

T::group('Identical facts are served from the cache');
db()->exec('DELETE FROM report_jobs');
db()->exec('DELETE FROM report_schedules');
@unlink($tmp . '/mock/log.jsonl');
$schedule();
$r = job_run($driver);
$rep2 = db()->query('SELECT ai_status FROM reports ORDER BY id DESC LIMIT 1')->fetchColumn();
T::ok($r['code'] === 0 && $rep2 === 'ok' && !is_file($tmp . '/mock/log.jsonl'), 'a second identical report reuses the stored summary without a request');

T::group('Wiring');
$ai = (string)file_get_contents(TEST_ROOT . '/inc/reports/ai.php');
T::ok(!str_contains($ai, "function_exists('ai_redact_text')") && !str_contains($ai, "function_exists('get_active_ai_credentials')"),
      'redaction and the credentials are required, not optional');

exit(T::summary());
