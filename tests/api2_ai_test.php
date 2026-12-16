<?php
/**
 * api/ coverage, second pass: the AI configuration scan (api/ai_scan.php) and the AI settings endpoints.
 *
 * Run with: tests/lib/make_test_db.sh opnsense_fw_test && DB_NAME=opnsense_fw_test php tests/api2_ai_test.php
 *
 * api/ai_scan.php only runs its web entry point outside the CLI (scripts/run_auto_scans.php includes it for its
 * functions), so the scan itself is driven here in-process: prompt building and redaction, response parsing and
 * false-positive filtering, the provider call against a local stand-in model server (Ollama protocol, 127.0.0.1),
 * and every early exit of opnmgr_run_ai_scan(). The hosted providers (OpenAI, Anthropic, Gemini) have fixed URLs
 * and are never called. The settings endpoints are driven through the request runner with real sessions.
 */

require_once __DIR__ . '/lib/api2_fixtures.php';
require_once TEST_ROOT . '/api/ai_scan.php';

$admin    = api_fx_user('admin');
$tech     = api_fx_user('technician');
$readonly = api_fx_user('readonly');
$custA    = api_fx_customer('ai-a');
$custB    = api_fx_customer('ai-b');
$scoped   = api_fx_user('technician');
api2_scope($scoped, [$custA]);
$fwA = api_fx_firewall('ai-a', $custA);
$fwB = api_fx_firewall('ai-b', $custB);
foreach ([$fwA, $fwB] as $fw) {
    api_fx_on_cleanup('DELETE f FROM ai_scan_findings f JOIN ai_scan_reports r ON r.id = f.report_id WHERE r.firewall_id = ?', [$fw['id']]);
    api_fx_on_cleanup('DELETE l FROM log_analysis_results l JOIN ai_scan_reports r ON r.id = l.report_id WHERE r.firewall_id = ?', [$fw['id']]);
    api_fx_on_cleanup('DELETE FROM ai_scan_reports WHERE firewall_id = ?', [$fw['id']]);
    api_fx_on_cleanup('DELETE FROM config_snapshots WHERE firewall_id = ?', [$fw['id']]);
    api_fx_on_cleanup('DELETE FROM firewall_ai_settings WHERE firewall_id = ?', [$fw['id']]);
}
// ai_settings is global: keep what the database held and put it back.
$savedAi = db()->query('SELECT * FROM ai_settings')->fetchAll(PDO::FETCH_ASSOC);
db()->exec('DELETE FROM ai_settings');
register_shutdown_function(function () use ($savedAi) {
    db()->exec('DELETE FROM ai_settings');
    foreach ($savedAi as $row) {
        $cols = array_keys($row);
        db()->prepare('INSERT INTO ai_settings (`' . implode('`,`', $cols) . '`) VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')->execute(array_values($row));
    }
});

// A stand-in model server speaking the Ollama protocol. The model name picks the answer.
$model = api2_http_stub(<<<'PHP'
$in = json_decode((string)file_get_contents('php://input'), true) ?: [];
header('Content-Type: application/json');
if ($_SERVER['REQUEST_URI'] === '/api/tags') {
    if (is_file(__DIR__ . '/tags-fail')) { http_response_code(500); echo json_encode(['error' => ['message' => 'model store offline']]); return true; }
    if (is_file(__DIR__ . '/tags-empty')) { echo json_encode(['models' => []]); return true; }
    echo json_encode(['models' => [['name' => 'mistral:7b'], ['name' => 'Llama3:8b'], ['name' => 'mistral:7b'], ['model' => 'codellama']]]);
    return true;
}
$report = ['grade' => 'B+', 'score' => 82, 'risk_level' => 'medium', 'summary' => 'Sound rule set.',
    'concerns' => "Log retention is short\nAdmin GUI reachable from any source",
    'recommendations' => ['Restrict the GUI to the management network', 'Enable two-factor login'],
    'improvements' => [],
    'findings' => [
        ['category' => 'Exposure', 'severity' => 'high', 'title' => 'GUI open to any', 'description' => 'wan pass any -> (self):443',
         'recommendation' => 'Limit the source', 'affected_rules' => ['wan | pass TCP any -> (self):443 | GUI']],
        ['category' => 'Logging', 'severity' => 'low', 'title' => 'Log retention', 'description' => 'log retention looks short'],
        ['category' => 'Agent', 'severity' => 'low', 'title' => 'Agent version', 'description' => 'OPNManager agent is not the latest'],
        ['category' => 'Gateway', 'severity' => 'medium', 'title' => 'Alternate gateway lacks failover monitoring', 'description' => 'no monitor IP', 'affected_rules' => []],
    ]];
$answer = match ($in['model'] ?? '') {
    'json'   => json_encode($report),
    'fenced' => "Here is the report:\n```json\n" . json_encode($report) . "\n```",
    'text'   => "Overall grade: C-\nSecurity score: 61\nRisk: high\n\nSummary: several services are exposed\n\nConcerns: the GUI is public",
    default  => '',
};
echo json_encode(['response' => $answer]);
return true;
PHP);

// ---------------------------------------------------------------------------------------------------------------------
T::group('ai_scan: prompt building redacts before anything leaves');
$hashSecret = '$2y$10$apicovSECRETbcrypthashvalue0123456789abcdefghijk';
$pskSecret  = 'apicov-psk-' . bin2hex(random_bytes(6));
$xml = '<?xml version="1.0"?><opnsense><system><hostname>edge</hostname><user><name>root</name><password>' . $hashSecret
     . '</password></user><ssh><permitrootlogin>1</permitrootlogin></ssh></system><ipsec><phase1><pre-shared-key>' . $pskSecret
     . '</pre-shared-key></phase1></ipsec><filter><rule><type>pass</type><interface>wan</interface><protocol>tcp</protocol>'
     . '<source><any/></source><destination><network>(self)</network><port>443</port></destination><descr>GUI</descr></rule></filter></opnsense>';
$fwRow = ['id' => $fwA['id'], 'hostname' => 'edge.example.com', 'ip_address' => '198.51.100.20', 'agent_version' => LATEST_AGENT_VERSION];
$cfg = ['version' => '25.7', 'config_xml' => $xml];
$auditBefore = api_max_audit_id();
$prompt = buildAnalysisPrompt($cfg, $fwRow, 'config_only');
T::ok(api_leaks_none($prompt, [$hashSecret, $pskSecret]), 'password hash and IPsec pre-shared key are not in the prompt');
T::ok(str_contains($prompt, 'edge.example.com (198.51.100.20)') && str_contains($prompt, 'OPNsense Version: 25.7'), 'firewall identity and version are stated');
T::ok(str_contains($prompt, 'Up to Date'), 'the current agent version is called up to date');
T::ok(!str_contains($prompt, 'LOG FILE ANALYSIS'), 'a configuration-only scan sends no log section');
T::ok(str_contains($prompt, '<permitrootlogin>1</permitrootlogin>'), 'non-secret settings the analysis needs are kept');
T::eq(1, (int)api2_val("SELECT COUNT(*) FROM audit_log WHERE id > ? AND action = 'ai.config.redacted' AND firewall_id = ?", [$auditBefore, $fwA['id']]), 'the redaction is audited against the firewall');
$old = buildAnalysisPrompt($cfg, ['agent_version' => '0.0.1'] + $fwRow, 'config_only');
T::ok(str_contains($old, '(Update available: ' . LATEST_AGENT_VERSION . ')'), 'an old agent: the update is named');
$unknown = buildAnalysisPrompt($cfg, array_diff_key($fwRow, ['agent_version' => 1]), 'config_only');
T::ok(str_contains($unknown, 'Agent Version: Unknown') && !str_contains($unknown, 'Update available'), 'no agent version: Unknown, no update claim');
$withLogs = buildAnalysisPrompt($cfg, $fwRow, 'config_with_logs', ['filter' => "block in on wan from 192.0.2.7\nblock in on wan from 192.0.2.8", 'system' => 'Log not available', 'resolver' => '']);
T::ok(str_contains($withLogs, 'LOG FILE ANALYSIS') && str_contains($withLogs, '192.0.2.7'), 'logs are included when requested');
T::ok(str_contains($withLogs, 'active_threats (array)'), 'and the answer is asked to report threats');
T::ok(!str_contains($withLogs, 'Log not available'), 'a missing log is skipped, not sent');
$threw = null;
try {
    buildAnalysisPrompt(['version' => 'x', 'config_xml' => '<opnsense><unclosed>'], $fwRow, 'config_only');
} catch (RuntimeException $e) {
    $threw = $e->getMessage();
}
T::ok($threw !== null && str_starts_with($threw, 'Configuration could not be redacted'), 'an unparseable configuration is refused, never sent raw');

// ---------------------------------------------------------------------------------------------------------------------
T::group('ai_scan: response parsing and false-positive filtering');
$report = json_decode(json_encode([
    'grade' => 'A-', 'score' => 90, 'risk_level' => 'low', 'summary' => 'ok',
    'concerns' => "log retention is short\nSSH open to any\n\nopnmanager agent update pending",
    'recommendations' => "Check agent version\nRestrict SSH",
    'improvements' => ['Enable IDS', 'Enable 2FA'],
    'nested' => ['a' => ['x' => 1]],
    'empty' => [],
    'findings' => [
        ['title' => 'SSH open to any', 'description' => 'port 22 from any', 'affected_rules' => ['wan | pass TCP any -> (self):22 | SSH', 'lan | pass any']],
        ['title' => 'Log availability', 'description' => 'x'],
        ['title' => 'Agent outdated', 'description' => 'monitoring agent should be updated'],
        ['title' => 'Designated management VLAN is not isolated', 'description' => 'vlan 10', 'affected_rules' => ''],
    ],
]), true);
$p = parseAIResponse(json_encode($report));
$titles = array_column($p['findings'], 'title');
T::eq(['SSH open to any', 'Designated management VLAN is not isolated'], $titles, 'log-retention and agent-version findings are dropped, real ones kept (whole-phrase match)');
T::eq("• wan | pass TCP any -> (self):22 | SSH\n• lan | pass any", $p['findings'][0]['affected_rules'], 'affected rules become one bullet per citation');
T::eq('N/A', $p['findings'][1]['affected_rules'], 'empty affected rules read N/A');
T::eq('SSH open to any', $p['concerns'], 'concerns lose filtered and blank lines only');
T::eq('Restrict SSH', $p['recommendations'], 'recommendations are filtered the same way');
T::eq("• Enable IDS\n• Enable 2FA", $p['improvements'], 'a list becomes bullets');
T::eq('', $p['empty'], 'an empty list becomes an empty string');
T::eq(['a' => ['x' => 1]], $p['nested'], 'a nested map is kept in shape');
$fenced = parseAIResponse("Sure:\n```json\n" . json_encode(['grade' => 'C', 'score' => 50, 'risk_level' => 'high', 'findings' => []]) . "\n```");
T::eq('C', $fenced['grade'], 'a JSON answer wrapped in a markdown fence is unwrapped');
$text = parseAIResponse("Grade: D+\nScore: 44\nRisk: CRITICAL\n\nSummary: exposed GUI\n\nConcerns: none");
T::eq(['D+', 44, 'critical', 'exposed GUI'], [$text['grade'], $text['score'], $text['risk_level'], $text['summary']], 'a prose answer: grade, score, risk and summary are extracted');
T::eq(1, count($text['findings']), 'and a single review finding stands in for structured findings');
$none = parseAIResponse('nothing useful');
T::eq(['B', 75, 'medium', ''], [$none['grade'], $none['score'], $none['risk_level'], $none['summary']], 'nothing recognisable: the documented defaults');

T::group('ai_scan: report sections as text');
T::eq('', report_section_text(null), 'null: empty');
T::eq('plain', report_section_text('plain'), 'a string is kept');
T::eq('42', report_section_text(42), 'a number becomes text');
T::eq('', report_section_text(new stdClass()), 'an object: empty, never "Object"');
T::eq("- one\nTitle: two", report_section_text(['one', 'title' => 'two', '  ']), 'scalars: bullets, keys capitalised, blanks dropped');
T::eq("- Severity: high\n  Evidence: a, b", report_section_text([['severity' => 'high', 'evidence' => ['a', '', 'b'], 'impact' => ' ']]), 'a list of objects is written out, never "Array"');
T::eq('x', formatArrayToString('x'), 'formatArrayToString passes a string through');
T::eq("• k: v", formatArrayToString(['k' => 'v']), 'and labels keyed entries');
record_token_usage(['prompt' => '10', 'completion' => 5]);
T::eq(['prompt' => 10, 'completion' => 5, 'total' => null], last_token_usage(), 'token usage is recorded as integers, missing as null');

// ---------------------------------------------------------------------------------------------------------------------
T::group('ai_scan: provider call (local Ollama stand-in)');
// Since 3.125.0 an Ollama endpoint on loopback or the LAN needs the administrator's opt-in (the SSRF guard): turn it
// on, as an installation with a local Ollama does. Restored by the fixture cleanup.
api_fx_setting('ai_ollama_allow_private', '1');
$ollama = ['provider' => 'ollama', 'api_key' => $model['url'], 'model' => 'json'];
$a = performAIAnalysis($ollama, $cfg, $fwRow, 'config_only');
T::eq(['B+', 82, 'medium'], [$a['grade'], $a['score'], $a['risk_level']], 'the model answer is parsed');
T::eq(['GUI open to any', 'Alternate gateway lacks failover monitoring'], array_column($a['findings'], 'title'), 'filtered findings only');
$reqs = api2_http_requests($model);
$last = end($reqs);
$sent = json_decode((string)$last['body'], true);
T::ok($last['uri'] === '/api/generate' && ($sent['stream'] ?? null) === false && $sent['model'] === 'json', 'one non-streaming generate request for the configured model');
T::ok(api_leaks_none((string)$last['body'], [$hashSecret, $pskSecret]), 'the request on the wire carries no credential material');
$a = performAIAnalysis(['model' => 'fenced'] + $ollama, $cfg, $fwRow, 'config_only');
T::eq('B+', $a['grade'], 'a fenced answer is parsed too');
$a = performAIAnalysis(['model' => 'text'] + $ollama, $cfg, $fwRow, 'config_only');
T::eq(['C-', 61, 'high'], [$a['grade'], $a['score'], $a['risk_level']], 'a prose answer falls back to extraction');
$encrypted = ['api_key' => opnmgr_encrypt($model['url'])] + $ollama;
$a = performAIAnalysis($encrypted, $cfg, $fwRow, 'config_only');
T::eq('B+', $a['grade'], 'an encrypted stored endpoint is decrypted before use');
$threw = null;
try {
    performAIAnalysis(['provider' => 'hal9000'] + $ollama, $cfg, $fwRow, 'config_only');
} catch (Exception $e) {
    $threw = $e->getMessage();
}
T::eq('Unsupported AI provider: hal9000', $threw, 'an unknown provider is refused');

// ---------------------------------------------------------------------------------------------------------------------
T::group('ai_scan: hosted providers fail closed when unreachable (no request leaves this host)');
// The hosted providers have fixed https URLs. libcurl honours https_proxy, so pointing it at a closed local port
// makes every such request fail at the first hop. That is proven first with a name that cannot resolve: if the proxy
// were ignored, the probe would fail on DNS instead, and the provider calls are skipped rather than risk a request.
$savedProxy = getenv('https_proxy');
putenv('https_proxy=http://127.0.0.1:1');
$probe = curl_init('https://apicov-probe.invalid/');
curl_setopt_array($probe, [CURLOPT_RETURNTRANSFER => true, CURLOPT_CONNECTTIMEOUT => 3, CURLOPT_TIMEOUT => 5]);
curl_exec($probe);
$probeErr = curl_error($probe);
curl_close($probe);
$proxied = str_contains($probeErr, '127.0.0.1') || stripos($probeErr, 'proxy') !== false;
T::ok($proxied, 'the closed local proxy is in the path (' . $probeErr . ')');
if ($proxied) {
    foreach (['openai' => 'OpenAI API error: HTTP 0', 'anthropic' => 'Anthropic API error: HTTP 0', 'google' => 'Google Gemini API error: HTTP 0'] as $prov => $want) {
        $threw = null;
        $apiKey = 'apicov-key-' . $prov . '-' . bin2hex(random_bytes(4));
        try {
            performAIAnalysis(['provider' => $prov, 'api_key' => opnmgr_encrypt($apiKey), 'model' => 'm'], $cfg, $fwRow, 'config_only');
        } catch (Exception $e) {
            $threw = $e->getMessage();
        }
        T::ok($threw !== null && str_starts_with($threw, $want), "{$prov}: an unreachable provider is an error, not an empty report");
        T::ok($threw === null || !str_contains($threw, $apiKey), "{$prov}: the error does not carry the API key");
    }
}
$savedProxy === false ? putenv('https_proxy') : putenv('https_proxy=' . $savedProxy);
$g = gemini_build_request('k-123', 'gemini 2.5/pro', 'p');
T::ok(!str_contains($g['url'], 'k-123') && in_array('x-goog-api-key: k-123', $g['headers'], true) && str_contains($g['url'], 'gemini%202.5%2Fpro'), 'Gemini: the key travels in a header, never the URL; the model is path-encoded');
// An unreachable model is an error, like the hosted providers (it used to come back as an empty answer and a made-up
// neutral "B" grade). opnmgr_run_ai_scan() catches it and records the scan as failed.
$threw = null;
try {
    performAIAnalysis(['provider' => 'ollama', 'api_key' => 'http://127.0.0.1:1', 'model' => 'json'], $cfg, $fwRow, 'config_only');
} catch (Throwable $e) {
    $threw = $e->getMessage();
}
T::ok($threw !== null && str_contains($threw, 'Ollama request failed'), 'an unreachable local model is an error, not a made-up grade');

// ---------------------------------------------------------------------------------------------------------------------
T::group('ai_scan: opnmgr_run_ai_scan early exits');
api_fx_setting('ai_enabled', '1');
$r = opnmgr_run_ai_scan(2000000000);
T::ok($r['success'] === false && $r['error'] === 'Internal server error', 'an unknown firewall: a generic error, no detail');
$r = opnmgr_run_ai_scan($fwA['id']);
T::ok($r['success'] === false && $r['error'] === 'Internal server error', 'no active provider: refused');
db()->prepare("INSERT INTO ai_settings (provider, api_key, model, is_active) VALUES ('ollama', ?, 'json', 1)")->execute([opnmgr_encrypt($model['url'])]);
db()->prepare("INSERT INTO firewall_agents (firewall_id, agent_version, agent_type, status) VALUES (?, '1.9.3', 'primary', 'online')")->execute([$fwA['id']]);
api_fx_setting('ai_enabled', '0');
$r = opnmgr_run_ai_scan($fwA['id']);
T::ok($r['http_code'] === 403 && $r['settings_url'] === '/ai_settings.php' && str_contains($r['error'], 'disabled'), 'AI switched off: 403 naming where to switch it on');
api_fx_setting('ai_enabled', '1');
$r = opnmgr_run_ai_scan($fwA['id'], 'config_only', 'anthropic');
T::ok($r['success'] === false, 'a named provider that is not active is refused');
// Under test there is never a key in /etc/opnmgr/keys for a fixture firewall, so the configuration cannot be fetched.
$requestsBefore = count(api2_http_requests($model));
$r = opnmgr_run_ai_scan($fwA['id'], 'config_only', 'ollama');
T::ok($r['success'] === false && $r['error'] === 'Internal server error', 'configuration not fetched: refused');
T::eq($requestsBefore, count(api2_http_requests($model)), 'and nothing was sent to the model');
T::eq(0, (int)api2_val('SELECT COUNT(*) FROM ai_scan_reports WHERE firewall_id = ?', [$fwA['id']]), 'no report row is written for a failed scan');

T::group('ai_scan: fetching configuration and logs');
T::eq(null, fetchFirewallConfig(['id' => $fwA['id'], 'hostname' => 'h', 'ip_address' => '', 'wan_ip' => '0.0.0.0']), 'no usable address: no fetch');
T::eq(null, fetchFirewallConfig(['id' => 2000000000, 'hostname' => 'h', 'ip_address' => '0.0.0.0', 'wan_ip' => '198.51.100.21']), 'falls back to the WAN address, but no key: no fetch');
T::eq([], fetchFirewallLogs(['id' => $fwA['id'], 'hostname' => 'h', 'ip_address' => null, 'wan_ip' => '']), 'logs: no usable address, nothing');
T::eq([], fetchFirewallLogs(['id' => 2000000000, 'hostname' => 'h', 'ip_address' => '198.51.100.21', 'wan_ip' => '']), 'logs: no key, nothing');

// ---------------------------------------------------------------------------------------------------------------------
T::group('ai_models.php: listing from the local model server');
putenv('OLLAMA_HOST=' . $model['url'] . '/');
$r = api_req('api/ai_models.php', $admin, ['json' => ['provider' => 'ollama']]);
T::eq(['success' => true, 'models' => ['codellama', 'Llama3:8b', 'mistral:7b'], 'count' => 3], $r['json'], 'model ids are de-duplicated and sorted naturally, case-insensitively');
touch($model['dir'] . '/tags-fail');
$r = api_req('api/ai_models.php', $admin, ['json' => ['provider' => 'ollama']]);
T::eq('Provider refused: model store offline', $r['json']['error'] ?? null, 'a refusal carries the provider message');
unlink($model['dir'] . '/tags-fail');
touch($model['dir'] . '/tags-empty');
$r = api_req('api/ai_models.php', $admin, ['json' => ['provider' => 'ollama']]);
T::eq('The provider returned no models.', $r['json']['error'] ?? null, 'an empty list is reported, not shown as success');
putenv('OLLAMA_HOST');

// ---------------------------------------------------------------------------------------------------------------------
T::group('save_ai_settings.php');
$r = api_req('api/save_ai_settings.php', null, ['json' => ['firewall_id' => $fwA['id']]]);
T::ok($r['status'] === 401 || $r['status'] === 302, 'anonymous: refused');
$r = api_req('api/save_ai_settings.php', $readonly, ['json' => ['firewall_id' => $fwA['id'], 'auto_scan_enabled' => 1]]);
T::eq(403, $r['status'], 'read-only: 403 (firewall.manage)');
$r = api_req('api/save_ai_settings.php', $admin, ['json' => ['firewall_id' => $fwA['id'], 'csrf' => 'bad']]);
T::ok($r['status'] === 403 && ($r['json']['success'] ?? true) === false, 'wrong CSRF token: 403');
T::eq(0, (int)api2_val('SELECT COUNT(*) FROM firewall_ai_settings WHERE firewall_id = ?', [$fwA['id']]), 'nothing saved without a token');
$r = api_req('api/save_ai_settings.php', $admin, ['json' => ['firewall_id' => 0]]);
T::ok($r['status'] === 400 && ($r['json']['error'] ?? '') === 'Firewall ID required', 'no firewall: 400');
$r = api_req('api/save_ai_settings.php', $admin, ['json' => ['firewall_id' => $fwA['id'], 'scan_frequency' => 'hourly']]);
T::ok($r['status'] === 400 && ($r['json']['error'] ?? '') === 'Invalid scan frequency', 'unknown frequency: 400');
$r = api_req('api/save_ai_settings.php', $admin, ['json' => ['firewall_id' => $fwA['id'], 'preferred_provider' => str_repeat('x', 80)]]);
T::ok($r['status'] === 400 && ($r['json']['error'] ?? '') === 'Invalid provider', 'a provider that is not one the scan supports: 400');
$r = api_req('api/save_ai_settings.php', $scoped, ['json' => ['firewall_id' => $fwB['id'], 'auto_scan_enabled' => 1]]);
$missing = api_req('api/save_ai_settings.php', $scoped, ['json' => ['firewall_id' => 2000000000, 'auto_scan_enabled' => 1]]);
T::ok($r['status'] === 404 && $r['body'] === $missing['body'], 'another customer\'s firewall: the same 404 as a missing one');
$r = api_req('api/save_ai_settings.php', $scoped, ['json' => ['firewall_id' => $fwA['id'], 'auto_scan_enabled' => 1, 'include_logs' => 1, 'scan_frequency' => 'daily', 'preferred_provider' => 'ollama']]);
$row = db()->query('SELECT * FROM firewall_ai_settings WHERE firewall_id = ' . $fwA['id'])->fetch(PDO::FETCH_ASSOC);
T::ok(($r['json']['success'] ?? false) === true && $row && (int)$row['auto_scan_enabled'] === 1 && $row['scan_type'] === 'config_with_logs' && $row['preferred_provider'] === 'ollama', 'an in-scope technician saves: logs mean a config_with_logs scan');
$next = strtotime((string)$row['next_scan_at']);
T::ok($next > time() + 86000 && $next < time() + 86800, 'daily: the next scan is a day out');
$r = api_req('api/save_ai_settings.php', $admin, ['json' => ['firewall_id' => $fwA['id'], 'auto_scan_enabled' => 0, 'scan_frequency' => 'monthly', 'preferred_provider' => '']]);
$row = db()->query('SELECT * FROM firewall_ai_settings WHERE firewall_id = ' . $fwA['id'])->fetch(PDO::FETCH_ASSOC);
T::ok($r['json']['next_scan_at'] === null && $row['next_scan_at'] === null && $row['preferred_provider'] === null && $row['scan_type'] === 'config_only', 'switching auto scan off clears the schedule; an empty provider is stored as none');
T::eq(1, (int)api2_val('SELECT COUNT(*) FROM firewall_ai_settings WHERE firewall_id = ?', [$fwA['id']]), 'saving again updates the one row');
// The firewall page's "Google Gemini" option sends "gemini"; the scan only knows the provider as "google".
$r = api_req('api/save_ai_settings.php', $admin, ['json' => ['firewall_id' => $fwA['id'], 'scan_frequency' => 'monthly', 'preferred_provider' => 'gemini']]);
T::ok(($r['json']['success'] ?? false) === true && api2_val('SELECT preferred_provider FROM firewall_ai_settings WHERE firewall_id = ?', [$fwA['id']]) === 'google', '"gemini" is stored as the provider the scan calls, "google"');
$r = api_req('api/save_ai_settings.php', $admin, ['json' => ['firewall_id' => $fwA['id'], 'preferred_provider' => ['openai']]]);
T::eq(400, $r['status'], 'a provider that is not a string: 400');

T::group('get_ai_settings.php');
$r = api_req('api/get_ai_settings.php', null, ['get' => ['firewall_id' => $fwB['id']]]);
T::ok($r['status'] === 401 || $r['status'] === 302, 'anonymous: refused');
$r = api_req('api/get_ai_settings.php', $readonly, ['get' => ['firewall_id' => 0]]);
T::eq('Firewall ID required', $r['json']['error'] ?? null, 'no firewall id: refused');
$r = api_req('api/get_ai_settings.php', $scoped, ['get' => ['firewall_id' => $fwB['id']]]);
T::eq(404, $r['status'], 'out of scope: 404');
T::eq(0, (int)api2_val('SELECT COUNT(*) FROM firewall_ai_settings WHERE firewall_id = ?', [$fwB['id']]), 'and no default row is created for it');
$r = api_req('api/get_ai_settings.php', $readonly, ['get' => ['firewall_id' => $fwB['id']]]);
$s = $r['json']['settings'] ?? [];
T::ok(($r['json']['success'] ?? false) === true && $s['auto_scan_enabled'] === false && $s['include_logs'] === true && $s['scan_frequency'] === 'weekly', 'no settings yet: the defaults, booleans typed');
$r = api_req('api/get_ai_settings.php', $scoped, ['get' => ['firewall_id' => $fwA['id']]]);
T::eq('monthly', $r['json']['settings']['scan_frequency'] ?? null, 'saved settings are returned');

// ---------------------------------------------------------------------------------------------------------------------
T::group('get_ai_reports.php / delete_ai_report.php');
db()->prepare("INSERT INTO ai_scan_reports (firewall_id, scan_type, provider, model, overall_grade, security_score, risk_level, summary) VALUES (?, 'config_only', 'ollama', 'json', 'B', 80, 'low', 'first')")->execute([$fwA['id']]);
$rep1 = (int)db()->lastInsertId();
db()->prepare("INSERT INTO ai_scan_findings (report_id, source, category, severity, title, description) VALUES (?, 'config', 'Exposure', 'high', 't1', 'd1'), (?, 'config', 'Exposure', 'low', 't2', 'd2')")->execute([$rep1, $rep1]);
db()->prepare("INSERT INTO log_analysis_results (report_id, log_type, lines_analyzed) VALUES (?, 'filter', 30)")->execute([$rep1]);
db()->prepare("INSERT INTO ai_scan_reports (firewall_id, scan_type, provider, model, overall_grade, security_score, risk_level, summary) VALUES (?, 'config_only', 'ollama', 'json', 'C', 60, 'medium', 'second')")->execute([$fwA['id']]);
$r = api_req('api/get_ai_reports.php', $readonly, ['get' => ['firewall_id' => $fwA['id']]]);
$byId = array_column($r['json']['reports'] ?? [], null, 'id');
T::ok(count($byId) === 2 && (int)$byId[$rep1]['finding_count'] === 2, 'reports are listed with their finding counts');
$r = api_req('api/get_ai_reports.php', $readonly, ['get' => ['firewall_id' => $fwA['id'], 'limit' => 1]]);
T::eq(1, count($r['json']['reports'] ?? []), 'limit is honoured');
$r = api_req('api/get_ai_reports.php', $readonly, ['get' => ['firewall_id' => $fwA['id'], 'limit' => -5]]);
T::ok(($r['json']['success'] ?? false) === true && count($r['json']['reports']) >= 1, 'a negative limit is clamped, not a database error');
$r = api_req('api/get_ai_reports.php', $scoped, ['get' => ['firewall_id' => $fwB['id']]]);
T::eq(404, $r['status'], 'out of scope: 404');
$r = api_req('api/get_ai_reports.php', $readonly, ['get' => []]);
T::eq('Firewall ID required', $r['json']['error'] ?? null, 'no firewall id: refused');

$r = api_req('api/delete_ai_report.php', $tech, ['post' => ['report_id' => $rep1]]);
T::ok($r['status'] === 403 && (int)api2_val('SELECT COUNT(*) FROM ai_scan_reports WHERE id = ?', [$rep1]) === 1, 'technician: refused, report kept');
$r = api_req('api/delete_ai_report.php', $admin, ['post' => ['report_id' => $rep1], 'csrf' => str_repeat('3', 64)]);
T::ok($r['status'] === 403 && (int)api2_val('SELECT COUNT(*) FROM ai_scan_reports WHERE id = ?', [$rep1]) === 1, 'wrong CSRF token: 403, report kept');
$r = api_req('api/delete_ai_report.php', $admin, ['post' => ['report_id' => 0]]);
T::eq('Missing report ID', $r['json']['error'] ?? null, 'no id: refused');
$r = api_req('api/delete_ai_report.php', $admin, ['post' => ['report_id' => 2000000000]]);
T::eq('Report not found', $r['json']['error'] ?? null, 'unknown id: not found');
$r = api_req('api/delete_ai_report.php', $admin, ['post' => ['report_id' => $rep1]]);
T::ok(($r['json']['success'] ?? false) === true, 'an administrator deletes the report');
T::eq([0, 0, 0], [(int)api2_val('SELECT COUNT(*) FROM ai_scan_reports WHERE id = ?', [$rep1]), (int)api2_val('SELECT COUNT(*) FROM ai_scan_findings WHERE report_id = ?', [$rep1]),
    (int)api2_val('SELECT COUNT(*) FROM log_analysis_results WHERE report_id = ?', [$rep1])], 'with its findings and log analysis');

exit(T::summary());
