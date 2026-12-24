<?php
/**
 * Provider and model selection end to end (ai.models): ai_settings.php and api/ai_models.php against the test
 * database, with the provider simulated by a local process.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/ai_models_discovery_test.php
 *
 * tests/ai_model_selection_test.php reads the page source; this suite runs it. An administrator saves an Ollama
 * endpoint through the real page (stored encrypted in ai_settings), turns on the private-network opt-in, and the real
 * api/ai_models.php lists the models a local `php -S` stand-in for Ollama serves (GET /api/tags), through the real
 * SSRF guard (inc/ai_ollama.php, inc/integrations/http.php). The chosen model is then saved as the default through the
 * page. The cloud providers' listing URLs are fixed in the code, so only their no-network paths (no key stored,
 * provider without a listing) are exercised here; nothing leaves 127.0.0.1.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/secrets.php';

T::eq(1, preg_match('/^opnsense_fw_test/', (string)db()->query('SELECT DATABASE()')->fetchColumn()), 'connected to a test database');

// --- the simulated provider -----------------------------------------------------------------------------------------
$mockDir = sys_get_temp_dir() . '/opn_aimodels_' . bin2hex(random_bytes(4));
mkdir($mockDir, 0700);
file_put_contents($mockDir . '/router.php', <<<'PHP'
<?php
$dir = __DIR__;
$uri = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
file_put_contents($dir . '/log.jsonl', json_encode(['path' => $uri, 'method' => $_SERVER['REQUEST_METHOD']]) . "\n", FILE_APPEND | LOCK_EX);
header('Content-Type: application/json');
$mode = trim((string)@file_get_contents($dir . '/mode'));
if ($uri !== '/api/tags') { http_response_code(404); echo '{"error":"not found"}'; exit; }
if ($mode === 'error') { http_response_code(500); echo '{"error":"model store unavailable"}'; exit; }
if ($mode === 'empty') { echo '{"models":[]}'; exit; }
echo json_encode(['models' => [
    ['name' => 'qwen2.5:14b', 'model' => 'qwen2.5:14b'],
    ['name' => 'llama3.1:8b', 'model' => 'llama3.1:8b'],
    ['name' => 'Gemma2:9b', 'model' => 'Gemma2:9b'],
    ['name' => 'llama3.1:8b', 'model' => 'llama3.1:8b'],
]]);
PHP);
$port = 0;
$srv = null;
for ($try = 0; $try < 5 && $srv === null; $try++) {
    $port = random_int(20000, 40000);
    $p = proc_open([PHP_BINARY, '-S', "127.0.0.1:{$port}", $mockDir . '/router.php'],
        [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, $mockDir);
    for ($i = 0; $i < 50; $i++) {
        $fp = @fsockopen('127.0.0.1', $port);
        if ($fp) { fclose($fp); $srv = $p; break; }
        usleep(100000);
    }
    if ($srv === null && is_resource($p)) { proc_terminate($p); }
}
$endpoint = "http://127.0.0.1:{$port}";
function aim_log(): array {
    global $mockDir;
    return array_map(fn($l) => json_decode($l, true), @file($mockDir . '/log.jsonl', FILE_IGNORE_NEW_LINES) ?: []);
}
function aim_reset(string $mode = 'ok'): void {
    global $mockDir;
    @unlink($mockDir . '/log.jsonl');
    file_put_contents($mockDir . '/mode', $mode);
}
T::ok($srv !== null, 'the simulated Ollama server is listening on 127.0.0.1');

// --- fixtures -------------------------------------------------------------------------------------------------------
$made = ['users' => []];
$savedAi = db()->query('SELECT * FROM ai_settings')->fetchAll(PDO::FETCH_ASSOC);
$savedPrivate = db()->query("SELECT value FROM settings WHERE name = 'ai_ollama_allow_private'")->fetchColumn();
register_shutdown_function(function () use (&$made, &$srv, $mockDir, $savedAi, $savedPrivate) {
    if (is_resource($srv)) { proc_terminate($srv); }
    array_map('unlink', glob($mockDir . '/*') ?: []);
    @rmdir($mockDir);
    try {
        db()->exec('DELETE FROM ai_settings');
        foreach ($savedAi as $row) {
            $cols = array_keys($row);
            db()->prepare('INSERT INTO ai_settings (`' . implode('`,`', $cols) . '`) VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')
                ->execute(array_values($row));
        }
        db()->exec("DELETE FROM settings WHERE name = 'ai_ollama_allow_private'");
        if ($savedPrivate !== false) {
            db()->prepare("INSERT INTO settings (name, value) VALUES ('ai_ollama_allow_private', ?)")->execute([$savedPrivate]);
        }
        foreach ($made['users'] as $id) {
            db()->prepare('DELETE FROM audit_log WHERE user_id = ?')->execute([$id]);
            db()->prepare('DELETE FROM users WHERE id = ?')->execute([$id]);
        }
    } catch (Throwable $e) {
        fwrite(STDERR, 'cleanup: ' . $e->getMessage() . "\n");
    }
});
// Start from no providers, so the first one saved is the active one (the page's own rule).
db()->exec('DELETE FROM ai_settings');
db()->exec("DELETE FROM settings WHERE name = 'ai_ollama_allow_private'");

$csrf = str_repeat('b', 64);
function aim_user(string $role): array {
    global $made, $csrf;
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, ?)')
        ->execute(['__aim_' . $role . bin2hex(random_bytes(3)), $role, 'JBSWY3DPEHPK3PXP']);
    $id = $made['users'][] = (int)db()->lastInsertId();
    return ['user_id' => $id, 'username' => '__aim_u' . $id, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
}
$admin = aim_user('admin');
$tech = aim_user('technician');
$page = fn(?array $s, array $p = []) => call_endpoint('ai_settings.php', $p ? ['method' => 'POST', 'session' => $s, 'post' => $p] : ['method' => 'GET', 'session' => $s]);
$models = fn(?array $s, array $body) => call_endpoint('api/ai_models.php', ['method' => 'POST', 'session' => $s, 'body' => $body]);
$row = function (string $provider): ?array {
    $s = db()->prepare('SELECT * FROM ai_settings WHERE provider = ?');
    $s->execute([$provider]);
    return $s->fetch(PDO::FETCH_ASSOC) ?: null;
};

// ====================================================================================================================
T::group('Saving an Ollama endpoint through ai_settings.php');
$r = $page($admin, ['csrf' => $csrf, 'save_ai_provider' => 1, 'provider' => 'ollama', 'api_key' => 'ftp://127.0.0.1/x', 'model' => 'm']);
T::ok($row('ollama') === null && str_contains($r['body'], 'Ollama endpoint not saved'), 'an endpoint that is not http(s) is refused');
$r = $page($admin, ['csrf' => $csrf, 'save_ai_provider' => 1, 'provider' => 'ollama', 'api_key' => $endpoint, 'model' => 'placeholder-model']);
$ol = $row('ollama');
T::ok($ol !== null && (int)$ol['is_active'] === 1, 'the endpoint is saved and, as the first provider, made active');
T::ok($ol !== null && $ol['api_key'] !== $endpoint && opnmgr_decrypt((string)$ol['api_key']) === $endpoint, 'it is stored encrypted');

// ====================================================================================================================
T::group('api/ai_models.php: who may ask');
aim_reset();
T::eq(401, $models(null, ['provider' => 'ollama', 'csrf' => $csrf])['status'], 'signed out: 401');
T::eq(403, $models($tech, ['provider' => 'ollama', 'csrf' => $csrf])['status'], 'a technician (no settings.manage): 403');
T::eq(403, $models($admin, ['provider' => 'ollama', 'csrf' => str_repeat('0', 64)])['status'], 'a wrong CSRF token: 403');
T::eq([], aim_log(), 'none of these reached the provider');

// ====================================================================================================================
T::group('The private-network opt-in is enforced by the real guard');
aim_reset();
$r = $models($admin, ['provider' => 'ollama', 'csrf' => $csrf]);
T::ok(($r['json']['success'] ?? null) === false && str_contains((string)($r['json']['error'] ?? ''), 'Allow a private-network Ollama endpoint'),
    'without the opt-in a loopback endpoint is refused and the reason names the setting');
T::eq([], aim_log(), 'and no request was made');

$page($admin, ['save_ollama_network' => 1, 'ai_ollama_allow_private' => 1]);
T::ok(db()->query("SELECT value FROM settings WHERE name = 'ai_ollama_allow_private'")->fetchColumn() !== '1', 'the opt-in without the CSRF token is not saved');
$page($admin, ['csrf' => $csrf, 'save_ollama_network' => 1, 'ai_ollama_allow_private' => 1]);
T::eq('1', db()->query("SELECT value FROM settings WHERE name = 'ai_ollama_allow_private'")->fetchColumn(), 'with it, the opt-in is saved');

// ====================================================================================================================
T::group('Live discovery from the provider');
aim_reset();
$r = $models($admin, ['provider' => 'ollama', 'csrf' => $csrf]);
T::eq(true, $r['json']['success'] ?? null, 'the listing succeeds');
T::eq(['Gemma2:9b', 'llama3.1:8b', 'qwen2.5:14b'], $r['json']['models'] ?? null, 'the served models, de-duplicated and sorted case-insensitively');
T::eq(3, $r['json']['count'] ?? null, 'with their count');
T::eq([['path' => '/api/tags', 'method' => 'GET']], aim_log(), 'exactly one GET /api/tags reached the provider');
T::ok(!str_contains($r['body'], (string)$port) && !str_contains($r['body'], (string)$ol['api_key']), 'neither the stored endpoint nor its ciphertext is returned');
$r2 = call_endpoint('api/ai_models.php', ['method' => 'POST', 'session' => $admin, 'post' => ['provider' => 'ollama', 'csrf_token' => $csrf]]);
T::eq(true, $r2['json']['success'] ?? null, 'a form-encoded request with csrf_token works too');

aim_reset('error');
$r = $models($admin, ['provider' => 'ollama', 'csrf' => $csrf]);
T::eq('Provider refused: model store unavailable', $r['json']['error'] ?? null, "an error from the provider is shown in the provider's own words");
aim_reset('empty');
$r = $models($admin, ['provider' => 'ollama', 'csrf' => $csrf]);
T::eq('The provider returned no models.', $r['json']['error'] ?? null, 'an empty listing is reported, not shown as an empty choice');

// Providers that are never contacted here: no key stored, or no listing endpoint at all.
aim_reset();
$r = $models($admin, ['provider' => 'openai', 'csrf' => $csrf]);
T::eq('Save an API key for this provider first, then fetch.', $r['json']['error'] ?? null, 'OpenAI without a stored key asks for one first');
$r = $models($admin, ['provider' => 'azure', 'csrf' => $csrf]);
T::ok(str_contains((string)($r['json']['error'] ?? ''), 'does not publish a model list'), 'a provider without a listing says to type the model id');
$r = $models($admin, ['provider' => '../etc', 'csrf' => $csrf]);
T::eq('Unknown provider', $r['json']['error'] ?? null, 'a malformed provider name is refused');
T::eq([], aim_log(), 'none of those reached the simulated provider');

// ====================================================================================================================
T::group('The discovered model becomes the default through the page');
aim_reset();
$picked = $models($admin, ['provider' => 'ollama', 'csrf' => $csrf])['json']['models'][1] ?? '';
$page($admin, ['csrf' => $csrf, 'set_default_provider' => 1, 'llm' => $ol['id'] . '::' . $picked]);
$ol2 = $row('ollama');
T::ok($picked === 'llama3.1:8b' && (int)$ol2['is_active'] === 1 && $ol2['model'] === 'llama3.1:8b', 'the listed model id (with its colon) is stored on the active provider');
$html = $page($admin)['body'];
T::ok(str_contains($html, '<option value="' . $ol['id'] . '::llama3.1:8b" selected>'), 'the page shows the chosen model selected in the LLM picker');
T::ok(!str_contains($html, $endpoint) && !str_contains($html, (string)$ol2['api_key']), 'the page shows neither the endpoint nor its ciphertext');
$page($admin, ['csrf' => $csrf, 'set_default_provider' => 1, 'llm' => $ol['id'] . '::my-own-build:latest']);
T::eq('my-own-build:latest', $row('ollama')['model'] ?? null, 'a model the provider did not list can still be typed (free text)');

exit(T::summary());
