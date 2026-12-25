<?php
/**
 * The OpenAI request (api/ai_scan.php callOpenAI) against a local stand-in for the chat completions API.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/ai_openai_request_test.php
 *
 * Until 3.148.1 every scan first sent max_tokens, which current OpenAI models refuse, and only then retried with
 * max_completion_tokens: one wasted, refused request per scan (seen on production with gpt-5.4). The stand-in plays
 * the API's real refusals, keyed by model name, and records each request, so the suite counts what is sent.
 * OPNMGR_OPENAI_API_URL, defined here in the test's own process, is the only seam; nothing in the application
 * defines it.
 */

require_once __DIR__ . '/bootstrap.php';

$mock = sys_get_temp_dir() . '/opnmgr_openai_' . bin2hex(random_bytes(4));
mkdir($mock, 0700, true);
register_shutdown_function(function () use ($mock) { exec('rm -rf ' . escapeshellarg($mock)); });
file_put_contents($mock . '/router.php', <<<'PHP'
<?php
$req = json_decode((string)file_get_contents('php://input'), true) ?: [];
file_put_contents(__DIR__ . '/log.jsonl', json_encode(['auth' => $_SERVER['HTTP_AUTHORIZATION'] ?? '', 'body' => $req]) . "\n", FILE_APPEND | LOCK_EX);
header('Content-Type: application/json');
$refuse = function (string $msg, int $code = 400) { http_response_code($code); echo json_encode(['error' => ['message' => $msg]]); exit; };
$model = (string)($req['model'] ?? '');
$limit = $req['max_completion_tokens'] ?? $req['max_tokens'] ?? null;
if ($model === 'bad-key') { $refuse('Incorrect API key provided.', 401); }
// Current models: max_tokens is refused (the real wording).
if (str_starts_with($model, 'gpt-5') && isset($req['max_tokens'])) {
    $refuse("Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.");
}
// An older model that only knows max_tokens.
if ($model === 'legacy-chat' && isset($req['max_completion_tokens'])) {
    $refuse("Unsupported parameter: 'max_completion_tokens' is not supported with this model. Use 'max_tokens' instead.");
}
// A small completion ceiling.
if ($model === 'gpt-5-small' && $limit > 4096) {
    $refuse("max_completion_tokens is too large: {$limit}. This model supports at most 4096 completion tokens, whereas you provided {$limit}.");
}
// Default temperature only.
if ($model === 'gpt-5-fixed-temp' && isset($req['temperature'])) {
    $refuse("Unsupported value: 'temperature' does not support 0.7 with this model. Only the default (1) value is supported.");
}
echo json_encode(['choices' => [['message' => ['content' => "report for {$model}"]]],
                  'usage' => ['prompt_tokens' => 11, 'completion_tokens' => 22, 'total_tokens' => 33]]);
PHP);
$srv = null;
$port = 0;
for ($try = 0; $try < 5 && $srv === null; $try++) {
    $port = random_int(20000, 40000);
    $p = proc_open([PHP_BINARY, '-S', "127.0.0.1:{$port}", $mock . '/router.php'],
        [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, $mock);
    for ($i = 0; $i < 50; $i++) {
        $fp = @fsockopen('127.0.0.1', $port);
        if ($fp) { fclose($fp); $srv = $p; break; }
        usleep(100000);
    }
    if ($srv === null && is_resource($p)) { proc_terminate($p); }
}
register_shutdown_function(function () use (&$srv) { if (is_resource($srv)) { proc_terminate($srv); } });
T::ok($srv !== null, 'the simulated OpenAI API is listening on 127.0.0.1');

define('OPNMGR_OPENAI_API_URL', "http://127.0.0.1:{$port}/v1/chat/completions");
require_once TEST_ROOT . '/api/ai_scan.php';

/** Run one call; return [content or error, the requests the stand-in received]. */
function oa_call(string $model): array {
    global $mock;
    @unlink($mock . '/log.jsonl');
    try {
        $out = callOpenAI('sk-test-not-real', $model, 'analyse this');
    } catch (Throwable $e) {
        $out = 'ERROR: ' . $e->getMessage();
    }
    $reqs = array_map(fn($l) => json_decode($l, true), @file($mock . '/log.jsonl', FILE_IGNORE_NEW_LINES) ?: []);
    return [$out, $reqs];
}
$limitOf = fn(array $r) => isset($r['body']['max_completion_tokens']) ? ['max_completion_tokens', $r['body']['max_completion_tokens']]
                                                                       : (isset($r['body']['max_tokens']) ? ['max_tokens', $r['body']['max_tokens']] : [null, null]);

T::group('A current model: one request, no refusal');
[$out, $reqs] = oa_call('gpt-5.4');
T::eq('report for gpt-5.4', $out, 'the report comes back');
T::eq(1, count($reqs), 'exactly one request is sent (it used to be two: max_tokens refused, then retried)');
T::eq(['max_completion_tokens', 8000], $limitOf($reqs[0] ?? []), 'it carries max_completion_tokens = 8000');
T::ok(!isset($reqs[0]['body']['max_tokens']), 'and no max_tokens');
T::eq('Bearer sk-test-not-real', $reqs[0]['auth'] ?? null, 'the key is sent as a bearer token');
T::eq(['prompt' => 11, 'completion' => 22, 'total' => 33], last_token_usage(), 'the reported usage is recorded');

T::group('Models that refuse something are still served, with one retry');
[$out, $reqs] = oa_call('legacy-chat');
T::ok($out === 'report for legacy-chat' && count($reqs) === 2 && $limitOf($reqs[1]) === ['max_tokens', 8000],
      'a model that wants max_tokens is retried once with it');
[$out, $reqs] = oa_call('gpt-5-small');
T::ok($out === 'report for gpt-5-small' && count($reqs) === 2 && $limitOf($reqs[1]) === ['max_completion_tokens', 4096],
      'a ceiling refused under the new name is retried at the stated limit, keeping the name');
[$out, $reqs] = oa_call('gpt-5-fixed-temp');
T::ok($out === 'report for gpt-5-fixed-temp' && count($reqs) === 2 && !isset($reqs[1]['body']['temperature']) && $limitOf($reqs[1])[0] === 'max_completion_tokens',
      'a refused temperature is dropped, keeping max_completion_tokens');
[$out, $reqs] = oa_call('bad-key');
T::ok(str_starts_with($out, 'ERROR: OpenAI API error: HTTP 401 - Incorrect API key') && count($reqs) === 1, 'any other refusal fails at once, with the API\'s message');

T::group('Log analysis has no second, unredacted OpenAI path');
$fl = (string)file_get_contents(TEST_ROOT . '/scripts/fetch_logs.php');
T::ok(!str_contains($fl, 'api.openai.com') && !str_contains($fl, 'function analyzeLogsWithAI'),
      'scripts/fetch_logs.php no longer has its own AI call (it prompted before redacting, and nothing called it)');

exit(T::summary());
