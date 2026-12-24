<?php
/**
 * Minimal test harness for OPNMGR security tests.
 *
 * Deliberately dependency-free: the project has no PHPUnit and adding a
 * composer toolchain is out of scope for a security fix. These tests exercise
 * endpoints by invoking them in a subprocess with a synthetic request
 * environment, which is enough to prove the authentication and authorization
 * behaviour the spec asks about.
 */

define('TEST_ROOT', dirname(__DIR__));

// Tests write fixtures. They run against a disposable database made with
// tests/lib/make_test_db.sh, never the live one, unless someone explicitly
// opts in. Before 3.79 `DB_NAME=x` was silently overridden by .env (see
// inc/env.php), so this checks the value PHP will actually use.
(function () {
    $name = getenv('DB_NAME');
    if (($name === false || strpos($name, 'opnsense_fw_test') !== 0) && getenv('OPNMGR_TEST_ALLOW_LIVE') !== '1') {
        fwrite(STDERR, "Refusing to run: DB_NAME must name a test database (opnsense_fw_test*).\n"
            . "  tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php " . ($_SERVER['argv'][0] ?? 'tests/x_test.php') . "\n"
            . "  (OPNMGR_TEST_ALLOW_LIVE=1 overrides, for the live-safe legacy suites only.)\n");
        exit(2);
    }
})();

class T {
    public static int $pass = 0;
    public static int $fail = 0;
    /** @var string[] */
    public static array $failures = [];
    public static string $group = '';

    public static function group(string $name): void {
        self::$group = $name;
        echo "\n\033[1m{$name}\033[0m\n";
    }

    public static function ok(bool $cond, string $what): void {
        if ($cond) {
            self::$pass++;
            echo "  \033[32mPASS\033[0m  {$what}\n";
        } else {
            self::$fail++;
            self::$failures[] = self::$group . ' :: ' . $what;
            echo "  \033[31mFAIL\033[0m  {$what}\n";
        }
    }

    public static function eq($expected, $actual, string $what): void {
        $cond = $expected === $actual;
        self::ok($cond, $what . ($cond ? '' : sprintf(' (expected %s, got %s)',
            var_export($expected, true), var_export($actual, true))));
    }

    public static function summary(): int {
        echo "\n" . str_repeat('-', 60) . "\n";
        printf("%d passed, %d failed\n", self::$pass, self::$fail);
        foreach (self::$failures as $f) {
            echo "  FAILED: {$f}\n";
        }
        return self::$fail === 0 ? 0 : 1;
    }
}

/**
 * Invoke an endpoint in an isolated PHP subprocess with a synthetic request.
 *
 * Runs the script through the CLI SAPI with $_SERVER/$_GET/$_POST/php://input
 * pre-seeded, captures the body, and recovers the HTTP status the script set.
 *
 * @param string $script Path relative to the project root
 * @param array  $opt    method, body (string|array), get, post, headers, files, session, remote_addr, server,
 *                       capture_csp (also return the policy a page sent with csp_send_strict(), as 'csp'),
 *                       defines (OPNMGR_* constants defined before the script runs, for test-only seams)
 * @return array{status:int, body:string, json:array|null, stderr:string, csp:string|null}
 */
function call_endpoint(string $script, array $opt = []): array {
    $method  = $opt['method']  ?? 'POST';
    $get     = $opt['get']     ?? [];
    $post    = $opt['post']    ?? [];
    $headers = $opt['headers'] ?? [];
    $files   = $opt['files']   ?? [];

    $body = $opt['body'] ?? '';
    if (is_array($body)) {
        $body = json_encode($body);
    }

    $server = [
        'REQUEST_METHOD' => $method,
        'REQUEST_URI'    => '/' . ltrim($script, '/'),
        'REMOTE_ADDR'    => $opt['remote_addr'] ?? '203.0.113.10',
        'HTTP_HOST'      => 'opn.test',
        'SERVER_NAME'    => 'opn.test',
        'HTTPS'          => 'on',
        'SCRIPT_NAME'    => '/' . ltrim($script, '/'),
    ];
    foreach ($headers as $k => $v) {
        $server['HTTP_' . strtoupper(str_replace('-', '_', $k))] = $v;
    }
    // Raw request values a page reads itself (QUERY_STRING, a REQUEST_URI with a query).
    foreach (($opt['server'] ?? []) as $k => $v) {
        $server[$k] = $v;
    }

    $payload = [
        'script'  => TEST_ROOT . '/' . ltrim($script, '/'),
        'server'  => $server,
        'get'     => $get,
        'post'    => $post,
        'body'    => $body,
        'files'   => $files,
        'session' => $opt['session'] ?? null,
        'cookies' => $opt['cookies'] ?? [],
        'capture_csp' => !empty($opt['capture_csp']),
        'defines' => $opt['defines'] ?? [],
    ];

    $runner = TEST_ROOT . '/tests/runner.php';
    $descr  = [0 => ['pipe','r'], 1 => ['pipe','w'], 2 => ['pipe','w']];
    $proc   = proc_open(
        [PHP_BINARY, '-d', 'error_reporting=E_ALL & ~E_DEPRECATED', $runner],
        $descr, $pipes, TEST_ROOT
    );

    if (!is_resource($proc)) {
        return ['status' => 0, 'body' => 'could not spawn runner', 'json' => null, 'stderr' => '', 'csp' => null];
    }

    fwrite($pipes[0], json_encode($payload));
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]); fclose($pipes[1]);
    $err = stream_get_contents($pipes[2]); fclose($pipes[2]);
    proc_close($proc);

    // The runner prints a status marker line, then the body.
    $status = 200;
    if (preg_match('/^__STATUS__:(\d+)\n/', $out, $m)) {
        $status = (int)$m[1];
        $out    = substr($out, strlen($m[0]));
    }
    $csp = null;
    if (!empty($opt['capture_csp']) && preg_match('/^__CSP__:(.*)\n/', $out, $m)) {
        $csp = json_decode($m[1], true);
        $out = substr($out, strlen($m[0]));
    }

    if ($err !== '' && getenv('TEST_VERBOSE')) {
        echo "    [stderr] " . trim($err) . "\n";
    }

    return [
        'status' => $status,
        'body'   => $out,
        'json'   => json_decode($out, true),
        'stderr' => $err,
        'csp'    => $csp,
    ];
}


/**
 * Put agent authentication in $mode the way an administrator does: for a mode
 * weaker than require_signed, with the acknowledgement row (3.85.0). A bare
 * UPDATE of agent_auth_mode is ignored and require_signed enforced - which is
 * the point. Returns a closure that restores both rows.
 */
function test_set_agent_auth_mode(string $mode): callable {
    $saved = db()->query("SELECT name, value FROM settings WHERE name IN ('agent_auth_mode','agent_auth_mode_ack')")
                 ->fetchAll(PDO::FETCH_KEY_PAIR);
    db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)')
        ->execute(['agent_auth_mode', $mode]);
    if ($mode === 'require_signed') {
        db()->exec("DELETE FROM settings WHERE name = 'agent_auth_mode_ack'");
    } else {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)')
            ->execute(['agent_auth_mode_ack', json_encode(['mode' => $mode, 'source' => 'admin', 'by' => 'test suite', 'at' => date('Y-m-d H:i:s'), 'reason' => 'explicit legacy for a test'])]);
    }
    if (function_exists('agent_auth_policy')) {
        agent_auth_policy(true);
    }
    return function () use ($saved) {
        db()->exec("DELETE FROM settings WHERE name IN ('agent_auth_mode','agent_auth_mode_ack')");
        foreach ($saved as $k => $v) {
            db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?)')->execute([$k, $v]);
        }
        if (function_exists('agent_auth_policy')) {
            agent_auth_policy(true);
        }
    };
}
