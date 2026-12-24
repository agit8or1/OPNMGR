<?php
/**
 * Subprocess request runner.
 *
 * Reads a JSON job on stdin describing a synthetic HTTP request, seeds the
 * superglobals, includes the target script, and writes back the HTTP status
 * followed by the response body.
 */
$job = json_decode(stream_get_contents(STDIN), true);
if (!$job) {
    fwrite(STDERR, "runner: bad job\n");
    exit(2);
}

$_SERVER = array_merge($_SERVER, $job['server']);
$_GET    = $job['get']  ?? [];
$_POST   = $job['post'] ?? [];
$_FILES  = $job['files'] ?? [];
$_REQUEST = array_merge($_GET, $_POST);

// Optional signed-in user. The session is started here, before the endpoint's
// bootstrap, which then finds it active and leaves it alone.
if (!empty($job['session']) && is_array($job['session'])) {
    session_save_path(sys_get_temp_dir());
    session_id('opnmgrtest' . bin2hex(random_bytes(12)));
    @session_start();
    $_SESSION = $job['session'];
}

// Cookies the browser would send (tunnel origin grant, 3.115.0).
$_COOKIE = is_array($job['cookies'] ?? null) ? $job['cookies'] : [];

// php://input is not writable from CLI, so provide the raw body through a
// stream wrapper that endpoints reach via file_get_contents('php://input').
if (!empty($job['body'])) {
    $GLOBALS['__TEST_RAW_BODY'] = $job['body'];
    stream_wrapper_unregister('php');
    stream_wrapper_register('php', 'TestPhpStream');
}

class TestPhpStream {
    private int $pos = 0;
    private string $data = '';
    public $context;

    public function stream_open($path, $mode, $options, &$opened_path) {
        if (str_contains($path, 'input')) {
            $this->data = $GLOBALS['__TEST_RAW_BODY'] ?? '';
            return true;
        }
        // Anything other than php://input (php://stdout etc.) is not needed here.
        $this->data = '';
        return true;
    }
    public function stream_read($count) {
        $chunk = substr($this->data, $this->pos, $count);
        $this->pos += strlen($chunk);
        return $chunk;
    }
    public function stream_write($data) { return strlen($data); }
    public function stream_eof() { return $this->pos >= strlen($this->data); }
    public function stream_stat() { return ['size' => strlen($this->data)]; }
    public function stream_tell() { return $this->pos; }
    public function stream_seek($offset, $whence = SEEK_SET) {
        $this->pos = $whence === SEEK_SET ? $offset : $this->pos + $offset;
        return true;
    }
    public function stream_set_option($option, $arg1, $arg2) { return false; }
    public function url_stat($path, $flags) { return ['size' => 0]; }
}

// Endpoints terminate with exit() on the rejection paths, so the status has to
// be emitted from a shutdown handler rather than after the require.
register_shutdown_function(function () use ($job) {
    $body = '';
    while (ob_get_level() > 0) {
        $body = ob_get_clean() . $body;
    }
    $status = http_response_code();
    if (!is_int($status) || $status === 0) {
        $status = 200;
    }
    echo "__STATUS__:{$status}\n";
    // Opt-in (capture_csp): the Content-Security-Policy a standalone page sent through csp_send_strict() (inc/csp.php);
    // the CLI SAPI keeps no header list to read it from.
    if (!empty($job['capture_csp'])) {
        echo '__CSP__:' . json_encode($GLOBALS['OPNMGR_CSP_SENT'] ?? null) . "\n";
    }
    echo $body;
});

// Opt-in profiling (3.94.0, tests/performance_test.php): with OPNMGR_TEST_PROFILE_FILE set, record the SQL statements
// this request sent on its database connection, its wall time and its peak memory.
$profileFile = getenv('OPNMGR_TEST_PROFILE_FILE');
if ($profileFile) {
    // With OPNMGR_TEST_PROFILE_SQL=1 (tests/lib/perf_bench.php --sql) also record the text of every statement, to find
    // repeated (per-row) queries. db() is defined here first; every bootstrap only defines it when it does not exist.
    if (getenv('OPNMGR_TEST_PROFILE_SQL') === '1' && !function_exists('db')) {
        require_once dirname(__DIR__) . '/config.php';
        $GLOBALS['__TEST_SQL_LOG'] = [];
        class TestLoggedStatement extends PDOStatement {
            protected function __construct() {}
            public function execute(?array $params = null): bool {
                $GLOBALS['__TEST_SQL_LOG'][] = $this->queryString;
                return parent::execute($params);
            }
        }
        class TestLoggedPdo extends PDO {
            public function query(string $query, ?int $fetchMode = null, mixed ...$fetchModeArgs): PDOStatement|false {
                $GLOBALS['__TEST_SQL_LOG'][] = $query;
                return $fetchMode === null ? parent::query($query) : parent::query($query, $fetchMode, ...$fetchModeArgs);
            }
            public function exec(string $statement): int|false {
                $GLOBALS['__TEST_SQL_LOG'][] = $statement;
                return parent::exec($statement);
            }
        }
        function db(): PDO {
            static $pdo = null;
            if ($pdo === null) {
                $pdo = new TestLoggedPdo(sprintf('mysql:host=%s;dbname=%s;charset=utf8mb4', DB_HOST, DB_NAME), DB_USER, DB_PASS, [
                    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                    PDO::ATTR_EMULATE_PREPARES => false, PDO::ATTR_STATEMENT_CLASS => [TestLoggedStatement::class, []]]);
            }
            return $pdo;
        }
    }
    require_once dirname(__DIR__) . '/inc/bootstrap_agent.php';
    $q = fn() => (int)db()->query("SHOW SESSION STATUS LIKE 'Questions'")->fetch(PDO::FETCH_NUM)[1];
    $q0 = $q();
    $t0 = hrtime(true);
    register_shutdown_function(function () use ($profileFile, $q, $q0, $t0) {
        // Questions counts the two SHOW statements too; subtract them.
        $out = ['statements' => $q() - $q0 - 1, 'ms' => (hrtime(true) - $t0) / 1e6, 'peak_mb' => memory_get_peak_usage() / 1048576];
        if (isset($GLOBALS['__TEST_SQL_LOG'])) {
            $out['sql'] = array_values(array_filter($GLOBALS['__TEST_SQL_LOG'], fn($s) => $s !== "SHOW SESSION STATUS LIKE 'Questions'"));
        }
        file_put_contents($profileFile, json_encode($out));
    });
}

// Constants a page honours only for tests (call_endpoint's 'defines'), such as acme.php's OPNMGR_CERTBOT_WRAPPER.
foreach ((array)($job['defines'] ?? []) as $name => $value) {
    if (is_string($name) && preg_match('/^OPNMGR_[A-Z0-9_]+$/', $name) && !defined($name)) {
        define($name, $value);
    }
}

ob_start();

try {
    require $job['script'];
} catch (Throwable $e) {
    fwrite(STDERR, 'runner: ' . get_class($e) . ': ' . $e->getMessage() . "\n");
}
