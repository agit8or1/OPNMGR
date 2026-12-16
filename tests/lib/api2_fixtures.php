<?php
/**
 * Extra fixtures for the tests/api2_*_test.php suites (second api/ coverage pass, 2026-12-16), on top of
 * tests/lib/api_fixtures.php.
 *
 * Nothing here replaces code under test. Remote services are only ever local stand-ins on 127.0.0.1 that the
 * endpoint is pointed at through a setting, an environment variable or an argument it already accepts.
 */

require_once __DIR__ . '/api_fixtures.php';

/**
 * A local HTTP stand-in on 127.0.0.1. $router is the body of a PHP router script; every request is appended to
 * requests.log in its directory as one JSON line (method, uri, headers, body) before the router body runs.
 *
 * @return array{url:string, dir:string, port:int}
 */
function api2_http_stub(string $router): array {
    $dir = api_fx_tmpdir('http');
    file_put_contents("$dir/router.php", "<?php\n"
        . 'file_put_contents(__DIR__ . "/requests.log", json_encode(["method" => $_SERVER["REQUEST_METHOD"], "uri" => $_SERVER["REQUEST_URI"],'
        . ' "headers" => function_exists("getallheaders") ? getallheaders() : [], "body" => file_get_contents("php://input")]) . "\n", FILE_APPEND);' . "\n"
        . $router);
    $sock = stream_socket_server('tcp://127.0.0.1:0');
    $name = (string)stream_socket_get_name($sock, false);
    fclose($sock);
    $port = (int)substr($name, strrpos($name, ':') + 1);
    $proc = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", $dir . '/router.php'], [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, $dir);
    register_shutdown_function(function () use ($proc) {
        if (is_resource($proc)) {
            proc_terminate($proc);
            proc_close($proc);
        }
    });
    for ($i = 0; $i < 50; $i++) {
        $c = @fsockopen('127.0.0.1', $port, $en, $es, 0.2);
        if ($c) {
            fclose($c);
            break;
        }
        usleep(100000);
    }
    return ['url' => "http://127.0.0.1:$port", 'dir' => $dir, 'port' => $port];
}

/** The requests an api2_http_stub() server received, oldest first. */
function api2_http_requests(array $stub): array {
    $f = $stub['dir'] . '/requests.log';
    return is_file($f) ? array_map(fn($l) => json_decode($l, true), file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES)) : [];
}

/** Rows of a table this suite adds, removed at cleanup (before the firewalls). */
function api2_cleanup_rows(string $table, string $column, $value): void {
    api_fx_on_cleanup("DELETE FROM `{$table}` WHERE `{$column}` = ?", [$value]);
}

/** A single value from the test database. */
function api2_val(string $sql, array $params = []) {
    $s = db()->prepare($sql);
    $s->execute($params);
    return $s->fetchColumn();
}

/**
 * Run $fn while a table of the test database is out of reach (renamed), so an endpoint meets a real database
 * error on it. The table is renamed back afterwards, and again at shutdown if the suite dies in between.
 */
function api2_without_table(string $table, callable $fn) {
    if (!preg_match('/^[a-z_]+$/', $table)) {
        throw new InvalidArgumentException('bad table name');
    }
    $off = $table . '__apicov_off';
    static $registered = [];
    if (!isset($registered[$table])) {
        $registered[$table] = true;
        register_shutdown_function(function () use ($table, $off) {
            if (db()->query("SHOW TABLES LIKE '" . str_replace('_', '\\_', $off) . "'")->fetchColumn() !== false) {
                db()->exec("RENAME TABLE `{$off}` TO `{$table}`");
            }
        });
    }
    db()->exec("RENAME TABLE `{$table}` TO `{$off}`");
    try {
        return $fn();
    } finally {
        db()->exec("RENAME TABLE `{$off}` TO `{$table}`");
    }
}

/** Grant a user access to customers (a scoped account: only these customers' firewalls). */
function api2_scope(array $user, array $customerIds): void {
    foreach ($customerIds as $c) {
        db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$user['user_id'], $c]);
    }
}
