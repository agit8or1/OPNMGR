<?php
/**
 * A local `php -S` stand-in for the suites that need something to answer on 127.0.0.1.
 *
 * The port comes from the kernel, which hands out one that is free. A port picked at random can already be in use, also
 * as the local end of an outgoing connection: `php -S` then exits with "Address already in use" and every check that
 * needed it fails. Another process can still take the port before the server binds it, so the start is retried.
 */

/** A TCP port on 127.0.0.1 that is free now. */
function test_free_port(): int {
    $s = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
    if ($s === false) { throw new RuntimeException("no free port on 127.0.0.1: {$error}"); }
    $name = (string)stream_socket_get_name($s, false);
    fclose($s);
    return (int)substr($name, (int)strrpos($name, ':') + 1);
}

/**
 * Starts `php -S` with a router script and returns once it listens. It is stopped when the suite ends. A server that
 * does not start is an exception naming its own error, not a series of unrelated failures later in the suite.
 *
 * @param array<string, string>|null $env  environment of the server; null inherits
 * @param (callable(): int)|null $pick     where the port comes from (for the helper's own test)
 * @return array{0: resource, 1: int}      process, port
 */
function test_local_server(string $router, ?array $env = null, ?callable $pick = null): array {
    $pick ??= 'test_free_port';
    $error = '';
    for ($try = 0; $try < 5; $try++) {
        $port = $pick();
        $log = (string)tempnam(sys_get_temp_dir(), 'opnmgr_srv_');
        $proc = proc_open([PHP_BINARY, '-S', "127.0.0.1:{$port}", $router],
            [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', $log, 'a']], $pipes, dirname($router), $env);
        if (!is_resource($proc)) { @unlink($log); throw new RuntimeException('php -S could not be started'); }
        // The server's own "started" line, not an answer on the port: another process may be the one answering there.
        $started = false;
        for ($i = 0; $i < 200 && !$started && proc_get_status($proc)['running']; $i++) {
            usleep(25000);
            $started = str_contains((string)file_get_contents($log), ') started');
        }
        $error = trim(substr((string)file_get_contents($log), 0, 500));
        @unlink($log);
        if ($started) {
            register_shutdown_function(function () use ($proc) { if (is_resource($proc)) { proc_terminate($proc); } });
            return [$proc, $port];
        }
        proc_terminate($proc);
        proc_close($proc);
    }
    throw new RuntimeException('the local server did not start in 5 tries: ' . ($error !== '' ? $error : 'no answer'));
}
