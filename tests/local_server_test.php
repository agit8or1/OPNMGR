<?php
/**
 * tests/lib/local_server.php: the php -S stand-ins get a port that is free, a busy port is retried, and a server that
 * cannot start says why. Until 2027-01-02 ten suites picked a random port; one that was in use failed the suite.
 *
 *   DB_NAME=opnsense_fw_test php tests/local_server_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/lib/local_server.php';

$dir = sys_get_temp_dir() . '/opnmgr_local_server_' . bin2hex(random_bytes(4));
mkdir($dir, 0700);
register_shutdown_function(function () use ($dir) { array_map('unlink', glob($dir . '/*') ?: []); @rmdir($dir); });
file_put_contents($dir . '/router.php', '<?php echo "stand-in ", getenv("LOCAL_SERVER_TEST") ?: "-";');
$get = fn(int $port) => @file_get_contents("http://127.0.0.1:{$port}/", false, stream_context_create(['http' => ['timeout' => 5]]));

T::group('A free port');
[$srv, $port] = test_local_server($dir . '/router.php');
T::ok(is_resource($srv) && $port > 1023, 'the server runs on an unprivileged port');
T::eq('stand-in -', $get($port), 'and answers as soon as the helper returns');
[$srv2, $port2] = test_local_server($dir . '/router.php', ['LOCAL_SERVER_TEST' => 'env'] + getenv());
T::ok($port2 !== $port, 'a second server gets another port');
T::eq('stand-in env', $get($port2), 'and the environment it was given');

T::group('A busy port');
// The case that failed in CI: the port is the local end of an outgoing connection, so nothing listens on it.
$listen = stream_socket_server('tcp://127.0.0.1:0');
$client = stream_socket_client('tcp://' . stream_socket_get_name($listen, false));
$portOf = fn($s) => (int)substr((string)strrchr((string)stream_socket_get_name($s, false), ':'), 1);
foreach (['used by an outgoing connection' => $portOf($client), 'another process listens on' => $portOf($listen)] as $what => $busy) {
    $tries = 0;
    [, $p] = test_local_server($dir . '/router.php', null, function () use (&$tries, $busy) { return $tries++ === 0 ? $busy : test_free_port(); });
    T::ok($tries === 2 && $p !== $busy && $get($p) === 'stand-in -', "a port {$what} is not used: the next one is tried");
}
$msg = '';
$t0 = microtime(true);
try { test_local_server($dir . '/router.php', null, fn() => $portOf($client)); } catch (RuntimeException $e) { $msg = $e->getMessage(); }
T::ok(str_contains($msg, 'Address already in use'), "a server that never starts is an error naming the cause ({$msg})");
T::ok(microtime(true) - $t0 < 5, 'without waiting for a server that has already exited');

T::group('No suite picks a random port');
$random = array_filter(glob(__DIR__ . '/{*,lib/*}.php', GLOB_BRACE) ?: [],
    fn($f) => preg_match('/port\w*\s*=\s*(random_int|mt_rand|rand)\s*\(/i', (string)file_get_contents($f)) === 1);
T::eq([], array_map('basename', array_values($random)), 'every port comes from the kernel');

exit(T::summary());
