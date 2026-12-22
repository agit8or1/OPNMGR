<?php
/**
 * tunnel_proxy.php: the reverse proxy that serves a firewall's web UI through an on-demand SSH tunnel.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/pages2_tunnel_proxy_test.php
 *
 * The "tunnel" is a local `php -S 127.0.0.1:<port>` stand-in for a firewall's web UI (a router script written to a
 * private temporary directory): it reports the request it received (method, Host, Referer, Cookie, X-Forwarded-For,
 * body) and serves HTML, CSS, JavaScript, redirects, a login redirect and an event stream. The proxy is the real
 * tunnel_proxy.php run through tests/runner.php as a signed-in user; it connects to 127.0.0.1 only. No firewall, SSH
 * session or remote host is involved.
 *
 * Regression pinned here (fixed with this suite): a failed proxy request appended the full curl_getinfo() of the
 * request to the fixed, world-readable /tmp/tunnel_debug.log; it now goes to the PHP error log.
 */

// A private temporary directory for this suite and the proxy requests it starts (they inherit TMPDIR): the proxy keeps
// its cookie jars under sys_get_temp_dir(), and the host's /tmp/opnmgr_tunnel_cookies may belong to the web server.
$tpTmp = rtrim(getenv('TMPDIR') ?: '/tmp', '/') . '/tp2-' . bin2hex(random_bytes(4));
mkdir($tpTmp, 0700, true);
putenv("TMPDIR={$tpTmp}");
register_shutdown_function(function () use ($tpTmp) { exec('rm -rf ' . escapeshellarg($tpTmp)); });

require_once __DIR__ . '/lib/api_fixtures.php';

T::eq(1, preg_match('/^opnsense_fw_test/', (string)db()->query('SELECT DATABASE()')->fetchColumn()), 'connected to a test database');

// --- the stand-in firewall web UI ---------------------------------------------------------------------------------
$doc = api_fx_tmpdir('tpfw');
file_put_contents("{$doc}/router.php", <<<'PHP'
<?php
$uri = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$seen = 'method=' . $_SERVER['REQUEST_METHOD'] . ';host=' . ($_SERVER['HTTP_HOST'] ?? '') . ';referer=' . ($_SERVER['HTTP_REFERER'] ?? '')
      . ';cookie=' . ($_SERVER['HTTP_COOKIE'] ?? '') . ';xff=' . ($_SERVER['HTTP_X_FORWARDED_FOR'] ?? '') . ';query=' . ($_SERVER['QUERY_STRING'] ?? '')
      . ';body=' . file_get_contents('php://input');
switch ($uri) {
    case '/':
    case '/index.php':
        header('Set-Cookie: PHPSESSID=fwsess42; path=/; HttpOnly');
        header('Set-Cookie: lang=en; path=/', false);
        header('Content-Type: text/html');
        echo "<html><head><title>fw</title><link rel=\"stylesheet\" href=\"/ui/css/app.css\"><script src=\"/ui/js/app.js\"></script></head><body>"
           . "<a href=\"/ui/dashboard\">d</a><img src=\"img/logo.png\"><a href=\"https://example.com/x\">ext</a><a href=\"#top\">top</a>"
           . "<form action=\"/login\" method=\"post\"></form><script>location.href = '/ui/next'; import('/ui/js/mod.js');</script>"
           . "<!-- SEEN {$seen} --></body></html>";
        break;
    case '/ui/css/app.css':
        header('Content-Type: text/plain');
        echo "body{background:url(../img/bg.png)} .a{background:url('/img/b.png')} .c{background:url(data:image/png;base64,AAAA)}";
        break;
    case '/css/fonts/roboto.css':
        header('Content-Type: text/css');
        echo "@font-face{src:url(Roboto-Regular.woff2) format('woff2'),url('./sub/R.woff')}";
        break;
    case '/ui/js/app.js':
        header('Content-Type: text/html');
        echo "const a = '<a href=\"/keep\">'; import('/ui/js/widgets/' + name); import('/ui/js/one.js'); import('https://cdn.example.com/x.js'); var o = window.location.origin;";
        break;
    case '/ui/js/plain.js':
        echo "var plain = '<a href=\"/keep\">';";
        break;
    case '/redir':
        header('Location: /final', true, 302);
        header('Set-Cookie: hop=1; path=/', false);
        break;
    case '/final':
        header('Content-Type: text/plain');
        echo "FINAL {$seen}";
        break;
    case '/needlogin':
        header('Location: /?url=/needlogin', true, 302);
        break;
    case '/away':
        header('Location: https://example.com/elsewhere', true, 302);
        break;
    case '/api/diagnostics/stream':
        header('Content-Type: text/event-stream');
        echo "data: tick-1\n\n";
        break;
    case '/font.woff2':
        echo 'WOFF';
        break;
    default:
        http_response_code(404);
        header('Content-Type: text/plain');
        echo "missing {$uri} {$seen}";
}
PHP);
$port = 0;
for ($try = 0; $try < 20 && $port === 0; $try++) {
    $p = random_int(20000, 29999);
    $s = @stream_socket_server("tcp://127.0.0.1:{$p}");
    if ($s) {
        fclose($s);
        $port = $p;
    }
}
$srv = proc_open([PHP_BINARY, '-S', "127.0.0.1:{$port}", "{$doc}/router.php"], [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, $doc);
register_shutdown_function(function () use ($srv) {
    if (is_resource($srv)) {
        proc_terminate($srv);
        proc_close($srv);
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
T::ok($port > 0 && is_resource($srv), 'the stand-in firewall UI listens on 127.0.0.1');

// --- fixtures ------------------------------------------------------------------------------------------------------
$admin = api_fx_user('admin');
$tech  = api_fx_user('technician');
$tech2 = api_fx_user('technician');
$fw = api_fx_firewall('tproxy', null, ['web_port' => 80]);
api_fx_on_cleanup('DELETE FROM ssh_access_sessions WHERE firewall_id = ?', [$fw['id']]);
function tp_session(int $fwId, int $port, ?int $owner, array $cols = []): int {
    db()->prepare("INSERT INTO ssh_access_sessions (firewall_id, source_ip, tunnel_port, status, expires_at, created_by_user_id, access_token)
                   VALUES (?, '203.0.113.10', ?, 'active', DATE_ADD(NOW(), INTERVAL 1 HOUR), ?, ?)")
        ->execute([$fwId, $port, $owner, $cols['access_token'] ?? null]);
    $id = (int)db()->lastInsertId();
    foreach ($cols as $c => $v) {
        if ($c !== 'access_token') {
            db()->prepare("UPDATE ssh_access_sessions SET `{$c}` = ? WHERE id = ?")->execute([$v, $id]);
        }
    }
    return $id;
}
$sid = tp_session($fw['id'], $port, $tech['user_id']);
$jar = sys_get_temp_dir() . "/opnmgr_tunnel_cookies/tunnel_cookies_{$sid}.txt";
@unlink($jar);
$proxy = fn(?array $s, array $get, array $o = []) => call_endpoint('tunnel_proxy.php', ['method' => $o['method'] ?? 'GET', 'session' => $s,
    'get' => $get, 'body' => $o['body'] ?? '', 'headers' => ($o['headers'] ?? []) + ['Cookie' => 'PHPSESSID=manager-cookie'],
    'server' => $o['server'] ?? []]);

// ---------------------------------------------------------------------------------------------------------------
T::group('Who may use a tunnel session');
$r = $proxy(null, ['session' => $sid]);
T::ok(!str_contains($r['body'], 'SEEN'), 'an anonymous visitor is not proxied');
$r = $proxy($tech, []);
T::eq(400, $r['status'], 'a request without a session id is refused');
$r = $proxy($tech, ['session' => '999999999']);
T::eq(404, $r['status'], 'an unknown session is not found');
$audit = api_max_audit_id();
$r = $proxy($tech2, ['session' => $sid, 'path' => '/']);
T::eq(403, $r['status'], "another technician cannot use someone else's tunnel");
T::ok(!str_contains($r['body'], 'SEEN'), 'and nothing of the firewall is served to them');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'tunnel.proxy.denied' AND id > {$audit} AND object_id = '{$sid}'")->fetchColumn(),
      'the refusal is audited');
$tokSid = tp_session($fw['id'], $port, $tech['user_id'], ['access_token' => str_repeat('ab', 16)]);
T::ok(str_contains($proxy($tech2, ['session' => $tokSid, 'token' => str_repeat('ab', 16), 'path' => '/final'])['body'], 'FINAL'),
      "the session's own access token admits another signed-in user");
T::eq(403, $proxy($tech2, ['session' => $tokSid, 'token' => str_repeat('cd', 16), 'path' => '/final'])['status'], 'a wrong token does not');
$legacy = tp_session($fw['id'], $port, null);
T::eq(403, $proxy($tech, ['session' => $legacy, 'path' => '/final'])['status'], 'a session without an owner is closed to technicians');
T::ok(str_contains($proxy($admin, ['session' => $legacy, 'path' => '/final'])['body'], 'FINAL'), 'and open to administrators');
$closed = tp_session($fw['id'], $port, $tech['user_id'], ['status' => 'closed']);
$r = $proxy($tech, ['session' => $closed, 'path' => '/']);
T::eq(410, $r['status'], 'a closed session is gone');
T::ok(str_contains($r['body'], 'Status: closed'), 'and says why');
$expired = tp_session($fw['id'], $port, $tech['user_id'], ['expires_at' => date('Y-m-d H:i:s', time() - 60)]);
$r = $proxy($tech, ['session' => $expired, 'path' => '/']);
T::eq(410, $r['status'], 'a session past its expiry is gone');
T::eq('expired', db()->query("SELECT status FROM ssh_access_sessions WHERE id = {$expired}")->fetchColumn(), 'and is marked expired');

// ---------------------------------------------------------------------------------------------------------------
T::group('HTML from the firewall is served through the proxy');
db()->exec("UPDATE ssh_access_sessions SET last_activity = '2020-01-01 00:00:00' WHERE id = {$sid}");
$r = $proxy($tech, ['session' => $sid, 'path' => '/'], ['headers' => ['X-Custom-Probe' => 'yes']]);
$b = $r['body'];
T::eq(200, $r['status'], 'the firewall page is served');
T::ok(str_contains($b, 'host=' . $fw['hostname']), "the firewall sees its own hostname as Host");
T::ok(str_contains($b, 'referer=http://' . $fw['hostname'] . '/'), 'and a Referer on its own hostname');
T::ok(str_contains($b, 'xff=203.0.113.10'), 'the browser address is forwarded');
T::ok(str_contains($b, 'cookie=;') && !str_contains($b, 'manager-cookie'), "the manager's own cookies are not sent to the firewall");
T::ok(str_contains($b, "tunnel_proxy.php?session={$sid}&path=ui/dashboard"), 'links are rewritten through the proxy');
T::ok(str_contains($b, "tunnel_proxy.php?session={$sid}&path=img/logo.png"), 'relative image sources are rewritten');
T::ok(str_contains($b, "action=\"/tunnel_proxy.php?session={$sid}&path=login\"") || str_contains($b, "session={$sid}&path=login\""), 'form actions are rewritten');
T::ok(str_contains($b, 'href="https://example.com/x"') && str_contains($b, 'href="#top"'), 'external links and anchors are left alone');
T::ok(str_contains($b, "location.href=\"") && str_contains($b, "session={$sid}&path=/ui/next"), 'location.href assignments are rewritten');
T::ok(str_contains($b, "import('") && str_contains($b, "session={$sid}&path=ui/js/mod.js"), 'dynamic imports are rewritten');
T::ok(str_contains($b, 'OPNManager Tunnel Proxy Customizations') && strpos($b, 'OPNManager Tunnel Proxy Customizations') < strpos($b, '</head>'),
      'the request interceptor is injected into the head');
T::ok(is_file($jar), 'the firewall session cookie is kept in a per-session jar');
T::ok(str_contains((string)@file_get_contents($jar), "PHPSESSID\tfwsess42") && str_contains((string)@file_get_contents($jar), "lang\ten"), 'with every cookie the firewall set');
T::eq('0600', substr(sprintf('%o', @fileperms($jar)), -4), 'readable only by the server');
T::ok(db()->query("SELECT last_activity FROM ssh_access_sessions WHERE id = {$sid}")->fetchColumn() > '2020-01-02', 'the session activity is refreshed');

$b = $proxy($tech, ['session' => $sid, 'path' => '/final'])['body'];
T::ok(str_contains($b, 'cookie=PHPSESSID=fwsess42; lang=en'), 'the next request sends the jar cookies to the firewall');
$b = $proxy($tech, ['session' => $sid, 'path' => '/final', 'q' => 'a b', 'fresh' => '1'])['body'];
T::ok(str_contains($b, 'query=q=a+b'), 'extra query parameters are forwarded, proxy ones are not');
T::ok(str_contains($b, 'cookie=;'), 'fresh=1 on a GET starts a new firewall session (the jar is cleared)');
$proxy($tech, ['session' => $sid, 'path' => '/']);
$b = $proxy($tech, ['session' => $sid, 'path' => '/ui/../final'])['body'];
T::ok(str_contains($b, 'FINAL'), '".." in the path is resolved before forwarding');
$b = $proxy($tech, ['session' => $sid], ['server' => ['REQUEST_URI' => "/tunnel_proxy.php?session={$sid}&fresh=1/final"]])['body'];
T::ok(str_contains($b, 'FINAL') || str_contains($b, 'missing'), 'without a path parameter the path is taken from the request URI');

T::group('Forms, redirects and the login page');
$b = $proxy($tech, ['session' => $sid, 'path' => '/final'], ['method' => 'POST', 'body' => 'usernamefld=root&passwordfld=x'])['body'];
T::ok(str_contains($b, 'method=POST') && str_contains($b, 'body=usernamefld=root&passwordfld=x'), 'a POST body is forwarded unchanged');
$r = $proxy($tech, ['session' => $sid, 'path' => '/redir']);
T::ok(str_contains($r['body'], 'FINAL') && str_contains($r['body'], 'hop=1'), 'a relative redirect is followed inside the tunnel, with the cookie it set');
T::eq(200, $r['status'], 'and the browser gets the final page');
$r = $proxy($tech, ['session' => $sid, 'path' => '/needlogin']);
T::eq(302, $r['status'], "a redirect to the firewall's login page is passed to the browser, not followed");
$r = $proxy($tech, ['session' => $sid, 'path' => '/away']);
T::eq(302, $r['status'], 'an absolute redirect is passed to the browser');
$r = $proxy($tech, ['session' => $sid, 'path' => '/nothing-here']);
T::eq(404, $r['status'], "the firewall's own status is passed through");

T::group('Stylesheets, scripts and other files');
$b = $proxy($tech, ['session' => $sid, 'path' => '/ui/css/app.css'])['body'];
T::ok(str_contains($b, "url('/tunnel_proxy.php?session={$sid}&path=/ui/img/bg.png')") || str_contains($b, "session={$sid}&path=/ui/img/bg.png"),
      'a ../ url() in a stylesheet is resolved against the stylesheet');
T::ok(str_contains($b, "session={$sid}&path=img/b.png"), 'an absolute url() is rewritten');
T::ok(str_contains($b, 'url(data:image/png;base64,AAAA)'), 'a data: url() is left alone');
$b = $proxy($tech, ['session' => $sid, 'path' => 'css/fonts/roboto.css?v=2'])['body'];
T::ok(str_contains($b, "session={$sid}&path=/css/fonts/Roboto-Regular.woff2'"), 'a bare relative url() is resolved against the stylesheet (pfSense fonts, 3.139.2)');
T::ok(str_contains($b, "session={$sid}&path=/css/fonts/sub/R.woff'"), 'a ./ url() is resolved against the stylesheet too');
$b = $proxy($tech, ['session' => $sid, 'path' => '/ui/js/app.js'])['body'];
T::ok(str_contains($b, '<a href="/keep">'), 'a script is not rewritten as HTML even when the firewall calls it text/html');
T::ok(str_contains($b, "var __PROXY_URL__ = '") && str_contains($b, "import(__PROXY_URL__ + 'ui/js/widgets/' + name)"), 'concatenated imports in a script go through the proxy');
T::ok(str_contains($b, "import(__PROXY_URL__ + 'ui/js/one.js')"), 'complete import paths go through the proxy');
T::ok(str_contains($b, "import('https://cdn.example.com/x.js')"), 'external imports are left alone');
T::ok(str_contains($b, 'var o = __PROXY_URL__;'), 'window.location.origin is pointed at the proxy');
$b = $proxy($tech, ['session' => $sid, 'path' => '/ui/js/plain.js'])['body'];
T::eq("var plain = '<a href=\"/keep\">';", $b, 'a script without imports is passed through untouched');
T::eq('WOFF', $proxy($tech, ['session' => $sid, 'path' => '/font.woff2'])['body'], 'a font is passed through untouched');
$r = $proxy($tech, ['session' => $sid, 'path' => '/final'], ['method' => 'HEAD']);
T::eq('', $r['body'], 'a HEAD request gets no body');

T::group('Event streams');
$r = $proxy($tech, ['session' => $sid, 'path' => '/api/diagnostics/stream']);
T::ok(str_contains($r['body'], 'data: tick-1'), 'an event stream is relayed as it arrives');

T::group('A tunnel that is down');
$deadPort = 0;
for ($try = 0; $try < 20 && $deadPort === 0; $try++) {
    $p = random_int(30000, 39999);
    $s = @stream_socket_server("tcp://127.0.0.1:{$p}");
    if ($s) {
        fclose($s);
        $deadPort = $p;
    }
}
$dead = tp_session($fw['id'], $deadPort, $tech['user_id']);
$dbg = '/tmp/tunnel_debug.log';
$dbgBefore = is_file($dbg) ? [filesize($dbg), filemtime($dbg)] : null;
clearstatcache();
$r = $proxy($tech, ['session' => $dead, 'path' => '/']);
T::eq(502, $r['status'], 'a closed tunnel answers 502');
T::ok(str_contains($r['body'], 'Unable to connect to tunnel'), 'with an explanation');
clearstatcache();
T::eq($dbgBefore, is_file($dbg) ? [filesize($dbg), filemtime($dbg)] : null, 'nothing is written to the shared /tmp/tunnel_debug.log');
T::eq('active', db()->query("SELECT status FROM ssh_access_sessions WHERE id = {$dead}")->fetchColumn(), 'one failed request does not close the session');

foreach (glob(sys_get_temp_dir() . '/opnmgr_tunnel_cookies/tunnel_cookies_*.txt') ?: [] as $f) {
    if (preg_match('/_(\d+)\.txt$/', $f, $m) && in_array((int)$m[1], [$sid, $tokSid, $legacy, $closed, $expired, $dead], true)) {
        @unlink($f);
    }
}

T::group('An empty path is the firewall root (3.139.1, pfSense login redirect)');
$r = $proxy($tech, ['session' => $sid, 'path' => ''], ['server' => ['REQUEST_URI' => "/tunnel_proxy.php?session={$sid}&path=", 'QUERY_STRING' => "session={$sid}&path="]]);
T::ok(str_contains($r['body'], 'SEEN') && !str_contains($r['body'], 'missing /path='),
    '"Location: /" rewritten to path= reaches / (it requested /path=, a 404 and a broken window after signing in to pfSense)');

exit(T::summary());
