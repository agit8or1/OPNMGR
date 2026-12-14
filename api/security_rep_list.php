<?php
/**
 * IP reputation list for one firewall (3.89.0): the URL-table alias rendered by an ip_reputation policy component
 * points here. Geographic restriction lists (3.90.0) and DNS filtering domain lists (3.106.0) are served the same way. Authenticated by a per-(firewall, template, component) HMAC token in the URL, because the firewall's
 * table updater cannot sign requests; the token only discloses a block list the firewall is meant to enforce.
 *
 * Serves plain text, one canonical CIDR per line, composed at fetch time (inc/security/reputation.php). Answers 404
 * for anything unknown, mistyped or not deployed, so tokens cannot be probed for meaning. Each successful fetch is
 * recorded (security_rep_fetches).
 */
require_once __DIR__ . '/../inc/bootstrap_agent.php';
require_once __DIR__ . '/../inc/security/reputation.php';
require_once __DIR__ . '/../inc/policy/policy.php';

$notFound = function (): never {
    http_response_code(404);
    header('Content-Type: text/plain');
    echo "not found\n";
    exit;
};
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET') {
    $notFound();
}
$f = (string)($_GET['f'] ?? '');
$k = (string)($_GET['k'] ?? '');
$t = (string)($_GET['t'] ?? '');
if (!ctype_digit($f) || !preg_match('/^(\d{1,10})\.([a-z][a-z0-9_]{0,47})$/', $k, $m) || !preg_match('/^[0-9a-f]{64}$/', $t)) {
    $notFound();
}
$fw = (int)$f;
$tpl = (int)$m[1];
$key = $m[2];
if (!hash_equals(security_rep_token($fw, $tpl, $key), $t)) {
    $notFound();
}
$dep = security_rep_deployed_component($fw, $tpl, $key);
if ($dep === null) {
    $notFound();
}
if (($dep['component']['type'] ?? '') === 'geo_restriction') {
    require_once __DIR__ . '/../inc/security/geoip.php';
    $comp = security_geo_compose($fw, $dep['component']);
    if ($comp['dataset'] === null) {
        $notFound();   // never serve an empty allow list (it would block every source)
    }
} elseif (($dep['component']['type'] ?? '') === 'dns_blocklist') {
    // 3.106.0: the domain list of a DNS filtering policy (one domain per line, read by Unbound's blocklist updater).
    require_once __DIR__ . '/../inc/security/dns.php';
    $comp = security_dns_compose($fw, $dep['component']);
} else {
    $comp = security_rep_compose($fw, $dep['component']);
}
$body = $comp['entries'] ? implode("\n", $comp['entries']) . "\n" : '';
$sha = hash('sha256', $body);
security_rep_record_fetch($fw, $tpl, $key, count($comp['entries']), $sha, (string)($_SERVER['REMOTE_ADDR'] ?? ''));
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
header('ETag: "' . substr($sha, 0, 32) . '"');
echo $body;
