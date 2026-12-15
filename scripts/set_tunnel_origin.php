<?php
/**
 * Configure the separate origin for firewall web UIs (security.tunnel_origin).
 *
 *   php scripts/set_tunnel_origin.php https://fwui.example     turn it on (a DNS name with its own TLS certificate,
 *                                                              pointing at this server, served by the same PHP app)
 *   php scripts/set_tunnel_origin.php --off                    turn it off (the UI is proxied on the manager origin)
 *   php scripts/set_tunnel_origin.php                          show the current value
 *
 * The web server must answer that name with this application (same document root); see docs/TUNNEL_ORIGIN.md.
 */
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require_once __DIR__ . '/../inc/bootstrap.php';

$arg = $argv[1] ?? '';
if ($arg === '') {
    $to = tunnel_origin();
    echo $to ? "tunnel origin: {$to['origin']}\n" : "tunnel origin: off (firewall UIs are proxied on the manager origin)\n";
    exit(0);
}
if ($arg === '--off') {
    db()->exec("DELETE FROM settings WHERE name = 'tunnel_origin_url'");
    audit_log('settings.tunnel_origin', ['message' => 'Separate tunnel origin turned off']);
    echo "tunnel origin: off\n";
    exit(0);
}
$to = tunnel_origin_parse($arg);
if (!$to) {
    fwrite(STDERR, "refusing: give an https:// DNS name (no IP address, path or query), e.g. https://fwui.example\n");
    exit(1);
}
$manager = strtolower(preg_replace('/:\d+$/', '', (string)parse_url((string)(getenv('OPNMGR_BASE_URL') ?: ''), PHP_URL_HOST)));
if ($manager !== '' && $manager === $to['host']) {
    fwrite(STDERR, "refusing: the tunnel origin must be a different host from the manager\n");
    exit(1);
}
$ips = gethostbynamel($to['host']) ?: [];
if (!$ips) { fwrite(STDERR, "warning: {$to['host']} does not resolve from this server yet\n"); }
db()->prepare("INSERT INTO settings (name, value) VALUES ('tunnel_origin_url', ?) ON DUPLICATE KEY UPDATE value = VALUES(value)")->execute([$to['origin']]);
audit_log('settings.tunnel_origin', ['message' => "Separate tunnel origin set to {$to['origin']}"]);
echo "tunnel origin: {$to['origin']}" . ($ips ? ' (resolves to ' . implode(', ', $ips) . ')' : '') . "\n";
