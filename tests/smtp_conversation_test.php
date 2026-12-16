<?php
/**
 * Alert e-mail delivery, run as a real SMTP conversation against a local stand-in server (tests/lib/smtp_standin.php
 * on 127.0.0.1, ephemeral port). Complements smtp_delivery_test.php, which reads the code: this one runs
 * inc/smtp_mailer.php (send_smtp_email, smtp_verify_credentials, credential decryption and error redaction) and
 * inc/alerts.php (send_email_alert: settings gates, recipients by alert level, per-recipient failures, one
 * alert_history row) over a socket, plain, STARTTLS and implicit TLS, with every refusal the protocol allows.
 *
 * TLS uses a throwaway self-signed certificate that this process trusts through its default stream context's
 * cafile, so the client still verifies the peer. Nothing leaves the loopback interface.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/smtp_conversation_test.php
 */

if ((string)getenv('OPNMGR_MASTER_KEY') === '') {
    putenv('OPNMGR_MASTER_KEY=' . base64_encode(random_bytes(32)));
}
require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/alerts.php';

$smtpc_dir = sys_get_temp_dir() . '/opnmgr-smtpconv-' . getmypid();
@mkdir($smtpc_dir, 0700, true);
$smtpc_scenario = "{$smtpc_dir}/scenario.json";
$smtpc_transcript = "{$smtpc_dir}/transcript.jsonl";
$smtpc_cert = "{$smtpc_dir}/server.pem";
$smtpc_other_ca = "{$smtpc_dir}/other.pem";

/** A self-signed certificate + key for 127.0.0.1 in one PEM file; returns the certificate PEM. */
function smtpc_make_cert(string $path, string $cn): string
{
    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
    $cnf = dirname($path) . '/openssl-' . md5($path) . '.cnf';
    file_put_contents($cnf, "[req]\ndistinguished_name=dn\n[dn]\n[ext]\nsubjectAltName=IP:127.0.0.1\nbasicConstraints=CA:TRUE\n");
    $csr = openssl_csr_new(['commonName' => $cn], $key, ['config' => $cnf, 'digest_alg' => 'sha256']);
    $crt = openssl_csr_sign($csr, null, $key, 2, ['config' => $cnf, 'x509_extensions' => 'ext', 'digest_alg' => 'sha256'], 1);
    openssl_x509_export($crt, $crtPem);
    openssl_pkey_export($key, $keyPem);
    file_put_contents($path, $crtPem . $keyPem);
    return $crtPem;
}

smtpc_make_cert($smtpc_cert, '127.0.0.1');
smtpc_make_cert($smtpc_other_ca, '127.0.0.1');

file_put_contents($smtpc_scenario, '{}');
$smtpc_proc = proc_open([PHP_BINARY, TEST_ROOT . '/tests/lib/smtp_standin.php', $smtpc_scenario, $smtpc_transcript, $smtpc_cert],
    [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $smtpc_pipes);
$smtpc_ready = (string)fgets($smtpc_pipes[1]);
$smtpc_port = preg_match('/^PORT (\d+)/', $smtpc_ready, $m) ? (int)$m[1] : 0;

$smtpc_saved = [
    'settings' => db()->query("SELECT name, value FROM settings WHERE name LIKE 'smtp\\_%'")->fetchAll(PDO::FETCH_KEY_PAIR),
    'alert_settings' => db()->query('SELECT setting_name, setting_value FROM alert_settings')->fetchAll(PDO::FETCH_KEY_PAIR),
];
register_shutdown_function(function () use ($smtpc_dir, $smtpc_scenario, $smtpc_proc, $smtpc_saved) {
    file_put_contents($smtpc_scenario, '{"stop": true}');
    if (is_resource($smtpc_proc)) {
        proc_terminate($smtpc_proc);
        proc_close($smtpc_proc);
    }
    db()->exec("DELETE FROM users WHERE username LIKE '__smtpconv\\_%'");
    db()->exec("DELETE FROM settings WHERE name LIKE 'smtp\\_%'");
    foreach ($smtpc_saved['settings'] as $k => $v) {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?)')->execute([$k, $v]);
    }
    db()->exec('DELETE FROM alert_settings');
    foreach ($smtpc_saved['alert_settings'] as $k => $v) {
        db()->prepare('INSERT INTO alert_settings (setting_name, setting_value) VALUES (?, ?)')->execute([$k, $v]);
    }
    exec('rm -rf ' . escapeshellarg($smtpc_dir));
});

/** Set the stand-in's behaviour for the next connection(s) and clear the transcript. */
function smtpc_scenario(array $sc): void
{
    global $smtpc_scenario, $smtpc_transcript;
    file_put_contents($smtpc_scenario, json_encode($sc));
    @unlink($smtpc_transcript);
}

/** Connections the stand-in finished since the last smtpc_scenario(), each {commands, data, tls}. */
function smtpc_sessions(): array
{
    global $smtpc_transcript;
    clearstatcache();
    $out = [];
    foreach (@file($smtpc_transcript, FILE_IGNORE_NEW_LINES) ?: [] as $l) {
        $out[] = json_decode($l, true);
    }
    return $out;
}

/** Wait (bounded) until the stand-in has logged $n sessions; it writes after the client hangs up. */
function smtpc_wait_sessions(int $n): array
{
    for ($i = 0; $i < 200; $i++) {
        $s = smtpc_sessions();
        if (count($s) >= $n) {
            return $s;
        }
        usleep(10000);
    }
    return smtpc_sessions();
}

/**
 * One mailer call in a child PHP process that trusts exactly $caFile (fsockopen() takes its CA from php.ini, not a
 * stream context). Returns the call's result.
 */
function smtpc_tls_call(string $fn, array $settings, string $caFile): mixed
{
    $cmd = [PHP_BINARY, '-d', 'openssl.cafile=' . $caFile, '-d', 'openssl.capath=/nonexistent', TEST_ROOT . '/tests/lib/smtp_tls_client.php',
            json_encode(['fn' => $fn, 'settings' => $settings])];
    $p = proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    $out = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    stream_get_contents($pipes[2]);
    fclose($pipes[2]);
    proc_close($p);
    return json_decode((string)$out, true)['result'] ?? ['child_output' => $out];
}

function smtpc_set(string $name, ?string $value): void
{
    db()->prepare('DELETE FROM settings WHERE name = ?')->execute([$name]);
    if ($value !== null) {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?)')->execute([$name, $value]);
    }
}

function smtpc_alert_set(array $kv): void
{
    db()->exec('DELETE FROM alert_settings');
    foreach ($kv as $k => $v) {
        db()->prepare('INSERT INTO alert_settings (setting_name, setting_value) VALUES (?, ?)')->execute([$k, $v]);
    }
}

T::ok($smtpc_port > 0, 'SMTP stand-in listening on an ephemeral loopback port');

$plainPass = 'Correct-Horse-Battery-9';
$encPass = opnmgr_encrypt($plainPass);
$base = ['smtp_host' => '127.0.0.1', 'smtp_port' => (string)$smtpc_port, 'smtp_username' => 'alerts@example.test',
         'smtp_password' => $encPass, 'smtp_encryption' => 'none'];

// ---------------------------------------------------------------------------------------------------------------
T::group('send_smtp_email: a complete plain conversation');
smtpc_scenario([]);
$r = send_smtp_email($base, 'ops@example.test', 'Firewall down', '<p>fw1 is <b>offline</b></p>', 'alerts@example.test', 'OPNManager');
T::eq(['success' => true, 'message' => 'Email sent successfully'], $r, 'delivered');
$s = smtpc_wait_sessions(1)[0] ?? ['commands' => [], 'data' => ''];
$cmds = $s['commands'];
T::ok(str_starts_with($cmds[0] ?? '', 'EHLO '), 'EHLO first');
T::eq('AUTH LOGIN', $cmds[1] ?? null, 'no STARTTLS when encryption is none');
T::eq(base64_encode('alerts@example.test'), $cmds[2] ?? null, 'username sent base64');
T::eq(base64_encode($plainPass), $cmds[3] ?? null, 'the decrypted password is sent, never the stored ciphertext');
T::eq(['MAIL FROM: <alerts@example.test>', 'RCPT TO: <ops@example.test>', 'DATA', 'QUIT'], array_slice($cmds, 4), 'envelope, DATA and QUIT');
T::ok(str_contains($s['data'], "From: OPNManager <alerts@example.test>\r\n") && str_contains($s['data'], "Subject: Firewall down\r\n")
    && str_contains($s['data'], "Content-Type: text/html; charset=UTF-8\r\n") && str_contains($s['data'], '<p>fw1 is <b>offline</b></p>'),
    'headers and HTML body in the message');

smtpc_scenario([]);
$r = send_smtp_email(['smtp_password' => $plainPass] + $base, 'ops@example.test', 'S', 'B', 'alerts@example.test');
$s = smtpc_wait_sessions(1)[0] ?? ['commands' => [], 'data' => ''];
T::ok($r['success'] === true && ($s['commands'][3] ?? '') === base64_encode($plainPass), 'a plaintext password stored before encryption still works');
T::ok(str_contains((string)$s['data'], "From: alerts@example.test\r\n"), 'no display name: bare From address');

T::group('send_smtp_email: STARTTLS and implicit TLS');
smtpc_scenario([]);
$r = smtpc_tls_call('send', ['smtp_encryption' => 'tls'] + $base, $smtpc_cert);
$s = smtpc_wait_sessions(1)[0] ?? [];
T::eq(['success' => true, 'message' => 'Email sent successfully'], $r, 'delivered over STARTTLS');
T::ok(($s['tls'] ?? false) === true && ($s['commands'][1] ?? '') === 'STARTTLS' && str_starts_with($s['commands'][2] ?? '', 'EHLO ')
    && ($s['commands'][3] ?? '') === 'AUTH LOGIN', 'STARTTLS, then EHLO again inside TLS before AUTH');
smtpc_scenario(['tls' => 'implicit']);
$r = smtpc_tls_call('send', ['smtp_encryption' => 'ssl'] + $base, $smtpc_cert);
$s = smtpc_wait_sessions(1)[0] ?? [];
T::ok(($r['success'] ?? null) === true && ($s['tls'] ?? false) === true && ($s['commands'][1] ?? '') === 'AUTH LOGIN', 'delivered over implicit TLS without STARTTLS');

// A certificate the client does not trust is refused (peer verification is on).
smtpc_scenario([]);
T::eq(['success' => false, 'error' => 'Failed to enable TLS'], smtpc_tls_call('send', ['smtp_encryption' => 'tls'] + $base, $smtpc_other_ca),
    'STARTTLS to a server with an untrusted certificate fails closed');
smtpc_wait_sessions(1);
smtpc_scenario([]);
T::eq('TLS negotiation failed.', smtpc_tls_call('verify', ['smtp_encryption' => 'tls'] + $base, $smtpc_other_ca), 'and the verifier says so');
smtpc_wait_sessions(1);
smtpc_scenario(['tls' => 'implicit']);
$r = smtpc_tls_call('send', ['smtp_encryption' => 'ssl'] + $base, $smtpc_other_ca);
T::ok(($r['success'] ?? null) === false && str_starts_with((string)($r['error'] ?? ''), 'Failed to connect to SMTP server'), 'implicit TLS to an untrusted certificate fails to connect');
smtpc_wait_sessions(1);

T::group('send_smtp_email: every refusal is reported with the server reply');
$cases = [
    'greet'    => 'SMTP Error: 554 5.3.2 stand-in not accepting mail',
    'starttls' => 'STARTTLS failed: 454 4.7.0 TLS not available',
    'auth'     => 'AUTH failed: 504 5.5.4 mechanism not supported',
    'user'     => 'Username rejected: 535 5.7.8 unknown user',
    'pass'     => 'Authentication failed: 535 5.7.8 Username and Password not accepted',
    'mail'     => 'MAIL FROM failed: 550 5.7.1 sender refused',
    'rcpt'     => 'RCPT TO failed: 550 5.1.1 no such user',
    'data'     => 'DATA failed: 554 5.5.1 no valid recipients',
    'message'  => 'Message not accepted: 552 5.3.4 message too big',
];
foreach ($cases as $fail => $expect) {
    smtpc_scenario(['fail' => $fail]);
    $r = send_smtp_email(['smtp_encryption' => $fail === 'starttls' ? 'tls' : 'none'] + $base, 'ops@example.test', 'S', 'B', 'alerts@example.test');
    T::eq(['success' => false, 'error' => $expect], $r, "refused at {$fail}");
}
smtpc_wait_sessions(1);

T::group('Credentials never reach the error text');
smtpc_set('smtp_username', opnmgr_encrypt('alerts@example.test'));
smtpc_set('smtp_password', $encPass);
smtpc_scenario(['fail' => 'pass', 'pass_reply' => '535 5.7.8 rejected ' . base64_encode($plainPass) . ' for user alerts@example.test password ' . $plainPass]);
$r = send_smtp_email($base, 'ops@example.test', 'S', 'B', 'alerts@example.test');
T::ok($r['success'] === false && !str_contains($r['error'], $plainPass) && !str_contains($r['error'], base64_encode($plainPass)),
    'an echoed AUTH line and the clear-text password are redacted');
T::ok(str_contains($r['error'], '535 5.7.8 rejected [redacted]') && str_contains($r['error'], 'password [redacted]'), 'the server reply is kept for diagnosis');
T::ok(!str_contains($r['error'], 'alerts@example.test'), 'the stored username (decrypted) is redacted too');
$v = smtp_verify_credentials($base);
T::ok(is_string($v) && str_starts_with($v, 'Authentication failed: 535 5.7.8 rejected [redacted]') && !str_contains($v, $plainPass),
    'the verifier reports the same redacted reply');
T::eq(500, strlen(smtp_safe_error(str_repeat('x ', 400))), 'error text is capped at 500 characters');
smtpc_wait_sessions(1);

T::group('smtp_verify_credentials: authenticates and sends nothing');
smtpc_scenario([]);
T::ok(smtp_verify_credentials($base) === true, 'good credentials verify (plain)');
$s = smtpc_wait_sessions(1)[0] ?? ['commands' => []];
T::eq(['AUTH LOGIN', base64_encode('alerts@example.test'), base64_encode($plainPass), 'QUIT'], array_slice($s['commands'], 1), 'AUTH then QUIT: no MAIL, RCPT or DATA');
smtpc_scenario([]);
T::ok(smtpc_tls_call('verify', ['smtp_encryption' => 'tls'] + $base, $smtpc_cert) === true, 'good credentials verify over STARTTLS');
smtpc_wait_sessions(1);
smtpc_scenario(['tls' => 'implicit']);
T::ok(smtpc_tls_call('verify', ['smtp_encryption' => 'ssl'] + $base, $smtpc_cert) === true, 'good credentials verify over implicit TLS');
smtpc_wait_sessions(1);
foreach (['greet' => 'Server did not greet with 220.', 'starttls' => 'STARTTLS refused by the server.',
          'auth' => 'Server did not offer AUTH LOGIN.', 'user' => 'Server rejected the username.'] as $fail => $expect) {
    smtpc_scenario(['fail' => $fail]);
    T::eq($expect, smtp_verify_credentials(['smtp_encryption' => $fail === 'starttls' ? 'tls' : 'none'] + $base), "verifier refused at {$fail}");
}
T::eq('SMTP host and port are required.', smtp_verify_credentials(['smtp_host' => ''] + $base), 'host required');
T::ok(str_starts_with((string)smtp_verify_credentials(['smtp_password' => ''] + $base), 'SMTP username and password are required.'), 'password required');
$broken = 'enc:v1:' . base64_encode(random_bytes(48));
T::ok(str_contains((string)smtp_verify_credentials(['smtp_password' => $broken] + $base), 'could not be decrypted'),
    'an undecryptable stored password is refused, not sent as ciphertext');
T::eq('', smtp_plain_secret($broken), 'smtp_plain_secret returns empty for an undecryptable value');
T::eq('', smtp_plain_secret(''), 'and empty for empty');
// A closed port: bind one, note it, close it.
$tmp = stream_socket_server('tcp://127.0.0.1:0');
$closedPort = (int)substr(stream_socket_get_name($tmp, false), strrpos(stream_socket_get_name($tmp, false), ':') + 1);
fclose($tmp);
T::ok(str_starts_with((string)smtp_verify_credentials(['smtp_port' => (string)$closedPort] + $base), 'Connection failed:'), 'connection refused is reported');
$r = send_smtp_email(['smtp_port' => (string)$closedPort] + $base, 'ops@example.test', 'S', 'B', 'alerts@example.test');
T::ok($r['success'] === false && str_starts_with($r['error'], 'Failed to connect to SMTP server'), 'and by the sender');
smtpc_wait_sessions(1);

// ---------------------------------------------------------------------------------------------------------------
T::group('send_email_alert: gates, recipients and history');
foreach (['smtp_host' => '127.0.0.1', 'smtp_port' => (string)$smtpc_port, 'smtp_username' => opnmgr_encrypt('alerts@example.test'),
          'smtp_password' => $encPass, 'smtp_encryption' => 'none', 'smtp_from_email' => 'noreply@example.test'] as $k => $v) {
    smtpc_set($k, $v);
}
db()->exec("DELETE FROM users WHERE username LIKE '__smtpconv\\_%'");
$mkUser = function (string $name, string $role, ?string $email, ?string $levels) {
    db()->prepare("INSERT INTO users (username, password, role, email, alert_levels) VALUES (?, 'x', ?, ?, ?)")
        ->execute(['__smtpconv_' . $name, $role, $email, $levels]);
};
$mkUser('a1', 'admin', 'a1@smtpconv.test', 'info,warning,critical');
$mkUser('a2', 'admin', 'a2-reject@smtpconv.test', 'info');
$mkUser('a3', 'admin', 'a3@smtpconv.test', 'critical');
$mkUser('t1', 'technician', 't1@smtpconv.test', 'info');
$mkUser('a4', 'admin', null, 'info');
// Other suites' admins can share a database in CI: the expected recipients are whoever opted in to info.
$infoRecipients = db()->query("SELECT email FROM users WHERE role = 'admin' AND email IS NOT NULL AND email != '' AND FIND_IN_SET('info', IFNULL(NULLIF(alert_levels, ''), 'warning,critical'))")
    ->fetchAll(PDO::FETCH_COLUMN);
sort($infoRecipients);

smtpc_alert_set([]);
$r = send_email_alert('info', 'smtpconv', 'Gate', '<p>x</p>');
T::eq(['success' => false, 'sent' => 0, 'errors' => ['Email alerts are not enabled']], $r, 'nothing sent while e-mail alerts are off');
smtpc_alert_set(['email_enabled' => 'yes', 'alerts_info_enabled' => '0']);
T::eq(["Alert level 'info' is not enabled"], send_email_alert('info', 'smtpconv', 'Gate', 'x')['errors'], 'a disabled level is not sent');
smtpc_alert_set(['email_enabled' => 'on', 'alerts_info_enabled' => 'true', 'email_from_name' => 'Fleet alerts']);
smtpc_set('smtp_port', null);
T::eq(['Missing required SMTP setting: smtp_port'], send_email_alert('info', 'smtpconv', 'Gate', 'x')['errors'], 'incomplete SMTP settings are named');
smtpc_set('smtp_port', (string)$smtpc_port);

$before = (int)db()->query('SELECT COALESCE(MAX(id), 0) FROM alert_history')->fetchColumn();
smtpc_scenario(['reject_rcpt' => '-reject@']);
$r = send_email_alert('info', 'smtpconv', 'Gateway down', 'Line one<br>Line <b>two</b>');
$sessions = smtpc_wait_sessions(count($infoRecipients));
$rcpts = [];
foreach ($sessions as $sess) {
    foreach ($sess['commands'] as $c) {
        if (preg_match('/^RCPT TO: <(.+)>$/', $c, $m)) {
            $rcpts[] = $m[1];
        }
    }
}
sort($rcpts);
T::eq($infoRecipients, $rcpts, 'one message per admin who opted in to info (technicians, other levels and no-address users skipped)');
T::ok(in_array('a1@smtpconv.test', $rcpts, true) && !in_array('a3@smtpconv.test', $rcpts, true) && !in_array('t1@smtpconv.test', $rcpts, true),
    'level preference and role respected');
T::eq(count($infoRecipients) - 1, $r['sent'], 'every opted-in admin but the rejected address received it');
T::ok($r['success'] === true, 'success when at least one delivery worked');
T::eq(['Failed to send to a2-reject@smtpconv.test: RCPT TO failed: 550 5.1.1 no such user'], $r['errors'], 'the failed recipient is named with the server reply');
$froms = array_unique(array_map(fn($x) => $x['commands'][4] ?? '', $sessions));
T::eq(['MAIL FROM: <noreply@example.test>'], array_values($froms), 'From falls back to the SMTP from address');
T::ok(str_contains((string)($sessions[0]['data'] ?? ''), 'From: Fleet alerts <noreply@example.test>'), 'display name from alert settings');
$hist = db()->query("SELECT * FROM alert_history WHERE id > {$before} AND alert_type = 'smtpconv'")->fetchAll(PDO::FETCH_ASSOC);
T::eq(1, count($hist), 'one history row for the alert, not one per recipient');
T::eq('partial', $hist[0]['status'] ?? null, 'recorded as partial');
T::eq("Line one\nLine two", $hist[0]['message'] ?? null, 'plain-text message recorded');
T::eq(count($infoRecipients) - 1, (int)($hist[0]['recipients_count'] ?? -1), 'delivered count recorded');
T::ok(str_contains((string)($hist[0]['error_message'] ?? ''), 'a2-reject@smtpconv.test: RCPT TO failed'), 'failure recorded');

smtpc_scenario(['fail' => 'pass']);
$r = send_email_alert('info', 'smtpconv', 'All fail', 'x');
smtpc_wait_sessions(count($infoRecipients));
T::ok($r['success'] === false && $r['sent'] === 0 && count($r['errors']) === count($infoRecipients), 'every delivery failing is a failure with one error per recipient');
$st = db()->query("SELECT status FROM alert_history WHERE alert_type = 'smtpconv' ORDER BY id DESC LIMIT 1")->fetchColumn();
T::eq('failed', $st, 'recorded as failed');

db()->exec("UPDATE users SET email = 'x-reject@smtpconv.test' WHERE username = '__smtpconv_a2'");
db()->exec("UPDATE users SET alert_levels = 'critical' WHERE username = '__smtpconv_a2'");
smtpc_alert_set(['email_enabled' => '1', 'alerts_critical_enabled' => '1']);
$critRecipients = (int)db()->query("SELECT COUNT(*) FROM users WHERE role = 'admin' AND email IS NOT NULL AND email != '' AND FIND_IN_SET('critical', IFNULL(NULLIF(alert_levels, ''), 'warning,critical'))")->fetchColumn();
smtpc_scenario([]);
$r = send_email_alert('critical', 'smtpconv', 'All good', 'x');
smtpc_wait_sessions($critRecipients);
T::ok($r['success'] === true && $r['sent'] === $critRecipients && $r['errors'] === [], 'all deliveries succeed');
$st = db()->query("SELECT status FROM alert_history WHERE alert_type = 'smtpconv' ORDER BY id DESC LIMIT 1")->fetchColumn();
T::eq('sent', $st, 'recorded as sent');

db()->exec("UPDATE users SET alert_levels = 'critical' WHERE username LIKE '__smtpconv\\_%'");
smtpc_alert_set(['email_enabled' => '1', 'alerts_warning_enabled' => '1']);
$warnRecipients = (int)db()->query("SELECT COUNT(*) FROM users WHERE role = 'admin' AND email IS NOT NULL AND email != '' AND FIND_IN_SET('warning', IFNULL(NULLIF(alert_levels, ''), 'warning,critical'))")->fetchColumn();
if ($warnRecipients === 0) {
    T::eq(["No admin users have opted in to receive 'warning' alerts"], send_email_alert('warning', 'smtpconv', 'Nobody', 'x')['errors'], 'nobody opted in: reported, nothing sent');
} else {
    echo "  NOTE  nobody-opted-in case not checked: another suite left an admin with warning alerts in this database\n";
}

// The Alerts page saves an empty "From Email Address" when the field is left blank. That must fall back to the
// SMTP from address (it used to stop every alert with "No from address configured").
smtpc_alert_set(['email_enabled' => '1', 'alerts_critical_enabled' => '1', 'email_from_address' => '', 'email_from_name' => '']);
smtpc_scenario([]);
$r = send_email_alert('critical', 'smtpconv', 'Blank sender field', 'x');
$sessions = smtpc_wait_sessions($critRecipients);
T::ok($r['success'] === true && ($sessions[0]['commands'][4] ?? '') === 'MAIL FROM: <noreply@example.test>',
    'a blank From address on the Alerts page falls back to the SMTP from address');
T::ok(str_contains((string)($sessions[0]['data'] ?? ''), 'From: OpnMgr Alert System <noreply@example.test>'), 'and a blank name to the default name');
smtpc_set('smtp_from_email', null);
smtpc_scenario([]);
$r = send_email_alert('critical', 'smtpconv', 'Username as sender', 'x');
$sessions = smtpc_wait_sessions($critRecipients);
T::ok($r['success'] === true && ($sessions[0]['commands'][4] ?? '') === 'MAIL FROM: <alerts@example.test>',
    'without any from address the decrypted SMTP username is the sender, never its ciphertext');
smtpc_set('smtp_username', '   ');
T::eq(['No from address configured'], send_email_alert('critical', 'smtpconv', 'No sender', 'x')['errors'], 'nothing usable as a sender: refused before sending');
smtpc_set('smtp_username', opnmgr_encrypt('alerts@example.test'));
smtpc_set('smtp_from_email', 'noreply@example.test');

T::group('Repeat suppression reads alert_history');
db()->prepare("INSERT INTO firewalls (hostname, hardware_id, ip_address, status) VALUES ('__smtpconv_fw__', ?, '198.51.100.20', 'online')")
    ->execute([md5('smtpconv' . random_bytes(6))]);
$smtpcFw = (int)db()->lastInsertId();
register_shutdown_function(function () use ($smtpcFw) {
    db()->prepare('DELETE FROM alert_history WHERE firewall_id = ?')->execute([$smtpcFw]);
    db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$smtpcFw]);
});
T::ok(!was_alert_recently_sent($smtpcFw, 'smtpconv_offline') && get_recent_alert_count($smtpcFw) === 0, 'nothing recorded yet: not suppressed');
smtpc_alert_set(['email_enabled' => '1', 'alerts_critical_enabled' => '1']);
smtpc_scenario([]);
$r = send_email_alert('critical', 'smtpconv_offline', 'Firewall offline', 'x', $smtpcFw);
smtpc_wait_sessions($critRecipients);
T::ok($r['success'] === true, 'alert for a firewall delivered');
T::ok(was_alert_recently_sent($smtpcFw, 'smtpconv_offline', 60), 'the same alert type for that firewall is now recent');
T::ok(!was_alert_recently_sent($smtpcFw, 'smtpconv_other', 60), 'another alert type is not');
T::eq(1, get_recent_alert_count($smtpcFw, 24), 'one alert counted for the firewall in the last day');

T::group('generate_alert_email_html');
$html = generate_alert_email_html('critical', 'Firewall offline', 'fw1 has not checked in', 'fw1', ['Last seen' => '10 minutes ago']);
T::ok(str_contains($html, '#dc3545') && str_contains($html, 'CRITICAL') && str_contains($html, 'fw1 has not checked in'), 'critical colours, level and message');
T::ok(str_contains($html, 'Last seen') && str_contains($html, '10 minutes ago'), 'details table');
T::ok(str_contains(generate_alert_email_html('bogus', 'T', 'M'), '#17a2b8'), 'an unknown level renders as info');

exit(T::summary());
