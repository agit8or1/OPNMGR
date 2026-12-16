<?php
/**
 * A local SMTP stand-in for tests: listens on 127.0.0.1 on an ephemeral port, prints "PORT <n>" once listening,
 * then serves connections one at a time until its scenario file says {"stop": true} or nothing connects for 30 s.
 *
 *   php tests/lib/smtp_standin.php <scenario.json> <transcript.jsonl> <cert.pem>
 *
 * The scenario file is re-read at every connection, so a test changes behaviour between calls:
 *   tls:   "none" (plain, STARTTLS offered), "implicit" (TLS before the greeting), default "none"
 *   fail:  the step that is refused: greet, starttls, auth, user, pass, mail, rcpt, data, message
 *   reject_rcpt: a substring; RCPT TO addresses containing it get 550 (per-recipient failures)
 *   pass_reply:  the full reply line to the password step when fail = pass (to test echoed credentials)
 * Each finished connection appends one JSON line {commands: [...], data: "..."} to the transcript file.
 * Never contacts anything: it only answers on loopback.
 */

[$scenarioFile, $transcriptFile, $certFile] = array_slice($argv, 1, 3);

$ctx = stream_context_create(['ssl' => ['local_cert' => $certFile, 'allow_self_signed' => true, 'verify_peer' => false]]);
$server = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $ctx);
if (!$server) {
    fwrite(STDERR, "listen failed: {$errstr}\n");
    exit(1);
}
$name = stream_socket_get_name($server, false);
echo 'PORT ' . substr($name, strrpos($name, ':') + 1) . "\n";
fflush(STDOUT);

while (true) {
    $conn = @stream_socket_accept($server, 30);
    if (!$conn) {
        break;
    }
    $sc = json_decode((string)@file_get_contents($scenarioFile), true) ?: [];
    if (!empty($sc['stop'])) {
        fclose($conn);
        break;
    }
    stream_set_timeout($conn, 10);
    $fail = (string)($sc['fail'] ?? '');
    $log = ['commands' => [], 'data' => null, 'tls' => false];
    $say = static function (string $line) use ($conn): void {
        fwrite($conn, $line . "\r\n");
    };

    if (($sc['tls'] ?? 'none') === 'implicit') {
        if (!@stream_socket_enable_crypto($conn, true, STREAM_CRYPTO_METHOD_TLS_SERVER)) {
            fclose($conn);
            file_put_contents($transcriptFile, json_encode($log + ['handshake' => 'failed']) . "\n", FILE_APPEND);
            continue;
        }
        $log['tls'] = true;
    }
    $say($fail === 'greet' ? '554 5.3.2 stand-in not accepting mail' : '220 stand-in ESMTP');
    $step = 'cmd';
    while ($fail !== 'greet' && ($line = fgets($conn, 2048)) !== false) {
        $line = rtrim($line, "\r\n");
        $log['commands'][] = $line;
        if ($step === 'user') {
            $step = 'pass';
            $say($fail === 'user' ? '535 5.7.8 unknown user' : '334 UGFzc3dvcmQ6');
            if ($fail === 'user') {
                $step = 'cmd';
            }
            continue;
        }
        if ($step === 'pass') {
            $step = 'cmd';
            $say($fail === 'pass' ? (string)($sc['pass_reply'] ?? '535 5.7.8 Username and Password not accepted') : '235 2.7.0 Authentication successful');
            continue;
        }
        $verb = strtoupper(strtok($line, ' :') ?: '');
        if ($verb === 'EHLO') {
            fwrite($conn, "250-stand-in greets you\r\n250-8BITMIME\r\n250-STARTTLS\r\n250 AUTH LOGIN PLAIN\r\n");
        } elseif ($verb === 'STARTTLS') {
            if ($fail === 'starttls') {
                $say('454 4.7.0 TLS not available');
                continue;
            }
            $say('220 2.0.0 Ready to start TLS');
            if (!@stream_socket_enable_crypto($conn, true, STREAM_CRYPTO_METHOD_TLS_SERVER)) {
                $log['handshake'] = 'failed';
                break;
            }
            $log['tls'] = true;
        } elseif ($verb === 'AUTH') {
            if ($fail === 'auth') {
                $say('504 5.5.4 mechanism not supported');
                continue;
            }
            $step = 'user';
            $say('334 VXNlcm5hbWU6');
        } elseif ($verb === 'MAIL') {
            $say($fail === 'mail' ? '550 5.7.1 sender refused' : '250 2.1.0 OK');
        } elseif ($verb === 'RCPT') {
            $reject = (string)($sc['reject_rcpt'] ?? '');
            $say($fail === 'rcpt' || ($reject !== '' && str_contains($line, $reject)) ? '550 5.1.1 no such user' : '250 2.1.5 OK');
        } elseif ($verb === 'DATA') {
            if ($fail === 'data') {
                $say('554 5.5.1 no valid recipients');
                continue;
            }
            $say('354 End data with <CR><LF>.<CR><LF>');
            $data = '';
            while (($d = fgets($conn, 4096)) !== false && rtrim($d, "\r\n") !== '.') {
                $data .= $d;
            }
            $log['data'] = $data;
            $say($fail === 'message' ? '552 5.3.4 message too big' : '250 2.0.0 queued as STANDIN1');
        } elseif ($verb === 'QUIT') {
            $say('221 2.0.0 bye');
            break;
        } else {
            $say('502 5.5.2 command not recognised');
        }
    }
    @fclose($conn);
    file_put_contents($transcriptFile, json_encode($log) . "\n", FILE_APPEND);
}
fclose($server);
