<?php
/**
 * Pushover delivery for incident notifications (alerts.php settings).
 *
 * Until 3.82.0 the Pushover toggle and application token were saved and only
 * the test button used them: there was no stored recipient user key, and the
 * alert evaluator never sent anything to Pushover.
 *
 * Settings (alert_settings): pushover_enabled ('true'/'false'),
 * pushover_api_token (application token), pushover_user_key (recipient user or
 * group key, 30 alphanumerics).
 */

declare(strict_types=1);

if (!function_exists('pushover_settings')) {
    /** @return array{enabled:bool,token:string,user_key:string} */
    function pushover_settings(): array {
        $out = ['enabled' => false, 'token' => '', 'user_key' => ''];
        try {
            $rows = db()->query("SELECT setting_name, setting_value FROM alert_settings
                                  WHERE setting_name IN ('pushover_enabled','pushover_api_token','pushover_user_key')")
                        ->fetchAll(PDO::FETCH_KEY_PAIR);
            $out['enabled']  = ($rows['pushover_enabled'] ?? 'false') === 'true';
            $out['token']    = trim((string)($rows['pushover_api_token'] ?? ''));
            $out['user_key'] = trim((string)($rows['pushover_user_key'] ?? ''));
        } catch (Throwable $e) {
            error_log('OPNMGR: pushover_settings failed: ' . $e->getMessage());
        }
        return $out;
    }
}

if (!function_exists('pushover_valid_key')) {
    function pushover_valid_key(string $k): bool {
        return (bool)preg_match('/^[a-zA-Z0-9]{30}$/', $k);
    }
}

if (!function_exists('pushover_ready')) {
    /** Enabled, with both keys well-formed. */
    function pushover_ready(array $s): bool {
        return $s['enabled'] && pushover_valid_key($s['token']) && pushover_valid_key($s['user_key']);
    }
}

if (!function_exists('pushover_payload')) {
    /** Form fields for one incident. Critical incidents are sent at high priority. */
    function pushover_payload(array $s, array $incident): array {
        $sev = strtolower((string)($incident['severity'] ?? 'warning'));
        $host = (string)($incident['hostname'] ?? '');
        return [
            'token'    => $s['token'],
            'user'     => $s['user_key'],
            'title'    => substr(sprintf('[%s] %s', strtoupper($sev), $host !== '' ? $host : 'OPNManager'), 0, 250),
            'message'  => substr((string)($incident['detail'] ?: $incident['title']), 0, 1024),
            'priority' => $sev === 'critical' ? '1' : '0',
        ];
    }
}

if (!function_exists('pushover_send')) {
    /**
     * Send one incident. $transport(array $fields): array{status:int, body:string}
     * defaults to an HTTPS POST to api.pushover.net; tests pass their own.
     *
     * @return array{ok:bool, error:string}
     */
    function pushover_send(array $s, array $incident, ?callable $transport = null): array {
        if (!pushover_ready($s)) {
            return ['ok' => false, 'error' => 'Pushover is not enabled or its keys are incomplete'];
        }
        require_once __DIR__ . '/instance_control.php';
        $held = instance_delivery_blocked('Pushover message');
        if ($held !== null) {
            return ['ok' => false, 'error' => $held];
        }
        $transport = $transport ?? function (array $fields): array {
            // OPNMGR_PUSHOVER_API_URL exists for tests/pushover_delivery_test.php, which defines it in a CLI driver
            // to point the real transport at a local stand-in. Nothing in the product defines it.
            $ch = curl_init(defined('OPNMGR_PUSHOVER_API_URL') ? (string)constant('OPNMGR_PUSHOVER_API_URL') : 'https://api.pushover.net/1/messages.json');
            curl_setopt_array($ch, [
                CURLOPT_POST => true, CURLOPT_POSTFIELDS => $fields, CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT => 15, CURLOPT_CONNECTTIMEOUT => 5,
                CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
            ]);
            $body = curl_exec($ch);
            $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $err = curl_error($ch);
            curl_close($ch);
            return ['status' => $body === false ? 0 : $status, 'body' => $body === false ? $err : (string)$body];
        };
        $r = $transport(pushover_payload($s, $incident));
        if (($r['status'] ?? 0) === 200) {
            return ['ok' => true, 'error' => ''];
        }
        $msg = 'Pushover returned HTTP ' . (int)($r['status'] ?? 0);
        $json = json_decode((string)($r['body'] ?? ''), true);
        if (is_array($json) && !empty($json['errors'])) {
            $msg .= ': ' . implode('; ', array_map('strval', (array)$json['errors']));
        }
        return ['ok' => false, 'error' => $msg];
    }
}

if (!function_exists('pushover_record')) {
    /** Record a delivery attempt in alert_history, the notification log email already writes. */
    function pushover_record(array $incident, array $result): void {
        try {
            $level = in_array($incident['severity'] ?? '', ['info', 'warning', 'critical'], true) ? $incident['severity'] : 'warning';
            db()->prepare(
                "INSERT INTO alert_history (firewall_id, alert_level, alert_type, subject, message,
                        recipients_count, notification_method, status, error_message, sent_at)
                 VALUES (?, ?, ?, ?, ?, ?, 'pushover', ?, ?, NOW())"
            )->execute([
                isset($incident['firewall_id']) ? (int)$incident['firewall_id'] : null,
                $level, (string)($incident['alert_type'] ?? 'incident'),
                substr((string)($incident['title'] ?? ''), 0, 255),
                (string)($incident['detail'] ?? $incident['title'] ?? ''),
                $result['ok'] ? 1 : 0, $result['ok'] ? 'sent' : 'failed', $result['ok'] ? null : $result['error'],
            ]);
        } catch (Throwable $e) {
            error_log('OPNMGR: could not record a Pushover delivery: ' . $e->getMessage());
        }
    }
}
