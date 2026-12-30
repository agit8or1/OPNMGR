<?php
/**
 * Recovery readiness of OPNManager itself (manager_recovery.php, docs/MANAGER_RECOVERY.md).
 *
 * An inventory of what a recovery of this installation would need and whether it is in place: database schema
 * and the code that matches it, the environment configuration, key references, connector trust, the state of the
 * job queues, backup age and the off-host copy. It reports NAMES, COUNTS and FINGERPRINT PREFIXES only: no .env
 * value, key material, secret or decrypted plaintext ever leaves these functions (tests/manager_recovery_test.php
 * checks the rendered inventory against the real values).
 *
 * Each item is ['label', 'value', 'state' => ok|warn|fail|unknown, 'note']. 'unknown' means this process cannot
 * observe it (an unreadable directory, a table that does not exist), never "fine".
 *
 * The canary is a stored secret whose only purpose is to prove the master key decrypts what this database holds:
 * settings.recovery_canary is opnmgr_encrypt() of a random, non-secret value and settings.recovery_canary_sha256
 * its hash. A restored database with the wrong OPNMGR_MASTER_KEY fails the canary before anything else is tried.
 *
 * @since 3.150.0
 */

declare(strict_types=1);

require_once __DIR__ . '/crypto.php';
require_once __DIR__ . '/instance_control.php';
require_once __DIR__ . '/system_backup.php';
require_once __DIR__ . '/manager_offhost.php';

/** .env keys a recovered installation cannot start without, and ones it works without (reduced). */
const RECOVERY_ENV_REQUIRED = ['DB_HOST', 'DB_NAME', 'DB_USER', 'DB_PASS', 'OPNMGR_MASTER_KEY'];
const RECOVERY_ENV_OPTIONAL = ['OPNMGR_RELEASE_SIGNING_KEY', 'APP_URL', 'APP_TIMEZONE', 'SESSION_SECRET'];

if (!function_exists('recovery_item')) {
    function recovery_item(string $label, string $value, string $state, string $note = ''): array
    {
        return ['label' => $label, 'value' => $value, 'state' => $state, 'note' => $note];
    }
}

if (!function_exists('recovery_count')) {
    /** One integer from a fixed query; null when it cannot be read. */
    function recovery_count(PDO $pdo, string $sql, array $params = []): ?int
    {
        try {
            $s = $pdo->prepare($sql);
            $s->execute($params);
            return (int)$s->fetchColumn();
        } catch (Throwable $e) {
            return null;
        }
    }
}

if (!function_exists('recovery_canary_check')) {
    /**
     * Decrypt the canary with the current master key. Creates it when absent and the key is usable.
     * @return array{state:string, detail:string}  state: ok | fail | unknown | created
     */
    function recovery_canary_check(?PDO $pdo = null, bool $create = true): array
    {
        $pdo ??= db();
        try {
            $rows = $pdo->query("SELECT name, value FROM settings WHERE name IN ('recovery_canary', 'recovery_canary_sha256')")->fetchAll(PDO::FETCH_KEY_PAIR);
        } catch (Throwable $e) {
            return ['state' => 'unknown', 'detail' => 'the settings table cannot be read'];
        }
        if (!isset($rows['recovery_canary'], $rows['recovery_canary_sha256'])) {
            if (!$create || !opnmgr_crypto_available()) {
                return ['state' => 'unknown', 'detail' => 'no canary is stored yet'];
            }
            $plain = 'opnmgr-recovery-canary:' . bin2hex(random_bytes(16));
            $up = $pdo->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)');
            $up->execute(['recovery_canary', opnmgr_encrypt($plain)]);
            $up->execute(['recovery_canary_sha256', hash('sha256', $plain)]);
            return ['state' => 'created', 'detail' => 'a canary was created; it is checked from now on'];
        }
        $plain = opnmgr_decrypt((string)$rows['recovery_canary']);
        if ($plain === null || !hash_equals((string)$rows['recovery_canary_sha256'], hash('sha256', $plain))) {
            return ['state' => 'fail', 'detail' => 'the canary does not decrypt with the current OPNMGR_MASTER_KEY'];
        }
        return ['state' => 'ok', 'detail' => 'the canary decrypts with the current OPNMGR_MASTER_KEY'];
    }
}

if (!function_exists('recovery_section_schema')) {
    function recovery_section_schema(PDO $pdo, string $root): array
    {
        $code = offhost_code_migrations($root);
        try {
            $applied = $pdo->query('SELECT migration FROM schema_migrations')->fetchAll(PDO::FETCH_COLUMN);
        } catch (Throwable $e) {
            return [recovery_item('Applied migrations', 'unknown', 'unknown', 'schema_migrations cannot be read')];
        }
        $applied = array_map('strval', $applied);
        $numbered = array_values(array_filter($applied, fn($m) => (bool)preg_match('/^\d{4}_/', $m)));
        sort($numbered, SORT_STRING);
        $latest = $numbered ? (string)end($numbered) : 'none';
        $pending = array_values(array_diff($code, $applied));
        $unknown = array_values(array_diff($numbered, $code));
        return [
            recovery_item('Applied migrations', (string)count($applied), 'ok'),
            recovery_item('Newest applied migration', $latest, 'ok'),
            recovery_item('Newest migration in this code', $code ? (string)end($code) : 'none', 'ok'),
            recovery_item('Application version', defined('APP_VERSION') ? (string)constant('APP_VERSION') : 'unknown', defined('APP_VERSION') ? 'ok' : 'unknown'),
            recovery_item('Pending migrations', (string)count($pending), $pending ? 'warn' : 'ok', $pending ? 'run php scripts/migrate.php' : ''),
            recovery_item('Code is compatible with this database', $unknown ? 'no' : 'yes', $unknown ? 'fail' : 'ok',
                $unknown ? 'the database has migrations this code does not ship (' . implode(', ', array_slice($unknown, 0, 3)) . '): it was restored from a newer version' : ''),
        ];
    }
}

if (!function_exists('recovery_env_present')) {
    function recovery_env_present(string $name): bool
    {
        $v = $_ENV[$name] ?? getenv($name);
        return is_string($v) && trim($v) !== '';
    }
}

if (!function_exists('recovery_section_environment')) {
    function recovery_section_environment(string $root): array
    {
        $missing = array_values(array_filter(RECOVERY_ENV_REQUIRED, fn($k) => !recovery_env_present($k)));
        $optMissing = array_values(array_filter(RECOVERY_ENV_OPTIONAL, fn($k) => !recovery_env_present($k)));
        return [
            recovery_item('.env file', is_file($root . '/.env') ? 'present' : 'absent', is_file($root . '/.env') ? 'ok' : 'warn',
                is_file($root . '/.env') ? '' : 'the configuration comes from the process environment only'),
            recovery_item('Required settings present', (count(RECOVERY_ENV_REQUIRED) - count($missing)) . ' of ' . count(RECOVERY_ENV_REQUIRED),
                $missing ? 'fail' : 'ok', $missing ? 'missing: ' . implode(', ', $missing) : implode(', ', RECOVERY_ENV_REQUIRED)),
            recovery_item('Optional settings present', (count(RECOVERY_ENV_OPTIONAL) - count($optMissing)) . ' of ' . count(RECOVERY_ENV_OPTIONAL),
                'ok', $optMissing ? 'not set: ' . implode(', ', $optMissing) : ''),
        ];
    }
}

if (!function_exists('recovery_section_keys')) {
    function recovery_section_keys(PDO $pdo, string $root): array
    {
        $crypto = opnmgr_crypto_status();
        $items = [recovery_item('Master key (OPNMGR_MASTER_KEY)', $crypto['ok'] ? 'present, valid' : $crypto['reason'], $crypto['ok'] ? 'ok' : 'fail')];
        require_once __DIR__ . '/release_manifest.php';
        $pub = release_public_key_b64();
        $items[] = recovery_item('Agent release public key', $pub !== null ? 'fingerprint ' . substr(hash('sha256', (string)base64_decode($pub)), 0, 12) : 'no signing key configured',
            $pub !== null ? 'ok' : 'warn', $pub !== null ? 'agents pin this key; a recovered manager must sign with the same one' : 'agent updates cannot be signed');
        $dbKeys = recovery_count($pdo, "SELECT COUNT(*) FROM firewalls WHERE ssh_private_key IS NOT NULL AND ssh_private_key <> ''");
        $items[] = recovery_item('Firewall SSH keys in the database', $dbKeys === null ? 'unknown' : (string)$dbKeys, $dbKeys === null ? 'unknown' : 'ok');
        $dir = sysbackup_keys_dir($root);
        $files = ($dir !== null && is_readable($dir)) ? count(glob($dir . '/id_firewall_*') ?: []) : null;
        $items[] = recovery_item('Firewall SSH key files', $files === null ? 'unknown' : (string)$files, $files === null ? 'unknown' : 'ok',
            $dir === null ? 'no key directory found' : ($files === null ? 'the key directory is not readable by this process' : ''));
        $enrol = $dir !== null && is_readable($dir) ? (is_file($dir . '/opnmgr_enrollment') ? 'present' : 'absent') : 'unknown';
        $items[] = recovery_item('Enrolment key', $enrol, $enrol === 'present' ? 'ok' : ($enrol === 'absent' ? 'warn' : 'unknown'));
        return $items;
    }
}

if (!function_exists('recovery_section_connectors')) {
    function recovery_section_connectors(PDO $pdo): array
    {
        $canary = recovery_canary_check($pdo);
        $items = [recovery_item('Decrypt self-test (canary)', $canary['state'] === 'created' ? 'created' : $canary['state'],
            $canary['state'] === 'created' ? 'ok' : $canary['state'], $canary['detail'])];
        try {
            $dests = $pdo->query('SELECT type, secrets_enc FROM integration_destinations')->fetchAll(PDO::FETCH_ASSOC);
        } catch (Throwable $e) {
            $dests = null;
        }
        if ($dests === null) {
            $items[] = recovery_item('Integration destinations', 'unknown', 'unknown');
        } else {
            $total = count($dests);
            $m0 = count(array_filter($dests, fn($d) => $d['type'] === 'm0nitor'));
            $bad = count(array_filter($dests, fn($d) => (string)$d['secrets_enc'] !== '' && opnmgr_decrypt((string)$d['secrets_enc']) === null));
            $items[] = recovery_item('Integration destinations (m0nitor)', $total . ' (' . $m0 . ')', 'ok');
            $items[] = recovery_item('Destination secrets that decrypt', ($total - $bad) . ' of ' . $total, $bad ? 'fail' : 'ok',
                $bad ? 'these destinations were encrypted with a different master key' : '');
        }
        $items[] = recovery_connect_item($pdo);
        return $items;
    }
}

if (!function_exists('recovery_connect_item')) {
    /** Connect: active connections and whether their local private keys open with the current master key. */
    function recovery_connect_item(PDO $pdo): array
    {
        $active = recovery_count($pdo, "SELECT COUNT(*) FROM connect_connections WHERE state = 'active'");
        if ($active === null) {
            return recovery_item('Connected applications', 'unknown', 'unknown');
        }
        if ($active === 0) {
            return recovery_item('Connected applications', '0 active', 'ok');
        }
        $ok = 0;
        try {
            require_once __DIR__ . '/connect/core.php';
            foreach ($pdo->query("SELECT id FROM connect_connections WHERE state = 'active'")->fetchAll(PDO::FETCH_COLUMN) as $id) {
                try {
                    $ok += connect_local_key((int)$id) !== null ? 1 : 0;
                } catch (Throwable $e) {
                    // counted as not opening
                }
            }
        } catch (Throwable $e) {
            return recovery_item('Connected applications', $active . ' active', 'unknown', 'the Connect keys could not be checked');
        }
        return recovery_item('Connected applications', $active . ' active; keys open for ' . $ok, $ok === $active ? 'ok' : 'fail',
            $ok === $active ? '' : 'some connection keys do not open with the current master key; re-pair them');
    }
}

if (!function_exists('recovery_section_jobs')) {
    function recovery_section_jobs(PDO $pdo): array
    {
        $q = fn(string $sql) => recovery_count($pdo, $sql);
        $pending = $q("SELECT COUNT(*) FROM firewall_commands WHERE status = 'pending'");
        $sent = $q("SELECT COUNT(*) FROM firewall_commands WHERE status = 'sent'");
        $proxy = $q("SELECT COUNT(*) FROM request_queue WHERE status = 'pending'");
        $deliv = $q("SELECT COUNT(*) FROM integration_deliveries WHERE status IN ('pending', 'retry', 'leased', 'sending')");
        $running = $q("SELECT COUNT(*) FROM scheduled_tasks WHERE last_status = 'running'");
        $fmt = fn(?int $n) => $n === null ? 'unknown' : (string)$n;
        $st = fn(?int $n) => $n === null ? 'unknown' : 'ok';
        $overdue = null;
        try {
            require_once __DIR__ . '/cron_runs.php';
            $overdue = count(cron_jobs_overdue());
        } catch (Throwable $e) {
            $overdue = null;
        }
        return [
            recovery_item('Firewall commands queued', $fmt($pending), $st($pending), 'held while this instance is paused'),
            recovery_item('Firewall commands sent, awaiting a result', $fmt($sent), $st($sent)),
            recovery_item('Proxy requests queued', $fmt($proxy), $st($proxy)),
            recovery_item('Integration deliveries pending', $fmt($deliv), $st($deliv)),
            recovery_item('Scheduled jobs running', $fmt($running), $st($running)),
            recovery_item('Scheduled jobs overdue', $fmt($overdue), $overdue === null ? 'unknown' : ($overdue > 0 ? 'warn' : 'ok')),
        ];
    }
}

if (!function_exists('recovery_section_backups')) {
    function recovery_section_backups(string $root, int $now): array
    {
        $items = [];
        $dir = sysbackup_dir();
        if (!is_dir($dir) || !is_readable($dir)) {
            $items[] = recovery_item('Newest local backup', 'unknown', 'unknown', 'the backup directory is not readable by this process');
        } else {
            $list = sysbackup_list();
            $age = $list ? (int)floor(($now - $list[0]['mtime']) / 86400) : null;
            $items[] = recovery_item('Newest local backup', $age === null ? 'none' : $age . ' day(s) old', $age === null ? 'fail' : ($age > 7 ? 'warn' : 'ok'));
        }
        return array_merge($items, recovery_offhost_items($root, $now));
    }
}

if (!function_exists('recovery_offhost_items')) {
    function recovery_offhost_items(string $root, int $now): array
    {
        $cfg = offhost_settings();
        if (!$cfg['enabled']) {
            return [recovery_item('Off-host copies', 'not configured', 'warn', 'without one, losing this host loses the backups too')];
        }
        $raw = offhost_parse_public_key($cfg['public_key']);
        $items = [recovery_item('Off-host copies', 'enabled, keep ' . $cfg['retention'], 'ok'),
                  recovery_item('Recipient key fingerprint', $raw !== null ? offhost_fingerprint($raw) : 'invalid', $raw !== null ? 'ok' : 'fail')];
        $why = offhost_validate_destination($cfg['dir'], $root);
        $same = offhost_same_filesystem($cfg['dir'], $root);
        $items[] = recovery_item('Destination', $why === null ? 'writable' : 'unavailable', $why === null ? ($same ? 'warn' : 'ok') : 'fail',
            $why ?? ($same === true ? 'on the same filesystem as the application: not off-host' : ($same === null ? 'filesystem unknown' : 'separate filesystem')));
        $copies = $why === null ? offhost_list($cfg['dir']) : [];
        $items[] = recovery_item('Copies at the destination', $why === null ? (string)count($copies) : 'unknown', $why === null ? ($copies ? 'ok' : 'warn') : 'unknown');
        $last = $cfg['last'];
        if (!$last) {
            $items[] = recovery_item('Last copy', 'never', 'warn');
        } else {
            $age = (int)floor(($now - (int)strtotime((string)$last['at'])) / 86400);
            $items[] = recovery_item('Last copy', ($last['ok'] ? 'succeeded' : 'failed') . ', ' . $age . ' day(s) ago', !$last['ok'] ? 'fail' : ($age > 2 ? 'warn' : 'ok'),
                $last['ok'] ? '' : (string)$last['error']);
        }
        return $items;
    }
}

if (!function_exists('recovery_section_instance')) {
    function recovery_section_instance(): array
    {
        $p = instance_pause_detail();
        $lease = instance_lease_state();
        $leaseText = !$lease['available'] ? 'unknown (migration 0094 not applied)'
            : ($lease['holder'] === null ? 'not taken yet' : ($lease['mine'] ? 'held by this instance' : 'held by ' . $lease['holder']) . ($lease['expired'] ? ' (expired)' : ', until ' . $lease['expires_at']));
        return [
            recovery_item('Instance id', instance_id(), 'ok', 'derived per host and database; a restored copy gets a new one'),
            recovery_item('Paused', $p['paused'] ? 'yes' : 'no', $p['paused'] ? 'warn' : 'ok', $p['paused'] ? trim($p['reason'] . ' (' . $p['by'] . ', ' . $p['at'] . ')') : ''),
            recovery_item('Dispatch lease', $leaseText, !$lease['available'] ? 'unknown' : ($lease['mine'] || $lease['expired'] || $lease['holder'] === null ? 'ok' : 'warn')),
        ];
    }
}

if (!function_exists('recovery_readiness')) {
    /**
     * The full inventory. @return array<string, array<int, array{label:string,value:string,state:string,note:string}>>
     */
    function recovery_readiness(?string $root = null, ?int $now = null): array
    {
        $root ??= dirname(__DIR__);
        $now ??= time();
        $pdo = db();
        return [
            'Instance' => recovery_section_instance(),
            'Database and code' => recovery_section_schema($pdo, $root),
            'Environment configuration' => recovery_section_environment($root),
            'Key references' => recovery_section_keys($pdo, $root),
            'Connector trust' => recovery_section_connectors($pdo),
            'Jobs and queues' => recovery_section_jobs($pdo),
            'Backups' => recovery_section_backups($root, $now),
        ];
    }
}

if (!function_exists('recovery_summary')) {
    /** Worst state per section and overall. @return array{overall:string, counts:array<string,int>} */
    function recovery_summary(array $readiness): array
    {
        $counts = ['ok' => 0, 'warn' => 0, 'fail' => 0, 'unknown' => 0];
        foreach ($readiness as $items) {
            foreach ($items as $i) {
                $counts[$i['state']] = ($counts[$i['state']] ?? 0) + 1;
            }
        }
        $overall = $counts['fail'] ? 'fail' : ($counts['warn'] ? 'warn' : ($counts['unknown'] ? 'unknown' : 'ok'));
        return ['overall' => $overall, 'counts' => $counts];
    }
}
