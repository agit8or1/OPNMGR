<?php
/**
 * Agent authentication status, validation and migration from the shell (3.85.0).
 *
 *   php scripts/agent_auth_status.php                 status + inventory
 *   php scripts/agent_auth_status.php --check         exit 1 on a configuration error
 *   php scripts/agent_auth_status.php --json          machine-readable
 *   php scripts/agent_auth_status.php --set-mode require_signed
 *   php scripts/agent_auth_status.php --set-mode compatibility --reason "why, 10+ chars" --yes
 *
 * Weakening the mode needs --reason and --yes; it is recorded with the shell
 * user in agent_auth_mode_ack and the audit log, exactly as the web page does.
 */
require_once __DIR__ . '/../inc/cli_guard.php';
require_once __DIR__ . '/../inc/bootstrap_agent.php';
require_once __DIR__ . '/../inc/agent_auth_policy.php';

$args = $argv;
array_shift($args);
$opt = function (string $name) use ($args): ?string {
    $i = array_search($name, $args, true);
    return ($i !== false && isset($args[$i + 1])) ? $args[$i + 1] : null;
};
$has = fn(string $f) => in_array($f, $args, true);

if (($mode = $opt('--set-mode')) !== null) {
    if ($mode !== AGENT_AUTH_DEFAULT_MODE && !$has('--yes')) {
        fwrite(STDERR, "Refusing to weaken agent authentication without --yes (and --reason).\n");
        exit(2);
    }
    $who = (function_exists('audit_cli_username') ? audit_cli_username() : null) ?? 'cli';
    $r = agent_auth_set_mode($mode, $who . ' (cli)', (string)$opt('--reason'), 'cli');
    if (!$r['ok']) {
        fwrite(STDERR, $r['error'] . "\n");
        exit(2);
    }
    echo "agent_auth_mode: {$r['previous']} -> {$r['mode']}\n";
    exit(0);
}

$check = agent_auth_validate_config();
$inv = [];
try {
    $inv = agent_auth_inventory();
} catch (Throwable $e) {
}

if ($has('--json')) {
    echo json_encode(['check' => $check, 'inventory' => $inv], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), "\n";
    exit($check['ok'] ? 0 : 1);
}

$p = $check['policy'];
printf("Mode in force : %s%s\n", $p['mode'], $p['status'] !== 'ok' ? "  (stored: " . ($p['stored'] ?? 'none') . ", {$p['status']})" : '');
if (!empty($p['ack'])) {
    printf("Acknowledged  : %s at %s (%s) %s\n", $p['ack']['by'], $p['ack']['at'], $p['ack']['source'], $p['ack']['reason']);
}
foreach ($check['errors'] as $e) {
    echo "ERROR   $e\n";
}
foreach ($check['warnings'] as $w) {
    echo "WARNING $w\n";
}
if (!$has('--check')) {
    echo "\n";
    printf("%-30s %-8s %-18s %-20s %s\n", 'FIREWALL', 'AGENT', 'METHOD', 'LAST SIGNED', 'NOTES');
    foreach ($inv as $r) {
        $notes = [];
        if ($r['exempt']) { $notes[] = 'exempt until ' . $r['agent_auth_legacy_until']; }
        if ($r['refused_under_require_signed']) { $notes[] = 'refused under require_signed'; }
        if ($r['rotation_pending']) { $notes[] = 'rotation pending'; }
        printf("%-30s %-8s %-18s %-20s %s\n", substr((string)$r['hostname'], 0, 30), (string)($r['agent_version'] ?? '-'),
            $r['method'], (string)($r['agent_last_signed_at'] ?? 'never'), implode('; ', $notes));
    }
}
exit($check['ok'] ? 0 : 1);
