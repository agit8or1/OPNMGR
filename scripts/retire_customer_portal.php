<?php

require_once __DIR__ . '/../inc/cli_guard.php';
opnmgr_block_direct_web_access(__FILE__);
/**
 * Preview what retiring the customer portal changes (3.150.0, docs/CUSTOMER_PORTAL.md). Read-only: it never writes.
 *
 * Migration database/migrations/0092_retire_customer_portal.sql applies the changes (run by scripts/migrate.php on
 * upgrade). This script counts the rows that migration's statements select, with the same conditions, so an operator
 * can see the effect before upgrading or confirm afterwards that nothing is left (every count 0).
 *
 * Usage:
 *   php scripts/retire_customer_portal.php --dry-run          # human-readable
 *   php scripts/retire_customer_portal.php --dry-run --json   # machine-readable
 *
 * Exit codes: 0 = previewed, 1 = database error, 2 = usage (without --dry-run nothing is done).
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("retire_customer_portal.php may only be run from the command line\n");
}

$args = array_slice($argv, 1);
if (!in_array('--dry-run', $args, true)) {
    fwrite(STDERR, "This script only previews (--dry-run). The changes are applied by migration 0092: php scripts/migrate.php\n");
    exit(2);
}
$json = in_array('--json', $args, true);

require_once __DIR__ . '/../inc/bootstrap_agent.php';

/**
 * Count what migration 0092 would change. Each condition below is the WHERE clause of the matching statement there.
 *
 * @return array<string, mixed>
 */
function retire_customer_portal_preview(PDO $pdo): array
{
    $one = function (string $sql) use ($pdo): int {
        return (int)$pdo->query($sql)->fetchColumn();
    };
    $out = [
        'database' => (string)$pdo->query('SELECT DATABASE()')->fetchColumn(),
        'customer_users_total' => $one("SELECT COUNT(*) FROM users WHERE role = 'customer'"),
        'customer_users_to_disable' => $one("SELECT COUNT(*) FROM users WHERE role = 'customer' AND is_active = 1"),
        'api_tokens_to_revoke' => $one("SELECT COUNT(*) FROM api_tokens t JOIN users u ON u.id = t.user_id
                                         WHERE u.role = 'customer' AND t.revoked_at IS NULL"),
        'sso_identities_to_remove' => $one("SELECT COUNT(*) FROM sso_identities i JOIN users u ON u.id = i.user_id WHERE u.role = 'customer'"),
        'oidc_links_to_clear' => $one("SELECT COUNT(*) FROM users WHERE role = 'customer' AND oidc_link_key IS NOT NULL"),
        'reports_to_unpublish' => $one('SELECT COUNT(*) FROM reports WHERE portal_published_at IS NOT NULL'),
        'settings_to_delete' => $pdo->query("SELECT `name`, `value` FROM settings
                                             WHERE `name` IN ('customer_logins_enabled', 'customer_logins_require_mfa') ORDER BY `name`")
                                    ->fetchAll(PDO::FETCH_KEY_PAIR),
        'unknown_role_users' => $one("SELECT COUNT(*) FROM users WHERE role NOT IN ('admin', 'technician', 'readonly', 'customer')"),
        'customer_sign_ins_last_24h' => $one("SELECT COUNT(*) FROM audit_log WHERE action = 'customer.sign_in' AND success = 1
                                               AND occurred_at > NOW() - INTERVAL 1 DAY"),
    ];
    $applied = $pdo->prepare('SELECT applied_at FROM schema_migrations WHERE migration = ?');
    $applied->execute(['0092_retire_customer_portal.sql']);
    $at = $applied->fetchColumn();
    $out['migration_0092'] = $at === false ? 'pending' : 'applied ' . $at;
    $out['php_sessions'] = retire_customer_portal_sessions();
    return $out;
}

/**
 * Customer sessions in PHP's session files, when this user can read them (usually only www-data or root can). A
 * migration cannot reach them; each ends on its next request whatever this finds.
 *
 * @return array{readable: bool, path: string, customer_sessions: ?int, files: ?int}
 */
function retire_customer_portal_sessions(): array
{
    $path = (string)ini_get('session.save_path');
    $path = $path !== '' ? preg_replace('/^.*;/', '', $path) : '/var/lib/php/sessions';
    $files = @scandir((string)$path);
    if ($files === false) {
        return ['readable' => false, 'path' => (string)$path, 'customer_sessions' => null, 'files' => null];
    }
    $n = 0;
    $seen = 0;
    foreach ($files as $f) {
        if (!str_starts_with($f, 'sess_')) {
            continue;
        }
        $seen++;
        $data = @file_get_contents($path . '/' . $f);
        if (is_string($data) && str_contains($data, 'role|s:8:"customer"')) {
            $n++;
        }
    }
    return ['readable' => true, 'path' => (string)$path, 'customer_sessions' => $n, 'files' => $seen];
}

try {
    $p = retire_customer_portal_preview(db());
} catch (Throwable $e) {
    fwrite(STDERR, 'Could not read the database: ' . $e->getMessage() . "\n");
    exit(1);
}

if ($json) {
    echo json_encode($p, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    exit(0);
}

$s = $p['php_sessions'];
$settings = $p['settings_to_delete'] ? implode(', ', array_map(fn($k, $v) => "{$k}={$v}", array_keys($p['settings_to_delete']), $p['settings_to_delete'])) : 'none';
printf("Retire the customer portal: DRY RUN, nothing is changed (database %s)\n\n", $p['database']);
printf("  Migration 0092 ..................................... %s\n", $p['migration_0092']);
printf("  Customer-role users (rows kept) .................... %d\n", $p['customer_users_total']);
printf("    to disable and sign out ........................... %d\n", $p['customer_users_to_disable']);
printf("  Their API tokens to revoke ......................... %d\n", $p['api_tokens_to_revoke']);
printf("  Their single sign-on links to remove ............... %d (LDAP/SAML) + %d (OpenID Connect)\n", $p['sso_identities_to_remove'], $p['oidc_links_to_clear']);
printf("  Reports published to the portal to withdraw ........ %d\n", $p['reports_to_unpublish']);
printf("  Portal settings rows to delete ..................... %s\n", $settings);
printf("  Users with an unknown role (refused at sign-in) .... %d\n", $p['unknown_role_users']);
printf("  Customer sign-ins in the last 24 hours (audit) ..... %d\n", $p['customer_sign_ins_last_24h']);
printf("  Open customer sessions ............................. %s\n", $s['readable']
    ? sprintf('%d of %d session files in %s', $s['customer_sessions'], $s['files'], $s['path'])
    : "not readable by this user ({$s['path']}); each ends on its next request");
echo "\nEvery change is recorded in audit_log by the migration before it is made. Apply with: php scripts/migrate.php\n";
exit(0);
