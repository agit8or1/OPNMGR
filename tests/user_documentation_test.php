<?php
/**
 * A clean install gets the in-app User Guide.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/user_documentation_test.php
 *
 * scripts/build_user_documentation.php ran an UPDATE, so on a fresh database
 * (no documentation_pages row) it wrote nothing and doc_viewer.php showed
 * "could not be found". It upserts since 3.82.0, and create_admin.php runs it.
 * view_doc.php, which served untracked notes from the repository root, is gone.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';

$saved = db()->query("SELECT * FROM documentation_pages WHERE page_key = 'documentation'")->fetch(PDO::FETCH_ASSOC);
register_shutdown_function(function () use ($saved) {
    db()->exec("DELETE FROM documentation_pages WHERE page_key = 'documentation'");
    if ($saved) {
        $cols = array_keys($saved);
        db()->prepare('INSERT INTO documentation_pages (' . implode(',', $cols) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')
            ->execute(array_values($saved));
    }
});

db()->exec("DELETE FROM documentation_pages WHERE page_key = 'documentation'");
exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(TEST_ROOT . '/scripts/build_user_documentation.php') . ' --apply 2>&1', $out, $rc);
T::eq(0, $rc, 'the builder succeeds on a database with no guide yet');
$row = db()->query("SELECT title, LENGTH(content) n FROM documentation_pages WHERE page_key = 'documentation'")->fetch(PDO::FETCH_ASSOC);
T::eq('User Guide', $row['title'] ?? null, 'and creates the guide');
T::ok((int)($row['n'] ?? 0) > 1000, 'with its content');

db()->prepare('INSERT INTO users (username, password, role, is_active) VALUES (?, "x", "readonly", 1)')->execute(['__doc_' . bin2hex(random_bytes(3))]);
$uid = (int)db()->lastInsertId();
$r = call_endpoint('doc_viewer.php', ['method' => 'GET', 'get' => ['page' => 'documentation'],
    'session' => ['user_id' => $uid, 'username' => 'd', 'role' => 'readonly', 'session_version' => 0,
                  'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('c', 64)]]);
db()->prepare('DELETE FROM users WHERE id = ?')->execute([$uid]);
T::ok(!str_contains($r['body'], 'could not be found') && str_contains($r['body'], 'User Guide'), 'doc_viewer.php renders it');

T::ok(str_contains((string)file_get_contents(TEST_ROOT . '/scripts/create_admin.php'), 'build_user_documentation.php'), 'create_admin.php builds the guide at install');
T::ok(!file_exists(TEST_ROOT . '/view_doc.php'), 'view_doc.php (untracked root notes) is gone');

exit(T::summary());
