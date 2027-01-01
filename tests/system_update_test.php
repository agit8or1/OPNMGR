<?php
/**
 * In-app manager update (roadmap install.self_update), without touching this installation.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/system_update_test.php
 *
 * 1. deploy/opnmgr-update-wrapper runs for real against a sandbox: a bare
 *    "origin", a checkout cloned from it and a production directory, all in a
 *    temporary directory. The copy only swaps the hard-coded paths and drops
 *    sudo and chown (asserted, so a reshaped wrapper fails here rather than
 *    being silently untested). Fast-forward pulls, refusal when ahead or
 *    diverged, fetch failure, stash, status, sync permissions and exclusions,
 *    sync failure, migrate exit codes and unknown verbs.
 * 2. The status parser and the page's message rules (inc/system_update.php).
 * 3. The update steps (sysupdate_run) with recorded operations: order, and
 *    that each failure stops the right later steps.
 * 4. The pages: logged-out, non-admin and bad-CSRF requests never reach the
 *    wrapper (a stand-in sudo on PATH records any call).
 *
 * Fixed with this suite: the wrapper's sync exited with the status of its last
 * chmod, so a failed rsync was a successful sync; and the update treated a
 * failed sync as a warning, applied migrations and said "Update complete"
 * while production still ran the old code.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/system_update.php';

$tmp = sys_get_temp_dir() . '/opnmgr-selfupdate-' . getmypid();
@mkdir($tmp . '/bin', 0700, true);
$made = ['users' => []];
register_shutdown_function(function () use (&$made, $tmp) {
    foreach ($made['users'] as $u) { try { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u]); } catch (Throwable $e) {} }
    if (isset($made['audit_from'])) { try { db()->prepare("DELETE FROM audit_log WHERE id > ? AND action LIKE 'system.update.%'")->execute([$made['audit_from']]); } catch (Throwable $e) {} }
    exec('chmod -R u+w ' . escapeshellarg($tmp) . ' 2>/dev/null; rm -rf ' . escapeshellarg($tmp));
});

// Git without the developer's or the runner's configuration.
putenv('GIT_CONFIG_GLOBAL=/dev/null');
putenv('GIT_CONFIG_NOSYSTEM=1');
foreach (['GIT_AUTHOR_NAME' => 'Test', 'GIT_AUTHOR_EMAIL' => 'test@example.test',
          'GIT_COMMITTER_NAME' => 'Test', 'GIT_COMMITTER_EMAIL' => 'test@example.test'] as $k => $v) {
    putenv("$k=$v");
}

function su_sh(string $cmd): array {
    $out = [];
    exec($cmd . ' 2>&1', $out, $rc);
    return [$rc, implode("\n", $out)];
}
function su_git(string $dir, string $args): string {
    [$rc, $out] = su_sh('git -C ' . escapeshellarg($dir) . ' ' . $args);
    if ($rc !== 0) {
        throw new RuntimeException("git $args failed in $dir: $out");
    }
    return trim($out);
}
function su_commit(string $dir, string $file, string $content, string $msg): string {
    file_put_contents("$dir/$file", $content);
    su_git($dir, 'add -A');
    su_git($dir, 'commit -q -m ' . escapeshellarg($msg));
    return su_git($dir, 'rev-parse --short HEAD');
}

// ---------------------------------------------------------------------------
// Sandbox copy of the wrapper.
function sandbox_wrapper(string $tmp, string $name, string $gitDir, string $prodDir): string {
    $src = (string)file_get_contents(TEST_ROOT . '/deploy/opnmgr-update-wrapper');
    $subs = [
        ['/^GIT_DIR="[^"]*"$/m',                 'GIT_DIR=' . escapeshellarg($gitDir)],
        ['/^PROD_DIR="[^"]*"$/m',                'PROD_DIR=' . escapeshellarg($prodDir)],
        ['/sudo -u administrator git /',         'git '],
        ['/sudo -u www-data \/usr\/bin\/php /', escapeshellarg(PHP_BINARY) . ' '],
        ['/sudo -u administrator \/usr\/bin\/php /', escapeshellarg(PHP_BINARY) . ' '],
        ['/(^|\s)chown /m',                      '$1: chown '],
    ];
    foreach ($subs as [$re, $rep]) {
        $n = 0;
        $src = preg_replace($re, $rep, $src, -1, $n);
        if ($n === 0) {
            throw new RuntimeException("the wrapper no longer matches $re - update this test");
        }
    }
    file_put_contents("$tmp/$name", $src);
    return "$tmp/$name";
}

$origin = "$tmp/origin.git";
$dev    = "$tmp/dev";        // where "upstream" commits are made
$co     = "$tmp/checkout";   // the manager's git checkout (GIT_DIR)
$prod   = "$tmp/prod";       // production (PROD_DIR)
su_sh('git init -q --bare -b main ' . escapeshellarg($origin));
su_sh('git clone -q ' . escapeshellarg($origin) . ' ' . escapeshellarg($dev));
su_git($dev, 'symbolic-ref HEAD refs/heads/main');
@mkdir("$dev/scripts", 0755, true);
file_put_contents("$dev/scripts/migrate.php", "<?php echo \"Database is up to date\\n\"; exit((int)(getenv('MIGRATE_RC') ?: 0));\n");
file_put_contents("$dev/old_file.php", "<?php // removed later\n");
$c0 = su_commit($dev, 'index.php', "<?php echo 'v1';\n", 'v1');
su_git($dev, 'push -q origin main');
su_sh('git clone -q ' . escapeshellarg($origin) . ' ' . escapeshellarg($co));
@mkdir($prod, 0755, true);

$W = sandbox_wrapper($tmp, 'wrapper', $co, $prod);
$wrap = function (string ...$args) use ($W): array {
    return su_sh('bash ' . escapeshellarg($W) . ' ' . implode(' ', array_map('escapeshellarg', $args)));
};
$status = function () use ($wrap): array {
    [$rc, $out] = $wrap('status');
    return sysupdate_parse_status(explode("\n", $out), $rc);
};

// ===========================================================================
T::group('Wrapper: verbs and argument validation');

[$rc, $out] = $wrap();
T::ok($rc === 1 && str_contains($out, 'Usage:'), 'no verb: usage, exit 1');
foreach (['pull', 'git-pull;id', 'status --upload-pack=touch', '../sync', 'SYNC', 'git-pull && id'] as $bad) {
    [$rc, $out] = $wrap($bad);
    T::ok($rc === 1 && str_contains($out, 'Usage:'), 'unknown verb refused: ' . json_encode($bad));
}
T::eq($c0, su_git($co, 'rev-parse --short HEAD'), 'and nothing moved');

// ===========================================================================
T::group('Wrapper: status and fast-forward pull');

$s = $status();
T::eq(true, $s['ok'], 'status parses');
T::eq(['main', $c0, 'origin/main', 0, 0, 0], [$s['branch'], $s['head'], $s['upstream'], $s['ahead'], $s['behind'], $s['dirty']], 'up to date');
T::eq('success', sysupdate_status_message($s)['type'], 'page: up to date');

$c1 = su_commit($dev, 'index.php', "<?php echo 'v2';\n", 'v2');
su_git($dev, 'rm -q old_file.php');
su_git($dev, 'commit -q -m "drop old file"');
$c2 = su_git($dev, 'rev-parse --short HEAD');
su_git($dev, 'push -q origin main');
$s = $status();
T::eq([0, 2, $c2], [$s['ahead'], $s['behind'], $s['upstream_head']], 'status fetches and sees two commits behind');
$m = sysupdate_status_message($s);
T::ok($m['update_available'] && $m['type'] === 'warning' && str_contains($m['message'], '2 commits behind origin/main'), 'page: update available');

[$rc, $out] = $wrap('git-pull');
T::eq(0, $rc, 'git-pull exits 0');
T::eq($c2, su_git($co, 'rev-parse --short HEAD'), 'and fast-forwards to upstream');
T::ok(str_contains($out, 'Fast-forward') || str_contains($out, 'Updating'), 'output says it fast-forwarded');
[$rc, $out] = $wrap('git-pull');
T::ok($rc === 0 && str_contains($out, 'Already up to date'), 'pulling again: already up to date');
[$rc, $out] = $wrap('git-commit');
T::ok($rc === 0 && trim($out) === $c2, 'git-commit prints the short head');

// ===========================================================================
T::group('Wrapper: refusals and failures');

$local = su_commit($co, 'local.txt', "local work\n", 'local work');
[$rc, $out] = $wrap('git-pull');
T::ok($rc === 0 && str_contains($out, 'ahead 1'), 'ahead only: nothing to pull, says it is ahead');
$m = sysupdate_status_message($status());
T::ok(!$m['update_available'] && $m['type'] === 'info', 'page: ahead is not an update');

$c3 = su_commit($dev, 'index.php', "<?php echo 'v3';\n", 'v3');
su_git($dev, 'push -q origin main');
[$rc, $out] = $wrap('git-pull');
T::ok($rc === 1 && str_contains($out, 'Refusing to pull'), 'diverged: refused, exit 1');
T::eq($local, su_git($co, 'rev-parse --short HEAD'), 'and HEAD is unchanged (no merge)');
$m = sysupdate_status_message($status());
T::ok(!$m['update_available'] && $m['type'] === 'danger' && str_contains($m['message'], 'diverged'), 'page: diverged, no update offered');
su_git($co, 'reset -q --hard ' . escapeshellarg($c2));

file_put_contents("$co/index.php", "<?php echo 'local edit';\n");
file_put_contents("$co/untracked.txt", "x\n");
$s = $status();
T::eq(2, $s['dirty'], 'status counts a modified and an untracked file');
T::ok(str_contains(sysupdate_status_message($s)['message'], '2 uncommitted changes in the working tree will be stashed'), 'page: says they will be stashed');
[$rc, $out] = $wrap('git-pull');
T::ok($rc !== 0, 'a dirty tree that conflicts with the incoming change: git-pull fails (git refuses to overwrite)');
T::eq($c2, su_git($co, 'rev-parse --short HEAD'), 'and HEAD is unchanged');
[$rc, $out] = $wrap('git-stash');
T::eq(0, $rc, 'git-stash exits 0');
T::eq('', su_git($co, 'status --porcelain'), 'and leaves the tree clean, untracked files included');
T::ok(str_contains(su_git($co, 'stash list'), 'opnmgr-auto-'), 'the stash is named');
[$rc, $out] = $wrap('git-stash');
T::ok($rc === 0 && str_contains($out, 'Working tree clean'), 'stash on a clean tree: nothing to do');
[$rc, $out] = $wrap('git-pull');
T::ok($rc === 0 && su_git($co, 'rev-parse --short HEAD') === $c3, 'after the stash, the pull goes through');

su_git($co, 'remote set-url origin ' . escapeshellarg("$tmp/missing.git"));
[$rc, $out] = $wrap('git-pull');
T::ok($rc === 1 && str_contains($out, 'fetch failed'), 'fetch failure: exit 1, "fetch failed"');
su_git($co, 'remote set-url origin ' . escapeshellarg($origin));

$bad = sandbox_wrapper($tmp, 'wrapper-norepo', "$tmp/not-a-repo", $prod);
@mkdir("$tmp/not-a-repo");
[$rc, $out] = su_sh('bash ' . escapeshellarg($bad) . ' status');
$s = sysupdate_parse_status(explode("\n", $out), $rc);
T::eq(false, $s['ok'], 'status of a directory that is not a checkout: not ok');
T::eq('warning', sysupdate_status_message($s)['type'], 'page: cannot read the checkout');

// ===========================================================================
T::group('Wrapper: sync and migrate');

file_put_contents("$prod/.env", "DB_PASS=secret-in-prod\n");
@mkdir("$prod/keys", 0755);
file_put_contents("$prod/keys/id_firewall_1", "key\n");
chmod("$prod/keys/id_firewall_1", 0644);
@mkdir("$prod/logs", 0777);
file_put_contents("$prod/logs/app.log", "log\n");
file_put_contents("$prod/stale.php", "<?php // not in git\n");
@mkdir("$prod/backups", 0777);
file_put_contents("$co/.env", "DB_PASS=checkout-value\n");   // a checkout .env must never reach production
// Made on production and never in git: the signed agent manifest and local release records. A stale development
// copy must not replace them, and agent worktrees and the PHPStan cache must not be copied into the web root.
@mkdir("$prod/downloads/plugins", 0755, true);
@mkdir("$prod/downloads/pfsense", 0755, true);
file_put_contents("$prod/downloads/manifest.json", "{\"signed\":\"prod\"}");
file_put_contents("$prod/downloads/plugins/os-opnmanager-agent-9.9.9.local.json", "{\"prod\":1}");
file_put_contents("$prod/downloads/pfsense/opnmgr-agent-pfsense-9.9.9.local.json", "{\"prod\":1}");
@mkdir("$co/downloads/plugins", 0755, true);
file_put_contents("$co/downloads/manifest.json", "{\"signed\":\"stale-dev\"}");
@mkdir("$co/.claude/worktrees/agent-x", 0755, true);
file_put_contents("$co/.claude/worktrees/agent-x/index.php", "<?php // worktree\n");
@mkdir("$co/.phpstan-cache", 0755, true);
file_put_contents("$co/.phpstan-cache/x", "cache");

[$rc, $out] = $wrap('sync');
T::eq(0, $rc, 'sync exits 0');
T::eq("<?php echo 'v3';\n", @file_get_contents("$prod/index.php"), 'production has the new code');
T::ok(!file_exists("$prod/stale.php") && !file_exists("$prod/old_file.php"), 'files gone from the checkout are deleted');
T::ok(!file_exists("$prod/.git"), '.git is not copied');
T::eq("DB_PASS=secret-in-prod\n", @file_get_contents("$prod/.env"), 'production .env is kept, not overwritten');
T::ok(file_exists("$prod/keys/id_firewall_1") && file_exists("$prod/logs/app.log"), 'keys and logs are kept');
$mode = fn(string $p) => substr(sprintf('%o', fileperms($p)), -3);
clearstatcache();
T::eq('640', $mode("$prod/.env"), '.env is 640, not world-readable');
T::eq('700', $mode("$prod/keys"), 'keys/ is 700');
T::eq('600', $mode("$prod/keys/id_firewall_1"), 'key files are 600');
T::eq('750', $mode("$prod/backups"), 'backups/ is 750, never 777');
T::eq('644', $mode("$prod/index.php"), 'files are 644');
T::eq('755', $mode("$prod/scripts"), 'directories are 755');
T::ok(file_exists("$prod/COMMIT"), 'COMMIT exists for the updater to write');
T::eq('{"signed":"prod"}', @file_get_contents("$prod/downloads/manifest.json"), "production's signed agent manifest is kept, not replaced by a development copy");
T::ok(file_exists("$prod/downloads/plugins/os-opnmanager-agent-9.9.9.local.json") && file_exists("$prod/downloads/pfsense/opnmgr-agent-pfsense-9.9.9.local.json"),
    'local release records (OPNsense and pfSense) are kept');
T::ok(!file_exists("$prod/.claude") && !file_exists("$prod/.phpstan-cache"), 'agent worktrees and the PHPStan cache are not copied into the web root');

$broken = sandbox_wrapper($tmp, 'wrapper-badsrc', "$tmp/no-such-checkout", $prod);
[$rc, $out] = su_sh('bash ' . escapeshellarg($broken) . ' sync');
T::ok($rc !== 0 && str_contains($out, 'rsync to'), 'a failed rsync makes sync fail (it used to exit 0)');
T::eq("<?php echo 'v3';\n", @file_get_contents("$prod/index.php"), 'and production is untouched');

[$rc, $out] = $wrap('migrate');
T::ok($rc === 0 && str_contains($out, 'Database is up to date'), 'migrate runs production\'s migrate.php and passes its output');
putenv('MIGRATE_RC=3');
[$rc, $out] = $wrap('migrate');
T::ok($rc !== 0, 'a failing migration fails the verb');
putenv('MIGRATE_RC');

// ===========================================================================
T::group('Status parser');

T::eq(false, sysupdate_parse_status([], 0)['ok'], 'no output: not ok');
T::eq(false, sysupdate_parse_status(['head=abc1234'], 1)['ok'], 'non-zero exit: not ok, whatever it printed');
$s = sysupdate_parse_status(['branch=main', 'head=unknown'], 0);
T::eq(false, $s['ok'], 'head=unknown: not ok');
$s = sysupdate_parse_status(['head=abc1234', 'ahead=-4', 'behind=x', 'ok=1', 'noise', 'evil=1', 'dirty= 3 '], 0);
T::eq([true, 0, 0, 3], [$s['ok'], $s['ahead'], $s['behind'], $s['dirty']], 'counts are non-negative integers; ok is computed, not read');
T::ok(!array_key_exists('evil', $s), 'unknown keys are ignored');
$s = sysupdate_parse_status(['upstream=origin/feature=x', 'head=abc1234'], 0);
T::eq('origin/feature=x', $s['upstream'], 'a value containing = is kept whole');

// ===========================================================================
T::group('Wrapper: PHP security preflight of the pulled release (3.141.0)');
[$rc, $out] = $wrap('php-security-preflight');
T::ok($rc === 0 && json_decode($out, true) === ['status' => 'unavailable'], 'a checkout without the checker (a release before 3.141.0): "unavailable", exit 0');
@mkdir("$co/scripts", 0755, true);
file_put_contents("$co/scripts/php_security_check.php", '<?php if (!in_array("--no-store", $argv, true) || !in_array("--json", $argv, true)) { exit(9); }'
    . ' echo json_encode(["status" => getenv("FAKE_PHPSEC") ?: "red", "summary" => "fake", "checks" => [], "remediation" => ["command" => "sudo opnmgr-php-remediate"]]);'
    . ' exit(getenv("FAKE_PHPSEC") === "green" ? 0 : 2);');
[$rc, $out] = $wrap('php-security-preflight');
T::ok($rc === 2 && (json_decode($out, true)['status'] ?? '') === 'red', "the pulled release's own checker runs read-only (--no-store --json); vulnerable: exit 2 and its JSON");
putenv('FAKE_PHPSEC=green');
[$rc, $out] = $wrap('php-security-preflight');
putenv('FAKE_PHPSEC');
T::ok($rc === 0 && (json_decode($out, true)['status'] ?? '') === 'green', 'patched: exit 0');
unlink("$co/scripts/php_security_check.php");

// ===========================================================================
T::group('Update steps and failure handling');

/** Run sysupdate_run with operations that succeed unless $fail names them. */
function run_update(array $fail = [], array $over = []): array {
    $calls = []; $events = [];
    $ops = [
        'wrapper' => function (string $verb) use (&$calls, $fail) {
            $calls[] = $verb;
            if ($verb === 'git-commit') {
                return [0, [$fail['sha'] ?? 'abc1234']];
            }
            return in_array($verb, $fail, true) ? [1, ["$verb went wrong"]] : [0, []];
        },
        'backup_dir'   => function () use (&$calls, $fail) { $calls[] = 'backup_dir'; return in_array('backup_dir', $fail, true) ? null : '/backup/dir'; },
        'db_backup'    => function ($d) use (&$calls, $fail) { $calls[] = 'db_backup'; return !in_array('db_backup', $fail, true); },
        'post_update'  => function () use (&$calls, $over) { $calls[] = 'post_update'; return $over['post_update'] ?? null; },
        'write_commit' => function ($sha) use (&$calls) { $calls[] = 'write_commit:' . $sha; return true; },
        'version'      => fn() => '9.9.9',
    ];
    if (array_key_exists('php', $over)) {
        // phase => result array, or null (the check could not run)
        $ops['php_security'] = function (string $phase) use (&$calls, $over) { $calls[] = 'php:' . $phase; return $over['php'][$phase] ?? null; };
    }
    if (isset($over['drift'])) {
        $ops['library_drift'] = fn() => $over['drift'];
    }
    if (!empty($over['audited'])) {
        $ops['commit'] = fn() => 'old1234';
        $ops['version'] = function () use (&$calls) { return in_array('sync', $calls, true) ? '9.9.9' : '9.9.8'; };
    }
    $run = !empty($over['audited']) ? 'sysupdate_run_audited' : 'sysupdate_run';
    $ok = $run($ops, function ($step, $msg, $status) use (&$events) { $events[] = [$step, $msg, $status]; });
    $last = end($events);
    return ['ok' => $ok, 'calls' => $calls, 'events' => $events, 'done' => $last,
            'statuses' => array_column($events, 2, 0)];
}

$r = run_update();
T::eq(true, $r['ok'], 'all steps succeed: completed');
T::eq(['backup_dir', 'db_backup', 'git-stash', 'git-pull', 'sync', 'migrate', 'post_update', 'git-commit', 'write_commit:abc1234'],
      $r['calls'], 'steps run in order: backup, stash, pull, sync, migrate, post-update, record commit');
T::ok($r['done'][0] === 'done' && $r['done'][2] === 'done' && str_contains($r['done'][1], 'v9.9.9'), 'final event: complete, with the version');
T::ok(!in_array('error', array_column($r['events'], 2), true), 'no error events');

$r = run_update(['backup_dir']);
T::ok(!$r['ok'] && $r['calls'] === ['backup_dir'], 'backup directory fails: nothing else runs');
T::eq(['done', 'Update aborted', 'error'], $r['done'], 'and the update is reported aborted');

$r = run_update(['db_backup']);
T::ok($r['ok'] && in_array('git-pull', $r['calls'], true), 'database backup fails: warned, the update continues (as before)');
T::ok(in_array(['db_backup', 'Database backup failed (continuing anyway)', 'warn'], $r['events'], true), 'with a warning event');

$r = run_update(['git-stash']);
T::ok(!$r['ok'] && !in_array('git-pull', $r['calls'], true), 'stash fails: no pull');
T::ok(str_contains($r['events'][count($r['events']) - 2][1], 'git-stash went wrong'), 'the wrapper\'s output is shown');

$r = run_update(['git-pull']);
T::ok(!$r['ok'] && !array_intersect(['sync', 'migrate', 'git-commit'], $r['calls']), 'pull fails: no sync, migrate or commit record');
T::eq(['done', 'Update failed', 'error'], $r['done'], 'reported failed');

$r = run_update(['sync']);
T::ok(!$r['ok'], 'sync fails: the update fails (it used to warn and carry on)');
T::ok(!array_intersect(['migrate', 'post_update', 'git-commit'], $r['calls']), 'and migrations are not applied to the old code');
T::ok($r['done'][2] === 'error' && str_contains($r['done'][1], 'previous code'), 'and the message says production was not updated');

$r = run_update(['migrate']);
T::ok(!$r['ok'] && !in_array('git-commit', $r['calls'], true), 'migration fails: update fails, commit not recorded');
T::ok(str_contains($r['done'][1], 'backup'), 'and points at the database backup');

$r = run_update([], ['post_update' => 2]);
T::ok($r['ok'] && in_array(['post_update', 'Post-update script had issues', 'warn'], $r['events'], true), 'post-update script failing: a warning');
$r = run_update([], ['post_update' => 0]);
T::ok(in_array(['post_update', 'Post-update script completed', 'done'], $r['events'], true), 'post-update script succeeding');

$r = run_update(['sha' => "fatal: not a git repository\n"]);
T::ok($r['ok'] && !preg_grep('/^write_commit/', $r['calls']), 'git-commit output that is not a hash is never written to COMMIT');
T::eq('warn', $r['statuses']['version'], 'and is a warning');

// ===========================================================================
T::group('Update: PHP security gates (3.141.0)');
$res = fn(string $st) => ['status' => $st, 'summary' => "PHP is {$st}", 'checks' => [], 'remediation' => ['command' => 'sudo /usr/local/sbin/opnmgr-php-remediate']];
$r = run_update([], ['php' => ['preflight' => $res('green'), 'verify' => $res('green')]]);
T::eq(['backup_dir', 'db_backup', 'git-stash', 'git-pull', 'php:preflight', 'sync', 'migrate', 'post_update', 'git-commit', 'write_commit:abc1234', 'php:verify'],
      $r['calls'], 'preflight after the pull and before sync; verification last, after the deployed commit is recorded');
T::ok($r['ok'] && $r['done'][2] === 'done', 'green before and after: complete');
$r = run_update([], ['php' => ['preflight' => $res('red'), 'verify' => $res('green')]]);
T::ok(!$r['ok'] && !array_intersect(['sync', 'migrate', 'php:verify', 'git-commit'], $r['calls']), 'vulnerable PHP for the new release: stopped before sync - production keeps the previous release, no migration');
T::ok($r['done'][2] === 'error' && str_contains($r['done'][1], 'previous release'), 'and the update says so');
T::ok((bool)array_filter($r['events'], fn($e) => $e[0] === 'php_preflight' && $e[2] === 'error' && str_contains($e[1], 'opnmgr-php-remediate')),
      'with the exact remediation command');
$r = run_update([], ['php' => ['preflight' => null, 'verify' => $res('green')]]);
T::ok($r['ok'] && in_array('sync', $r['calls'], true) && $r['statuses']['php_preflight'] === 'warn',
      'first upgrade from a release without the preflight (old wrapper): a warning, and the update goes on');
T::ok((bool)array_filter($r['events'], fn($e) => $e[0] === 'php_preflight' && str_contains($e[1], 'install -m 0755')), 'naming how to reinstall the wrapper');
$r = run_update([], ['php' => ['preflight' => $res('yellow'), 'verify' => $res('gray')]]);
T::ok($r['ok'] && $r['statuses']['php_preflight'] === 'warn' && $r['statuses']['php_verify'] === 'warn' && $r['done'][2] === 'done',
      'yellow or gray: warnings, the update completes');
$r = run_update([], ['php' => ['preflight' => $res('green'), 'verify' => $res('red')]]);
T::ok(!$r['ok'] && $r['done'][2] === 'error' && str_contains($r['done'][1], 'vulnerable') && in_array('write_commit:abc1234', $r['calls'], true),
      'vulnerable after the update: not reported as success (the deployed commit is still recorded)');
$r = run_update([], ['php' => ['preflight' => $res('green'), 'verify' => null]]);
T::ok($r['ok'] && $r['done'][2] === 'warn' && str_contains($r['done'][1], 'could not be verified'), 'verification that could not run: complete with a warning, never a silent success');
$r = run_update();
T::ok(!preg_grep('/^php:/', $r['calls']), 'without the operation (an older stream endpoint) the steps are unchanged');
$streamSrc = (string)file_get_contents(TEST_ROOT . '/api/system_update_stream.php');
T::ok(str_contains($streamSrc, "' php-security-preflight") && str_contains($streamSrc, "scripts/php_security_check.php') . ' --json"),
      'the stream wires both gates: the preflight through the wrapper, the verification with the deployed checker');

// ===========================================================================
T::group('Update: PHP libraries against composer.lock (3.152.0)');
$lib = "$tmp/lib";
mkdir("$lib/vendor/composer", 0755, true);
T::eq([], sysupdate_library_drift($lib), 'no lock file: nothing to report');
file_put_contents("$lib/composer.lock", json_encode(['packages' => [['name' => 'a/b', 'version' => '4.7.0'], ['name' => 'c/d', 'version' => '1.0']],
    'packages-dev' => [['name' => 'dev/only', 'version' => '9']]]));
T::eq(['a/b not installed (needs 4.7.0)', 'c/d not installed (needs 1.0)'], sysupdate_library_drift($lib), 'no vendor/: every library is missing');
$inst = fn(string $v) => file_put_contents("$lib/vendor/composer/installed.json", json_encode(['packages' => [['name' => 'a/b', 'version' => $v], ['name' => 'c/d', 'version' => '1.0']]]));
$inst('4.6.0');
T::eq(['a/b 4.6.0 (needs 4.7.0)'], sysupdate_library_drift($lib), 'an old library is named with both versions; development packages are not');
$inst('4.7.0');
T::eq([], sysupdate_library_drift($lib), 'installed as locked: nothing');
@mkdir("$lib/scripts"); @mkdir("$lib/inc");
foreach (['scripts/check_libraries.php', 'inc/cli_guard.php', 'inc/system_update.php'] as $f) { copy(TEST_ROOT . "/$f", "$lib/$f"); }
[$rc, $out] = su_sh(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg("$lib/scripts/check_libraries.php"));
T::eq([0, ''], [$rc, trim($out)], 'scripts/check_libraries.php (deploy.sh, install.sh): exit 0 and silent when they match');
$inst('4.6.0');
[$rc, $out] = su_sh(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg("$lib/scripts/check_libraries.php"));
T::eq([1, 'a/b 4.6.0 (needs 4.7.0)'], [$rc, trim($out)], 'exit 1 and the library when one is behind');
$r = run_update([], ['drift' => ['a/b 4.6.0 (needs 4.7.0)']]);
T::ok($r['ok'] && ($r['statuses']['libraries'] ?? '') === 'warn', 'the update completes and warns when a library is behind');
T::ok(!isset(run_update([], ['drift' => []])['statuses']['libraries']), 'and says nothing when they match');

// ===========================================================================
T::group('Pages: permissions and CSRF never reach the wrapper');

file_put_contents("$tmp/bin/sudo", "#!/bin/sh\nprintf '%s\\n' \"\$*\" >> " . escapeshellarg("$tmp/sudo.log") . "\nexit 1\n");
file_put_contents("$tmp/bin/mysqldump", "#!/bin/sh\necho mysqldump >> " . escapeshellarg("$tmp/sudo.log") . "\nexit 1\n");
chmod("$tmp/bin/sudo", 0700); chmod("$tmp/bin/mysqldump", 0700);
putenv('PATH=' . "$tmp/bin" . ':/usr/bin:/bin');
$sudoLog = function () use ($tmp) { $s = (string)@file_get_contents("$tmp/sudo.log"); @unlink("$tmp/sudo.log"); return $s; };

$csrf = str_repeat('c', 64);
function su_user(string $role): array {
    global $made, $csrf;
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, ?)')
        ->execute(['__selfupd_' . $role . bin2hex(random_bytes(3)), $role, $role === 'admin' ? 'JBSWY3DPEHPK3PXP' : null]);
    $id = $made['users'][] = (int)db()->lastInsertId();
    return ['user_id' => $id, 'username' => 'u' . $id, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
}
$admin = su_user('admin');
$tech  = su_user('technician');
$ro    = su_user('readonly');

$S = 'api/system_update_stream.php';
$r = call_endpoint($S, ['method' => 'GET', 'get' => ['csrf_token' => $csrf]]);
T::eq(401, $r['status'], 'stream: logged out is 401');
T::ok(!str_contains($r['body'], 'backup_dir'), 'stream: logged out starts nothing');
foreach (['technician' => $tech, 'readonly' => $ro] as $name => $s) {
    $r = call_endpoint($S, ['method' => 'GET', 'session' => $s, 'get' => ['csrf_token' => $csrf]]);
    T::ok(!str_contains($r['body'], 'backup_dir') && !str_contains($r['body'], 'git_pull'), "stream: {$name} starts nothing (admin only)");
    $r = call_endpoint('system_update.php', ['method' => 'GET', 'session' => $s]);
    T::ok(!str_contains($r['body'], 'Current Version'), "page: {$name} is refused");
}
foreach (['' => 'missing', 'wrong' => 'wrong'] as $tok => $what) {
    $r = call_endpoint($S, ['method' => 'GET', 'session' => $admin, 'get' => ['csrf_token' => $tok]]);
    T::ok(str_contains($r['body'], 'Invalid CSRF token') && !str_contains($r['body'], 'backup_dir'), "stream: admin with a {$what} CSRF token is refused");
}
$r = call_endpoint('system_update.php', ['method' => 'GET']);
T::ok(!str_contains($r['body'], 'Current Version'), 'page: logged out is refused');
T::eq('', $sudoLog(), 'no request above ran sudo or mysqldump');

$src = (string)file_get_contents(TEST_ROOT . '/api/system_update_stream.php');
T::ok(str_contains($src, "escapeshellarg(\$verb)") && str_contains($src, 'sysupdate_run_audited('), 'the stream runs only fixed wrapper verbs through sysupdate_run_audited');
T::ok((bool)preg_match('/requireAdmin\(\);.*csrf_verify\(.*\nsysupdate_run_audited\(/s', $src), 'admin check and CSRF check come before any step');

// ===========================================================================
T::group('Update: audit trail (3.150.0)');
// Before 3.150.0 a manager update wrote no audit row. Now the start and the result are recorded with the administrator,
// the version and commit before, and after.
$_SESSION = ['user_id' => $admin['user_id'], 'username' => $admin['username'], 'role' => 'admin'];
$auditMax = (int)db()->query('SELECT COALESCE(MAX(id), 0) FROM audit_log')->fetchColumn();
$made['audit_from'] = $auditMax;
$auditRows = function () use (&$auditMax): array {
    $q = db()->prepare("SELECT action, user_id, success, message, metadata FROM audit_log WHERE id > ? AND action LIKE 'system.update.%' ORDER BY id");
    $q->execute([$auditMax]);
    $rows = $q->fetchAll(PDO::FETCH_ASSOC);
    $auditMax = (int)db()->query('SELECT COALESCE(MAX(id), 0) FROM audit_log')->fetchColumn();
    return $rows;
};
$r = run_update([], ['audited' => true]);
$rows = $auditRows();
T::eq(['system.update.start', 'system.update.result'], array_column($rows, 'action'), 'a completed update writes system.update.start then system.update.result');
T::ok((int)$rows[0]['user_id'] === $admin['user_id'] && (int)$rows[1]['user_id'] === $admin['user_id'], 'both with the administrator who ran it');
$m0 = json_decode((string)$rows[0]['metadata'], true);
$m1 = json_decode((string)$rows[1]['metadata'], true);
T::ok(($m0['from_version'] ?? '') === '9.9.8' && ($m0['from_commit'] ?? '') === 'old1234', 'the start records the version and commit it ran before');
T::ok($r['ok'] && (int)$rows[1]['success'] === 1 && ($m1['to_version'] ?? '') === '9.9.9' && ($m1['to_commit'] ?? '') === 'abc1234'
      && ($m1['from_version'] ?? '') === '9.9.8' && str_contains((string)$rows[1]['message'], 'from v9.9.8 to v9.9.9'),
      'the result records success, from and to version and the new commit');
T::ok(in_array(['done', $r['done'][1], 'done'], $r['events'], true), 'the progress events reach the page unchanged');
$r = run_update(['sync'], ['audited' => true]);
$rows = $auditRows();
$m1 = json_decode((string)($rows[1]['metadata'] ?? ''), true);
T::ok(!$r['ok'] && count($rows) === 2 && (int)$rows[1]['success'] === 0 && ($m1['failed_step'] ?? '') === 'sync' && ($m1['to_commit'] ?? 'x') === '',
      'a failed update is recorded as failed, with the step that failed and no new commit');
$_SESSION = [];

exit(T::summary());
