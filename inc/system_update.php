<?php
/**
 * In-app manager update (roadmap install.self_update).
 *
 * The decisions system_update.php and api/system_update_stream.php make,
 * kept apart from the sudo calls so tests/system_update_test.php can check
 * them: reading the wrapper's status, what the page tells the administrator,
 * and the update steps with their failure handling. The git and filesystem
 * work itself is done by deploy/opnmgr-update-wrapper.
 */

if (!function_exists('sysupdate_parse_status')) {
    /**
     * Parse `opnmgr-update-wrapper status` (key=value lines).
     *
     * @param string[] $lines
     * @return array{ok:bool, branch:string, head:string, upstream:string,
     *               upstream_head:string, ahead:int, behind:int, dirty:int}
     */
    function sysupdate_parse_status(array $lines, int $rc = 0): array {
        $result = [
            'ok' => false, 'branch' => '', 'head' => '', 'upstream' => 'origin/main',
            'upstream_head' => '', 'ahead' => 0, 'behind' => 0, 'dirty' => 0,
        ];
        if ($rc !== 0 || !$lines) {
            return $result;
        }
        foreach ($lines as $line) {
            if (!str_contains($line, '=')) {
                continue;
            }
            [$key, $value] = explode('=', $line, 2);
            $key = trim($key);
            $value = trim($value);
            if ($key !== 'ok' && array_key_exists($key, $result)) {
                $result[$key] = in_array($key, ['ahead', 'behind', 'dirty'], true) ? max(0, (int)$value) : $value;
            }
        }
        $result['ok'] = $result['head'] !== '' && $result['head'] !== 'unknown';
        return $result;
    }
}

if (!function_exists('sysupdate_status_message')) {
    /**
     * What the page says about the checkout.
     *
     * @return array{message:string, type:string, update_available:bool}
     */
    function sysupdate_status_message(array $git): array {
        $update = false;
        if (!$git['ok']) {
            $message = 'Unable to read the git checkout. '
                     . 'Check that /usr/local/sbin/opnmgr-update-wrapper is installed and in sudoers.';
            $type = 'warning';
        } elseif ($git['behind'] > 0 && $git['ahead'] > 0) {
            // Diverged: pulling would merge, which this tool will not do unattended.
            $message = sprintf('Branch %s has diverged from %s (%d ahead, %d behind). Resolve this manually with git.',
                $git['branch'], $git['upstream'], $git['ahead'], $git['behind']);
            $type = 'danger';
        } elseif ($git['behind'] > 0) {
            $update = true;
            $message = sprintf('Update available: %d commit%s behind %s. Current %s, latest %s.',
                $git['behind'], $git['behind'] === 1 ? '' : 's', $git['upstream'], $git['head'], $git['upstream_head']);
            $type = 'warning';
        } elseif ($git['ahead'] > 0) {
            $message = sprintf('No update available. Branch %s is %d commit%s ahead of %s - this checkout has local work that has not been pushed.',
                $git['branch'], $git['ahead'], $git['ahead'] === 1 ? '' : 's', $git['upstream']);
            $type = 'info';
        } else {
            $message = sprintf('Up to date with %s (%s).', $git['upstream'], $git['head']);
            $type = 'success';
        }
        if ($git['ok'] && $git['dirty'] > 0) {
            $message .= sprintf(' %d uncommitted change%s in the working tree will be stashed.',
                $git['dirty'], $git['dirty'] === 1 ? '' : 's');
        }
        return ['message' => $message, 'type' => $type, 'update_available' => $update];
    }
}

if (!function_exists('sysupdate_library_drift')) {
    /**
     * PHP libraries under vendor/ that are not at the version composer.lock names (3.152.0). vendor/ is not in git, so a
     * pull changes the lock file but not the libraries: a security fix in one is installed only by composer install.
     *
     * @return list<string> e.g. "onelogin/php-saml 4.6.0 (needs 4.7.0)"; empty when they match or there is no lock file
     */
    function sysupdate_library_drift(string $root): array {
        $read = function (string $file): array {
            $data = is_file($file) ? json_decode((string)file_get_contents($file), true) : null;
            return array_column((array)($data['packages'] ?? []), 'version', 'name');
        };
        $have = $read($root . '/vendor/composer/installed.json');
        $drift = [];
        foreach ($read($root . '/composer.lock') as $name => $want) {
            if (($have[$name] ?? null) !== $want) {
                $drift[] = $name . ' ' . ($have[$name] ?? 'not installed') . ' (needs ' . $want . ')';
            }
        }
        return $drift;
    }
}

if (!function_exists('sysupdate_run')) {
    /**
     * The update, step by step. Every side effect is a callable in $ops, so the
     * stream endpoint passes the real ones and the tests pass recorders.
     *
     *   wrapper(string $verb): array{0:int, 1:string[]}   sudo opnmgr-update-wrapper <verb>
     *   backup_dir(): ?string                            create the backup directory, its path or null
     *   db_backup(string $dir): bool
     *   post_update(): ?int                              null when there is no post-update script, else its exit code
     *   write_commit(string $sha): bool
     *   version(): string
     *   library_drift(): string[]                        optional; sysupdate_library_drift() of the deployed code
     *
     * A failed stash, pull, sync or migration stops the update with an error.
     * Until this check a failed sync was only a warning: the update went on to
     * migrate and reported "Update complete" while production still ran the
     * old code.
     *
     * @param callable(string, string, string):void $emit step, message, status
     * @return bool true when the update completed
     */
    function sysupdate_run(array $ops, callable $emit): bool {
        $joined = fn(array $out) => trim(implode(' ', $out));
        $abort = function (string $step, string $message, string $done) use ($emit): bool {
            $emit($step, $message, 'error');
            $emit('done', $done, 'error');
            return false;
        };

        $emit('backup_dir', 'Creating backup directory...', 'running');
        $dir = ($ops['backup_dir'])();
        if ($dir === null) {
            return $abort('backup_dir', 'Failed to create backup directory', 'Update aborted');
        }
        $emit('backup_dir', 'Backup directory created', 'done');

        $emit('db_backup', 'Backing up database...', 'running');
        if (($ops['db_backup'])($dir)) {
            $emit('db_backup', 'Database backed up successfully', 'done');
        } else {
            $emit('db_backup', 'Database backup failed (continuing anyway)', 'warn');
        }

        $emit('git_stash', 'Stashing local changes...', 'running');
        [$rc, $out] = ($ops['wrapper'])('git-stash');
        if ($rc !== 0) {
            // A stash failure means the pull would operate on an unexpected tree.
            return $abort('git_stash', 'Could not stash local changes: ' . $joined($out),
                'Update aborted - the working tree could not be made clean');
        }
        $emit('git_stash', $joined($out) ?: 'Local changes stashed', 'done');

        $emit('git_pull', 'Pulling latest code from GitHub...', 'running');
        [$rc, $out] = ($ops['wrapper'])('git-pull');
        if ($rc !== 0) {
            return $abort('git_pull', 'Failed to pull updates: ' . $joined($out), 'Update failed');
        }
        $emit('git_pull', $joined($out) ?: 'Code pulled successfully', 'done');

        // 3.141.0: the release just pulled is checked against this host's PHP before it is synced, with its own
        // checker and baseline - a release that requires a newer PHP security revision is not activated on a PHP that
        // lacks it. Production keeps the previous release; installing the PHP fix (CLI) never depends on this update.
        if (isset($ops['php_security'])) {
            $pre = sysupdate_php_gate($ops['php_security'], 'preflight', $emit);
            if ($pre === false) {
                return $abort('php_preflight', 'PHP on this server does not meet the security requirements of the new release',
                    'Update stopped before activation - production still runs the previous release. Install the PHP security fix, then update again.');
            }
        }

        $emit('sync', 'Syncing to production...', 'running');
        [$rc, $out] = ($ops['wrapper'])('sync');
        if ($rc !== 0) {
            return $abort('sync', 'Sync to production failed: ' . $joined($out),
                'Update failed - production still runs the previous code; migrations were not applied');
        }
        $emit('sync', 'Files synced to production', 'done');
        $drift = isset($ops['library_drift']) ? ($ops['library_drift'])() : [];
        if ($drift) {
            $emit('libraries', 'PHP libraries are out of date: ' . implode(', ', $drift)
                . '. Run composer install --no-dev in the git checkout, then sync it to production', 'warn');
        }

        // A pull can ship schema changes; apply them before the new code serves traffic.
        $emit('migrate', 'Applying database migrations...', 'running');
        [$rc, $out] = ($ops['wrapper'])('migrate');
        if ($rc !== 0) {
            return $abort('migrate', 'Migration failed: ' . $joined($out),
                'Update failed during database migration. The database backup taken in step 1 can be restored.');
        }
        $emit('migrate', $joined($out) ?: 'Database is up to date', 'done');

        $post = ($ops['post_update'])();
        if ($post === null) {
            $emit('post_update', 'No post-update script found (skipped)', 'done');
        } else {
            $emit('post_update', 'Running post-update script...', 'running');
            $emit('post_update', $post === 0 ? 'Post-update script completed' : 'Post-update script had issues', $post === 0 ? 'done' : 'warn');
        }

        $emit('version', 'Updating version info...', 'running');
        [$rc, $out] = ($ops['wrapper'])('git-commit');
        $sha = trim((string)($out[0] ?? ''));
        if ($rc === 0 && preg_match('/^[0-9a-f]{7,40}$/', $sha) && ($ops['write_commit'])($sha)) {
            $emit('version', 'Version updated to commit ' . $sha, 'done');
        } else {
            $emit('version', 'Could not update commit file', 'warn');
        }

        // Post-update verification (3.141.0): success is reported only when PHP is not known vulnerable.
        // The commit above is recorded either way: the code is deployed, and COMMIT must say which.
        $verified = isset($ops['php_security']) ? sysupdate_php_gate($ops['php_security'], 'verify', $emit) : true;
        if ($verified === false) {
            $emit('done', 'Update installed (v' . ($ops['version'])() . '), but PHP on this server is vulnerable: install the PHP security fix', 'error');
            return false;
        }
        $emit('done', 'Update complete! Now running v' . ($ops['version'])() . ($verified === null ? ' (PHP security could not be verified)' : ''),
              $verified === null ? 'warn' : 'done');
        return true;
    }
}

if (!function_exists('sysupdate_run_audited')) {
    /**
     * sysupdate_run() with an audit trail (3.150.0): system.update.start before the first step and system.update.result
     * after the last, each with the administrator (from the session), the version and commit the manager ran before,
     * and on the result the version and commit it runs now, the step that failed and the final message. Before 3.150.0
     * a manager update wrote no audit row.
     *
     * Extra optional operation: commit(): string, the deployed commit before the update (the COMMIT file).
     */
    function sysupdate_run_audited(array $ops, callable $emit): bool {
        require_once __DIR__ . '/audit.php';
        $from = ['from_version' => (string)($ops['version'])(), 'from_commit' => isset($ops['commit']) ? (string)($ops['commit'])() : ''];
        audit_log('system.update.start', [
            'object_type' => 'manager',
            'message'     => sprintf('Manager update started from v%s%s', $from['from_version'],
                                     $from['from_commit'] !== '' ? ' (' . $from['from_commit'] . ')' : ''),
            'metadata'    => $from,
        ]);

        $toCommit = '';
        $writeCommit = $ops['write_commit'];
        $ops['write_commit'] = function (string $sha) use ($writeCommit, &$toCommit): bool {
            $toCommit = $sha;
            return (bool)$writeCommit($sha);
        };
        $failedStep = '';
        $final = '';
        $ok = sysupdate_run($ops, function (string $step, string $message, string $status) use ($emit, &$failedStep, &$final): void {
            if ($status === 'error' && $step !== 'done' && $failedStep === '') {
                $failedStep = $step;
            }
            if ($step === 'done') {
                $final = $message;
            }
            $emit($step, $message, $status);
        });

        $to = (string)($ops['version'])();
        audit_log('system.update.result', [
            'object_type' => 'manager',
            'success'     => $ok,
            'message'     => $ok
                ? sprintf('Manager updated from v%s to v%s%s', $from['from_version'], $to, $toCommit !== '' ? ' (' . $toCommit . ')' : '')
                : sprintf('Manager update from v%s failed%s', $from['from_version'], $failedStep !== '' ? ' at ' . $failedStep : ''),
            'metadata'    => $from + ['to_version' => $to, 'to_commit' => $toCommit, 'failed_step' => $failedStep,
                                      'result' => substr($final, 0, 300)],
        ]);
        return $ok;
    }
}

if (!function_exists('sysupdate_php_gate')) {
    /**
     * One PHP security gate of the update. $check(phase) returns the checker's result (array), or null when the check
     * could not run (an update wrapper older than 3.141.0, or the checker failed).
     *
     * @return bool|null false: known vulnerable (stop); true: passed (green, yellow or gray); null: not checked
     */
    function sysupdate_php_gate(callable $check, string $phase, callable $emit): ?bool {
        $step = $phase === 'preflight' ? 'php_preflight' : 'php_verify';
        $emit($step, $phase === 'preflight' ? 'Checking PHP against the new release\'s security requirements...' : 'Verifying PHP security...', 'running');
        $r = $check($phase);
        if (!is_array($r) || !isset($r['status'])) {
            $emit($step, $phase === 'preflight'
                ? 'PHP security preflight unavailable: the update wrapper predates it. Reinstall it once as root: '
                  . 'sudo install -m 0755 -o root -g root deploy/opnmgr-update-wrapper /usr/local/sbin/opnmgr-update-wrapper'
                : 'PHP security could not be verified: run php scripts/php_security_check.php on the server', 'warn');
            return null;
        }
        $cmd = (string)($r['remediation']['command'] ?? '') ?: 'sudo opnmgr-php-remediate';
        if ($r['status'] === 'red') {
            $emit($step, 'PHP is vulnerable or unsupported: ' . (string)($r['summary'] ?? '') . ' - run on the server: ' . $cmd, 'error');
            return false;
        }
        $emit($step, 'PHP security: ' . (string)($r['summary'] ?? $r['status']), $r['status'] === 'green' ? 'done' : 'warn');
        return true;
    }
}
