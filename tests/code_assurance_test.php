<?php
/**
 * Code assurance regression suite (3.94.0). No database. Pins the corrections of the 3.94.0 maintenance release so
 * they cannot quietly come undone:
 *   - database passwords never on a command line (CI, test helpers, the application's own mysqldump call);
 *   - scanners in CI cannot be silenced with `|| true`, and each one is still wired in;
 *   - Gitleaks allowlists are line-shaped (no file-wide `paths`), and marked test fixtures exist nowhere outside tests/;
 *   - the step shell keeps exit statuses and the report never turns a crash into a pass;
 *   - development tools are not runtime dependencies and are not deployed.
 */
if (PHP_SAPI !== 'cli') {
    exit(1);
}
$R = dirname(__DIR__);
$pass = $fail = 0;
$failures = [];
function check(string $name, bool $ok, string $detail = ''): void
{
    global $pass, $fail, $failures;
    if ($ok) { $pass++; echo "  ok    {$name}\n"; return; }
    $fail++; $failures[] = $name . ($detail !== '' ? " ({$detail})" : '');
    echo "  FAIL  {$name}" . ($detail !== '' ? " - {$detail}" : '') . "\n";
}
$read = fn(string $f) => (string)@file_get_contents("{$R}/{$f}");
$ci = $read('.github/workflows/ci.yml');
$code = fn(string $text) => implode("\n", array_filter(explode("\n", $text), fn($l) => !preg_match('/^\s*#/', $l)));

echo "Database credentials\n";
check('ci.yml passes no password to a mysql client', !preg_match('/mysql(dump)?\b[^\n]*\s-p\S/', $ci));
check('ci.yml keeps no fixed root password beyond the bootstrap value', !str_contains($ci, 'ci-root'));
// One per job with a MariaDB service (security-tests, upgrade-path and, since the coverage job, coverage).
$dbJobs = substr_count($ci, 'image: mariadb');
check("every database job ({$dbJobs}) rotates the password before use and removes it at the end",
    $dbJobs >= 3 && substr_count($ci, 'scripts/ci/db_credentials.sh setup') === $dbJobs
    && substr_count($ci, 'scripts/ci/db_credentials.sh cleanup') === $dbJobs);
$cred = $read('scripts/ci/db_credentials.sh');
check('the rotation sends ALTER USER on standard input and masks the value',
    str_contains($cred, '::add-mask::') && preg_match('/printf "ALTER USER[^\n]*\n?[^\n]*\|\s*\n?\s*mysql/s', $cred) === 1);
check('the rotation proves the bootstrap password no longer works', str_contains($cred, 'bootstrap password still opens'));
check('make_test_db.sh does not document a command-line password', !preg_match('/-p[A-Za-z]/', $read('tests/lib/make_test_db.sh')));
$tracked = array_filter(explode("\0", (string)shell_exec('cd ' . escapeshellarg($R) . ' && git ls-files -z -- "*.php"')));
$bad = [];
foreach ($tracked as $f) {
    if (preg_match('#^(vendor|backups|tests)/#', $f)) { continue; }
    if (preg_match('/mysqldump[^;\n]*[\'"]\s*\.\s*escapeshellarg\(\$\w*pass/i', $read($f)) || preg_match('/mysqldump[^;\n]*-p["\']\s*\./', $read($f))) {
        $bad[] = $f;
    }
}
check('no application code passes a database password to mysqldump on the command line', $bad === [], implode(', ', $bad));
check('system_update_stream.php uses a private option file', str_contains($read('api/system_update_stream.php'), 'sysbackup_defaults_file('));

echo "Scanners are wired in and cannot be silenced\n";
check('no `|| true` after a scanner in ci.yml', !preg_match('/(shellcheck|phpstan|eslint|gitleaks|actionlint|audit)[^\n]*\|\|\s*true/i', $code($ci)));
foreach (['scripts/ci/shellcheck_gate.php', 'phpstan.phar" analyse', 'npx eslint .', 'gitleaks" dir --redact', 'actionlint',
          'composer validate --strict', 'npm ci --ignore-scripts', 'scripts/ci/sbom.php', 'scripts/ci/test_report.php',
          'php tests/code_assurance_test.php'] as $needle) {
    check("ci.yml runs {$needle}", str_contains($ci, $needle));
}
foreach (["'8.4'", "'8.5'"] as $v) {
    check("PHP compatibility matrix includes {$v}", str_contains($ci, $v));
}
check('downloaded tools are verified by SHA-256', substr_count($ci, 'sha256sum -c') >= 2);
check('PHPStan baseline is included by the config', str_contains($read('phpstan.neon.dist'), 'phpstan-baseline.neon') && is_file("{$R}/phpstan-baseline.neon"));
check('PHPStan reports baseline entries that no longer match', str_contains($read('phpstan.neon.dist'), 'reportUnmatchedIgnoredErrors: true'));
$scb = json_decode($read('scripts/ci/shellcheck-baseline.json'), true);
check('ShellCheck baseline exists and is per file and code', is_array($scb['counts'] ?? null));
check('the agent ShellCheck directive is well-formed (a malformed one stopped analysis of agent.sh)',
    !preg_match('/# shellcheck disable=SC\d+ - /', $read('plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/agent.sh')));

echo "Secret scanning\n";
$gl = $code($read('.gitleaks.toml'));
check('.gitleaks.toml extends the default rules', str_contains($gl, 'useDefault = true'));
check('no allowlist names a path (gitleaks 8.30 treats paths as file-wide)', !preg_match('/^\s*paths\s*=/m', $gl));
check('every allowlist is line-shaped', substr_count($gl, '[[allowlists]]') === substr_count($gl, 'regexTarget = "line"'));
$ignore = array_filter(array_map('trim', explode("\n", $read('.gitleaksignore'))), fn($l) => $l !== '' && $l[0] !== '#');
// A finding that exists only in branch history is pinned with gitleaks' commit-qualified form (<sha>:file:rule:line),
// which matches that one commit only; it is still exact and still under tests/.
check('.gitleaksignore holds only exact [commit:]file:rule:line fingerprints under tests/',
    $ignore !== [] && array_filter($ignore, fn($l) => !preg_match('#^(?:[0-9a-f]{40}:)?tests/[\w./-]+:[\w-]+:\d+$#', $l)) === []);
$leak = [];
$marked = 0;
foreach (glob("{$R}/tests/*.php") as $tf) {
    foreach (explode("\n", (string)file_get_contents($tf)) as $line) {
        if (!str_contains($line, 'gitleaks:allow')) { continue; }
        $marked++;
        preg_match_all('/[\'"]([^\'"\s]{16,})[\'"]/', $line, $m);
        foreach ($m[1] as $tok) {
            if (preg_match('/^[a-z_]+$/', $tok) || str_contains($tok, '$')) { continue; }
            $hits = trim((string)shell_exec('cd ' . escapeshellarg($R) . ' && git grep -l -F -e ' . escapeshellarg($tok) . " -- ':!tests/' 2>/dev/null"));
            if ($hits !== '') { $leak[] = basename($tf) . ' -> ' . str_replace("\n", ',', $hits); }
        }
    }
}
check('test fixtures marked gitleaks:allow exist', $marked >= 6, "{$marked} marked");
check('no marked test fixture value appears outside tests/ (it cannot become a production default)', $leak === [], implode('; ', $leak));

echo "Test reporting\n";
$tmp = sys_get_temp_dir() . '/opnmgr-ca-' . bin2hex(random_bytes(4));
mkdir($tmp);
$env = 'RUNNER_TEMP=' . escapeshellarg($tmp) . ' GITHUB_STEP_SUMMARY=' . escapeshellarg("{$tmp}/summary.md");
file_put_contents("{$tmp}/ok.sh", "echo '5 passed, 0 failed' ; : php tests/okish_test.php\n");
file_put_contents("{$tmp}/crash.sh", "echo 'PHP Fatal error: boom' >&2; exit 255; : php tests/crashy_test.php\n");
file_put_contents("{$tmp}/fail.sh", "echo '  FAILED: x'; echo '2 passed, 1 failed'; exit 1; : php tests/faily_test.php\n");
exec("cd {$R} && {$env} bash scripts/ci/step_shell.sh {$tmp}/ok.sh > /dev/null 2>&1", $o, $rcOk);
exec("cd {$R} && {$env} bash scripts/ci/step_shell.sh {$tmp}/crash.sh > /dev/null 2>&1", $o, $rcCrash);
exec("cd {$R} && {$env} bash scripts/ci/step_shell.sh {$tmp}/fail.sh > /dev/null 2>&1", $o, $rcFail);
check('step shell keeps exit statuses (0, 255, 1)', [$rcOk, $rcCrash, $rcFail] === [0, 255, 1], "{$rcOk}/{$rcCrash}/{$rcFail}");
exec("cd {$R} && {$env} php scripts/ci/test_report.php {$tmp}/junit.xml 2>&1", $rep);
$repText = implode("\n", $rep);
check('report marks a crashed suite as ERROR, not pass', (bool)preg_match('/crashy_test\.php` \| ERROR/', $repText));
check('report marks a failing suite as FAIL with counts', (bool)preg_match('/faily_test\.php` \| FAIL \| 2 \| 1/', $repText));
check('report marks a passing suite as pass', (bool)preg_match('/okish_test\.php` \| pass \| 5 \| 0/', $repText));
$junit = (string)@file_get_contents("{$tmp}/junit.xml");
check('JUnit XML records one error and one failure', substr_count($junit, '<error ') === 1 && substr_count($junit, '<failure ') === 1);
exec('rm -rf ' . escapeshellarg($tmp));

echo "Dependencies and deployment\n";
$pkg = json_decode($read('package.json'), true);
check('package.json has no runtime dependencies (development tools only)', empty($pkg['dependencies']) && !empty($pkg['devDependencies']));
check('development npm versions are exact (reproducible)', array_filter($pkg['devDependencies'] ?? [], fn($v) => !preg_match('/^\d+\.\d+\.\d+$/', $v)) === []);
$cj = json_decode($read('composer.json'), true);
check('composer.json declares the PHP minimum (8.3)', ($cj['require']['php'] ?? '') === '>=8.3');
check('the PHP checker, the installer, the migration runner and PHPStan use the same minimum',
    (json_decode($read('config/php_security_baseline.json'), true)['application_minimum'] ?? '') === '8.3'
    && str_contains($read('scripts/install.sh'), "\nPHP_MINIMUM=8.3 ") && str_contains($read('scripts/migrate.php'), 'PHP_VERSION_ID < 80300')
    && str_contains($read('phpstan.neon.dist'), 'min: 80300'));
$lock = json_decode($read('composer.lock'), true);
check('composer.lock matches composer.json (content hash)', isset($lock['content-hash'])
    && trim((string)shell_exec('cd ' . escapeshellarg($R) . ' && composer validate --no-check-publish --strict >/dev/null 2>&1; echo $?')) === '0');
check('deploy.sh does not ship node_modules or the PHPStan cache', str_contains($read('scripts/deploy.sh'), "--exclude='node_modules/'")
    && str_contains($read('scripts/deploy.sh'), "--exclude='.phpstan-cache/'"));
// Regression (3.121.0): the signed update manifest and local release records are made on production; an untracked,
// stale dev copy must never overwrite them.
check('deploy.sh never overwrites production\'s signed manifest or local release records',
    str_contains($read('scripts/deploy.sh'), "--exclude='/downloads/manifest.json'")
    && str_contains($read('scripts/deploy.sh'), "--exclude='/downloads/plugins/*.local.json'"));
check('Dependabot watches composer, npm and GitHub Actions', (bool)preg_match('/composer.*npm.*github-actions/s', $read('.github/dependabot.yml')));
$dep = $read('.github/dependabot.yml');
check('every Dependabot ecosystem waits 14 days before proposing a new version (cooldown)',
    substr_count($dep, 'package-ecosystem:') === 3 && substr_count($dep, "cooldown:\n      default-days: 14") === 3);

echo "Workflow supply chain\n";
// Every action is pinned to a full commit SHA with the release it was resolved from (checked against the tag with
// `gh api repos/<owner>/<repo>/commits/<tag>` when pinned); a tag such as @v7 can be moved by whoever controls it.
// Init writes version-specific configuration consumed by analyze and its post step.
$codeql = $read('.github/workflows/codeql.yml');
preg_match_all('~^\s*-\s+uses:\s+github/codeql-action/(init|analyze)@([0-9a-f]{40})\s~m', $codeql, $pins);
check('CodeQL init and analyze share one pinned revision',
    in_array('init', $pins[1], true) && in_array('analyze', $pins[1], true)
    && count(array_unique($pins[2])) === 1);
$unpinned = [];
$writeTop = [];
$noTopPerms = [];
foreach (glob("{$R}/.github/workflows/*.yml") ?: [] as $wf) {
    $y = (string)file_get_contents($wf);
    $base = basename($wf);
    foreach (explode("\n", $y) as $n => $line) {
        if (preg_match('/^\s*(?:-\s+)?uses:\s*(\S+)\s*(.*)$/', $line, $u) && !str_starts_with($u[1], './')
            && (!preg_match('/^[\w.-]+\/[\w.\/-]+@[0-9a-f]{40}$/', $u[1]) || !preg_match('/^#\s*v?\d+\.\d+\.\d+$/', trim($u[2])))) {
            $unpinned[] = "{$base}:" . ($n + 1);
        }
    }
    // Top-level permissions: present, and read-only. A job that needs more says so itself.
    if (!preg_match('/^permissions:\n((?:[ ]+.*\n)+)/m', $y, $pm)) {
        $noTopPerms[] = $base;
    } elseif (str_contains($pm[1], 'write')) {
        $writeTop[] = $base;
    }
}
check('every GitHub Action is pinned to a full commit SHA with its release in a comment', $unpinned === [], implode(', ', $unpinned));
check('every workflow sets top-level permissions', $noTopPerms === [], implode(', ', $noTopPerms));
check('no workflow grants write access at the top level (only named jobs may)', $writeTop === [], implode(', ', $writeTop));
check('CI does not keep the token in the checkout (persist-credentials: false on every checkout)',
    substr_count($ci, 'uses: actions/checkout@') > 0 && substr_count($ci, 'uses: actions/checkout@') === substr_count($ci, 'persist-credentials: false'));
check('no workflow runs on pull_request_target (untrusted code with a write token)',
    !array_filter(glob("{$R}/.github/workflows/*.yml") ?: [], fn($f) => str_contains((string)file_get_contents($f), 'pull_request_target')));
check('CI validates the SBOM against the CycloneDX schema', str_contains($ci, 'node scripts/ci/sbom_validate.mjs'));
$val = $read('scripts/ci/sbom_validate.mjs');
$pinOk = true;
foreach (['bom-1.5.schema.json', 'spdx.schema.json', 'jsf-0.82.schema.json'] as $sf) {
    $f = "{$R}/scripts/ci/cyclonedx/{$sf}";
    $pinOk = $pinOk && is_file($f) && str_contains($val, "'{$sf}': '" . hash_file('sha256', $f) . "'");
}
check('the CycloneDX schemas match the SHA-256 values the validator pins', $pinOk);
check('the SBOM is a CI artifact, not a committed file', !is_file("{$R}/sbom.cdx.json") || shell_exec('cd ' . escapeshellarg($R) . ' && git ls-files sbom.cdx.json') === '');

echo "Vendored code provenance\n";
// assets/vendor: every file is listed in SOURCES.json with the SHA-256 it had when compared with the upstream package.
$src = json_decode($read('assets/vendor/SOURCES.json'), true);
$listed = [];
foreach ($src['libraries'] ?? [] as $dir => $lib) {
    foreach ($lib['files'] ?? [] as $rel => $info) {
        $listed["{$dir}/{$rel}"] = $info['sha256'] ?? '';
    }
}
$actual = [];
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator("{$R}/assets/vendor", FilesystemIterator::SKIP_DOTS));
foreach ($it as $f) {
    $rel = substr($f->getPathname(), strlen("{$R}/assets/vendor/"));
    if ($rel !== 'SOURCES.json') {
        $actual[$rel] = hash_file('sha256', $f->getPathname());
    }
}
ksort($listed);
ksort($actual);
$changed = array_keys(array_filter($actual, fn($h, $p) => ($listed[$p] ?? null) !== $h, ARRAY_FILTER_USE_BOTH));
$missing = array_keys(array_diff_key($listed, $actual));
check('every vendored front-end file matches its recorded upstream hash (assets/vendor/SOURCES.json)', $listed !== [] && $changed === [] && $missing === [],
    implode(', ', array_slice(array_merge($changed, $missing), 0, 5)));
check('every vendored library records its licence, package URL and upstream hash',
    $src['libraries'] !== [] && !array_filter($src['libraries'] ?? [], fn($l) => empty($l['license']) || empty($l['purl']) || (empty($l['source_integrity']) && empty($l['source_sha256'])))
    && array_keys($src['libraries']) == array_map('basename', glob("{$R}/assets/vendor/*", GLOB_ONLYDIR) ?: []));
// lib/agit8or-connect: nothing beyond the pinned files, PIN.json itself and the local autoloader (an extra file in src/
// would be autoloaded without being reviewed). The hashes themselves are checked by tests/agit8or_connect_test.php.
$pinFiles = json_decode($read('lib/agit8or-connect/PIN.json'), true)['files'] ?? [];
$extra = [];
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator("{$R}/lib/agit8or-connect", FilesystemIterator::SKIP_DOTS));
foreach ($it as $f) {
    $rel = substr($f->getPathname(), strlen("{$R}/lib/agit8or-connect/"));
    if (!isset($pinFiles[$rel]) && !in_array($rel, ['PIN.json', 'autoload.php'], true)) {
        $extra[] = $rel;
    }
}
check('lib/agit8or-connect holds only pinned files (plus PIN.json and the autoloader)', $pinFiles !== [] && $extra === [], implode(', ', $extra));
// 3.138.0: *.sql and *.backup.* in .gitignore silently dropped two pinned files from the commit (they existed only on
// the machine that vendored them). No pinned file may be ignored by git.
if (is_dir("{$R}/.git")) {
    $p = proc_open(['git', '-C', $R, 'check-ignore', '--stdin'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pp);
    fwrite($pp[0], implode("\n", array_map(fn($f) => "lib/agit8or-connect/{$f}", array_keys($pinFiles))) . "\n");
    fclose($pp[0]);
    $ignored = trim((string)stream_get_contents($pp[1]));
    proc_close($p);
    check('no pinned lib/agit8or-connect file is ignored by git', $ignored === '', $ignored);
}


echo "Background refresh\n";
check('every shell page loads the background-tab aware timer helper', str_contains($read('inc/head_assets.php'), '/assets/js/refresh.js'));
$reloaders = [];
foreach ($tracked as $f) {
    if (preg_match('#^(vendor|backups|tests)/#', $f)) { continue; }
    if (preg_match('/setInterval\([^;]{0,80}location\.reload/s', $read($f))) { $reloaders[] = $f; }
}
check('no page reloads itself on a plain setInterval (it would reload in background tabs)', $reloaders === [], implode(', ', $reloaders));
check('the map endpoint applies customer scope', str_contains($read('api/get_map_locations.php'), "scope_sql('customer_id')"));
check('the map endpoint uses cached geolocation with a per-request budget',
    str_contains($read('api/get_map_locations.php'), 'geoip_lookup_cached(') && str_contains($read('api/get_map_locations.php'), 'geoip_server_location_cached()'));


echo "Code coverage is measured in its own job and reported honestly\n";
check('ci.yml runs the coverage job', str_contains($code($ci), 'php scripts/ci/coverage.php run') && substr_count($code($ci), 'coverage: pcov') === 1);
check('every other job keeps coverage: none',
    substr_count($code($ci), 'coverage: none') === substr_count($code($ci), 'shivammathur/setup-php@') - 1);
$covTmp = sys_get_temp_dir() . '/opnmgr-cov-' . getmypid();
@mkdir("{$covTmp}/data", 0700, true);
$covRun = function (string $dir) use ($R) {
    $out = []; $rc = 0;
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg("{$R}/scripts/ci/coverage.php") . ' report --data=' . escapeshellarg($dir)
        . ' --json=' . escapeshellarg("{$dir}/../c.json") . ' 2>&1', $out, $rc);
    return [$rc, json_decode((string)@file_get_contents("{$dir}/../c.json"), true)];
};
[$rc] = $covRun("{$covTmp}/data");
check('coverage report refuses an empty data directory (no 0% or 100% from a broken setup)', $rc === 2);
// Two processes: a line counts as covered if either executed it.
file_put_contents("{$covTmp}/data/1.json", json_encode(['inc/a.php' => [3 => 1, 4 => -1, 5 => -1], 'api/b.php' => [1 => -1]]));
file_put_contents("{$covTmp}/data/2.json", json_encode(['inc/a.php' => [3 => -1, 4 => 1, 5 => -1], 'api/b.php' => [1 => -1, 2 => 1]]));
[$rc, $cov] = $covRun("{$covTmp}/data");
check('coverage report merges processes line by line',
    $rc === 0 && ($cov['files']['inc/a.php']['covered'] ?? 0) === 2 && ($cov['files']['inc/a.php']['executable'] ?? 0) === 3
    && ($cov['totals']['lines_covered'] ?? 0) === 3 && ($cov['totals']['lines_executable'] ?? 0) === 5 && ($cov['totals']['percent'] ?? 0) == 60.0,
    json_encode($cov['totals'] ?? null));
check('coverage report lists tracked application files no suite loaded',
    in_array('system_update.php', $cov['unloaded'] ?? [], true) && !in_array('inc/a.php', $cov['unloaded'] ?? [], true)
    && !preg_grep('#^(vendor|tests)/#', $cov['unloaded'] ?? []));
exec('rm -rf ' . escapeshellarg($covTmp));

echo "Cited files are in git\n";
// A file that exists only in a working copy passes dev_status --check locally and breaks CI (3.98.0: an
// unanchored .gitignore pattern silently excluded a new cron job and test suite).
$trackedAll = array_flip(array_filter(explode("\0", (string)shell_exec('cd ' . escapeshellarg($R) . ' && git ls-files -z'))));
$untracked = [];
preg_match_all('#(?:php|python3)(?:\s+-\S+)*\s+((?:tests|tools)/[\w./-]+)#', $ci, $cm);
foreach (array_unique($cm[1]) as $f) {
    if (!isset($trackedAll[$f]) && shell_exec('cd ' . escapeshellarg($R) . ' && git check-ignore -q ' . escapeshellarg($f) . ' && echo yes') !== null) { $untracked[] = $f; }
}
$rm = json_decode($read('docs/roadmap.json'), true);
foreach ($rm['items'] ?? [] as $it) {
    foreach (array_merge($it['implementation'] ?? [], $it['tests'] ?? []) as $f) {
        if (!isset($trackedAll[$f]) && shell_exec('cd ' . escapeshellarg($R) . ' && git check-ignore -q ' . escapeshellarg($f) . ' && echo yes') !== null) { $untracked[] = $f; }
    }
}
check('no file run by CI or cited by the roadmap is excluded by .gitignore', $untracked === [], implode(', ', array_unique($untracked)));

echo "\n" . str_repeat('-', 60) . "\n";
printf("%d passed, %d failed\n", $pass, $fail);
foreach ($failures as $f) { echo "  FAILED: {$f}\n"; }
exit($fail === 0 ? 0 : 1);
