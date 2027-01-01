<?php
/**
 * PHP security checking and remediation (roadmap security.php_runtime).
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/php_security_test.php
 *
 * 1. Debian version ordering against the real dpkg --compare-versions (when present).
 * 2. The verdict (inc/php_security/evaluate.php) from recorded facts: patched and vulnerable Ubuntu revisions, newer
 *    valid revisions, third-party packages with higher-looking versions, source builds, unsupported branches, mixed
 *    CLI/FPM, held packages, missing extensions, stale metadata and baseline, php.net data, end of support, processes
 *    still running replaced code, FPM diagnostics.
 * 3. Baseline and php.net data validation; last-known-good; stored results, deduplicated notification and audit.
 * 4. deploy/opnmgr-php-remediate run for real against stand-ins for dpkg, APT, systemctl and php-fpm in a sandbox:
 *    nothing to do, upgrade and restart, unavailable repositories, failed upgrade, held packages, insecure APT, broken
 *    FPM configuration, failed restart, still vulnerable, dry run, --auto policy, usage, idempotence.
 * 5. The page and the Check now endpoint: administrators only, CSRF, POST, escaping.
 *
 * Nothing here touches the host's packages or services; no network (OPNMGR_PHPSEC_OFFLINE=1).
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/audit.php';
require_once TEST_ROOT . '/inc/php_security/render.php';
require_once __DIR__ . '/lib/api_fixtures.php';
putenv('OPNMGR_PHPSEC_OFFLINE=1');

$B = phpsec_baseline();
$NOW = strtotime('2026-12-22 12:00:00');
const SEC = 'http://security.ubuntu.com/ubuntu noble-security/main';
const UPD = 'http://archive.ubuntu.com/ubuntu noble-updates/main';
const SURY = 'https://ppa.launchpadcontent.net/ondrej/php/ubuntu noble/main';

/** Recorded facts of a host; $o overrides. Default: Ubuntu 24.04, PHP 8.3 at the patched revision. */
function fx(array $o = []): array {
    global $NOW;
    $rev = $o['rev'] ?? '8.3.6-0ubuntu0.24.04.15';
    $cand = $o['cand'] ?? $rev;
    $branch = $o['branch'] ?? '8.3';
    $src = $o['src'] ?? [SEC, UPD];
    $pk = [];
    $pol = [];
    foreach ($o['pkgs'] ?? ['cli', 'fpm', 'common', 'mysql', 'xml', 'curl', 'mbstring', 'gd'] as $s) {
        $n = "php{$branch}-{$s}";
        $pk[$n] = ['version' => $o['ver'][$n] ?? $rev, 'held' => in_array($n, $o['held'] ?? [], true)];
        $versions = [$pk[$n]['version'] => array_merge($o['installed_src'] ?? $src, ['/var/lib/dpkg/status'])];
        if ($cand !== $pk[$n]['version']) { $versions = [$cand => $o['cand_src'] ?? [SEC]] + $versions; }
        $pol[$n] = ['installed' => $pk[$n]['version'], 'candidate' => $cand, 'versions' => $versions];
    }
    $mods = ['pdo_mysql', 'dom', 'simplexml', 'xmlwriter', 'gd', 'curl', 'mbstring', 'sodium', 'openssl', 'json', 'zlib', 'ctype', 'intl'];
    return array_replace([
        'collected_at' => $NOW, 'os' => ['id' => 'ubuntu', 'version_id' => '24.04', 'codename' => 'noble'], 'branch' => $branch,
        'cli_version' => $branch === '8.3' ? '8.3.6' : $branch . '.2', 'cli_binary' => '/usr/bin/php' . $branch,
        'packages' => $pk, 'policy' => $pol,
        'origins' => ['http://security.ubuntu.com/ubuntu noble-security' => ['o' => 'Ubuntu', 'a' => 'noble-security'],
                      'http://archive.ubuntu.com/ubuntu noble-updates' => ['o' => 'Ubuntu', 'a' => 'noble-updates'],
                      'https://ppa.launchpadcontent.net/ondrej/php/ubuntu noble' => ['o' => 'LP-PPA-ondrej-php', 'a' => 'noble']],
        'apt_lists_mtime' => $NOW - 3600, 'cli_modules' => $mods,
        'conf_d' => ['cli' => ['curl', 'gd', 'pdo_mysql'], 'fpm' => ['curl', 'gd', 'pdo_mysql']],
        'fpm_pools' => ['www.conf' => ['listen' => '/run/php/php8.3-fpm.sock']], 'fpm_ini' => ['expose_php' => 'off', 'display_errors' => 'off'],
        'installed_at' => ["php{$branch}-fpm" => $NOW - 86400], 'processes' => [['pid' => 10, 'name' => "php-fpm{$branch}", 'started_at' => $NOW - 3600, 'exe' => null]],
    ], $o['facts'] ?? []);
}
function ev(array $facts, array $ctx = []): array {
    global $B, $NOW;
    return phpsec_evaluate($facts, $ctx['baseline'] ?? $B, $ctx + ['now' => $NOW]);
}
function chk(array $r, string $id): ?array {
    foreach ($r['checks'] as $c) { if ($c['id'] === $id) { return $c; } }
    return null;
}

// =====================================================================================================================
T::group('Debian version ordering (dpkg --compare-versions)');
$pairs = [['8.3.6-0ubuntu0.24.04.15', '8.3.6-0ubuntu0.24.04.14'], ['8.3.6-0ubuntu0.24.04.15', '8.3.6-0ubuntu0.24.04.9'], ['8.3.6-0ubuntu0.24.04.15', '8.3.6-0maysync1'],
          ['8.1.2-1ubuntu2.30', '8.1.2-1ubuntu2.3'], ['2:8.3+93ubuntu2', '8.3.38'], ['8.3.38-1+ubuntu24.04.1+deb.sury.org+1', '8.3.6-0ubuntu0.24.04.15'],
          ['1.0~rc1', '1.0'], ['1.0', '1.0~rc1'], ['1.0a', '1.0'], ['1.0', '1.0'], ['8.5.4-0ubuntu1.9', '8.5.4-0ubuntu1.10'], ['1:1.0', '2.0']];
$hasDpkg = trim((string)shell_exec('command -v dpkg 2>/dev/null')) !== '';
foreach ($pairs as [$a, $b]) {
    $mine = phpsec_dpkg_cmp($a, $b);
    if ($hasDpkg) {
        exec('dpkg --compare-versions ' . escapeshellarg($a) . ' gt ' . escapeshellarg($b), $o1, $gt);
        exec('dpkg --compare-versions ' . escapeshellarg($a) . ' eq ' . escapeshellarg($b), $o2, $eq);
        $real = $gt === 0 ? 1 : ($eq === 0 ? 0 : -1);
        T::eq($real, $mine, "{$a} vs {$b} as dpkg orders them");
    } else {
        T::ok(in_array($mine, [-1, 0, 1], true), "{$a} vs {$b} (dpkg not available here)");
    }
}

// =====================================================================================================================
T::group('Verdicts: Ubuntu packages are judged by revision and origin, never by PHP_VERSION');
$r = ev(fx());
T::eq('green', $r['status'], 'patched Ubuntu 24.04 PHP 8.3.6 (8.3.6-0ubuntu0.24.04.15) is green although 8.3.6 is below upstream 8.3.38: ' . $r['summary']);
T::ok(chk($r, 'pkg:php8.3-fpm')['status'] === 'green' && $r['required'] === '8.3.6-0ubuntu0.24.04.15', 'the required revision is the USN one');
$r = ev(fx(['rev' => '8.3.6-0ubuntu0.24.04.14']));
T::ok($r['status'] === 'red' && str_contains(chk($r, 'pkg:php8.3-cli')['title'], 'is vulnerable: 8.3.6-0ubuntu0.24.04.15 or later'), 'the previous revision (.14) is red');
T::ok($r['remediation']['needed'] && str_contains($r['remediation']['manual'], 'apt-get install --only-upgrade -y php8.3-cli') && str_contains($r['remediation']['manual'], 'restart php8.3-fpm'),
      'with an exact command: ' . $r['remediation']['manual']);
$r = ev(fx(['rev' => '8.3.6-0ubuntu0.24.04.16']));
T::eq('green', $r['status'], 'a newer security revision (.16) passes');
$r = ev(fx(['rev' => '8.3.6-0ubuntu0.24.04.15', 'cand' => '8.3.6-0ubuntu0.24.04.16']));
T::ok($r['status'] === 'yellow' && str_contains(chk($r, 'pkg:php8.3-fpm')['title'], 'is available from the security archive') && $r['restart_required'] === ['php8.3-fpm'],
      'patched, with a newer security revision published: yellow, restart of PHP-FPM named');
$r = ev(fx(['rev' => '8.3.6-0ubuntu0.24.04.15', 'installed_src' => [], 'cand' => '8.3.6-0ubuntu0.24.04.16']));
T::ok(chk($r, 'pkg:php8.3-cli')['status'] !== 'red' && chk($r, 'pkg:php8.3-cli')['status'] !== 'gray', 'a patched revision no longer listed in the archive (superseded) still counts');
$ver = ['php8.3-fpm' => '8.3.6-0ubuntu0.24.04.14'];
$r = ev(fx(['ver' => $ver]));
T::ok($r['status'] === 'red' && chk($r, 'mismatch')['status'] === 'yellow', 'one vulnerable package (FPM) among patched ones: red, and the revision mismatch is named');

T::group('Verdicts: third-party packages, source builds, unsupported branches');
$r = ev(fx(['rev' => '8.3.38-1+ubuntu24.04.1+deb.sury.org+1', 'src' => [SURY]]));
T::ok($r['status'] === 'gray' && str_contains(chk($r, 'pkg:php8.3-fpm')['detail'], 'LP-PPA-ondrej-php'),
      'a third-party package with a higher-looking version is NOT accepted: unable to verify (gray), origin named');
$r = ev(fx(['rev' => '8.3.30-1+ubuntu24.04.1+deb.sury.org+1', 'src' => [SURY]]));
T::eq('red', $r['status'], 'a third-party package below the upstream minimum is red');
$r = ev(fx(['rev' => '8.3.99-0local1', 'src' => []]));
T::eq('gray', chk($r, 'pkg:php8.3-cli')['status'], 'a locally built package with a high version, in no repository: unable to verify');
$f = fx(['pkgs' => []]);
$f['cli_version'] = '8.3.38';
$r = ev($f);
T::ok($r['status'] === 'gray' && chk($r, 'build')['status'] === 'gray', 'PHP built from source at the upstream minimum: gray (cannot verify)');
$f['cli_version'] = '8.3.30';
T::eq('red', ev($f)['status'], 'PHP built from source below it: red');
$r = ev(fx(['branch' => '8.4', 'rev' => '8.4.29-1+deb.sury.org+1', 'src' => [SURY]]));
T::ok($r['status'] === 'gray' && chk($r, 'branch')['status'] === 'green', 'a non-distribution branch: upstream support checked, packages unverifiable');
$r = ev(fx(['branch' => '8.1', 'rev' => '8.1.30-1+deb.sury.org+1', 'src' => [SURY]]));
T::ok($r['status'] === 'red' && chk($r, 'branch')['status'] === 'red', 'PHP 8.1 on 24.04 (past upstream security support): red');
$r = ev(fx(['branch' => '8.2', 'rev' => '8.2.37-1+deb.sury.org+1', 'src' => [SURY]]));
T::eq('yellow', chk($r, 'branch')['status'], 'PHP 8.2 nine days before its upstream end of security support: an advance warning');

T::group('Verdicts: other distributions and releases');
$f = fx(['branch' => '8.1', 'rev' => '8.1.2-1ubuntu2.30', 'src' => ['http://security.ubuntu.com/ubuntu jammy-security/main']]);
$f['os'] = ['id' => 'ubuntu', 'version_id' => '22.04', 'codename' => 'jammy'];
$f['origins']['http://security.ubuntu.com/ubuntu jammy-security'] = ['o' => 'Ubuntu', 'a' => 'jammy-security'];
$noMin = array_diff_key($B, ['application_minimum' => 1]);
T::eq('green', ev($f, ['baseline' => $noMin])['status'], "Ubuntu 22.04's PHP 8.1 at 8.1.2-1ubuntu2.30 is patched: the distribution supports it past upstream end of life");
$r = ev($f);
T::ok($r['status'] === 'red' && $r['checks'][0]['id'] === 'application_minimum' && str_contains($r['summary'], 'needs PHP 8.3 or newer'),
    'but OPNManager needs PHP 8.3 (3.152.0): red, and the summary says so first');
T::ok($r['remediation']['needed'] && !str_contains($r['remediation']['command'], 'opnmgr-php-remediate') && str_contains($r['remediation']['command'], 'docs/UPGRADING.md'),
    'the remedy is a newer system, not an in-branch PHP update');
T::ok(chk(ev(fx()), 'application_minimum') === null && phpsec_check_application_minimum('8.10', $B) === null
    && phpsec_check_application_minimum('8.2', $B)['status'] === 'red', 'PHP 8.3 and later pass; branches compare as versions, not decimals');
$f2 = fx(['branch' => '8.1', 'rev' => '8.1.2-1ubuntu2.29', 'src' => ['http://security.ubuntu.com/ubuntu jammy-security/main']]);
$f2['os'] = $f['os']; $f2['origins'] = $f['origins'];
T::eq('red', ev($f2)['status'], 'and 8.1.2-1ubuntu2.29 is red');
$f['os']['version_id'] = '22.10';
T::eq('gray', ev($f, ['baseline' => $noMin])['status'], 'a release the baseline does not know: unable to verify');
$r = ev(fx(), ['now' => strtotime('2029-02-15')]);
T::eq('yellow', chk($r, 'os')['status'], 'Ubuntu 24.04 within 90 days of its end of standard support: warned');
$r = ev(fx(), ['now' => strtotime('2029-06-01')]);
T::eq('red', chk($r, 'os')['status'], 'and past it: red');

T::group('Verdicts: runtime, configuration and freshness');
$r = ev(fx(['held' => ['php8.3-fpm']]));
T::ok($r['status'] === 'yellow' && str_contains(chk($r, 'held')['title'], 'php8.3-fpm'), 'a held package is named');
$r = ev(fx(['rev' => '8.3.6-0ubuntu0.24.04.14', 'held' => ['php8.3-fpm']]));
T::eq('red', $r['status'], 'held and vulnerable: red');
$f = fx();
$f['cli_version'] = '8.4.29';
T::eq('yellow', chk(ev($f), 'mismatch')['status'], 'CLI 8.4 with FPM 8.3: the mismatch is named');
$f = fx();
$f['processes'][] = ['pid' => 11, 'name' => 'php-fpm8.3', 'started_at' => $NOW - 2 * 86400, 'exe' => null];
$r = ev($f);
T::ok($r['status'] === 'red' && str_contains(chk($r, 'processes')['detail'], 'Restart PHP-FPM'), 'a PHP-FPM process started before the last package install still runs replaced code: red');
$f = fx();
$f['processes'] = [['pid' => 12, 'name' => 'php', 'started_at' => $NOW, 'exe' => '/usr/bin/php8.3 (deleted)']];
T::eq('yellow', chk(ev($f), 'processes')['status'], 'a long-running CLI on a deleted binary: yellow');
$f = fx();
$f['cli_modules'] = array_diff($f['cli_modules'], ['pdo_mysql']);
T::eq('red', ev($f)['status'], 'a required extension missing (pdo_mysql): red');
$f = fx();
$f['cli_modules'] = array_diff($f['cli_modules'], ['intl']);
$r = ev($f);
T::ok($r['status'] === 'yellow' && $r['remediation']['needed'] && str_contains($r['remediation']['manual'], 'apt-get install -y php8.3-intl'),
      'a recommended extension missing (intl): yellow, with the package that provides it');
$f = fx();
$f['conf_d']['fpm'] = ['curl'];
T::eq('yellow', chk(ev($f), 'modules')['status'], 'extensions enabled for the CLI but not for FPM: yellow');
$f = fx();
$f['fpm_pools']['www.conf']['pm.status_path'] = '/status';
T::ok(chk(ev($f), 'fpm_config')['status'] === 'yellow' && str_contains(chk(ev($f), 'fpm_config')['detail'], 'pm.status_path'), 'an FPM status page is named (the advisory fixed its XSS)');
$f = fx();
$f['fpm_ini']['allow_url_include'] = 'on';
T::eq('red', chk(ev($f), 'fpm_config')['status'], 'allow_url_include on: red');
$f = fx();
$f['apt_lists_mtime'] = $NOW - 10 * 86400;
T::eq('yellow', chk(ev($f), 'apt_metadata')['status'], 'APT metadata ten days old: yellow');
$f['apt_lists_mtime'] = 0;
$r = ev($f);
T::ok(chk($r, 'apt_metadata')['status'] === 'gray' && $r['status'] === 'green', 'no APT metadata at all: that check is gray, but patched packages are still green overall');
$old = $B;
$old['reviewed_at'] = '2026-09-01';
T::eq('yellow', chk(ev(fx(), ['baseline' => $old]), 'baseline')['status'], 'a baseline not reviewed for over 45 days: yellow');

T::group('Verdicts: php.net release data');
T::eq('gray', chk(ev(fx()), 'advisory_feed')['status'], 'never fetched: gray, and the overall verdict stays green');
$cache = ['fetched_at' => $NOW - 3600, 'branches' => ['8.3' => ['version' => '8.3.38', 'tags' => ['security'], 'date' => '2026-12-17']]];
T::eq('green', chk(ev(fx(), ['advisory_cache' => $cache]), 'advisory_feed')['status'], 'php.net agrees with the baseline: green');
$cache['branches']['8.3'] = ['version' => '8.3.39', 'tags' => ['security'], 'date' => '2027-01-14'];
$r = ev(fx(), ['advisory_cache' => $cache]);
T::ok(chk($r, 'advisory_feed')['status'] === 'yellow' && str_contains(chk($r, 'advisory_feed')['title'], '8.3.39'), 'a newer security release than the baseline: yellow, named');
$cache['branches']['8.3']['tags'] = [];
T::eq('green', chk(ev(fx(), ['advisory_cache' => $cache]), 'advisory_feed')['status'], 'a newer release that is not a security release: no finding');
$cache['fetched_at'] = $NOW - 30 * 86400;
T::ok(chk(ev(fx(), ['advisory_cache' => $cache]), 'advisory_feed')['status'] === 'yellow', 'stale cached data (30 days): yellow');
T::ok(ev(fx())['fingerprint'] === ev(fx(), ['now' => $NOW + 600])['fingerprint'], 'the fingerprint ignores the time of the check');

// =====================================================================================================================
T::group('Baseline and php.net data validation');
$bad = sys_get_temp_dir() . '/phpsec-bad-' . getmypid() . '.json';
foreach (['not json' => 'nope', 'wrong schema' => '{"schema":2,"upstream":{},"distributions":{}}',
          'bad minimum' => '{"schema":1,"upstream":{"8.3":{"minimum":"8.3.38; rm -rf /"}},"distributions":{}}',
          'bad revision' => '{"schema":1,"upstream":{},"distributions":{"ubuntu":{"releases":{"24.04":{"php":"8.3","minimum":"$(id)"}}}}}'] as $what => $body) {
    file_put_contents($bad, $body);
    $threw = false;
    try { phpsec_baseline($bad); } catch (RuntimeException $e) { $threw = true; }
    T::ok($threw, "a malformed baseline is refused ({$what})");
}
@unlink($bad);
T::ok(!array_filter(iterator_to_array(new RecursiveIteratorIterator(new RecursiveArrayIterator($B))), fn($v) => is_string($v) && preg_match('/(apt-get|sudo |\bsh\b|\|)/', $v)),
      'the shipped baseline holds data only, no commands');
$feed = fn(string $body) => fn(string $url) => $body;
$ok = '{"announcement":true,"tags":["security"],"date":"17 Dec 2026","version":"8.3.38","supported_versions":["8.2","8.3"]}';
T::eq(['version' => '8.3.38', 'tags' => ['security'], 'date' => '2026-12-17'], phpsec_fetch_release('8.3', $feed($ok)), 'a valid php.net answer is reduced to version, tags and date');
foreach (['another branch' => str_replace('8.3.38', '8.4.29', $ok), 'junk version' => str_replace('8.3.38', '8.3.38<script>', $ok),
          'not JSON' => '<html>', 'no date' => '{"version":"8.3.38","tags":[]}', 'oversized' => $ok . str_repeat(' ', 300000)] as $what => $body) {
    T::eq(null, phpsec_fetch_release('8.3', $feed($body)), "refused: {$what}");
}
T::eq(null, phpsec_fetch_release('8.3; id', $feed($ok)), 'an invalid branch is never put in a URL');
T::eq(null, phpsec_http_get('https://example.com/'), 'only the php.net releases URL can be fetched');

db()->prepare("DELETE FROM settings WHERE name LIKE 'php_security_%'")->execute();
$res = phpsec_refresh_advisories($B, $feed($ok), $NOW, ['8.3']);
T::ok($res['ok'] && phpsec_advisory_cache()['branches']['8.3']['version'] === '8.3.38', 'a refresh stores the data');
$res = phpsec_refresh_advisories($B, fn($u) => null, $NOW + 86400, ['8.3']);
T::ok(!$res['ok'] && phpsec_advisory_cache()['fetched_at'] === $NOW && phpsec_advisory_cache()['branches']['8.3']['version'] === '8.3.38',
      'offline: the last-known-good copy is kept, with its own date');
T::ok(str_contains((string)phpsec_setting('php_security_advisory_error'), '8.3'), 'and the failure is recorded for the page');

// =====================================================================================================================
T::group('Stored results: deduplicated notification and audit');
$auditCount = fn() => (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'system.php_security'")->fetchColumn();
$a0 = $auditCount();
$red = ev(fx(['rev' => '8.3.6-0ubuntu0.24.04.14']));
phpsec_store($red, 'test');
T::ok($auditCount() === $a0 + 1 && phpsec_setting('php_security_notified') === $red['fingerprint'], 'a new finding is audited and notified once');
phpsec_store(ev(fx(['rev' => '8.3.6-0ubuntu0.24.04.14']), ['now' => $NOW + 3600]), 'test');
T::eq($a0 + 1, $auditCount(), 'the same finding an hour later: no new audit entry or notification (deduplicated)');
phpsec_store(ev(fx()), 'test');
T::ok($auditCount() === $a0 + 2 && phpsec_last_result()['status'] === 'green' && phpsec_setting('php_security_last_good') !== null, 'fixed: audited, stored as last good');
phpsec_store($red, 'test');
T::eq($a0 + 3, $auditCount(), 'the same vulnerability coming back is audited again');
$recFile = sys_get_temp_dir() . '/phpsec-rec-' . getmypid() . '.json';
file_put_contents($recFile, json_encode(['finished_at' => $NOW, 'result' => 'ok', 'message' => 'php8.3-fpm a -> b', 'before' => 'a', 'after' => 'b', 'restarted' => ['php8.3-fpm']]));
T::eq('ok', phpsec_remediation_record($recFile)['result'] ?? null, 'the wrapper\'s record is read');
file_put_contents($recFile, json_encode(['finished_at' => $NOW, 'result' => 'rm -rf /']));
T::eq(null, phpsec_remediation_record($recFile), 'an unknown result value is refused');
@unlink($recFile);

// =====================================================================================================================
T::group('deploy/opnmgr-php-remediate against stand-ins (sandbox)');
$SB = sys_get_temp_dir() . '/phpsec-sb-' . getmypid();
$BIN = "{$SB}/bin";
$ST = "{$SB}/state";
foreach (["{$SB}/root/etc", $BIN, $ST, "{$SB}/root/var/log/opnmgr"] as $d) { @mkdir($d, 0700, true); }
register_shutdown_function(function () use ($SB) { exec('rm -rf ' . escapeshellarg($SB)); });
file_put_contents("{$SB}/root/etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n");
$stubs = [
    'dpkg-query' => 'fmt=\'${Package}\t${Version}\n\'; pats=()
while [ $# -gt 0 ]; do case "$1" in -W) ;; -f) fmt=$2; shift ;; -f=*) fmt=${1#-f=} ;; *) pats+=("$1") ;; esac; shift; done
rev=$(cat "$ST/rev"); for n in php8.3 php8.3-cli php8.3-fpm php8.3-common php8.3-mysql php8.3-xml php8.3-gd php8.3-curl php8.3-mbstring php8.3-intl; do
  for p in "${pats[@]}"; do case "$n" in $p) st="ii "; [ -e "$ST/held_$n" ] && st="hi "
    o=${fmt//\$\{Package\}/$n}; o=${o//\$\{Version\}/$rev}; o=${o//\$\{db:Status-Abbrev\}/$st}; printf "$o"; break ;; esac; done; done',
    'apt-cache' => 'shift; rev=$(cat "$ST/rev"); cand=$(cat "$ST/cand")
if [ $# -eq 0 ]; then printf " 500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages\n     release v=24.04,o=Ubuntu,a=noble-security,n=noble,l=Ubuntu\n"; exit 0; fi
for n in "$@"; do printf "%s:\n  Installed: %s\n  Candidate: %s\n  Version table:\n" "$n" "$rev" "$cand"
  [ "$cand" != "$rev" ] && printf "     %s 500\n        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages\n" "$cand"
  printf " *** %s 500\n        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages\n        100 /var/lib/dpkg/status\n" "$rev"; done',
    'apt-get' => 'case " $* " in *" -s "*) echo "Inst php8.3-fpm"; exit 0 ;; esac
case "$1" in update) [ -e "$ST/update_fails" ] && { echo "E: Failed to fetch" >&2; exit 100; }; exit 0 ;; esac
case " $* " in *" --only-upgrade "*) [ -e "$ST/upgrade_fails" ] && exit 100; [ -e "$ST/no_fix" ] || cp "$ST/cand" "$ST/rev" ;; esac; exit 0',
    'apt-config' => '[ -e "$ST/insecure" ] && echo "Acquire::AllowInsecureRepositories \"true\";"; echo "APT::Architecture \"amd64\";"',
    'systemctl' => 'case "$1" in cat) [ "$2" = php8.3-fpm ] ;; restart) [ -e "$ST/restart_fails" ] && exit 1; exit 0 ;; *) exit 0 ;; esac',
    'php-fpm8.3' => '[ -e "$ST/fpm_broken" ] && exit 78; exit 0',
];
foreach ($stubs as $name => $body) {
    file_put_contents("{$BIN}/{$name}", "#!/bin/bash\nprintf '%s\\n' \"{$name} \$*\" >> \"\$ST/calls\"\n{$body}\n");
    chmod("{$BIN}/{$name}", 0755);
}
$rem = function (array $args = [], array $state = []) use ($SB, $BIN, $ST): array {
    foreach (glob("{$ST}/*") ?: [] as $f) { if (!in_array(basename($f), ['rev', 'cand'], true)) { unlink($f); } }
    foreach ($state as $k => $v) { file_put_contents("{$ST}/{$k}", $v); }
    $env = ['PATH' => "{$BIN}:" . dirname(PHP_BINARY) . ':/usr/bin:/bin', 'ST' => $ST, 'OPNMGR_INSTALL_SANDBOX' => "{$SB}/root", 'OPNMGR_PHPREM_APP' => TEST_ROOT,
            'OPNMGR_PHPSEC_MODULES' => 'pdo_mysql,dom,simplexml,xmlwriter,gd,curl,mbstring,sodium,openssl,json,zlib,ctype,intl', 'OPNMGR_PHPSEC_OFFLINE' => '1'];
    $cmd = 'env -i';
    foreach ($env as $k => $v) { $cmd .= ' ' . $k . '=' . escapeshellarg($v); }
    exec($cmd . ' bash ' . escapeshellarg(TEST_ROOT . '/deploy/opnmgr-php-remediate') . ' ' . implode(' ', array_map('escapeshellarg', $args)) . ' 2>&1', $out, $rc);
    return ['rc' => $rc, 'out' => implode("\n", $out), 'calls' => (string)@file_get_contents("{$ST}/calls"),
            'rev' => trim((string)file_get_contents("{$ST}/rev")), 'record' => phpsec_remediation_record("{$SB}/root/var/lib/opnmgr/php-remediation.json")];
};
$setRev = function (string $rev, string $cand) use ($ST, $SB) { file_put_contents("{$ST}/rev", $rev); file_put_contents("{$ST}/cand", $cand); @unlink("{$SB}/root/var/lib/opnmgr/php-remediation.json"); };
$PATCHED = '8.3.6-0ubuntu0.24.04.15';
$VULN = '8.3.6-0ubuntu0.24.04.14';

$setRev($PATCHED, $PATCHED);
$r = $rem();
T::ok($r['rc'] === 0 && $r['record']['result'] === 'nothing_to_do' && !str_contains($r['calls'], 'systemctl restart'), 'patched: nothing to do, nothing restarted: ' . $r['out']);
T::ok(str_contains($r['calls'], 'apt-get update') && preg_match('/apt-get install --only-upgrade -y -q -o Dpkg::Options::=--force-confold .*php8\.3-fpm/', $r['calls']),
      'it still refreshes the metadata and asks APT for in-branch upgrades only, keeping configuration files');
$setRev($VULN, $PATCHED);
$r = $rem();
T::ok($r['rc'] === 0 && $r['rev'] === $PATCHED && $r['record']['result'] === 'ok' && $r['record']['restarted'] === ['php8.3-fpm'],
      'vulnerable with the fix published: upgraded, PHP-FPM restarted, recorded: ' . $r['out']);
T::ok((bool)preg_match('/php-fpm8\.3 -t\n(.*\n)*systemctl restart php8\.3-fpm/', $r['calls']), 'the configuration is tested before the restart');
$r = $rem();
T::ok($r['rc'] === 0 && $r['record']['result'] === 'nothing_to_do' && !str_contains($r['calls'], 'systemctl restart'), 'run again: idempotent, nothing restarted');
$setRev($VULN, $PATCHED);
$r = $rem([], ['update_fails' => '1']);
T::ok($r['rc'] === 5 && $r['rev'] === $VULN && $r['record']['result'] === 'failed' && str_contains($r['record']['message'], 'unavailable'), 'repositories unavailable: exit 5, nothing installed');
$r = $rem([], ['upgrade_fails' => '1']);
T::ok($r['rc'] === 6 && !str_contains($r['calls'], 'systemctl restart'), 'a failed upgrade: exit 6, no restart');
$r = $rem([], ['held_php8.3-fpm' => '1']);
T::ok($r['rc'] === 3 && str_contains($r['out'], 'apt-mark unhold php8.3-fpm') && !str_contains($r['calls'], 'apt-get install'), 'held packages: refused with the unhold command, nothing installed');
$r = $rem([], ['insecure' => '1']);
T::ok($r['rc'] === 3 && !str_contains($r['calls'], 'apt-get'), 'APT accepting unsigned repositories: refused before any apt-get');
$r = $rem([], ['fpm_broken' => '1']);
T::ok($r['rc'] === 6 && !str_contains($r['calls'], 'systemctl restart') && str_contains($r['out'], 'was NOT restarted'), 'a configuration that does not load: never restarted');
$setRev($VULN, $PATCHED);
$r = $rem([], ['restart_fails' => '1']);
T::ok($r['rc'] === 6 && $r['record']['result'] === 'failed' && str_contains($r['record']['message'], 'restart'), 'a failed restart: exit 6, recorded');
$setRev($VULN, $VULN);
$r = $rem([], ['no_fix' => '1']);
T::ok($r['rc'] === 2 && str_contains($r['record']['message'], 'still vulnerable'), 'no fixed package published: exit 2, still vulnerable');
$setRev($VULN, $PATCHED);
$r = $rem(['--dry-run']);
T::ok($r['rc'] === 0 && $r['rev'] === $VULN && !preg_match('/^(apt-get (update|install)|systemctl restart)/m', $r['calls']) && $r['record'] === null,
      '--dry-run: simulates only (apt-get -s), installs and records nothing');
$r = $rem(['--check']);
T::ok($r['rc'] === 2 && !str_contains($r['calls'], 'apt-get'), '--check: the read-only verdict (exit 2: vulnerable)');
$r = $rem(['--auto']);
T::ok($r['rc'] === 0 && str_contains($r['out'], 'automatic remediation is off') && $r['rev'] === $VULN, '--auto without a policy file does nothing');
@mkdir("{$SB}/root/etc/opnmgr", 0700, true);
$h = (int)date('G');
file_put_contents("{$SB}/root/etc/opnmgr/php-security.conf", "AUTO_REMEDIATE=yes\nMAINTENANCE_HOURS=" . sprintf('%02d-%02d', ($h + 2) % 24, ($h + 3) % 24) . "\n");
$r = $rem(['--auto']);
T::ok($r['rc'] === 0 && str_contains($r['out'], 'outside the maintenance hours') && $r['rev'] === $VULN, '--auto outside the maintenance hours does nothing');
file_put_contents("{$SB}/root/etc/opnmgr/php-security.conf", "AUTO_REMEDIATE=yes\nMAINTENANCE_HOURS=" . sprintf('%02d-%02d', $h, ($h + 1) % 24) . "\n");
$r = $rem(['--auto']);
T::ok($r['rc'] === 0 && $r['rev'] === $PATCHED, '--auto inside the maintenance hours remediates');
file_put_contents("{$SB}/root/etc/opnmgr/php-security.conf", "AUTO_REMEDIATE=yes; reboot\nMAINTENANCE_HOURS=00-24\n");
$setRev($VULN, $PATCHED);
$r = $rem(['--auto']);
T::ok($r['rc'] === 0 && $r['rev'] === $VULN && str_contains($r['out'], 'off'), 'the policy file is parsed, never sourced: a malformed value means off');
foreach ([['--yes'], ['php8.3-fpm'], ['--dry-run', '--check'], ['--repo=http://evil']] as $args) {
    T::eq(7, $rem($args)['rc'], 'usage refused: ' . implode(' ', $args));
}
$wrapSrc = (string)file_get_contents(TEST_ROOT . '/deploy/opnmgr-php-remediate');
T::ok(!preg_match('/\b(curl|wget)\s+-|apt-key|--allow-unauthenticated|AllowInsecureRepositories=true|\bsource\b "\$CONF"|\. "\$CONF"/', $wrapSrc),
      'the wrapper never downloads, never disables signature checks, never sources its policy file');
$sudoers = implode('', array_map('file_get_contents', glob(TEST_ROOT . '/deploy/sudoers*') ?: []));
T::ok(!str_contains($sudoers, 'php-remediate') && !preg_match('/www-data.*(apt|dpkg|systemctl)/', $sudoers), 'www-data has no sudo rule for it, nor for apt, dpkg or systemctl');

// =====================================================================================================================
T::group('Page and Check now: administrators only, CSRF, escaping');
$admin = api_fx_user('admin');
$tech = api_fx_user('technician');
$r = api_req('api/php_security_check.php', $admin, ['method' => 'GET']);
T::eq(405, $r['status'], 'GET: 405');
$r = api_req('api/php_security_check.php', $tech, ['json' => []]);
T::ok($r['status'] >= 300 || ($r['json']['success'] ?? null) !== true, 'a technician is refused');
$r = api_req('api/php_security_check.php', $admin, ['json' => [], 'csrf' => false]);
T::eq(403, $r['status'], 'no CSRF token: 403');
db()->prepare("DELETE FROM settings WHERE name = 'php_security_result'")->execute();
$r = api_req('api/php_security_check.php', $admin, ['json' => []]);
T::ok(($r['json']['success'] ?? false) === true && in_array($r['json']['status'] ?? '', ['green', 'yellow', 'red', 'gray'], true) && phpsec_last_result() !== null,
      'an administrator checks: the result is stored (' . ($r['json']['status'] ?? '?') . ')');
$evil = ev(fx(['rev' => '8.3.6-0ubuntu0.24.04.14']));
$evil['summary'] = '<script>alert(1)</script>';
$evil['checks'][0]['title'] = '<img src=x onerror=alert(1)>';
$html = phpsec_render_section($evil, '<b>err</b>');
T::ok(!str_contains($html, '<script>') && !str_contains($html, '<img') && !str_contains($html, '<b>err') && str_contains($html, '&lt;script&gt;'), 'every value is escaped');
T::ok(str_contains($html, 'tone-danger') && str_contains($html, 'opnmgr-php-remediate') && str_contains($html, 'USN-9888-1'),
      'red: danger tone, the remediation command and the advisory');
T::ok(str_contains(phpsec_render_section(ev(fx())), 'tone-success') && str_contains(phpsec_render_section(null), 'Not checked yet'), 'green and never-checked render');
$page = call_endpoint('system_update.php', ['method' => 'GET', 'session' => $tech]);
T::ok($page['status'] >= 300 || !str_contains($page['body'], 'id="php-security"'), 'the System Updates page is administrators only');
api_fx_cleanup();
db()->prepare("DELETE FROM settings WHERE name LIKE 'php_security_%'")->execute();

exit(T::summary());
