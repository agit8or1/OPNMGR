<?php
/**
 * PHP security checker, part 2: the verdict (roadmap security.php_runtime).
 *
 * phpsec_evaluate(facts, baseline, context) turns what inc/php_security/facts.php collected into a structured result:
 * an overall status (green verified and patched, yellow update available / attention, red known vulnerable or
 * unsupported, gray unable to verify), one entry per check, the packages examined, the advisories that apply and the
 * exact remediation command. Pure: no I/O, so every case is testable from recorded facts.
 *
 * Rules that matter:
 *   - A distribution package is judged by its package revision (dpkg --compare-versions semantics, implemented here by
 *     phpsec_dpkg_cmp() and checked against the real dpkg in tests), never by PHP_VERSION: Ubuntu's patched PHP 8.3.6 is
 *     8.3.6-0ubuntu0.24.04.15, and 8.3.6 is far below the upstream 8.3.38.
 *   - The revision only counts when it comes from a trusted origin (the distribution's own signed archive, by the
 *     "o=" field of the Release file APT verified). A third-party package with a higher-looking version is not accepted:
 *     it is "unable to verify" at best, vulnerable when its upstream version is below the upstream minimum.
 *   - A build that dpkg does not know (compiled from source) is judged by its upstream version and is at best gray.
 */

if (!function_exists('phpsec_evaluate')) {
    if (!defined('PHPSEC_ORDER')) { define('PHPSEC_ORDER', ['green' => 0, 'gray' => 1, 'yellow' => 2, 'red' => 3]); }

    /**
     * Debian version comparison (epoch:upstream-revision, ~ sorts before everything), as dpkg --compare-versions.
     * @return int -1, 0 or 1
     */
    function phpsec_dpkg_cmp(string $a, string $b): int
    {
        [$ea, $ua, $ra] = phpsec_dpkg_split($a);
        [$eb, $ub, $rb] = phpsec_dpkg_split($b);
        if ($ea !== $eb) { return $ea <=> $eb; }
        return phpsec_dpkg_part($ua, $ub) ?: phpsec_dpkg_part($ra, $rb);
    }

    /** @return array{0:int,1:string,2:string} */
    function phpsec_dpkg_split(string $v): array
    {
        $e = 0;
        if (preg_match('/^(\d+):(.*)$/', $v, $m)) { $e = (int)$m[1]; $v = $m[2]; }
        $p = strrpos($v, '-');
        return $p === false ? [$e, $v, ''] : [$e, substr($v, 0, $p), substr($v, $p + 1)];
    }

    function phpsec_dpkg_part(string $a, string $b): int
    {
        while ($a !== '' || $b !== '') {
            preg_match('/^(\D*)(\d*)(.*)$/s', $a, $ma);
            preg_match('/^(\D*)(\d*)(.*)$/s', $b, $mb);
            if (($c = phpsec_dpkg_lex($ma[1], $mb[1])) !== 0) { return $c; }
            if (($c = ((int)$ma[2]) <=> ((int)$mb[2])) !== 0) { return $c; }
            [$a, $b] = [$ma[3], $mb[3]];
        }
        return 0;
    }

    /** dpkg's non-digit ordering: ~ first, then the end of the string, then letters, then everything else. */
    function phpsec_dpkg_lex(string $a, string $b): int
    {
        $w = fn(string $c): int => $c === '~' ? -1 : ($c === '' ? 0 : (ctype_alpha($c) ? ord($c) : ord($c) + 256));
        for ($i = 0, $n = max(strlen($a), strlen($b)); $i < $n; $i++) {
            if (($c = $w($a[$i] ?? '') <=> $w($b[$i] ?? '')) !== 0) { return $c; }
        }
        return 0;
    }

    /** The upstream PHP version inside a package version (2:8.3.38-1+deb.sury.org+1 -> 8.3.38). */
    function phpsec_upstream_of(string $pkgVersion): string
    {
        $u = phpsec_dpkg_split($pkgVersion)[1];
        return preg_match('/^(\d+\.\d+\.\d+)/', $u, $m) ? $m[1] : '';
    }

    /** The origins ("o=" of the Release file) a package version is published by, from its policy sources. */
    function phpsec_version_origins(array $sources, array $origins): array
    {
        $out = [];
        foreach ($sources as $s) {
            if ($s === '/var/lib/dpkg/status') { continue; }
            $key = preg_replace('#^(\S+) (\S+?)/\S+$#', '$1 $2', $s);
            $out[] = (string)($origins[$key]['o'] ?? ('unknown source ' . preg_replace('#^(\S+).*$#', '$1', $s)));
        }
        return array_values(array_unique($out));
    }

    /** Whether a source line is a security pocket of a trusted origin. */
    function phpsec_is_security_source(string $s, array $origins, array $trusted): bool
    {
        $key = preg_replace('#^(\S+) (\S+?)/\S+$#', '$1 $2', $s);
        $o = $origins[$key] ?? [];
        return in_array((string)($o['o'] ?? ''), $trusted, true) && str_ends_with((string)($o['a'] ?? ''), '-security');
    }

    function phpsec_check(string $id, string $status, string $title, string $detail = '', array $extra = []): array
    {
        return ['id' => $id, 'status' => $status, 'title' => $title, 'detail' => $detail] + $extra;
    }

    /**
     * The verdict. $ctx: now (time), advisory_cache (array|null, from phpsec_store), wrapper_installed (bool),
     * remediation (last remediation record|null).
     */
    function phpsec_evaluate(array $facts, array $baseline, array $ctx = []): array
    {
        $now = (int)($ctx['now'] ?? time());
        $branch = (string)$facts['branch'];
        $dist = phpsec_distribution($facts, $baseline);
        $checks = [];
        $checks[] = phpsec_check_application_minimum($branch, $baseline);   // first: no PHP update fixes it, so it leads the summary
        $checks[] = phpsec_check_os($facts, $dist, $baseline, $now);
        [$pkgChecks, $examined, $restartPkgs] = phpsec_check_packages($facts, $dist, $baseline);
        $checks = array_merge($checks, $pkgChecks);
        $checks[] = phpsec_check_branch_support($branch, $dist, $baseline, $now);
        $checks[] = phpsec_check_mismatch($facts, $examined);
        $checks[] = phpsec_check_held($facts, $branch);
        $checks[] = phpsec_check_processes($facts, $now);
        $checks[] = phpsec_check_modules($facts, $baseline);
        $checks[] = phpsec_check_fpm_config($facts);
        $checks[] = phpsec_check_apt_age($facts, $baseline, $now);
        $checks[] = phpsec_check_baseline_age($baseline, $now);
        $checks[] = phpsec_check_advisory_feed($branch, $baseline, $ctx['advisory_cache'] ?? null, $now);
        $checks = array_values(array_filter($checks));
        $status = phpsec_overall($checks);
        $remediation = phpsec_remediation($facts, $checks, (bool)($ctx['wrapper_installed'] ?? false));
        $result = [
            'schema' => 1,
            'status' => $status,
            'summary' => phpsec_summary($status, $checks),
            'checked_at' => $now,
            'baseline_reviewed_at' => (string)($baseline['reviewed_at'] ?? ''),
            'os' => $facts['os'],
            'branch' => $branch,
            'cli' => ['version' => (string)$facts['cli_version'], 'binary' => (string)$facts['cli_binary'],
                      'package' => "php{$branch}-cli", 'package_version' => (string)($facts['packages']["php{$branch}-cli"]['version'] ?? '')],
            'fpm' => ['package' => "php{$branch}-fpm", 'package_version' => (string)($facts['packages']["php{$branch}-fpm"]['version'] ?? ''),
                      'service' => "php{$branch}-fpm"],
            'required' => $dist['minimum'] ?? null,
            'packages' => $examined,
            'checks' => $checks,
            'advisories' => phpsec_applicable_advisories($baseline, $branch, $dist),
            'restart_required' => $restartPkgs,
            'remediation' => $remediation,
            'last_remediation' => $ctx['remediation'] ?? null,
        ];
        $result['fingerprint'] = phpsec_fingerprint($result);
        return $result;
    }

    /** The distribution release entry that applies, and whether the examined branch is its own PHP. */
    function phpsec_distribution(array $facts, array $baseline): array
    {
        $id = (string)($facts['os']['id'] ?? '');
        $ver = (string)($facts['os']['version_id'] ?? '');
        $d = $baseline['distributions'][$id] ?? null;
        $rel = $d['releases'][$ver] ?? null;
        return ['id' => $id, 'version' => $ver, 'known' => $rel !== null, 'trusted' => (array)($d['trusted_origins'] ?? []),
                'native' => $rel !== null && (string)$rel['php'] === (string)$facts['branch']] + ($rel ?? []);
    }

    function phpsec_check_os(array $facts, array $dist, array $baseline, int $now): array
    {
        $name = trim(ucfirst($dist['id']) . ' ' . $dist['version']);
        if (!$dist['known']) {
            return phpsec_check('os', 'gray', "Operating system {$name} is not in the security baseline",
                'Package revisions cannot be checked against distribution security notices for this release.');
        }
        $until = strtotime((string)$dist['support_until']);
        $warn = (int)($baseline['end_of_support_warning_days'] ?? 90) * 86400;
        if ($until !== false && $now > $until) {
            return phpsec_check('os', 'red', "{$name} is past its end of standard support ({$dist['support_until']})",
                'The distribution no longer publishes security updates for its PHP packages.');
        }
        if ($until !== false && $until - $now < $warn) {
            return phpsec_check('os', 'yellow', "{$name} reaches end of standard support on {$dist['support_until']}", 'Plan the upgrade to a supported release.');
        }
        return phpsec_check('os', 'green', "{$name} is supported until {$dist['support_until']}");
    }

    /**
     * One check per runtime package (cli, fpm, common): installed revision against the required one, from a trusted
     * origin, and any newer candidate.
     * @return array{0:array, 1:array, 2:string[]}
     */
    function phpsec_check_packages(array $facts, array $dist, array $baseline): array
    {
        $branch = (string)$facts['branch'];
        $checks = [];
        $examined = [];
        foreach ((array)($baseline['packages']['runtime'] ?? ['cli', 'fpm', 'common']) as $suffix) {
            $name = "php{$branch}-{$suffix}";
            [$check, $row] = phpsec_check_package($name, $facts, $dist, $baseline);
            $checks[] = $check;
            if ($row !== null) { $examined[] = $row; }
        }
        if (!isset($facts['packages']["php{$branch}-cli"]) && !isset($facts['packages']["php{$branch}-fpm"])) {
            $checks = [phpsec_check_source_build($facts, $baseline)];
        }
        $restart = [];
        foreach ($examined as $r) {
            if (($r['candidate_newer'] ?? false) && in_array($r['name'], ["php{$branch}-fpm", "php{$branch}-common"], true)) { $restart[] = "php{$branch}-fpm"; }
        }
        return [$checks, $examined, array_values(array_unique($restart))];
    }

    /** @return array{0:array, 1:?array} */
    function phpsec_check_package(string $name, array $facts, array $dist, array $baseline): array
    {
        $inst = $facts['packages'][$name] ?? null;
        if ($inst === null) {
            return [phpsec_check("pkg:{$name}", 'red', "{$name} is not installed", 'OPNManager needs the PHP CLI, PHP-FPM and their common files from the same branch.'), null];
        }
        $pol = $facts['policy'][$name] ?? ['installed' => $inst['version'], 'candidate' => '', 'versions' => []];
        $ver = (string)$inst['version'];
        $origins = phpsec_version_origins((array)($pol['versions'][$ver] ?? []), (array)$facts['origins']);
        $trustedOrigin = (bool)array_intersect($origins, $dist['trusted']);
        $cand = (string)($pol['candidate'] ?? '');
        $candNewer = $cand !== '' && phpsec_dpkg_cmp($cand, $ver) > 0;
        $candOrigins = $candNewer ? phpsec_version_origins((array)($pol['versions'][$cand] ?? []), (array)$facts['origins']) : [];
        $candTrusted = $candNewer && (bool)array_intersect($candOrigins, $dist['trusted']);
        $candSecurity = $candTrusted && (bool)array_filter((array)($pol['versions'][$cand] ?? []), fn($s) => phpsec_is_security_source($s, (array)$facts['origins'], $dist['trusted']));
        $row = ['name' => $name, 'installed' => $ver, 'origin' => $origins ? implode(', ', $origins) : 'not in any configured repository',
                'trusted' => $trustedOrigin, 'candidate' => $cand, 'candidate_newer' => $candNewer, 'candidate_trusted' => $candTrusted,
                'candidate_security' => $candSecurity, 'held' => (bool)$inst['held'], 'required' => null, 'meets' => null];
        [$status, $title, $detail, $row] = phpsec_package_verdict($name, $ver, $row, $dist, $baseline, $origins);
        if ($status === 'green' && $candNewer && $candTrusted) {
            $status = 'yellow';
            $title = "{$name} {$ver} is patched; {$cand} is available" . ($candSecurity ? ' from the security archive' : '');
        }
        return [phpsec_check("pkg:{$name}", $status, $title, $detail, ['package' => $name]), $row];
    }

    /** @return array{0:string,1:string,2:string,3:array} status, title, detail, row */
    function phpsec_package_verdict(string $name, string $ver, array $row, array $dist, array $baseline, array $origins): array
    {
        $trusted = $row['trusted'];
        $min = $dist['native'] ? (string)($dist['minimum'] ?? '') : '';
        if ($dist['native'] && $min !== '') {
            $row['required'] = $min;
            $row['meets'] = phpsec_dpkg_cmp($ver, $min) >= 0;
            if (!$row['meets']) {
                return ['red', "{$name} {$ver} is vulnerable: {$min} or later is required", "Fixed in {$dist['notice']}.", $row];
            }
            if ($trusted) {
                return ['green', "{$name} {$ver} includes the required security fixes", "Required {$min} ({$dist['notice']}); from " . $row['origin'] . '.', $row];
            }
            if (!$origins && $row['candidate_trusted']) {
                // Superseded in the archive by a newer revision: the installed one is the distribution's, just no longer listed.
                return ['green', "{$name} {$ver} includes the required security fixes", "Required {$min} ({$dist['notice']}).", $row];
            }
        }
        if (!$dist['known'] && $trusted) {
            return ['gray', "{$name} {$ver} cannot be verified", 'It comes from ' . $row['origin'] . ', but the security baseline has no entry for this release: '
                . 'its patched revision is unknown, and the upstream version of a distribution package says nothing about backported fixes.', $row];
        }
        $up = phpsec_upstream_of($ver);
        $branch = preg_match('/^php(\d+\.\d+)-/', $name, $m) ? $m[1] : '';
        $upMin = (string)($baseline['upstream'][$branch]['minimum'] ?? '');
        $row['required'] = $row['required'] ?? ($upMin !== '' ? $upMin . ' (upstream)' : null);
        $origin = $origins ? implode(', ', $origins) : 'no configured repository';
        if ($upMin === '' || ($up !== '' && version_compare($up, $upMin, '<'))) {
            $row['meets'] = false;
            return ['red', "{$name} {$ver} is vulnerable or unsupported", $upMin === ''
                ? "PHP {$branch} has no upstream security support; only a supported distribution package could be patched."
                : "Upstream {$up} is below {$upMin}, and {$origin} is not a source this baseline can verify.", $row];
        }
        return ['gray', "{$name} {$ver} cannot be verified", "From {$origin}: not a trusted origin for this baseline. Its upstream version {$up} "
            . "meets {$upMin}, but a version number alone does not prove the fixes are in the package.", $row];
    }

    /** PHP without a dpkg package: only the upstream version is known. */
    function phpsec_check_source_build(array $facts, array $baseline): array
    {
        $v = (string)$facts['cli_version'];
        $b = (string)$facts['branch'];
        if (!str_starts_with($v, $b . '.')) {
            return phpsec_check('build', 'red', "PHP {$b} is not installed", "No php{$b}-cli or php{$b}-fpm package; this CLI is PHP {$v}.");
        }
        $min = (string)($baseline['upstream'][$b]['minimum'] ?? '');
        if ($min === '' || version_compare($v, $min, '<')) {
            return phpsec_check('build', 'red', "PHP {$v} ({$facts['cli_binary']}) is vulnerable or unsupported", $min === '' ? "No upstream security support for {$b}." : "Upstream {$min} or later is required.");
        }
        return phpsec_check('build', 'gray', "PHP {$v} is not a distribution package and cannot be verified", "Its version meets upstream {$min}; install the distribution's php{$b} packages so fixes can be verified.");
    }

    /**
     * The PHP branch this release needs (3.152.0; composer.json "php"). The in-app update, deploy.sh and install.sh run
     * the new release's own checker before activating it, so a server with an older PHP keeps its working release.
     */
    function phpsec_check_application_minimum(string $branch, array $baseline): ?array
    {
        $min = (string)($baseline['application_minimum'] ?? '');
        if ($min === '' || version_compare($branch, $min, '>=')) { return null; }
        return phpsec_check('application_minimum', 'red', "This OPNManager release needs PHP {$min} or newer; this server runs PHP {$branch}",
            'PHP security updates stay within a branch and cannot fix this. Move the server to Ubuntu 24.04 or newer first: docs/UPGRADING.md.');
    }

    function phpsec_check_branch_support(string $branch, array $dist, array $baseline, int $now): ?array
    {
        if ($dist['native'] || !$dist['known']) {
            // The distribution's own PHP follows the release's support (check "os"); for a release the baseline does
            // not know, nobody can tell whether it still patches this branch (the package checks say "cannot verify").
            return null;
        }
        $until = strtotime((string)($baseline['upstream'][$branch]['security_support_until'] ?? ''));
        if ($until === false) {
            return phpsec_check('branch', 'gray', "PHP {$branch} is not in the security baseline");
        }
        $warn = (int)($baseline['end_of_support_warning_days'] ?? 90) * 86400;
        $date = date('Y-m-d', $until);
        if ($now > $until) { return phpsec_check('branch', 'red', "PHP {$branch} is past upstream security support ({$date})"); }
        if ($until - $now < $warn) { return phpsec_check('branch', 'yellow', "PHP {$branch} upstream security support ends on {$date}"); }
        return phpsec_check('branch', 'green', "PHP {$branch} has upstream security support until {$date}");
    }

    function phpsec_check_mismatch(array $facts, array $examined): array
    {
        $v = [];
        foreach ($examined as $r) { $v[$r['name']] = $r['installed']; }
        $cliBranch = preg_match('/^(\d+\.\d+)/', (string)$facts['cli_version'], $m) ? $m[1] : '';
        if ($cliBranch !== '' && $cliBranch !== (string)$facts['branch']) {
            return phpsec_check('mismatch', 'yellow', "The PHP CLI is {$cliBranch}, PHP-FPM is {$facts['branch']}",
                'Cron jobs, migrations and the installer run the CLI; the web UI runs FPM. Use one branch for both.');
        }
        if (count(array_unique($v)) > 1) {
            return phpsec_check('mismatch', 'yellow', 'PHP packages of the same branch are at different revisions',
                implode(', ', array_map(fn($k) => "{$k} {$v[$k]}", array_keys($v))));
        }
        return phpsec_check('mismatch', 'green', 'CLI and FPM run the same PHP branch and revision');
    }

    function phpsec_check_held(array $facts, string $branch): array
    {
        $held = array_keys(array_filter($facts['packages'], fn($p, $n) => $p['held'] && (str_starts_with($n, "php{$branch}") || str_starts_with($n, 'php-')), ARRAY_FILTER_USE_BOTH));
        return $held
            ? phpsec_check('held', 'yellow', 'Held packages will not be upgraded: ' . implode(', ', $held), 'Release the hold (apt-mark unhold) before remediating, or security updates are skipped.')
            : phpsec_check('held', 'green', 'No PHP package is held');
    }

    /** Processes started before their package was last installed run the old code until restarted. */
    function phpsec_check_processes(array $facts, int $now): array
    {
        $installed = max(array_values($facts['installed_at'] ?: [0]));
        $stale = array_values(array_filter((array)$facts['processes'], fn($p) => ($installed > 0 && $p['started_at'] > 0 && $p['started_at'] < $installed)
            || (is_string($p['exe'] ?? null) && str_ends_with($p['exe'], '(deleted)'))));
        if (!$stale) {
            return phpsec_check('processes', 'green', 'Running PHP processes use the installed binaries');
        }
        $names = array_values(array_unique(array_map(fn($p) => $p['name'] . ' (pid ' . $p['pid'] . ')', array_slice($stale, 0, 6))));
        $fpm = (bool)array_filter($stale, fn($p) => str_starts_with($p['name'], 'php-fpm'));
        return phpsec_check('processes', $fpm ? 'red' : 'yellow', count($stale) . ' PHP process(es) still run the code replaced by the last update',
            implode(', ', $names) . ($fpm ? '. Restart PHP-FPM.' : '. Restart them (long-running CLI jobs).'), ['restart' => $fpm ? ["php{$facts['branch']}-fpm"] : []]);
    }

    function phpsec_check_modules(array $facts, array $baseline): array
    {
        $mods = (array)($baseline['modules'] ?? []);
        $have = (array)$facts['cli_modules'];
        $missing = array_values(array_diff((array)($mods['required'] ?? []), $have));
        $optional = array_values(array_diff((array)($mods['recommended'] ?? []), $have));
        $fpmOnlyMissing = array_values(array_diff((array)$facts['conf_d']['cli'], (array)$facts['conf_d']['fpm']));
        $pkgHint = 'Install the matching php' . $facts['branch'] . '-* packages (scripts/install.sh lists them).';
        if ($missing) {
            return phpsec_check('modules', 'red', 'Required PHP extensions are missing: ' . implode(', ', $missing), $pkgHint);
        }
        if ($fpmOnlyMissing && $facts['conf_d']['fpm']) {
            return phpsec_check('modules', 'yellow', 'Extensions enabled for the CLI but not for PHP-FPM: ' . implode(', ', $fpmOnlyMissing));
        }
        if ($optional) {
            return phpsec_check('modules', 'yellow', 'Recommended PHP extensions are missing: ' . implode(', ', $optional),
                $pkgHint . ' Without intl, internationalised domain names are not converted (ACME, DNS filtering).');
        }
        return phpsec_check('modules', 'green', 'Required PHP extensions are present');
    }

    /** FPM diagnostics pages (the December advisory fixed an XSS in the sample status page) and risky ini settings. */
    function phpsec_check_fpm_config(array $facts): array
    {
        $found = [];
        foreach ((array)$facts['fpm_pools'] as $pool => $v) {
            foreach (['pm.status_path', 'ping.path'] as $k) {
                if (isset($v[$k])) { $found[] = "{$pool}: {$k} = {$v[$k]}"; }
            }
        }
        $ini = (array)$facts['fpm_ini'];
        if (in_array($ini['allow_url_include'] ?? 'off', ['on', '1', 'yes', 'true'], true)) {
            return phpsec_check('fpm_config', 'red', 'PHP-FPM allows allow_url_include', 'Turn it off in php.ini: it lets an include load remote code.');
        }
        foreach (['expose_php', 'display_errors'] as $k) {
            if (in_array($ini[$k] ?? 'off', ['on', '1', 'yes', 'true', 'stdout'], true)) { $found[] = "php.ini: {$k} = {$ini[$k]}"; }
        }
        return $found
            ? phpsec_check('fpm_config', 'yellow', 'PHP-FPM exposes diagnostics', implode('; ', $found) . '. Keep status and ping pages unrouted, and errors out of responses.')
            : phpsec_check('fpm_config', 'green', 'No FPM status or ping page; errors and the PHP version are not exposed');
    }

    function phpsec_check_apt_age(array $facts, array $baseline, int $now): array
    {
        $t = (int)$facts['apt_lists_mtime'];
        if ($t === 0) {
            return phpsec_check('apt_metadata', 'gray', 'No APT package metadata found', 'Available security updates cannot be determined.');
        }
        $days = intdiv(max(0, $now - $t), 86400);
        return $days > (int)($baseline['apt_metadata_max_age_days'] ?? 3)
            ? phpsec_check('apt_metadata', 'yellow', "APT package metadata is {$days} days old", 'Newer security updates may exist; the remediation refreshes it (apt-get update). Check the apt-daily timer.')
            : phpsec_check('apt_metadata', 'green', 'APT package metadata refreshed ' . date('Y-m-d H:i', $t));
    }

    function phpsec_check_baseline_age(array $baseline, int $now): array
    {
        $t = strtotime((string)($baseline['reviewed_at'] ?? ''));
        $max = (int)($baseline['review_interval_days'] ?? 45);
        if ($t === false) {
            return phpsec_check('baseline', 'gray', 'The security baseline has no review date');
        }
        $days = intdiv(max(0, $now - $t), 86400);
        return $days > $max
            ? phpsec_check('baseline', 'yellow', "The PHP security baseline was last reviewed {$days} days ago", 'Update OPNManager; newer advisories may not be covered by this baseline.')
            : phpsec_check('baseline', 'green', 'Security baseline reviewed ' . $baseline['reviewed_at']);
    }

    /**
     * php.net's release feed (cached, validated, never executed): a security release newer than the baseline's minimum
     * means the baseline is behind. For an upstream build that is a vulnerability; for a distribution package it is a
     * prompt to look for a distribution update.
     */
    function phpsec_check_advisory_feed(string $branch, array $baseline, ?array $cache, int $now): array
    {
        $maxAge = (int)($baseline['advisory_cache_max_age_days'] ?? 14) * 86400;
        if (!$cache || empty($cache['fetched_at'])) {
            return phpsec_check('advisory_feed', 'gray', 'php.net release data has not been fetched yet', 'The version-controlled baseline is used on its own.');
        }
        $rel = $cache['branches'][$branch] ?? null;
        $min = (string)($baseline['upstream'][$branch]['minimum'] ?? '');
        $age = $now - (int)$cache['fetched_at'];
        $stale = $age > $maxAge ? ' (cached data is ' . intdiv($age, 86400) . ' days old)' : '';
        if ($rel && $min !== '' && in_array('security', (array)$rel['tags'], true) && version_compare((string)$rel['version'], $min, '>')) {
            return phpsec_check('advisory_feed', 'yellow', "php.net lists a newer security release, PHP {$rel['version']} ({$rel['date']})",
                "The baseline requires {$min}. Check for a distribution update and update OPNManager for a revised baseline." . $stale);
        }
        return phpsec_check('advisory_feed', $stale !== '' ? 'yellow' : 'green',
            $stale !== '' ? 'php.net release data is stale' . $stale : 'No PHP security release newer than the baseline (php.net, ' . date('Y-m-d', (int)$cache['fetched_at']) . ')');
    }

    function phpsec_overall(array $checks): string
    {
        $worst = 'green';
        foreach ($checks as $c) {
            if (PHPSEC_ORDER[$c['status']] > PHPSEC_ORDER[$worst]) { $worst = $c['status']; }
        }
        // Gray means "cannot verify" only when it concerns the PHP packages themselves; a missing feed is not that.
        if ($worst === 'gray' && !array_filter($checks, fn($c) => $c['status'] === 'gray' && (str_starts_with($c['id'], 'pkg:') || in_array($c['id'], ['build', 'os'], true)))) {
            return 'green';
        }
        return $worst;
    }

    function phpsec_summary(string $status, array $checks): string
    {
        $bad = array_values(array_filter($checks, fn($c) => $c['status'] === $status && $status !== 'green'));
        return match ($status) {
            'green' => 'PHP is verified and patched',
            'red' => 'Known vulnerable or unsupported: ' . $bad[0]['title'],
            'yellow' => 'Attention needed: ' . $bad[0]['title'],
            default => 'Unable to verify: ' . ($bad[0]['title'] ?? 'unknown'),
        };
    }

    /** What to run, if anything. Commands are built here from fixed text and validated package names only. */
    function phpsec_remediation(array $facts, array $checks, bool $wrapperInstalled): array
    {
        $branch = (string)$facts['branch'];
        if (array_filter($checks, fn($c) => $c['id'] === 'application_minimum')) {
            // Not a command: an in-branch update (opnmgr-php-remediate) cannot help.
            $how = 'move this server to Ubuntu 24.04 or newer (docs/UPGRADING.md, 3.152.0)';
            return ['needed' => true, 'upgrade' => false, 'restart' => false, 'install' => [], 'command' => $how, 'manual' => $how];
        }
        $needUpgrade = (bool)array_filter($checks, fn($c) => str_starts_with($c['id'], 'pkg:') && in_array($c['status'], ['red', 'yellow'], true));
        $needRestart = (bool)array_filter($checks, fn($c) => $c['id'] === 'processes' && $c['status'] !== 'green');
        $install = phpsec_missing_extension_packages($facts, $checks);
        $pkgs = array_values(array_filter(array_keys($facts['packages']), fn($n) => (bool)preg_match('/^php' . preg_quote($branch, '/') . '(-[a-z0-9.+-]+)?$/', $n)));
        if (!$needUpgrade && !$needRestart && !$install) {
            return ['needed' => false, 'command' => '', 'manual' => ''];
        }
        $steps = [];
        if ($needUpgrade && $pkgs) { $steps[] = 'sudo apt-get update && sudo apt-get install --only-upgrade -y ' . implode(' ', $pkgs); }
        if ($install) { $steps[] = 'sudo apt-get install -y ' . implode(' ', $install); }
        if ($needUpgrade || $needRestart || $install) { $steps[] = "sudo systemctl restart php{$branch}-fpm"; }
        return ['needed' => true, 'upgrade' => $needUpgrade, 'restart' => $needRestart, 'install' => $install,
                'command' => $wrapperInstalled ? 'sudo /usr/local/sbin/opnmgr-php-remediate' : 'sudo bash /var/www/opnsense/deploy/opnmgr-php-remediate',
                'manual' => implode(' && ', $steps)];
    }

    /** The distribution packages that provide the missing extensions (php8.3-intl for intl, php8.3-xml for dom ...). */
    function phpsec_missing_extension_packages(array $facts, array $checks): array
    {
        $c = array_values(array_filter($checks, fn($c) => $c['id'] === 'modules' && $c['status'] !== 'green'))[0] ?? null;
        if ($c === null || !preg_match('/missing: (.+)$/', $c['title'], $m)) {
            return [];
        }
        $map = ['pdo_mysql' => 'mysql', 'mysqli' => 'mysql', 'dom' => 'xml', 'simplexml' => 'xml', 'xmlwriter' => 'xml', 'xmlreader' => 'xml',
                'gd' => 'gd', 'curl' => 'curl', 'mbstring' => 'mbstring', 'intl' => 'intl'];
        $out = [];
        foreach (explode(', ', $m[1]) as $mod) {
            if (isset($map[$mod])) { $out[] = 'php' . $facts['branch'] . '-' . $map[$mod]; }
        }
        return array_values(array_unique($out));
    }

    function phpsec_applicable_advisories(array $baseline, string $branch, array $dist): array
    {
        $ids = array_filter([$dist['native'] ? ($dist['advisory'] ?? null) : null, $baseline['upstream'][$branch]['advisory'] ?? null]);
        return array_values(array_filter((array)($baseline['advisories'] ?? []), fn($a) => in_array($a['id'], $ids, true)));
    }

    /** Stable identity of the findings, for notification deduplication (times and process ids excluded). */
    function phpsec_fingerprint(array $r): string
    {
        $parts = [$r['status'], $r['branch']];
        foreach ($r['checks'] as $c) {
            if ($c['status'] !== 'green') { $parts[] = $c['id'] . '=' . $c['status'] . ':' . preg_replace('/\d+ (days?|process)/', '#', $c['title']); }
        }
        return substr(hash('sha256', implode("\n", $parts)), 0, 16);
    }
}
