<?php
/**
 * PHP security checker, part 1: what is installed and running (roadmap security.php_runtime).
 *
 * Read-only and unprivileged: dpkg-query, apt-cache policy, /etc/os-release, /proc and the PHP configuration files.
 * Every external command goes through a runner (argv array, no shell), so tests pass recorded output and the checker
 * runs the same way as www-data, as the code owner and as root (installer, remediation wrapper).
 *
 * Nothing here decides anything; inc/php_security/evaluate.php does.
 */

if (!function_exists('phpsec_default_runner')) {
    /**
     * Run a command without a shell. @param string[] $argv @return array{rc:int, out:string}
     */
    function phpsec_default_runner(array $argv): array
    {
        // A fixed PATH; the installer's test sandbox (OPNMGR_INSTALL_SANDBOX) puts its stand-ins first.
        $env = ['PATH' => '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL' => 'C', 'LANG' => 'C'];
        if ((string)getenv('OPNMGR_INSTALL_SANDBOX') !== '') {
            $env = array_merge(getenv(), ['PATH' => getenv('PATH') . ':' . $env['PATH'], 'LC_ALL' => 'C']);
        }
        $p = @proc_open($argv, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, $env);
        if (!is_resource($p)) {
            return ['rc' => 127, 'out' => ''];
        }
        $out = (string)stream_get_contents($pipes[1], 4 * 1024 * 1024);
        stream_get_contents($pipes[2], 64 * 1024);
        fclose($pipes[1]);
        fclose($pipes[2]);
        return ['rc' => proc_close($p), 'out' => $out];
    }

    /**
     * Everything the evaluation needs. $opt: runner (callable), root (path prefix for tests), branch (PHP X.Y to examine;
     * default: the branch of the installed FPM package, else this CLI's), cli_version (default PHP_VERSION),
     * cli_modules (default get_loaded_extensions()), now (time()).
     */
    function phpsec_collect(array $opt = []): array
    {
        $run = $opt['runner'] ?? 'phpsec_default_runner';
        $root = rtrim((string)($opt['root'] ?? ''), '/');
        $os = phpsec_os_release($root . '/etc/os-release');
        $pkgs = phpsec_dpkg_php_packages($run);
        $branch = (string)($opt['branch'] ?? '') ?: phpsec_pick_branch($pkgs, (string)($opt['cli_version'] ?? PHP_VERSION));
        $names = array_values(array_filter(array_keys($pkgs), fn($n) => str_starts_with($n, "php{$branch}-") || $n === "php{$branch}"));
        sort($names);
        return [
            'collected_at' => (int)($opt['now'] ?? time()),
            'os' => $os,
            'branch' => $branch,
            'cli_version' => (string)($opt['cli_version'] ?? PHP_VERSION),
            'cli_binary' => (string)($opt['cli_binary'] ?? PHP_BINARY),
            'packages' => $pkgs,
            'policy' => $names ? phpsec_apt_policy($run, $names) : [],
            'origins' => phpsec_apt_origins($run),
            'apt_lists_mtime' => phpsec_apt_lists_mtime($root . '/var/lib/apt/lists'),
            'cli_modules' => array_map('strtolower', $opt['cli_modules'] ?? get_loaded_extensions()),
            'conf_d' => ['cli' => phpsec_conf_d($root . "/etc/php/{$branch}/cli/conf.d"), 'fpm' => phpsec_conf_d($root . "/etc/php/{$branch}/fpm/conf.d")],
            'fpm_pools' => phpsec_fpm_pools($root . "/etc/php/{$branch}/fpm/pool.d"),
            'fpm_ini' => phpsec_ini_values($root . "/etc/php/{$branch}/fpm/php.ini", ['expose_php', 'display_errors', 'allow_url_include']),
            'installed_at' => phpsec_install_times($root . '/var/lib/dpkg/info', ["php{$branch}-fpm", "php{$branch}-cli", "php{$branch}-common"]),
            'processes' => $opt['processes'] ?? phpsec_php_processes($root . '/proc', $branch),
        ];
    }

    /** ID and VERSION_ID of os-release. */
    function phpsec_os_release(string $file): array
    {
        $out = ['id' => '', 'version_id' => '', 'codename' => ''];
        foreach (is_readable($file) ? (file($file, FILE_IGNORE_NEW_LINES) ?: []) : [] as $l) {
            if (preg_match('/^(ID|VERSION_ID|VERSION_CODENAME)=("?)([A-Za-z0-9._-]{1,32})\2$/', trim($l), $m)) {
                $out[['ID' => 'id', 'VERSION_ID' => 'version_id', 'VERSION_CODENAME' => 'codename'][$m[1]]] = strtolower($m[3]);
            }
        }
        return $out;
    }

    /** Installed php* packages: name => [version, held]. Held = selection "hold" (dpkg status abbreviation h). */
    function phpsec_dpkg_php_packages(callable $run): array
    {
        $r = $run(['dpkg-query', '-W', '-f', '${Package}\t${Version}\t${db:Status-Abbrev}\n', 'php*']);
        $out = [];
        foreach (preg_split('/\n/', (string)$r['out']) ?: [] as $l) {
            $f = explode("\t", $l);
            if (count($f) < 3 || !preg_match('/^php[0-9a-z.+-]{0,60}$/', $f[0]) || $f[1] === '') {
                continue;
            }
            $st = (string)$f[2];
            if (($st[1] ?? '') !== 'i') {
                continue;   // not installed (config-files, half-installed ...)
            }
            $out[$f[0]] = ['version' => $f[1], 'held' => ($st[0] ?? '') === 'h'];
        }
        return $out;
    }

    /** The branch to examine: the installed FPM package's (what serves the web UI), else this CLI's. */
    function phpsec_pick_branch(array $pkgs, string $cliVersion): string
    {
        $fpm = array_values(array_filter(array_keys($pkgs), fn($n) => (bool)preg_match('/^php\d+\.\d+-fpm$/', $n)));
        rsort($fpm, SORT_NATURAL);
        if ($fpm && preg_match('/^php(\d+\.\d+)-fpm$/', $fpm[0], $m)) {
            return $m[1];
        }
        return preg_match('/^(\d+\.\d+)/', $cliVersion, $m) ? $m[1] : '';
    }

    /**
     * apt-cache policy per package: installed, candidate and every version with its sources (URL + suite).
     * @return array<string, array{installed:string, candidate:string, versions:array<string, string[]>}>
     */
    function phpsec_apt_policy(callable $run, array $names): array
    {
        $r = $run(array_merge(['apt-cache', 'policy'], $names));
        $out = [];
        $pkg = null;
        $ver = null;
        foreach (preg_split('/\n/', (string)$r['out']) ?: [] as $l) {
            if (preg_match('/^(\S+):$/', $l, $m)) {
                $pkg = $m[1];
                $out[$pkg] = ['installed' => '', 'candidate' => '', 'versions' => []];
                $ver = null;
            } elseif ($pkg !== null && preg_match('/^\s+(Installed|Candidate):\s+(\S+)/', $l, $m)) {
                $out[$pkg][strtolower($m[1])] = $m[2] === '(none)' ? '' : $m[2];
            } elseif ($pkg !== null && preg_match('/^\s(?:\*\*\*|   )\s(\S+)\s+-?\d+$/', $l, $m)) {
                $ver = $m[1];
                $out[$pkg]['versions'][$ver] = [];
            } elseif ($pkg !== null && $ver !== null && preg_match('/^\s+-?\d+\s+(\S+)(?:\s+(\S+))?/', $l, $m)) {
                $out[$pkg]['versions'][$ver][] = trim($m[1] . ' ' . ($m[2] ?? ''));
            }
        }
        return $out;
    }

    /**
     * Source => release fields, from `apt-cache policy` without arguments ("500 URL suite/comp arch Packages" followed by
     * "release v=24.04,o=Ubuntu,a=noble-security,..."). Origins come from the signed Release files APT verified.
     * @return array<string, array<string,string>> keyed "URL suite" (suite without the component)
     */
    function phpsec_apt_origins(callable $run): array
    {
        $r = $run(['apt-cache', 'policy']);
        $out = [];
        $src = null;
        foreach (preg_split('/\n/', (string)$r['out']) ?: [] as $l) {
            if (preg_match('/^\s+-?\d+\s+(\S+)\s+(\S+?)(?:\/\S+)?\s+\S+\s+Packages$/', $l, $m)) {
                $src = $m[1] . ' ' . $m[2];
                $out[$src] = $out[$src] ?? [];
            } elseif ($src !== null && preg_match('/^\s+release\s+(.+)$/', $l, $m)) {
                foreach (explode(',', $m[1]) as $kv) {
                    [$k, $v] = array_pad(explode('=', $kv, 2), 2, '');
                    if (in_array($k, ['o', 'a', 'n', 'l', 'v'], true)) { $out[$src][$k] = $v; }
                }
                $src = null;
            }
        }
        return $out;
    }

    /** Newest InRelease/Release file in the APT lists (when package metadata was last refreshed), or 0. */
    function phpsec_apt_lists_mtime(string $dir): int
    {
        $t = 0;
        foreach (glob($dir . '/*{InRelease,_Release}', GLOB_BRACE) ?: [] as $f) {
            $t = max($t, (int)@filemtime($f));
        }
        return $t;
    }

    /** Extension ini files enabled for a SAPI (names without the priority prefix). */
    function phpsec_conf_d(string $dir): array
    {
        $out = [];
        foreach (glob($dir . '/*.ini') ?: [] as $f) {
            $out[] = preg_replace('/^\d+-/', '', basename($f, '.ini'));
        }
        sort($out);
        return $out;
    }

    /** Settings of the FPM pools that expose diagnostics: pool file => [pm.status_path, ping.path, listen]. */
    function phpsec_fpm_pools(string $dir): array
    {
        $out = [];
        foreach (glob($dir . '/*.conf') ?: [] as $f) {
            $vals = [];
            foreach (file($f, FILE_IGNORE_NEW_LINES) ?: [] as $l) {
                if (preg_match('/^\s*(pm\.status_path|ping\.path|listen|pm\.status_listen)\s*=\s*(\S.*?)\s*$/', $l, $m)) {
                    $vals[$m[1]] = $m[2];
                }
            }
            $out[basename($f)] = $vals;
        }
        return $out;
    }

    /** Selected php.ini values (last assignment wins), lowercased; missing means the default. */
    function phpsec_ini_values(string $file, array $keys): array
    {
        $out = [];
        foreach (is_readable($file) ? (file($file, FILE_IGNORE_NEW_LINES) ?: []) : [] as $l) {
            if (preg_match('/^\s*([a-z_.]+)\s*=\s*"?([^";]*?)"?\s*(;.*)?$/i', $l, $m) && in_array($m[1], $keys, true)) {
                $out[$m[1]] = strtolower(trim($m[2]));
            }
        }
        return $out;
    }

    /** When dpkg last installed each package: the mtime of its file list. */
    function phpsec_install_times(string $dir, array $names): array
    {
        $out = [];
        foreach ($names as $n) {
            foreach (["{$dir}/{$n}.list", "{$dir}/{$n}:amd64.list", "{$dir}/{$n}:arm64.list"] as $f) {
                if (is_file($f)) { $out[$n] = (int)filemtime($f); break; }
            }
        }
        return $out;
    }

    /**
     * Running PHP processes of the branch (FPM masters and workers, long-running CLI daemons): pid, name, start time,
     * and whether the kernel says their binary was replaced (exe "(deleted)", readable only for processes of the same
     * user or as root).
     */
    function phpsec_php_processes(string $proc, string $branch): array
    {
        $btime = 0;
        foreach (is_readable("{$proc}/stat") ? (file("{$proc}/stat", FILE_IGNORE_NEW_LINES) ?: []) : [] as $l) {
            if (str_starts_with($l, 'btime ')) { $btime = (int)substr($l, 6); }
        }
        $hz = 100;
        $out = [];
        foreach (glob("{$proc}/[0-9]*", GLOB_ONLYDIR) ?: [] as $d) {
            $stat = @file_get_contents("{$d}/stat");
            if (!is_string($stat) || !preg_match('/^(\d+) \((php[^)]*)\) (.*)$/s', $stat, $m)) { continue; }
            $name = $m[2];
            if (!preg_match('/^php(-fpm)?' . preg_quote($branch, '/') . '$|^php-fpm$|^php$/', $name)) { continue; }
            $f = explode(' ', $m[3]);
            $start = $btime + intdiv((int)($f[19] ?? 0), $hz);
            $exe = @readlink("{$d}/exe");
            $out[] = ['pid' => (int)$m[1], 'name' => $name, 'started_at' => $start, 'exe' => is_string($exe) ? $exe : null];
        }
        return $out;
    }
}
