<?php
/**
 * Snyk scans of OPNManager's own code (roadmap secmon.snyk).
 *
 * The scan definitions, command execution and output parsing used by
 * snyk_scan_runner.php, kept apart so tests/snyk_scan_test.php can check
 * them without the network.
 *
 * The token reaches the CLI only through its environment. Until this file the
 * runner built `cd DIR && SNYK_TOKEN='...' snyk test` for exec(), so the token
 * sat in the argv of the /bin/sh process for the whole scan, readable by every
 * local user in ps or /proc/<pid>/cmdline.
 */

if (!function_exists('snyk_scan_definitions')) {
    /**
     * Scan types: label, CLI arguments (never a token), database scan_type.
     *
     * @return array<string, array{label:string, args:?array, db_type:string}>
     */
    function snyk_scan_definitions(): array {
        return [
            'sca'          => ['label' => 'Open Source (SCA)',      'args' => ['test'],                                'db_type' => 'dependencies'],
            'code'         => ['label' => 'Code (SAST)',            'args' => ['code', 'test'],                        'db_type' => 'code'],
            // Scans a public base image: the manager itself is not shipped as a container.
            'container'    => ['label' => 'Container',              'args' => ['container', 'test', 'node:lts-slim'], 'db_type' => 'container'],
            'iac'          => ['label' => 'Infrastructure as Code', 'args' => ['iac', 'test'],                         'db_type' => 'iac'],
            'license'      => ['label' => 'License Compliance',     'args' => ['test', '--json'],                      'db_type' => 'license'],
            // Legacy types (backwards compatibility)
            'dependencies' => ['label' => 'Dependency Scan',        'args' => ['test'],                                'db_type' => 'dependencies'],
            'all'          => ['label' => 'Comprehensive Scan',     'args' => null,                                    'db_type' => 'full'],
            'monitor'      => ['label' => 'Continuous Monitoring',  'args' => ['monitor'],                             'db_type' => 'full'],
        ];
    }
}

if (!function_exists('snyk_select_scans')) {
    /**
     * Which scans a request runs. Unknown names in a multi list are dropped; an
     * unknown single type is an error.
     *
     * @return array{scans: array<string, array>, error: ?string}
     */
    function snyk_select_scans(string $scanType, string $typesCsv = ''): array {
        $defs = snyk_scan_definitions();
        $scans = [];
        if ($scanType === 'multi') {
            foreach (explode(',', $typesCsv) as $t) {
                $t = trim($t);
                if ($t !== 'all' && isset($defs[$t])) {
                    $scans[$t] = $defs[$t];
                }
            }
        } elseif ($scanType === 'all') {
            $scans = ['sca' => $defs['sca'], 'code' => $defs['code']];
        } elseif (isset($defs[$scanType])) {
            $scans[$scanType] = $defs[$scanType];
        } else {
            return ['scans' => [], 'error' => 'Invalid scan type: ' . $scanType];
        }
        if (!$scans) {
            return ['scans' => [], 'error' => 'No valid scan types selected'];
        }
        return ['scans' => $scans, 'error' => null];
    }
}

if (!function_exists('snyk_valid_scan_id')) {
    /** A scan id names a file in the temp directory: letters, digits, _ and - only. */
    function snyk_valid_scan_id(string $id): bool {
        return (bool)preg_match('/^[A-Za-z0-9_-]{1,64}$/', $id);
    }
}

if (!function_exists('snyk_run_cli')) {
    /**
     * Run the Snyk CLI without a shell. The token is added to the child's
     * environment only; stderr is merged into the output as `2>&1` used to.
     *
     * @param string[] $args
     * @return array{rc:int, output:string}
     */
    function snyk_run_cli(array $args, string $token, string $cwd, string $binary = 'snyk'): array {
        $env = getenv();
        $env['SNYK_TOKEN'] = $token;
        $proc = @proc_open(array_merge([$binary], $args), [1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes, $cwd, $env);
        if (!is_resource($proc)) {
            return ['rc' => 127, 'output' => 'could not start the Snyk CLI'];
        }
        $out = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        $rc = proc_close($proc);
        return ['rc' => $rc, 'output' => rtrim((string)$out, "\n")];
    }
}

if (!function_exists('snyk_parse_result')) {
    /**
     * Interpret one scan's output.
     *
     * Snyk CLI exit codes: 0 no issues, 1 issues found, 2 failure, 3 no
     * supported projects. Before this file any non-zero exit whose text did not
     * contain the word "vulnerabilities" was an error, so `snyk code test`
     * finding issues (exit 1, "N Code issues found") was reported as a failure.
     *
     * @return array{status:string, detail:string, error:bool, vulns:int, critical:int, high:int, medium:int, low:int}
     */
    function snyk_parse_result(string $key, string $text, int $rc): array {
        $r = ['status' => 'success', 'detail' => '', 'error' => false, 'vulns' => 0, 'critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0];
        $fail = function (string $detail) use (&$r) {
            $r['status'] = 'error'; $r['detail'] = $detail; $r['error'] = true;
            return $r;
        };

        // 3.146.2: known failures (Snyk Code not enabled; rejected credentials with exit 0 or 1, which read as clean).
        if (($known = snyk_known_failure($text, $rc)) !== null) {
            return $fail($known);
        }
        if (str_contains($text, 'EACCES')) {
            return $fail('Permission denied');
        }
        if ($rc === 3 || str_contains($text, 'Could not detect supported target files')) {
            return $fail('No supported files found');
        }
        if ($rc !== 0 && $rc !== 1) {
            $msg = trim(substr($text, 0, 200));
            return $fail($msg !== '' ? $msg : "Exit code $rc");
        }

        $count = function (string $sev) use (&$r) {
            $sev = strtolower($sev);
            if (isset($r[$sev])) {
                $r[$sev]++;
            }
        };

        $json = null;
        $start = strpos($text, '{');
        if ($start !== false) {
            $json = json_decode(substr($text, $start), true);
        }

        if ($key === 'license') {
            if (is_array($json) && isset($json['licensesPolicy']['orgLicenseRules'])) {
                foreach ($json['vulnerabilities'] ?? [] as $v) {
                    if (!empty($v['license'])) {
                        $r['vulns']++;
                        $count($v['severity'] ?? 'low');
                    }
                }
            }
            if ($r['vulns'] > 0) {
                $r['status'] = 'warning';
                $r['detail'] = $r['vulns'] . ' license issue(s)';
            } else {
                $r['detail'] = 'No license issues';
            }
            return $r;
        }

        if (is_array($json) && isset($json['vulnerabilities']) && is_array($json['vulnerabilities'])) {
            $r['vulns'] = count($json['vulnerabilities']);
            foreach ($json['vulnerabilities'] as $v) {
                $count($v['severity'] ?? 'low');
            }
        } else {
            // Text output. `snyk test`: "found N issues" and one "✗ High severity vulnerability found in ..." line per
            // issue; `snyk code test`: "N Code issues found" and a "2 [High]  1 [Medium]" summary line.
            if (preg_match('/found (\d+) issue/i', $text, $m)
                || preg_match('/(\d+) Code issues? found/i', $text, $m)
                || preg_match('/(\d+) vulnerabilit/i', $text, $m)) {
                $r['vulns'] = (int)$m[1];
            }
            if (preg_match_all('/(\d+)\s+\[(Critical|High|Medium|Low)\]/i', $text, $mm, PREG_SET_ORDER)) {
                foreach ($mm as $m) {
                    $r[strtolower($m[2])] = (int)$m[1];
                }
            } elseif (preg_match_all('/(Critical|High|Medium|Low) severity vulnerability found/i', $text, $mm)) {
                foreach ($mm[1] as $sev) {
                    $count($sev);
                }
            } else {
                foreach (['critical', 'high', 'medium', 'low'] as $sev) {
                    if (preg_match('/(\d+)\s+' . $sev . '\b/i', $text, $m)) {
                        $r[$sev] = (int)$m[1];
                    }
                }
            }
        }

        if ($r['vulns'] === 0 && $rc === 1) {
            // Issues reported by the exit code but not in a shape we recognise: never call that clean.
            $r['vulns'] = max(1, $r['critical'] + $r['high'] + $r['medium'] + $r['low']);
        }
        if ($r['vulns'] > 0) {
            $r['detail'] = $r['vulns'] . ' vulnerability(ies) found';
            $r['status'] = ($r['critical'] > 0 || $r['high'] > 0) ? 'warning' : 'success';
        } else {
            $r['detail'] = 'No issues found';
        }
        return $r;
    }
}

if (!function_exists('snyk_known_failure')) {
    /**
     * A scan that did not run, by its output: Snyk Code not enabled for the organisation, or (3.146.2) rejected
     * credentials when the CLI still exited 0 or 1. The only stored scan (2026-07-26) was recorded "completed, 0
     * vulnerabilities" while its output said SNYK-0005 / 401: nothing had been scanned. With exit 2 the generic
     * failure in snyk_parse_result() reports Snyk's own message. Null: not one of these.
     */
    function snyk_known_failure(string $text, int $rc): ?string {
        if (str_contains($text, 'SNYK-CODE-0005') || str_contains($text, 'Snyk Code is not supported')) {
            return 'Not enabled in org settings (SNYK-CODE-0005)';
        }
        if (in_array($rc, [0, 1], true)
            && (str_contains($text, 'SNYK-0005') || preg_match('/Authentication error|401 Unauthorized|Authentication credentials not recognized/i', $text) === 1)) {
            return 'Authentication failed (SNYK-0005): the Snyk token is missing, invalid or not provisioned';
        }
        return null;
    }
}

if (!function_exists('snyk_final_status')) {
    /**
     * Overall result: error only when every scan failed and nothing was found;
     * a mix of failed and successful scans is a warning.
     *
     * @param array<int, array{error:bool, vulns:int}> $results
     */
    function snyk_final_status(array $results): string {
        $errors = count(array_filter($results, fn($r) => $r['error']));
        $vulns  = array_sum(array_column($results, 'vulns'));
        if ($vulns > 0) {
            return 'warning';
        }
        if ($errors > 0) {
            return $errors === count($results) ? 'error' : 'warning';
        }
        return 'success';
    }
}
