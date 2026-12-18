<?php
/**
 * Parsers for the CISA KEV catalog and FIRST EPSS scores (3.131.0), with no database or network access, so that
 * scripts/ci/dependency_audit.php can use them in CI as well as inc/cve_intel.php on the server.
 */

if (!defined('CVE_INTEL_EPSS_RAW_MAX')) { define('CVE_INTEL_EPSS_RAW_MAX', 128 * 1024 * 1024); }

if (!function_exists('cve_intel_cve')) {
    /** A CVE id in canonical form, or null. */
    function cve_intel_cve($v): ?string
    {
        if (!is_string($v)) {
            return null;
        }
        $v = strtoupper(trim($v));
        return preg_match('/^CVE-\d{4}-\d{4,7}$/', $v) ? $v : null;
    }

    /** A YYYY-MM-DD date that exists, or null. */
    function cve_intel_date($v): ?string
    {
        if (!is_string($v) || !preg_match('/^(\d{4})-(\d{2})-(\d{2})/', $v, $m) || !checkdate((int)$m[2], (int)$m[3], (int)$m[1])) {
            return null;
        }
        return "{$m[1]}-{$m[2]}-{$m[3]}";
    }

    /** Printable text, control characters removed, clamped. */
    function cve_intel_text($v, int $max): string
    {
        if (!is_scalar($v)) {
            return '';
        }
        $s = trim((string)preg_replace('/[\x00-\x1F\x7F]+/u', ' ', (string)$v));
        return mb_substr($s, 0, $max);
    }

    /**
     * Parse the KEV JSON catalog. Null when it is not the catalog (so nothing is replaced).
     * @return null|array{version:string, rows:array<string, array{vendor:string, product:string, name:string, date_added:?string, due_date:?string, ransomware:int}>}
     */
    function cve_intel_parse_kev(string $json): ?array
    {
        $d = json_decode($json, true, 16);
        if (!is_array($d) || !isset($d['vulnerabilities']) || !is_array($d['vulnerabilities']) || !array_is_list($d['vulnerabilities'])) {
            return null;
        }
        $rows = [];
        foreach ($d['vulnerabilities'] as $v) {
            if (!is_array($v) || ($cve = cve_intel_cve($v['cveID'] ?? null)) === null) {
                continue;
            }
            $rows[$cve] = [
                'vendor'     => cve_intel_text($v['vendorProject'] ?? '', 120),
                'product'    => cve_intel_text($v['product'] ?? '', 160),
                'name'       => cve_intel_text($v['vulnerabilityName'] ?? '', 255),
                'date_added' => cve_intel_date($v['dateAdded'] ?? null),
                'due_date'   => cve_intel_date($v['dueDate'] ?? null),
                'ransomware' => strcasecmp((string)($v['knownRansomwareCampaignUse'] ?? ''), 'Known') === 0 ? 1 : 0,
            ];
        }
        $version = preg_match('/^[0-9A-Za-z.:-]{1,64}$/', (string)($d['catalogVersion'] ?? '')) ? (string)$d['catalogVersion'] : '';
        return ['version' => $version, 'rows' => $rows];
    }

    /**
     * Parse the EPSS CSV (gzip-compressed, as published; plain text is accepted too), keeping only $wanted CVEs.
     * Null when it is not an EPSS file.
     * @param array<string, bool> $wanted CVE => true
     * @return null|array{score_date:?string, model:string, total:int, rows:array<string, array{epss:float, percentile:float}>}
     */
    function cve_intel_parse_epss(string $data, array $wanted): ?array
    {
        if (strncmp($data, "\x1f\x8b", 2) === 0) {
            $data = @gzdecode($data, CVE_INTEL_EPSS_RAW_MAX);
            if (!is_string($data)) {
                return null;
            }
        }
        $date = null;
        $model = '';
        $total = 0;
        $rows = [];
        $header = false;
        $line = strtok($data, "\n");
        // The first line is a comment: "#model_version:v2026.06.15,score_date:2026-12-18T12:00:23Z".
        if ($line !== false && $line[0] === '#') {
            if (preg_match('/model_version:([0-9A-Za-z.]{1,32})/', $line, $m)) { $model = $m[1]; }
            if (preg_match('/score_date:(\d{4}-\d{2}-\d{2})/', $line, $m)) { $date = cve_intel_date($m[1]); }
            $line = strtok("\n");
        }
        if ($line === false || strtolower(trim($line)) !== 'cve,epss,percentile') {
            return null;
        }
        $header = true;
        while (($line = strtok("\n")) !== false) {
            $p = explode(',', trim($line));
            if (count($p) !== 3 || !is_numeric($p[1]) || !is_numeric($p[2])) {
                continue;
            }
            $e = (float)$p[1];
            $pc = (float)$p[2];
            if ($e < 0 || $e > 1 || $pc < 0 || $pc > 1 || ($cve = cve_intel_cve($p[0])) === null) {
                continue;
            }
            $total++;
            if (isset($wanted[$cve])) {
                $rows[$cve] = ['epss' => $e, 'percentile' => $pc];
            }
        }
        return $header ? ['score_date' => $date, 'model' => $model, 'total' => $total, 'rows' => $rows] : null;
    }

    /** "1.2%" for an EPSS probability. */
    function cve_intel_pct(float $p): string
    {
        $v = $p * 100;
        return ($v >= 10 ? number_format(floor($v), 0) : ($v >= 1 ? number_format($v, 1) : number_format($v, 2))) . '%';
    }
}
