<?php
/**
 * Vulnerable packages on a firewall (roadmap secmon.firewall_cve, migration 0067).
 *
 * Agent 1.9.4 runs `pkg audit -F -q --raw=json` - FreeBSD's VuXML database, the same check as OPNsense's own firmware
 * "security audit" - at most every six hours, alongside the package-update check, and reports the result in its
 * check-in as health.vulns:
 *
 *     {"checked_at": 1765800000, "source": "pkg-audit",
 *      "packages": [{"name": "curl", "version": "8.10.1",
 *                    "issues": [{"id": "<vuxml vid>", "description": "...", "cves": ["CVE-2024-..."],
 *                                "url": "https://vuxml.freebsd.org/freebsd/<vid>.html", "affected": ["<8.11.0"]}]}]}
 *
 * Ingestion rules:
 *  - The payload is untrusted: names, versions, ids and CVE numbers must match a strict shape; text is clamped;
 *    a URL is kept only when it is plain http(s).
 *  - Absent (older agent, or the audit could not run) changes nothing. Malformed (no "packages" list) changes nothing.
 *    Only a well-formed report replaces the stored list - an explicit empty list means "audited, nothing vulnerable".
 *  - Oversized reports are cut to VULNS_MAX_PACKAGES packages and VULNS_MAX_ISSUES advisories per package.
 *
 * What it does not cover: pkg audit sees only what is registered in pkg's database. OPNsense ships base and kernel as
 * sets, so they are probably not covered (not verified on a real firewall); their updates remain the "Firmware updates
 * available" view.
 *
 * pfSense: the pfSense agent reports it from 1.0.3 (3.135.0): its collector starts pkg audit as a detached job
 * (daemon(8)) at most every six hours and reports the cached result in the same format; older pfSense agents show
 * "Not reported (pfSense agent 1.0.3 or later)". Not yet run on a real pfSense firewall.
 */

require_once __DIR__ . '/firewall_health.php';
require_once __DIR__ . '/cve_intel.php';

if (!defined('VULNS_MAX_PACKAGES')) { define('VULNS_MAX_PACKAGES', 200); }
if (!defined('VULNS_MAX_ISSUES'))   { define('VULNS_MAX_ISSUES', 25); }
if (!defined('VULNS_MIN_AGENT'))    { define('VULNS_MIN_AGENT', '1.9.4'); }
if (!defined('VULNS_MIN_AGENT_PFSENSE')) { define('VULNS_MIN_AGENT_PFSENSE', '1.0.3'); }   // pfSense agent pkg audit (3.135.0)
if (!defined('VULNS_STALE_HOURS'))  { define('VULNS_STALE_HOURS', 24); }

if (!function_exists('vulns_clean_url')) {
    /** Keep a URL only when it is plain http(s) without spaces or quotes; anything else is not linked. */
    function vulns_clean_url($u): ?string {
        $u = health_clean_string($u, 300);
        if ($u === null || !preg_match('~^https?://[A-Za-z0-9.-]+(?::\d+)?(?:/[^\s"\'<>`]*)?$~', $u)) {
            return null;
        }
        return $u;
    }
}

if (!function_exists('vulns_advisory_id')) {
    /** The VuXML vid: given, or taken from a vuxml.freebsd.org URL. */
    function vulns_advisory_id($id, ?string $url): ?string {
        $id = health_clean_string($id, 64);
        if ($id !== null && preg_match('/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/', $id)) {
            return strtolower($id);
        }
        if ($url !== null && preg_match('~vuxml\.freebsd\.org/freebsd/([0-9a-f-]{8,64})\.html~i', $url, $m)) {
            return strtolower($m[1]);
        }
        return null;
    }
}

if (!function_exists('vulns_normalise')) {
    /**
     * Validate a reported audit. Returns null when it is malformed (so nothing is replaced), otherwise
     * ['checked_at' => 'Y-m-d H:i:s', 'rows' => [...one per package and advisory...]].
     */
    function vulns_normalise($audit): ?array {
        if (!is_array($audit) || !array_key_exists('packages', $audit) || !is_array($audit['packages'])
            || ($audit['packages'] !== [] && !array_is_list($audit['packages']))) {
            return null;
        }
        $checked = health_parse_timestamp($audit['checked_at'] ?? null) ?? date('Y-m-d H:i:s');
        $rows = [];
        foreach (array_slice($audit['packages'], 0, VULNS_MAX_PACKAGES) as $p) {
            if (!is_array($p)) { continue; }
            $name = health_clean_string($p['name'] ?? null, 80);
            if ($name === null || !preg_match('/^[A-Za-z0-9_.+@-]+$/', $name)) { continue; }
            $version = health_clean_string($p['version'] ?? null, 60) ?? '';
            if ($version !== '' && !preg_match('/^[A-Za-z0-9_.,+~:-]+$/', $version)) { $version = ''; }
            $issues = is_array($p['issues'] ?? null) ? array_values($p['issues']) : [];
            if (!$issues) {
                // A package listed with no advisory detail is still vulnerable; keep one row for it.
                $issues = [[]];
            }
            foreach (array_slice($issues, 0, VULNS_MAX_ISSUES) as $i) {
                if (!is_array($i)) { continue; }
                $url = vulns_clean_url($i['url'] ?? null);
                $id  = vulns_advisory_id($i['id'] ?? null, $url);
                $cves = [];
                foreach (array_slice((array)($i['cves'] ?? $i['cve'] ?? []), 0, 40) as $c) {
                    if (is_string($c) && preg_match('/^CVE-\d{4}-\d{4,7}$/i', trim($c))) { $cves[strtoupper(trim($c))] = true; }
                }
                $cveList = implode(',', array_keys($cves));
                if (strlen($cveList) > 600) { $cveList = substr($cveList, 0, (int)strrpos(substr($cveList, 0, 600), ',')); }
                $affected = [];
                foreach (array_slice((array)($i['affected'] ?? []), 0, 10) as $a) {
                    $a = health_clean_string($a, 60);
                    if ($a !== null) { $affected[] = $a; }
                }
                $desc = health_clean_string($i['description'] ?? null, 300) ?? '';
                $key = $id ?? ('h:' . substr(sha1($desc . '|' . $url . '|' . $cveList), 0, 40));
                $rows[$name . '|' . $key] = [
                    'package' => $name, 'version' => $version, 'advisory_key' => $key, 'advisory_id' => $id,
                    'description' => $desc, 'cves' => $cveList, 'url' => $url,
                    'affected' => mb_substr(implode('; ', $affected), 0, 300),
                ];
            }
        }
        return ['checked_at' => $checked, 'rows' => array_values($rows)];
    }
}

if (!function_exists('health_ingest_vulns')) {
    /** Replace a firewall's vulnerable packages with a reported audit. Returns the advisories stored, 0 if malformed. */
    function health_ingest_vulns(int $firewallId, array $audit): int {
        $n = vulns_normalise($audit);
        if ($n === null) {
            error_log('OPNMGR: malformed package audit from firewall #' . $firewallId . ' ignored');
            return 0;
        }
        $pdo = db();
        $first = [];
        $q = $pdo->prepare('SELECT package, advisory_key, first_seen_at FROM firewall_vulnerable_packages WHERE firewall_id = ?');
        $q->execute([$firewallId]);
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $first[$r['package'] . '|' . $r['advisory_key']] = $r['first_seen_at'];
        }
        $own = !$pdo->inTransaction();
        if ($own) { $pdo->beginTransaction(); }
        try {
            $pdo->prepare('DELETE FROM firewall_vulnerable_packages WHERE firewall_id = ?')->execute([$firewallId]);
            $ins = $pdo->prepare('INSERT INTO firewall_vulnerable_packages
                    (firewall_id, package, version, advisory_key, advisory_id, description, cves, url, affected, first_seen_at, checked_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
            foreach ($n['rows'] as $r) {
                $ins->execute([$firewallId, $r['package'], $r['version'], $r['advisory_key'], $r['advisory_id'], $r['description'],
                               $r['cves'], $r['url'], $r['affected'], $first[$r['package'] . '|' . $r['advisory_key']] ?? $n['checked_at'], $n['checked_at']]);
            }
            $pdo->prepare('UPDATE firewalls SET vulns_checked_at = ? WHERE id = ?')->execute([$n['checked_at'], $firewallId]);
            if ($own) { $pdo->commit(); }
        } catch (Throwable $e) {
            if ($own && $pdo->inTransaction()) { $pdo->rollBack(); }
            throw $e;
        }
        return count($n['rows']);
    }
}

if (!function_exists('vulns_summary')) {
    /**
     * Per firewall: whether it reports, when, and how many packages/advisories/CVEs. Two queries for any number of
     * firewalls. Keyed by firewall id; firewalls that never reported have reported = false.
     */
    function vulns_summary(array $firewallIds): array {
        $ids = array_values(array_unique(array_map('intval', $firewallIds)));
        $out = [];
        foreach ($ids as $id) {
            $out[$id] = ['reported' => false, 'checked_at' => null, 'stale' => false, 'packages' => 0, 'advisories' => 0, 'cves' => 0, 'names' => [], 'fixable' => [],
                         'kev' => 0, 'kev_ransomware' => 0, 'kev_packages' => [], 'max_epss' => null,
                         'not_reported' => vulns_not_reported_text([])];
        }
        if (!$ids) { return $out; }
        $ph = implode(',', array_fill(0, count($ids), '?'));
        $q = db()->prepare('SELECT id, vulns_checked_at, platform_family, agent_flavor FROM firewalls WHERE id IN (' . $ph . ')');
        $q->execute($ids);
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $f) {
            $id = (int)$f['id'];
            $at = $f['vulns_checked_at'];
            $out[$id]['not_reported'] = vulns_not_reported_text($f);
            if ($at !== null) {
                $out[(int)$id]['reported'] = true;
                $out[(int)$id]['checked_at'] = $at;
                $out[(int)$id]['stale'] = strtotime((string)$at) < time() - VULNS_STALE_HOURS * 3600;
            }
        }
        $cves = [];
        $q = db()->prepare('SELECT firewall_id, package, cves FROM firewall_vulnerable_packages WHERE firewall_id IN (' . $ph . ') ORDER BY package');
        $q->execute($ids);
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $f = (int)$r['firewall_id'];
            $out[$f]['advisories']++;
            $out[$f]['names'][$r['package']] = true;
            foreach (array_filter(explode(',', (string)$r['cves'])) as $c) { $cves[$f][$c][$r['package']] = true; }
        }
        // Exploitation data (3.131.0): CISA KEV membership and the highest EPSS score among each firewall's CVEs.
        $all = [];
        foreach ($cves as $list) { $all += $list; }
        $intel = cve_intel_lookup(array_keys($all));
        foreach ($cves as $f => $list) {
            foreach ($list as $c => $pkgs) {
                $i = $intel[$c] ?? null;
                if (!$i) { continue; }
                if ($i['kev']) {
                    $out[$f]['kev']++;
                    $out[$f]['kev_ransomware'] += (int)$i['kev']['ransomware'];
                    $out[$f]['kev_packages'] += $pkgs;
                }
                if ($i['epss'] !== null && ($out[$f]['max_epss'] === null || $i['epss'] > $out[$f]['max_epss'])) { $out[$f]['max_epss'] = $i['epss']; }
            }
        }
        // 3.144.0: which of them an update waiting on the firewall would replace ("fix available"), from the package
        // updates the agent reports (pkg upgrade -n). The rest have no newer package yet: nothing to install today.
        $pending = [];
        try {
            $q = db()->prepare('SELECT firewall_id, name, new_version FROM firewall_package_updates WHERE firewall_id IN (' . $ph . ')');
            $q->execute($ids);
            foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $u) { $pending[(int)$u['firewall_id']][(string)$u['name']] = (string)$u['new_version']; }
        } catch (Throwable $e) {
            // table absent: nothing is known to be fixable
        }
        foreach ($out as $f => &$s) {
            $s['fixable'] = [];
            foreach (array_keys($s['names']) as $n) {
                if (isset($pending[$f][vulns_package_base($n)]) || isset($pending[$f][$n])) {
                    $s['fixable'][$n] = $pending[$f][$n] ?? $pending[$f][vulns_package_base($n)];
                }
            }
            $s['names'] = array_keys($s['names']);
            $s['packages'] = count($s['names']);
            $s['cves'] = count($cves[$f] ?? []);
            $s['kev_packages'] = array_keys($s['kev_packages']);
        }
        unset($s);
        return $out;
    }
}

if (!function_exists('vulns_package_base')) {
    /** pkg audit names the package as installed ("php85"); pkg upgrade lists the same name. Kept as one place to adapt. */
    function vulns_package_base(string $name): string {
        return $name;
    }
}

if (!function_exists('vulns_for_firewall')) {
    /** One firewall's vulnerable packages, grouped by package. */
    function vulns_for_firewall(int $firewallId): array {
        $q = db()->prepare('SELECT * FROM firewall_vulnerable_packages WHERE firewall_id = ? ORDER BY package, advisory_key');
        $q->execute([$firewallId]);
        $by = [];
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $by[$r['package']]['version'] = $r['version'];
            $by[$r['package']]['issues'][] = $r;
        }
        return $by;
    }
}

if (!function_exists('vulns_not_reported_text')) {
    /** Why a firewall has no audit: the OPNsense agent is too old, or the platform's agent does not report it. */
    function vulns_not_reported_text(array $firewall): string {
        if (($firewall['agent_flavor'] ?? '') === 'pfsense-agent' || ($firewall['platform_family'] ?? '') === 'pfsense') {
            return 'Not reported (pfSense agent ' . VULNS_MIN_AGENT_PFSENSE . ' or later)';
        }
        return 'Not reported (agent ' . VULNS_MIN_AGENT . ' or later)';
    }
}

if (!function_exists('vulns_panel_html')) {
    /** The "Vulnerable packages" section of the firewall details page. Everything reported is escaped. */
    function vulns_panel_html(array $firewall): string {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $id = (int)$firewall['id'];
        $sum = vulns_summary([$id])[$id];
        $o = '<div class="card p-3 mb-3" id="vulnerable-packages"><h2 class="section-title mb-2">'
           . '<i class="fas fa-bug me-2" aria-hidden="true"></i>Vulnerable packages</h2>';   // h2: a section of the Security tab (ui.accessibility)
        if (!$sum['reported']) {
            return $o . '<p class="text-muted small mb-0">' . $h(vulns_not_reported_text($firewall)) . '</p></div>';
        }
        $o .= '<p class="small text-muted mb-2">Installed packages with a published advisory (pkg audit, FreeBSD VuXML), checked '
            . $h(substr((string)$sum['checked_at'], 0, 16)) . '.'
            . ($sum['stale'] ? ' <span class="status-badge tone-warning">Stale</span> the agent has not refreshed the audit for over ' . VULNS_STALE_HOURS . ' hours.' : '')
            . ' Covers installed packages; the base system and kernel come with firmware updates.</p>';
        $pk = vulns_for_firewall($id);
        if (!$pk) {
            return $o . '<p class="small mb-0"><span class="status-badge tone-success">None known</span> No installed package matches a published advisory.</p></div>';
        }
        $fixN = count($sum['fixable']);
        $o .= '<p class="small mb-2"><span class="status-badge tone-' . ($fixN ? 'danger' : 'warning') . '">' . count($pk) . ' package' . (count($pk) === 1 ? '' : 's') . '</span> '
            . $sum['advisories'] . ' advisor' . ($sum['advisories'] === 1 ? 'y' : 'ies') . ', ' . $sum['cves'] . ' CVE' . ($sum['cves'] === 1 ? '' : 's') . '. '
            . ($fixN ? '<strong>' . $fixN . ' can be fixed now</strong> by the update waiting on this firewall' . ($fixN < count($pk) ? '; the others have no fixed package yet' : '') . '.'
                     : 'None has a fixed package yet: the vendor has not released one, so there is nothing to install today. They are fixed by a later firmware or package update.')
            . '</p>';
        $o .= vulns_exploitation_summary_html($sum);
        $ids = [];
        foreach ($pk as $p) { foreach ($p['issues'] as $i) { foreach (array_filter(explode(',', (string)$i['cves'])) as $c) { $ids[] = $c; } } }
        $intel = cve_intel_lookup($ids);
        $o .= '<div class="table-responsive"><table class="table table-sm mb-0 text-xs"><thead><tr><th scope="col">Package</th><th scope="col">Installed</th><th scope="col">Fix</th>'
            . '<th scope="col">Advisory</th><th scope="col">CVEs</th><th scope="col">Exploitation</th><th scope="col">Affected</th></tr></thead><tbody>';
        foreach ($pk as $name => $p) {
            foreach ($p['issues'] as $n => $i) {
                $desc = $i['description'] !== '' ? $i['description'] : ($i['advisory_id'] ?? 'Advisory');
                $adv = $i['url'] !== null
                    ? '<a href="' . $h($i['url']) . '" target="_blank" rel="noopener noreferrer">' . $h($desc) . '</a>'
                    : $h($desc);
                $list = array_values(array_filter(explode(',', (string)$i['cves'])));
                $cves = array_map(fn($c) => '<a href="https://www.cve.org/CVERecord?id=' . $h(rawurlencode($c)) . '" target="_blank" rel="noopener noreferrer">' . $h($c) . '</a>'
                                  . (!empty($intel[$c]['kev']) ? ' <span class="status-badge tone-danger" title="In the CISA Known Exploited Vulnerabilities catalog">KEV</span>' : ''),
                                  $list);
                $fix = $n !== 0 ? '' : (isset($sum['fixable'][$name]) ? '<span class="status-badge tone-success" title="An update is waiting on this firewall">Update to ' . $h($sum['fixable'][$name]) . '</span>'
                                                                       : '<span class="text-muted" title="No newer package is available for this firewall yet">No fix yet</span>');
                $o .= '<tr><td class="fw-medium">' . ($n === 0 ? $h($name) : '') . '</td><td>' . ($n === 0 ? $h($p['version']) : '') . '</td><td class="text-nowrap">' . $fix . '</td>'
                    . '<td>' . $adv . '</td><td>' . ($cves ? implode(', ', $cves) : '<span class="text-muted">-</span>') . '</td>'
                    . '<td class="text-nowrap">' . vulns_exploitation_cell_html($list, $intel) . '</td>'
                    . '<td class="text-muted">' . $h($i['affected']) . '</td></tr>';
            }
        }
        return $o . '</tbody></table></div></div>';
    }
}

if (!function_exists('vulns_exploitation_cell_html')) {
    /**
     * The worst exploitation signal among an advisory's CVEs: known exploited (CISA KEV, with ransomware use when CISA
     * reports it), otherwise the highest EPSS probability. "-" when there is no data for any of them.
     * @param list<string> $cves
     */
    function vulns_exploitation_cell_html(array $cves, array $intel): string {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $kev = null;
        $best = null;
        foreach ($cves as $c) {
            $i = $intel[$c] ?? null;
            if (!$i) { continue; }
            if ($i['kev'] && ($kev === null || (int)$i['kev']['ransomware'] > (int)$kev['ransomware'])) { $kev = $i['kev'] + ['cve' => $c]; }
            if ($i['epss'] !== null && ($best === null || $i['epss'] > $best['epss'])) { $best = $i + ['cve' => $c]; }
        }
        $o = '';
        if ($kev !== null) {
            $o .= '<span class="status-badge tone-danger" title="' . $h($kev['cve'] . ': ' . $kev['name'] . ($kev['date_added'] ? ' (added ' . $kev['date_added'] . ')' : '')) . '">Known exploited</span>';
            if ((int)$kev['ransomware'] === 1) { $o .= ' <span class="status-badge tone-danger" title="CISA: known use in ransomware campaigns">Ransomware</span>'; }
        }
        if ($best !== null) {
            $tone = $best['epss'] >= CVE_INTEL_EPSS_HIGH ? 'text-warning fw-medium' : 'text-muted';
            $o .= ($o !== '' ? '<br>' : '') . '<span class="' . $tone . '" title="' . $h($best['cve'] . ': EPSS probability of exploitation in the next 30 days; higher than '
                . number_format($best['percentile'] * 100, 0) . '% of scored CVEs') . '">EPSS ' . $h(cve_intel_pct($best['epss'])) . '</span>';
        }
        return $o !== '' ? $o : '<span class="text-muted">-</span>';
    }
}

if (!function_exists('vulns_exploitation_summary_html')) {
    /** The line above the table: how many CVEs are known exploited, the highest EPSS, and which data is in use. */
    function vulns_exploitation_summary_html(array $sum): string {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $o = '<p class="small mb-2">';
        if ($sum['kev'] > 0) {
            $o .= '<span class="status-badge tone-danger">' . (int)$sum['kev'] . ' known exploited</span> '
                . (int)$sum['kev'] . ' CVE' . ($sum['kev'] === 1 ? ' is' : 's are') . ' in the CISA Known Exploited Vulnerabilities catalog ('
                . $h(implode(', ', $sum['kev_packages'])) . ')'
                . ($sum['kev_ransomware'] > 0 ? ', ' . (int)$sum['kev_ransomware'] . ' with known ransomware use' : '') . ': update these first. ';
        } elseif (cve_intel_loaded('kev')) {
            $o .= 'None of these CVEs is in the CISA Known Exploited Vulnerabilities catalog. ';
        }
        if ($sum['max_epss'] !== null) {
            $o .= 'Highest EPSS score: ' . $h(cve_intel_pct((float)$sum['max_epss'])) . ' chance of exploitation in the next 30 days. ';
        }
        return $o . '<span class="text-muted">' . $h(cve_intel_status_line()) . '</span></p>';
    }
}

if (!function_exists('vulns_fix_suffix')) {
    /** " · 2 fixable now" or " · no fix released yet" for a vulns_summary() entry with packages (3.144.0). */
    function vulns_fix_suffix(array $v): string
    {
        return $v['fixable'] ? ' · ' . count($v['fixable']) . ' fixable now' : ' · no fix released yet';
    }
}

