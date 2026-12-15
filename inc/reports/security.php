<?php
/**
 * Security sections for Customer Reports (3.105.0, roadmap seccenter.reports).
 *
 * The Security Center report set reuses the report pipeline (scopes, periods, schedules, delivery, PDF, CSV, share
 * links) and adds these sections:
 *   security_posture     exposure score per firewall at the end of the period, change over the period, top findings
 *   security_protection  which firewalls have IP reputation, geographic restriction and a security profile applied
 *   security_changes     security changes in the period: policy deployments (planner, approver, two-person) and
 *                        emergency blocks
 *   security_exceptions  exceptions in force at the end of the period and those added or ended during it
 *   security_feeds       threat feed health at generation time (feeds are global, not per period)
 *
 * Every figure comes from a stored record; nothing is estimated. Blocked traffic comes from agent 1.9.0 telemetry
 * (inc/security/telemetry.php); a firewall whose agent does not report it is stated as not measured, never zero.
 */

require_once __DIR__ . '/../security/exceptions.php';
require_once __DIR__ . '/../security/exposure.php';
require_once __DIR__ . '/../security/protections.php';
require_once __DIR__ . '/../security/feeds.php';
require_once __DIR__ . '/../security/reputation.php';

if (!function_exists('report_security_sections')) {
    /** key => label (appended to report_sections_catalog()). */
    function report_security_sections(): array
    {
        return [
            'security_posture'    => 'Security: exposure scores',
            'security_protection' => 'Security: protection coverage',
            'security_changes'    => 'Security: changes and approvals',
            'security_exceptions' => 'Security: exceptions',
            'security_feeds'      => 'Security: threat feed health',
        ];
    }

    /** Whether the selection is a security report (security sections plus only the summary, inventory and recommendations). */
    function report_security_only(array $sections): bool
    {
        $sec = array_keys(report_security_sections());
        return (bool)array_intersect($sections, $sec) && !array_diff($sections, array_merge($sec, ['executive_summary', 'inventory', 'recommendations']));
    }

    /** Executive summary of a security report (replaces the availability summary). */
    function report_security_summary_html(array $s): string
    {
        $h = 'report_h';
        $sec = $s['security'] ?? [];
        $n = count($s['inventory'] ?? []);
        $cell = fn($v) => $v === null ? '<span class="na">n/a</span>' : $h($v);
        $post = $sec['security_posture'] ?? null; $prot = $sec['security_protection'] ?? null; $chg = $sec['security_changes'] ?? null;
        $exc = $sec['security_exceptions'] ?? null; $feeds = $sec['security_feeds'] ?? null;
        $o = '<table><tr><th scope="col">Firewalls</th><th scope="col">Average exposure score</th><th scope="col">High or Critical</th><th scope="col">With IP reputation</th><th scope="col">Blocked packets</th><th scope="col">Security changes</th><th scope="col">Emergency blocks</th><th scope="col">Exceptions in force</th><th scope="col">Feeds not current</th></tr><tr>'
           . '<td class="num">' . $h($n) . '</td><td class="num">' . ($post ? $cell($post['average']) : $cell(null)) . '</td><td class="num">' . ($post ? $h($post['high_or_worse']) : $cell(null))
           . '</td><td class="num">' . ($prot ? $h($prot['with_reputation'] . ' of ' . $n) : $cell(null))
           . '</td><td class="num">' . ($prot && $prot['blocked_connections'] !== null ? $h(number_format($prot['blocked_connections'])) : '<span class="na">not measured</span>')
           . '</td><td class="num">' . ($chg ? $h(count($chg['deployments'])) : $cell(null))
           . '</td><td class="num">' . ($chg ? $h(count($chg['emergency_blocks'])) : $cell(null)) . '</td><td class="num">' . ($exc ? $h($exc['in_force_count']) : $cell(null))
           . '</td><td class="num">' . ($feeds ? $h($feeds['problems']) : $cell(null)) . '</td></tr></table>';
        $o .= '<p class="muted">Exposure scores run from 0 (nothing found) to 100; lower is better. Every figure comes from a stored record: exposure assessments, policy deployments, emergency blocks, exceptions and feed downloads. Blocked packets need agent 1.9.0 or later on the firewall.</p>';
        return $o;
    }

    /** Section keys for a named set: service (the pre-3.105 report), security, or all. */
    function report_section_preset(string $name): ?array
    {
        $sec = array_keys(report_security_sections());
        $all = array_keys(report_sections_catalog());
        switch ($name) {
            case 'service': return array_values(array_diff($all, $sec));
            case 'security': return array_values(array_intersect($all, array_merge(['executive_summary', 'recommendations'], $sec)));
            case 'all': return $all;
        }
        return null;
    }

    /**
     * Collect the security sections that are selected.
     * @param list<array> $fws firewall rows in scope (id, hostname, customer_id)
     * @param ?int $customerId the report's customer (null for fleet-wide: global and every customer's allow entries)
     */
    function report_security_collect(array $sections, array $fws, ?int $customerId, int $start, int $we, int $now): array
    {
        $want = array_flip($sections);
        $ids = array_map(fn($f) => (int)$f['id'], $fws);
        $out = [];
        $in = fn() => $ids ? [implode(',', array_fill(0, count($ids), '?')), $ids] : ['NULL', []];

        if (isset($want['security_posture'])) {
            $rows = [];
            if ($ids) {
                [$ph, $p] = $in();
                // newest assessment at or before the end of the period, and the newest one before it started
                $q = db()->prepare("SELECT a.firewall_id, a.score, a.band, a.confidence, a.coverage_pct, a.findings, UNIX_TIMESTAMP(a.computed_at) t
                                      FROM exposure_assessments a
                                      JOIN (SELECT firewall_id, MAX(id) mid FROM exposure_assessments WHERE firewall_id IN ({$ph}) AND computed_at <= FROM_UNIXTIME(?) GROUP BY firewall_id) m
                                        ON a.id = m.mid");
                $q->execute(array_merge($p, [$we]));
                $endRows = [];
                foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) { $endRows[(int)$r['firewall_id']] = $r; }
                $q = db()->prepare("SELECT a.firewall_id, a.score FROM exposure_assessments a
                                      JOIN (SELECT firewall_id, MAX(id) mid FROM exposure_assessments WHERE firewall_id IN ({$ph}) AND computed_at < FROM_UNIXTIME(?) GROUP BY firewall_id) m
                                        ON a.id = m.mid");
                $q->execute(array_merge($p, [$start]));
                $startScore = [];
                foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) { $startScore[(int)$r['firewall_id']] = (int)$r['score']; }
                foreach ($ids as $id) {
                    $r = $endRows[$id] ?? null;
                    if (!$r) { $rows[$id] = ['assessed' => false]; continue; }
                    $f = json_decode((string)$r['findings'], true);
                    $list = (array)($f['findings'] ?? []);
                    usort($list, fn($a, $b) => ((int)($b['points'] ?? 0)) <=> ((int)($a['points'] ?? 0)));
                    $rows[$id] = ['assessed' => true, 'score' => (int)$r['score'], 'band' => (string)$r['band'], 'confidence' => (string)$r['confidence'],
                                  'coverage_pct' => $r['coverage_pct'] !== null ? (int)$r['coverage_pct'] : null, 'assessed_at' => (int)$r['t'],
                                  'score_at_start' => $startScore[$id] ?? null,
                                  'findings' => array_map(fn($x) => ['key' => (string)($x['key'] ?? ''), 'title' => (string)($x['title'] ?? ''),
                                                                    'points' => (int)($x['points'] ?? 0), 'count' => (int)($x['count'] ?? 1),
                                                                    'remediation' => (string)($x['remediation'] ?? '')], array_slice($list, 0, 5)),
                                  'finding_count' => count($list)];
                }
            }
            $scored = array_filter($rows, fn($r) => $r['assessed']);
            $out['security_posture'] = ['per_firewall' => $rows,
                'average' => $scored ? round(array_sum(array_column($scored, 'score')) / count($scored), 1) : null,
                'high_or_worse' => count(array_filter($scored, fn($r) => in_array($r['band'], ['High', 'Critical'], true))),
                'not_assessed' => count($rows) - count($scored)];
        }

        if (isset($want['security_protection'])) {
            $rep = []; $geo = []; $dns = [];
            if (function_exists('security_rep_deployments')) {
                foreach (security_rep_deployments('ip_reputation') as $d) { if (in_array($d['firewall_id'], $ids, true)) { $rep[$d['firewall_id']][] = $d; } }
                foreach (security_rep_deployments('geo_restriction') as $d) { if (in_array($d['firewall_id'], $ids, true)) { $geo[$d['firewall_id']][] = $d; } }
                foreach (security_rep_deployments('dns_blocklist') as $d) { if (in_array($d['firewall_id'], $ids, true)) { $dns[$d['firewall_id']][] = $d; } }
            }
            $prof = [];
            if ($ids) {
                [$ph, $p] = $in();
                $q = db()->prepare("SELECT s.firewall_id, s.compliance, s.last_applied_at, t.name FROM policy_firewall_state s
                                      JOIN policy_templates t ON t.id = s.template_id AND t.managed_by = 'security_profile'
                                     WHERE s.firewall_id IN ({$ph}) AND s.last_applied_revision_id IS NOT NULL");
                $q->execute($p);
                foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) { $prof[(int)$r['firewall_id']][] = $r; }
            }
            $rows = [];
            foreach ($ids as $id) {
                $r = $rep[$id] ?? [];
                $rows[$id] = [
                    'reputation' => (bool)$r,
                    'reputation_mode' => $r ? (string)($r[0]['component']['mode'] ?? (!empty($r[0]['component']['monitor_only']) ? 'monitor' : 'enforce')) : null,
                    'reputation_last_fetch' => $r && $r[0]['fetched_at'] ? strtotime((string)$r[0]['fetched_at']) : null,
                    'reputation_entries' => $r ? $r[0]['entry_count'] : null,
                    'geo' => !empty($geo[$id]),
                    'dns' => !empty($dns[$id]),
                    'profiles' => array_map(fn($x) => ['name' => (string)$x['name'], 'compliance' => (string)$x['compliance'],
                                                       'applied_at' => $x['last_applied_at'] ? strtotime((string)$x['last_applied_at']) : null], $prof[$id] ?? []),
                ];
            }
            // Blocked traffic (agent 1.9.0 telemetry) over the report period, in the report's timezone-independent days.
            require_once __DIR__ . '/../security/telemetry.php';
            $bt = security_block_summary($ids, date('Y-m-d', $start), date('Y-m-d', max($start, $we - 1)), 10, true);
            foreach ($ids as $id) {
                $rows[$id]['blocked_reporting'] = in_array($id, $bt['reporting'], true);
                $rows[$id]['blocked_packets'] = $rows[$id]['blocked_reporting'] ? (int)($bt['per_firewall'][$id]['packets'] ?? 0) : null;
            }
            $out['security_protection'] = ['per_firewall' => $rows,
                'with_reputation' => count(array_filter($rows, fn($r) => $r['reputation'])),
                'with_profile' => count(array_filter($rows, fn($r) => (bool)$r['profiles'])),
                'with_dns' => count(array_filter($rows, fn($r) => $r['dns'])),
                'blocked_connections' => $bt['reporting'] ? $bt['packets'] : null,
                'blocked' => $bt['reporting'] ? ['packets' => $bt['packets'], 'by_kind' => $bt['by_kind'], 'remotes' => $bt['remotes'], 'ports' => $bt['ports'],
                                                 'countries' => array_slice($bt['countries'], 0, 10, true), 'unique_remotes' => $bt['unique_remotes'],
                                                 'reporting' => count($bt['reporting']), 'not_reporting' => count($bt['not_reporting'])] : null,
                'blocked_note' => $bt['reporting']
                    ? ($bt['not_reporting'] ? count($bt['not_reporting']) . ' firewall(s) do not report blocked traffic yet (agent 1.9.0 or later); their blocks are not counted.' : '')
                    : 'Blocked-connection counts are not measured: no firewall in this report runs an agent that reports them (agent 1.9.0 or later).'];
        }

        if (isset($want['security_changes'])) {
            $deps = []; $blocks = [];
            if ($ids) {
                [$ph, $p] = $in();
                $q = db()->prepare("SELECT d.id, d.status, d.notes, d.created_by, d.planned_by, d.approved_by, d.two_person, d.impact_reason,
                                           UNIX_TIMESTAMP(d.created_at) created, UNIX_TIMESTAMP(d.approved_at) approved, UNIX_TIMESTAMP(d.finished_at) finished,
                                           t.name AS template_name, t.managed_by,
                                           GROUP_CONCAT(DISTINCT dt.firewall_id) fw_ids,
                                           GROUP_CONCAT(DISTINCT CONCAT(dt.firewall_id, ':', dt.status)) fw_status
                                      FROM policy_deployments d
                                      JOIN policy_deployment_targets dt ON dt.deployment_id = d.id AND dt.firewall_id IN ({$ph})
                                      LEFT JOIN policy_templates t ON t.id = d.template_id
                                     WHERE d.created_at < FROM_UNIXTIME(?) AND COALESCE(d.finished_at, d.approved_at, d.created_at) >= FROM_UNIXTIME(?)
                                     GROUP BY d.id ORDER BY d.id DESC LIMIT 200");
                $q->execute(array_merge($p, [$we, $start]));
                foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
                    $st = [];
                    foreach (explode(',', (string)$r['fw_status']) as $pair) { [$f, $s] = array_pad(explode(':', $pair, 2), 2, ''); $st[(int)$f] = $s; }
                    $deps[] = ['id' => (int)$r['id'], 'status' => (string)$r['status'], 'what' => (string)($r['notes'] ?: ($r['template_name'] ?? '')),
                               'template' => (string)($r['template_name'] ?? ''), 'security' => $r['managed_by'] === 'security_profile' || str_contains((string)$r['notes'], 'IP reputation'),
                               'planned_by' => implode(', ', array_unique(array_filter(array_merge([(string)$r['created_by']], explode(',', (string)$r['planned_by']))))),
                               'approved_by' => (string)($r['approved_by'] ?? ''), 'two_person' => (bool)$r['two_person'], 'impact' => (string)$r['impact_reason'],
                               'created' => (int)$r['created'], 'approved' => $r['approved'] ? (int)$r['approved'] : null, 'finished' => $r['finished'] ? (int)$r['finished'] : null,
                               'targets' => $st];
                }
                $q = db()->prepare("SELECT b.id, b.value, b.reason, b.ticket, b.status, b.created_by, b.removed_by, UNIX_TIMESTAMP(b.created_at) created,
                                           UNIX_TIMESTAMP(b.expires_at) expires, UNIX_TIMESTAMP(b.removed_at) removed, GROUP_CONCAT(DISTINCT bt.firewall_id) fw_ids
                                      FROM emergency_blocks b JOIN emergency_block_targets bt ON bt.block_id = b.id AND bt.firewall_id IN ({$ph})
                                     WHERE b.created_at < FROM_UNIXTIME(?) AND COALESCE(b.removed_at, b.expires_at, FROM_UNIXTIME(?)) >= FROM_UNIXTIME(?)
                                     GROUP BY b.id ORDER BY b.id DESC LIMIT 200");
                $q->execute(array_merge($p, [$we, $we, $start]));
                foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
                    $blocks[] = ['id' => (int)$r['id'], 'value' => (string)$r['value'], 'reason' => (string)$r['reason'], 'ticket' => (string)$r['ticket'],
                                 'status' => (string)$r['status'], 'created_by' => (string)$r['created_by'], 'removed_by' => (string)($r['removed_by'] ?? ''),
                                 'created' => (int)$r['created'], 'expires' => $r['expires'] ? (int)$r['expires'] : null, 'removed' => $r['removed'] ? (int)$r['removed'] : null,
                                 'firewall_ids' => array_map('intval', explode(',', (string)$r['fw_ids']))];
                }
            }
            $out['security_changes'] = ['deployments' => $deps, 'emergency_blocks' => $blocks,
                'self_approved' => count(array_filter($deps, fn($d) => $d['approved_by'] !== '' && in_array($d['approved_by'], array_map('trim', explode(',', $d['planned_by'])), true)))];
        }

        if (isset($want['security_exceptions'])) {
            $all = security_exceptions_list(['firewall_ids' => $ids, 'customer_ids' => $customerId !== null ? [$customerId] : null, 'limit' => 2000]);
            $inForceAtEnd = []; $added = []; $ended = [];
            foreach ($all as $e) {
                $c = strtotime($e['created_at']) ?: 0;
                $endTs = $e['ended_at'] ? (strtotime($e['ended_at']) ?: null) : null;
                if ($c < $we && ($endTs === null || $endTs >= $we)) { $inForceAtEnd[] = $e; }
                if ($c >= $start && $c < $we) { $added[] = $e; }
                if ($endTs !== null && $endTs >= $start && $endTs < $we) { $ended[] = $e; }
            }
            $noExpiry = count(array_filter($inForceAtEnd, fn($e) => $e['expires_at'] === null));
            $out['security_exceptions'] = ['in_force' => array_slice($inForceAtEnd, 0, 300), 'in_force_count' => count($inForceAtEnd), 'no_expiry' => $noExpiry,
                'added_count' => count($added), 'ended_count' => count($ended), 'ended' => array_slice($ended, 0, 100)];
        }

        if (isset($want['security_feeds'])) {
            $feeds = [];
            $q = db()->query("SELECT p.slug, p.name, p.enabled, p.category, p.consecutive_failures, p.last_error, p.stale_after_hours,
                                     UNIX_TIMESTAMP(p.last_success_at) ok_at, v.entry_count
                                FROM security_feed_providers p LEFT JOIN security_feed_versions v ON v.id = p.current_version_id
                               WHERE p.customer_id IS NULL" . ($customerId !== null ? ' OR p.customer_id = ' . (int)$customerId : '') . " ORDER BY p.enabled DESC, p.name");
            foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
                if (!(int)$r['enabled']) { continue; }
                $okAt = $r['ok_at'] ? (int)$r['ok_at'] : null;
                $stale = $okAt === null || ($now - $okAt) > max(1, (int)$r['stale_after_hours']) * 3600;
                $feeds[] = ['name' => (string)$r['name'], 'category' => (string)$r['category'], 'last_success' => $okAt,
                            'entries' => $r['entry_count'] !== null ? (int)$r['entry_count'] : null,
                            'state' => (int)$r['consecutive_failures'] > 0 ? 'failing' : ($stale ? 'stale' : 'current'),
                            'error' => mb_substr((string)$r['last_error'], 0, 200)];
            }
            $out['security_feeds'] = ['feeds' => $feeds, 'problems' => count(array_filter($feeds, fn($f) => $f['state'] !== 'current'))];
        }
        return $out;
    }

    /** Follow-up actions from the security evidence (merged into the report's recommendations). */
    function report_security_recommendations(array $sec, callable $name): array
    {
        $out = [];
        $add = function (string $id, string $sev, string $text, string $evidence) use (&$out) { $out[] = ['id' => $id, 'severity' => $sev, 'text' => $text, 'evidence' => $evidence]; };
        foreach ((array)($sec['security_posture']['per_firewall'] ?? []) as $id => $r) {
            if (!empty($r['assessed']) && in_array($r['band'], ['High', 'Critical'], true)) {
                $top = $r['findings'][0] ?? null;
                $add("security.exposure.{$id}", $r['band'] === 'Critical' ? 'high' : 'medium',
                     $name($id) . ': reduce the exposure score' . ($top ? ' (' . $top['remediation'] . ')' : ''),
                     "score {$r['score']} ({$r['band']})" . ($top ? "; largest finding: {$top['title']}" : ''));
            }
        }
        foreach ((array)($sec['security_protection']['per_firewall'] ?? []) as $id => $r) {
            if (!$r['reputation']) {
                $add("security.reputation.{$id}", 'medium', $name($id) . ': turn on IP reputation blocking (Security > IP reputation)', 'no IP reputation list is applied to this firewall');
            }
        }
        if (!empty($sec['security_exceptions']['no_expiry'])) {
            $add('security.exceptions.no_expiry', 'low', 'Give the exceptions without an expiry date a review date (Security > Exceptions)',
                 $sec['security_exceptions']['no_expiry'] . ' exception(s) in force have no expiry');
        }
        if (!empty($sec['security_feeds']['problems'])) {
            $add('security.feeds', 'medium', 'Fix the threat feeds that are failing or out of date (Security > Threat feeds)', $sec['security_feeds']['problems'] . ' enabled feed(s) not current');
        }
        return $out;
    }

    /** HTML for one security section. */
    function report_security_html(string $key, array $s, callable $nm, callable $ts): string
    {
        $h = 'report_h';
        $sec = $s['security'] ?? [];
        $o = '';
        switch ($key) {
            case 'security_posture':
                $d = $sec['security_posture'] ?? ['per_firewall' => []];
                $o .= '<p>Average exposure score ' . ($d['average'] === null ? '<span class="na">n/a</span>' : $h($d['average'])) . ' of 100 (lower is better); '
                    . $h($d['high_or_worse']) . ' firewall(s) High or Critical' . ($d['not_assessed'] ? ', ' . $h($d['not_assessed']) . ' not assessed' : '') . '.</p>';
                $o .= '<table><tr><th scope="col">Firewall</th><th scope="col" class="num">Score</th><th scope="col">Band</th><th scope="col">Change in period</th><th scope="col">Confidence</th><th scope="col">Largest findings</th><th scope="col">Assessed</th></tr>';
                foreach ($d['per_firewall'] as $id => $r) {
                    if (empty($r['assessed'])) { $o .= '<tr><td>' . $nm($id) . '</td><td colspan="6" class="na">Not assessed by the end of the period</td></tr>'; continue; }
                    $chg = $r['score_at_start'] === null ? '<span class="muted">first assessment</span>' : (($r['score'] - $r['score_at_start']) === 0 ? 'no change'
                         : (($r['score'] - $r['score_at_start']) > 0 ? '+' : '') . ($r['score'] - $r['score_at_start']));
                    $fl = implode('<br>', array_map(fn($f) => $h($f['title']) . ' (' . $h($f['points']) . ')', array_slice($r['findings'], 0, 3)));
                    $o .= '<tr><td>' . $nm($id) . '</td><td class="num">' . $h($r['score']) . '</td><td>' . $h($r['band']) . '</td><td>' . $chg . '</td><td>' . $h($r['confidence'])
                        . '</td><td>' . ($fl ?: '<span class="muted">none</span>') . '</td><td>' . $h($ts($r['assessed_at'])) . '</td></tr>';
                }
                $o .= '</table><p class="muted">Scores come from the stored exposure assessments (configuration backups and agent data); accepted risks do not count. Points in brackets are each finding\'s share of the score.</p>';
                break;
            case 'security_protection':
                $d = $sec['security_protection'] ?? ['per_firewall' => []];
                $n = count($d['per_firewall']);
                $o .= '<p>' . $h($d['with_reputation']) . ' of ' . $h($n) . ' firewall(s) have IP reputation blocking, ' . $h($d['with_dns'] ?? 0) . ' DNS filtering; ' . $h($d['with_profile']) . ' have a security profile applied.</p>';
                $o .= '<table><tr><th scope="col">Firewall</th><th scope="col">IP reputation</th><th scope="col">List last downloaded by the firewall</th><th scope="col">DNS filtering</th><th scope="col">Geographic restriction</th><th scope="col">Security profiles</th><th scope="col" class="num">Blocked packets</th></tr>';
                foreach ($d['per_firewall'] as $id => $r) {
                    $p = $r['profiles'] ? implode('<br>', array_map(fn($x) => $h($x['name'] . ' (' . ($x['compliance'] ?: 'not evaluated') . ')'), $r['profiles'])) : '<span class="muted">none</span>';
                    $o .= '<tr><td>' . $nm($id) . '</td><td>' . ($r['reputation'] ? $h($r['reputation_mode'] === 'monitor' ? 'Monitor only' : 'Blocking') : '<strong>Not applied</strong>')
                        . '</td><td>' . ($r['reputation_last_fetch'] ? $h($ts($r['reputation_last_fetch'])) . ($r['reputation_entries'] !== null ? ' (' . $h(number_format($r['reputation_entries'])) . ' entries)' : '') : '<span class="na">n/a</span>')
                        . '</td><td>' . (!empty($r['dns']) ? 'Applied' : '<span class="muted">none</span>') . '</td><td>' . ($r['geo'] ? 'Applied' : '<span class="muted">none</span>') . '</td><td>' . $p
                        . '</td><td class="num">' . (isset($r['blocked_packets']) && $r['blocked_packets'] !== null ? $h(number_format($r['blocked_packets'])) : '<span class="na">not measured</span>') . '</td></tr>';
                }
                $o .= '</table>';
                if (!empty($d['blocked'])) {
                    $bk = $d['blocked'];
                    $kl = security_block_kind_labels();
                    $o .= '<h3>Blocked traffic</h3><p>' . $h(number_format($bk['packets'])) . ' packets blocked by OPNManager-managed rules'
                        . ($bk['by_kind'] ? ' (' . $h(implode(', ', array_map(fn($k, $v) => ($kl[$k] ?? $k) . ' ' . number_format($v), array_keys($bk['by_kind']), $bk['by_kind']))) . ')' : '')
                        . '; ' . $h(number_format($bk['unique_remotes'])) . ' distinct addresses seen in the logs.</p>';
                    if ($bk['remotes']) {
                        $o .= '<table><tr><th scope="col">Most-blocked addresses</th><th scope="col">Direction</th><th scope="col">Country</th><th scope="col" class="num">Logged blocks</th><th scope="col" class="num">Firewalls</th></tr>';
                        foreach ($bk['remotes'] as $x) {
                            $o .= '<tr><td>' . $h($x['address']) . '</td><td>' . ($x['direction'] === 'out' ? 'outbound (to)' : 'inbound (from)') . '</td><td>' . ($x['country'] ? $h($x['country']) : '<span class="na">n/a</span>')
                                . '</td><td class="num">' . $h(number_format($x['hits'])) . '</td><td class="num">' . $h($x['firewalls']) . '</td></tr>';
                        }
                        $o .= '</table>';
                    }
                    if ($bk['ports']) {
                        $o .= '<table><tr><th scope="col">Most-probed ports (inbound)</th><th scope="col">Service</th><th scope="col" class="num">Logged blocks</th></tr>';
                        foreach ($bk['ports'] as $x) { $o .= '<tr><td>' . $h($x['proto'] . '/' . $x['port']) . '</td><td>' . $h($x['service']) . '</td><td class="num">' . $h(number_format($x['hits'])) . '</td></tr>'; }
                        $o .= '</table>';
                    }
                    if ($bk['countries']) {
                        $o .= '<p class="muted">Top countries (DB-IP): ' . $h(implode(', ', array_map(fn($c, $v) => "{$c} " . number_format($v), array_keys($bk['countries']), $bk['countries']))) . '.</p>';
                    }
                    $o .= '<p class="muted">Packets come from pf\'s rule counters; addresses and ports from the firewall log (rules with logging on). Only rules OPNManager manages are counted.</p>';
                }
                if (!empty($d['blocked_note'])) { $o .= '<div class="note">' . $h($d['blocked_note']) . '</div>'; }
                break;
            case 'security_changes':
                $d = $sec['security_changes'] ?? ['deployments' => [], 'emergency_blocks' => []];
                $o .= '<h3>Policy deployments</h3>';
                if ($d['deployments']) {
                    $o .= '<table><tr><th scope="col">#</th><th scope="col">Change</th><th scope="col">Firewalls</th><th scope="col">Planned by</th><th scope="col">Approved by</th><th scope="col">Status</th><th scope="col">Planned</th><th scope="col">Finished</th></tr>';
                    foreach ($d['deployments'] as $x) {
                        $fws = implode('<br>', array_map(fn($f, $st) => $nm($f) . ' <span class="muted">' . $h($st) . '</span>', array_keys($x['targets']), $x['targets']));
                        $o .= '<tr><td>' . $h($x['id']) . '</td><td>' . $h($x['what']) . ($x['impact'] ? '<br><span class="muted">high impact: ' . $h($x['impact']) . '</span>' : '') . '</td><td>' . $fws
                            . '</td><td>' . $h($x['planned_by']) . '</td><td>' . ($x['approved_by'] !== '' ? $h($x['approved_by']) . ($x['two_person'] ? ' <span class="muted">(second person)</span>' : '') : '<span class="muted">not approved</span>')
                            . '</td><td>' . $h($x['status']) . '</td><td>' . $h($ts($x['created'])) . '</td><td>' . ($x['finished'] ? $h($ts($x['finished'])) : '') . '</td></tr>';
                    }
                    $o .= '</table>';
                    if ($d['self_approved']) { $o .= '<p class="muted">' . $h($d['self_approved']) . ' deployment(s) were approved by a person who also planned them (allowed while two-person approval is off or the change is not high impact).</p>'; }
                } else { $o .= '<p class="muted">No policy deployments touched these firewalls in the period.</p>'; }
                $o .= '<h3>Emergency blocks</h3>';
                if ($d['emergency_blocks']) {
                    $o .= '<table><tr><th scope="col">Address</th><th scope="col">Reason</th><th scope="col">Firewalls</th><th scope="col">By</th><th scope="col">Placed</th><th scope="col">Ended</th></tr>';
                    foreach ($d['emergency_blocks'] as $b) {
                        $o .= '<tr><td>' . $h($b['value']) . '</td><td>' . $h($b['reason']) . ($b['ticket'] ? ' <span class="muted">(' . $h($b['ticket']) . ')</span>' : '') . '</td><td>'
                            . implode(', ', array_map($nm, $b['firewall_ids'])) . '</td><td>' . $h($b['created_by']) . '</td><td>' . $h($ts($b['created'])) . '</td><td>'
                            . ($b['removed'] ? $h($ts($b['removed'])) . ' (removed by ' . $h($b['removed_by']) . ')' : ($b['expires'] ? ($b['expires'] <= ($s['period']['effective_end'] ?? 0) ? 'expired ' : 'expires ') . $h($ts($b['expires'])) : 'permanent')) . '</td></tr>';
                    }
                    $o .= '</table>';
                } else { $o .= '<p class="muted">No emergency blocks on these firewalls in the period.</p>'; }
                break;
            case 'security_exceptions':
                $d = $sec['security_exceptions'] ?? ['in_force' => [], 'in_force_count' => 0, 'no_expiry' => 0, 'added_count' => 0, 'ended_count' => 0];
                $o .= '<p>' . $h($d['in_force_count']) . ' exception(s) in force at the end of the period (' . $h($d['no_expiry']) . ' without an expiry date); '
                    . $h($d['added_count']) . ' added and ' . $h($d['ended_count']) . ' ended during it.</p>';
                if ($d['in_force']) {
                    $src = security_exception_sources();
                    $o .= '<table><tr><th scope="col">Type</th><th scope="col">Applies to</th><th scope="col">What</th><th scope="col">Reason</th><th scope="col">Owner</th><th scope="col">Expires</th></tr>';
                    foreach ($d['in_force'] as $e) {
                        $o .= '<tr><td>' . $h($src[$e['source']] ?? $e['source']) . '</td><td>' . ($e['firewall_id'] ? $nm($e['firewall_id']) : $h($e['customer'] ?: 'All customers'))
                            . '</td><td>' . $h($e['what']) . '<br><span class="muted">' . $h($e['detail']) . '</span></td><td>' . $h($e['reason']) . '</td><td>' . $h($e['owner'])
                            . '</td><td>' . ($e['expires_at'] ? $h(substr($e['expires_at'], 0, 10)) : '<strong>never</strong>') . '</td></tr>';
                    }
                    $o .= '</table>';
                }
                break;
            case 'security_feeds':
                $d = $sec['security_feeds'] ?? ['feeds' => []];
                if (!$d['feeds']) { $o .= '<p class="muted">No threat feeds are turned on.</p>'; break; }
                $o .= '<table><tr><th scope="col">Feed</th><th scope="col">Category</th><th scope="col">State</th><th scope="col">Last successful download</th><th scope="col" class="num">Entries</th></tr>';
                foreach ($d['feeds'] as $f) {
                    $o .= '<tr><td>' . $h($f['name']) . '</td><td>' . $h($f['category']) . '</td><td>' . $h($f['state']) . ($f['state'] === 'failing' && $f['error'] ? '<br><span class="muted">' . $h($f['error']) . '</span>' : '')
                        . '</td><td>' . ($f['last_success'] ? $h($ts($f['last_success'])) : '<span class="na">never</span>') . '</td><td class="num">' . ($f['entries'] !== null ? $h(number_format($f['entries'])) : '') . '</td></tr>';
                }
                $o .= '</table><p class="muted">Feed state is as of report generation; feeds are shared by every customer.</p>';
                break;
        }
        return $o;
    }

    /** CSV rows for the security sections (same long format as the rest of the report). */
    function report_security_csv(array $s, callable $put, array $nm, callable $ts): void
    {
        $sec = $s['security'] ?? [];
        foreach ((array)($sec['security_posture']['per_firewall'] ?? []) as $id => $r) {
            $put(['security_exposure', $nm[$id] ?? $id, 'score', '', $ts($r['assessed_at'] ?? null), $r['assessed'] ? $r['score'] : 'n/a', 'points', $r['assessed'] ? $r['band'] . '; confidence ' . $r['confidence'] : 'not assessed']);
        }
        foreach ((array)($sec['security_protection']['per_firewall'] ?? []) as $id => $r) {
            $put(['security_protection', $nm[$id] ?? $id, 'ip_reputation', '', $ts($r['reputation_last_fetch']), $r['reputation'] ? ($r['reputation_mode'] ?? 'enforce') : 'none', '', '']);
            $put(['security_protection', $nm[$id] ?? $id, 'profiles', '', '', count($r['profiles']), 'count', implode('; ', array_column($r['profiles'], 'name'))]);
        }
        foreach ((array)($sec['security_protection']['per_firewall'] ?? []) as $id => $r) {
            $put(['security_blocked', $nm[$id] ?? $id, 'packets', '', '', array_key_exists('blocked_packets', $r) && $r['blocked_packets'] !== null ? $r['blocked_packets'] : 'n/a', 'packets', '']);
        }
        foreach ((array)($sec['security_protection']['blocked']['remotes'] ?? []) as $x) {
            $put(['security_blocked_address', '', $x['address'], '', (string)$x['last_seen'], $x['hits'], 'logged_blocks', $x['direction'] . ($x['country'] ? '; ' . $x['country'] : '')]);
        }
        foreach ((array)($sec['security_changes']['deployments'] ?? []) as $d) {
            $put(['security_deployment', implode(' ', array_map(fn($f) => $nm[$f] ?? $f, array_keys($d['targets']))), '#' . $d['id'], $ts($d['created']), $ts($d['finished']), $d['status'], '', 'planned by ' . $d['planned_by'] . '; approved by ' . ($d['approved_by'] ?: '-') . '; ' . $d['what']]);
        }
        foreach ((array)($sec['security_changes']['emergency_blocks'] ?? []) as $b) {
            $put(['security_emergency_block', implode(' ', array_map(fn($f) => $nm[$f] ?? $f, $b['firewall_ids'])), $b['value'], $ts($b['created']), $ts($b['removed'] ?? $b['expires']), $b['status'], '', $b['reason']]);
        }
        foreach ((array)($sec['security_exceptions']['in_force'] ?? []) as $e) {
            $put(['security_exception', $e['firewall_id'] ? ($nm[$e['firewall_id']] ?? $e['firewall_id']) : ($e['customer'] ?: 'all customers'), $e['source'] . ':' . $e['what'], $e['created_at'], (string)$e['expires_at'], $e['state'], '', $e['reason'] . ' (owner ' . $e['owner'] . ')']);
        }
        foreach ((array)($sec['security_feeds']['feeds'] ?? []) as $f) {
            $put(['security_feed', '', $f['name'], '', $ts($f['last_success']), $f['state'], 'entries', (string)$f['entries']]);
        }
    }
}
