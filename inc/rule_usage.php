<?php
/**
 * Rule intelligence: per-rule usage from agent-reported pf counters (roadmap rules.usage, migration 0096).
 *
 * Identity. A counter is stored under the rule's own identity, never its position: 'uuid:<uuid>' (OPNsense) or
 * 'tracker:<n>' (pfSense, OPNsense legacy rules without a uuid). Renumbering or moving a rule does not move its
 * history. Each interval also records the rule's revision (a hash of what it matches, from the newest backup), so a
 * rule edited in the middle of a window is visible as two revisions.
 *
 * Attribution. An agent reports what it can prove about each pf rule: a uuid, a tracker (pf "ridentifier"), or only a
 * label. A label is attributed only when it is exactly the uuid, or the MD5 of exactly one rule's uuid in the newest
 * backup (a test that cannot mis-attribute: an unrelated label never matches). Anything else (unknown labels, a
 * tracker two rules share) is stored as unattributed and never counted for any rule.
 * A rule in both OPNsense sections under one uuid is counted for the current (MVC) copy: rule_usage_superseded_copies().
 *
 * Evidence. Counters are cumulative since the rule set was loaded. An increase between two samples of the same run is
 * exact. A decrease, a reboot (boot id changed) or a rule set reload (load time changed) starts a new segment: the
 * count after the reset is known, the traffic between the previous sample and the reset is not, so that interval is a
 * lower bound and never proves "no traffic". A 32-bit counter that wraps is recognised (large previous value, same run)
 * and counted exactly. Time not covered by any exact interval is "no evidence", which windows report as such, never as
 * zero. pf counters do not depend on a rule's log setting, so logging switched off loses nothing here.
 *
 * HA. Each node is its own series (its own firewall id). A pair answers "observed zero" only when every node does.
 */

require_once __DIR__ . '/rule_analysis.php';

if (!defined('RULE_USAGE_WINDOWS')) {
    define('RULE_USAGE_WINDOWS', [30, 60, 90, 180, 365]);
    define('RULE_USAGE_MAX_RULES_PER_REPORT', 5000);
    define('RULE_USAGE_ZERO_TOLERANCE_SECONDS', 900);
    define('RULE_USAGE_RETENTION_DAYS', 400);
    // Load and boot times move by a few seconds between reports (transfer time, clock corrections) without a reload.
    define('RULE_USAGE_TIME_JITTER_SECONDS', 30);
    // Raised when rule_usage_identity_map() changes, so a map cached for the newest backup is rebuilt.
    define('RULE_USAGE_MAP_VERSION', 2);
}

if (!function_exists('rule_usage_key')) {
    /** The stored identity of a snapshot rule, or '' when it has none (an MVC rule without a uuid). */
    function rule_usage_key(array $r): string
    {
        $id = strtolower(trim((string)($r['native_id'] ?? '')));
        if (preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $id)) {
            return 'uuid:' . $id;
        }
        if (ctype_digit($id) && strlen($id) <= 20) {
            return 'tracker:' . $id;
        }
        return '';
    }

    /** What a rule matches, as a short hash: changes when its matching fields change, not its description or log. */
    function rule_usage_revision(array $r): string
    {
        $m = [$r['action'] ?? '', (bool)($r['quick'] ?? true), array_values((array)($r['interfaces'] ?? [])), (bool)($r['interface_not'] ?? false),
              $r['direction'] ?? '', $r['ip_version'] ?? '', strtolower((string)($r['protocol'] ?? '')), $r['source'] ?? [], $r['destination'] ?? [],
              $r['schedule'] ?? null, $r['tagged'] ?? null, array_values((array)($r['match_extras'] ?? []))];
        return substr(hash('sha256', json_encode($m)), 0, 16);
    }

    /** A tracker as pf reports it: pf keeps a number, so the "0100000101" of pfSense's default LAN rule comes back without the zero. */
    function rule_usage_tracker_number(string $tracker): string
    {
        return ltrim($tracker, '0') ?: '0';
    }

    /**
     * The old-section copies of rules that are also in OPNsense's current (MVC) section under the same uuid, as an upgrade
     * leaves them: uuid key => true. OPNsense labels a current rule in pf with its uuid and an old-section rule with a hash
     * of its content (FilterRuleField::serialize(), filter_core_rules_user(); the same in 25.7, 26.1 and 26.7), so counters
     * under the uuid belong to the current copy alone.
     * @return array<string,bool>
     */
    function rule_usage_superseded_copies(array $items): array
    {
        $in = [];
        foreach ($items as $r) {
            $in[rule_usage_key($r)][(string)($r['section'] ?? '')] = true;
        }
        return array_map(fn() => true, array_filter($in, fn($s, $k) => str_starts_with((string)$k, 'uuid:') && isset($s['mvc'], $s['legacy']), ARRAY_FILTER_USE_BOTH));
    }

    /**
     * Identity map of a snapshot: key => revision, tracker => [keys], md5(uuid) => [keys].
     * @return array{v:int, revisions:array<string,string>, trackers:array<string,string[]>, md5:array<string,string[]>, enabled:array<string,bool>, dupes:array<string,bool>}
     */
    function rule_usage_identity_map(array $snap): array
    {
        $map = ['v' => RULE_USAGE_MAP_VERSION, 'revisions' => [], 'trackers' => [], 'md5' => [], 'enabled' => [], 'dupes' => []];
        $items = (array)($snap['rules']['items'] ?? []);
        $copies = rule_usage_superseded_copies($items);
        foreach ($items as $r) {
            $k = rule_usage_key($r);
            if ($k === '' || (isset($copies[$k]) && ($r['section'] ?? '') === 'legacy')) {
                continue;
            }
            if (isset($map['revisions'][$k])) {
                $map['dupes'][$k] = true;   // two rules carry this identity: never attributed
            }
            $map['revisions'][$k] = rule_usage_revision($r);
            $map['enabled'][$k] = (bool)($r['enabled'] ?? false);
            $t = (string)($r['tracker'] ?? '');
            if ($t === '' && str_starts_with($k, 'tracker:')) {
                $t = substr($k, 8);
            }
            if ($t !== '' && ctype_digit($t)) {
                $map['trackers'][rule_usage_tracker_number($t)][] = $k;
            }
            if (str_starts_with($k, 'uuid:')) {
                $map['md5'][md5(substr($k, 5))][] = $k;
            }
        }
        return $map;
    }

    /**
     * Resolve one reported record to a rule key: ['key' => string] or ['key' => '', 'reason' => why not].
     * @param array{uuid?:string, tracker?:string|int, label?:string} $rec
     */
    function rule_usage_resolve(array $rec, ?array $map): array
    {
        $uuid = strtolower(trim((string)($rec['uuid'] ?? '')));
        $tracker = trim((string)($rec['tracker'] ?? ''));
        $label = trim((string)($rec['label'] ?? ''));
        if ($uuid !== '' && preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $uuid)) {
            $k = 'uuid:' . $uuid;
            return isset($map['dupes'][$k]) ? ['key' => '', 'reason' => 'ambiguous'] : ['key' => $k, 'via' => 'uuid'];
        }
        if ($tracker !== '' && ctype_digit($tracker) && strlen($tracker) <= 20) {
            $keys = $map['trackers'][rule_usage_tracker_number($tracker)] ?? null;
            if ($keys === null) {
                return ['key' => 'tracker:' . $tracker, 'via' => 'tracker'];   // a rule newer than the backup keeps its own id
            }
            if (count($keys) !== 1 || isset($map['dupes'][$keys[0]])) {
                return ['key' => '', 'reason' => 'ambiguous'];
            }
            return ['key' => $keys[0], 'via' => 'tracker'];
        }
        if ($label !== '' && preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $label)) {
            return ['key' => 'uuid:' . strtolower($label), 'via' => 'label_uuid'];
        }
        if ($label !== '' && preg_match('/^[0-9a-f]{32}$/i', $label) && $map !== null) {
            $keys = $map['md5'][strtolower($label)] ?? [];
            if (count($keys) === 1 && !isset($map['dupes'][$keys[0]])) {
                return ['key' => $keys[0], 'via' => 'label_md5_uuid'];
            }
            return ['key' => '', 'reason' => $keys ? 'ambiguous' : 'unknown_label'];
        }
        return ['key' => '', 'reason' => $label !== '' ? 'unknown_label' : 'no_identity'];
    }

    /** The identity map of the firewall's newest readable backup, cached per backup in rule_usage_sources. */
    function rule_usage_firewall_map(int $firewallId): ?array
    {
        require_once __DIR__ . '/config_drift.php';
        $row = drift_latest_backup($firewallId, 50);
        if ($row === null) {
            return null;
        }
        $c = db()->prepare('SELECT revisions_backup_id, revisions_json FROM rule_usage_sources WHERE firewall_id = ?');
        $c->execute([$firewallId]);
        $cached = $c->fetch(PDO::FETCH_ASSOC);
        if ($cached && (int)$cached['revisions_backup_id'] === (int)$row['id'] && $cached['revisions_json']) {
            $m = json_decode((string)$cached['revisions_json'], true);
            if (is_array($m) && ($m['v'] ?? 0) === RULE_USAGE_MAP_VERSION) {
                return $m;
            }
        }
        $loaded = drift_load_backup_xml((int)$row['id']);
        if (!$loaded['ok']) {
            return null;
        }
        $snap = provider_snapshot_build($loaded['xml'], ['firewall_id' => $firewallId, 'backup_id' => (int)$row['id']]);
        if (empty($snap['ok'])) {
            return null;
        }
        $map = rule_usage_identity_map($snap);
        db()->prepare('INSERT INTO rule_usage_sources (firewall_id, revisions_backup_id, revisions_json) VALUES (?,?,?)
                       ON DUPLICATE KEY UPDATE revisions_backup_id = VALUES(revisions_backup_id), revisions_json = VALUES(revisions_json)')
            ->execute([$firewallId, (int)$row['id'], json_encode($map)]);
        return $map;
    }

    /** An agent time (Unix seconds by the agent's clock) on the manager's clock, or null. */
    function rule_usage_agent_time($t, int $offset): ?string
    {
        if (!is_numeric($t) || (int)$t < 1000000000 || (int)$t > 4102444800) {
            return null;
        }
        return date('Y-m-d H:i:s', (int)$t + $offset);
    }

    /**
     * Store one counter report.
     *
     * $report: source ('pf_counters'), agent_time, boot_time, ruleset_loaded_at (Unix seconds, agent clock),
     *          counter_bits (64 default, or 32), rules: [{uuid|tracker|label, packets, bytes}].
     * $opts:   now (Unix seconds, tests), map (identity map, tests; otherwise from the newest backup).
     * @return array{ok:bool, error:string, attributed:int, unattributed:int, intervals:int, resets:int}
     */
    function rule_usage_ingest(int $firewallId, array $report, array $opts = []): array
    {
        $out = ['ok' => false, 'error' => '', 'attributed' => 0, 'unattributed' => 0, 'intervals' => 0, 'resets' => 0];
        $source = (string)($report['source'] ?? 'pf_counters');
        if ($source !== 'pf_counters') {
            $out['error'] = 'Only pf rule counters are accepted (log-based counts depend on each rule\'s log setting)';
            return $out;
        }
        $nowTs = (int)($opts['now'] ?? time());
        $offset = is_numeric($report['agent_time'] ?? null) ? $nowTs - (int)$report['agent_time'] : 0;
        $run = ['now_ts' => $nowTs, 'now' => date('Y-m-d H:i:s', $nowTs),
                'boot' => is_numeric($report['boot_time'] ?? null) ? (string)(int)$report['boot_time'] : null,
                'loaded' => rule_usage_agent_time($report['ruleset_loaded_at'] ?? null, abs($offset) > 86400 * 365 ? 0 : $offset),
                'bits' => (int)($report['counter_bits'] ?? 64) === 32 ? 32 : 64];
        $map = array_key_exists('map', $opts) ? $opts['map'] : rule_usage_firewall_map($firewallId);
        [$sums, $un] = rule_usage_sum_records((array)($report['rules'] ?? []), $map);
        // One commit per report, not one per statement: a report is stored whole or not at all, and quickly (it runs
        // inside the check-in).
        $own = !db()->inTransaction() && db()->beginTransaction();
        try {
            rule_usage_store_report($firewallId, $sums, $un, $run, $map, $source, $out);
            if ($own) {
                db()->commit();
            }
        } catch (Throwable $e) {
            if ($own && db()->inTransaction()) {
                db()->rollBack();
            }
            throw $e;
        }
        $out['ok'] = true;
        return $out;
    }

    /** Store one summed report: every attributed rule, the labels that fit no single rule, and when it came. */
    function rule_usage_store_report(int $firewallId, array $sums, array $un, array $run, ?array $map, string $source, array &$out): void
    {
        $q = db()->prepare('SELECT * FROM rule_counter_state WHERE firewall_id = ?');
        $q->execute([$firewallId]);
        $states = array_column($q->fetchAll(PDO::FETCH_ASSOC), null, 'rule_key');
        $st = rule_usage_statements();
        foreach ($sums as $k => $v) {
            $out['attributed']++;
            $r = rule_usage_store($firewallId, $k, $v, $run, $map['revisions'][$k] ?? null, $states[$k] ?? null, $st);
            $out['intervals'] += $r['interval'] ? 1 : 0;
            $out['resets'] += $r['reset'] ? 1 : 0;
        }
        $addU = db()->prepare('INSERT INTO rule_usage_unattributed (firewall_id, day, label, reason, reports, last_packets) VALUES (?,?,?,?,1,?)
                               ON DUPLICATE KEY UPDATE reports = reports + 1, reason = VALUES(reason), last_packets = VALUES(last_packets)');
        foreach (array_slice($un, 0, 500, true) as $label => $u) {
            $addU->execute([$firewallId, substr($run['now'], 0, 10), (string)$label, $u['reason'], $u['packets']]);
            $out['unattributed']++;
        }
        db()->prepare('INSERT INTO rule_usage_sources (firewall_id, last_report_at, source, boot_id, ruleset_loaded_at, rules_reported, rules_attributed)
                       VALUES (?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE last_report_at = VALUES(last_report_at), source = VALUES(source), boot_id = VALUES(boot_id),
                       ruleset_loaded_at = VALUES(ruleset_loaded_at), rules_reported = VALUES(rules_reported), rules_attributed = VALUES(rules_attributed)')
            ->execute([$firewallId, $run['now'], $source, $run['boot'], $run['loaded'], count($sums) + count($un), count($sums)]);
    }

    /** A reported counter as an integer, or null when negative, fractional or beyond what is stored exactly (no evidence). */
    function rule_usage_counter($v): ?int
    {
        if (is_int($v)) {
            return $v >= 0 ? $v : null;
        }
        if (is_string($v) && ctype_digit($v) && strlen($v) <= 18) {
            return (int)$v;
        }
        return is_float($v) && $v >= 0 && $v < 9.0e18 && floor($v) === $v ? (int)$v : null;
    }

    /**
     * Sum records per rule (a rule on several interfaces or both address families is several pf rules); records that do
     * not resolve to exactly one rule, or carry malformed counters, are set aside as unattributed.
     * @return array{0:array<string,array{packets:int,bytes:?int}>, 1:array<string,array{reason:string,packets:int}>}
     */
    function rule_usage_sum_records(array $records, ?array $map): array
    {
        $sums = [];
        $un = [];
        foreach (array_slice($records, 0, RULE_USAGE_MAX_RULES_PER_REPORT) as $rec) {
            if (!is_array($rec)) {
                continue;
            }
            $p = rule_usage_counter($rec['packets'] ?? null);
            $b = array_key_exists('bytes', $rec) ? rule_usage_counter($rec['bytes']) : null;
            $res = rule_usage_resolve($rec, $map);
            if ($res['key'] === '' || $p === null) {
                $label = substr((string)preg_replace('/[^A-Za-z0-9:._-]/', '', (string)($rec['label'] ?? $rec['tracker'] ?? $rec['uuid'] ?? '?')), 0, 80) ?: '?';
                $un[$label] = ['reason' => $p === null ? 'bad_counter' : $res['reason'], 'packets' => (int)$p];
                continue;
            }
            $k = $res['key'];
            $prevBytes = $sums[$k]['bytes'] ?? 0;
            $sums[$k] = ['packets' => ($sums[$k]['packets'] ?? 0) + $p, 'bytes' => ($b === null || $prevBytes === null) ? null : $prevBytes + $b];
        }
        return [$sums, $un];
    }

    /**
     * Whether the rule set was loaded again after the previous sample. The load time is moved onto the manager clock, so it
     * shifts with every report's transfer time and with clock corrections: a reload is a clearly different time that is
     * also later than the previous sample.
     */
    function rule_usage_reloaded(array $prev, array $run): bool
    {
        if ($run['loaded'] === null || $prev['ruleset_loaded_at'] === null) {
            return false;
        }
        $loaded = strtotime($run['loaded']);
        return abs($loaded - strtotime((string)$prev['ruleset_loaded_at'])) > RULE_USAGE_TIME_JITTER_SECONDS
               && $loaded > strtotime((string)$prev['sampled_at']) - RULE_USAGE_TIME_JITTER_SECONDS;
    }

    /**
     * The increase since the previous sample: [packets, bytes, evidence, reset reason]. A reboot, a rule set reload or an
     * unexplained decrease is a reset (lower bound: only the count after it is known); one wrap of a 32-bit counter in the
     * same run is exact.
     */
    function rule_usage_delta(array $prev, array $v, array $run): array
    {
        $pp = (int)$prev['packets'];
        $pb = $prev['bytes'] !== null ? (int)$prev['bytes'] : null;
        $reason = null;
        if ($run['boot'] !== null && $prev['boot_id'] !== null && abs((int)$run['boot'] - (int)$prev['boot_id']) > RULE_USAGE_TIME_JITTER_SECONDS) {
            $reason = 'reboot';
        } elseif (rule_usage_reloaded($prev, $run)) {
            $reason = 'ruleset_reload';
        }
        $dp = $v['packets'] - $pp;
        $db = ($v['bytes'] !== null && $pb !== null) ? $v['bytes'] - $pb : null;
        $max = 2 ** 32;
        if ($reason === null && $dp < 0) {
            $wraps = $run['bits'] === 32 && $pp >= (int)($max * 0.75);
            $reason = $wraps ? null : 'counter_decrease';
            $dp = $max - $pp + $v['packets'];
            $db = $db !== null && $db < 0 ? $max - (int)$pb + (int)$v['bytes'] : $db;
        }
        if ($reason !== null) {
            return [$v['packets'], $v['bytes'], 'lower_bound', $reason];
        }
        // Bytes that went down while packets did not: no byte evidence for this interval.
        return [$dp, $db !== null && $db < 0 ? null : $db, 'exact', null];
    }

    /** The statements rule_usage_store() runs for every rule, prepared once per report. @return array<string, PDOStatement> */
    function rule_usage_statements(): array
    {
        return [
            'state' => db()->prepare('INSERT INTO rule_counter_state (firewall_id, rule_key, packets, bytes, sampled_at, ruleset_loaded_at, boot_id, segment_no)
                                      VALUES (?,?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE packets = VALUES(packets), bytes = VALUES(bytes),
                                      sampled_at = VALUES(sampled_at), ruleset_loaded_at = VALUES(ruleset_loaded_at), boot_id = VALUES(boot_id),
                                      segment_no = VALUES(segment_no)'),
            'last' => db()->prepare('SELECT * FROM rule_usage_intervals WHERE firewall_id = ? AND rule_key = ? ORDER BY period_end DESC, id DESC LIMIT 1'),
            'merge' => db()->prepare('UPDATE rule_usage_intervals SET period_end = ?, packets = packets + ?,
                                      bytes = CASE WHEN bytes IS NULL OR ? IS NULL THEN NULL ELSE bytes + ? END,
                                      first_hit_at = COALESCE(first_hit_at, ?), last_hit_at = COALESCE(?, last_hit_at) WHERE id = ?'),
            'add' => db()->prepare('INSERT INTO rule_usage_intervals (firewall_id, rule_key, revision, segment_no, period_start, period_end, packets, bytes, evidence,
                                    reset_reason, first_hit_at, last_hit_at, source) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)'),
        ];
    }

    /**
     * Fold one rule's sample into its state and intervals: a baseline on first sight, otherwise an interval (merged into the
     * previous one when contiguous, exact, same segment, revision and day). $prev is its stored state, null on first sight.
     * @param array<string, PDOStatement> $st rule_usage_statements()
     * @return array{interval:bool, reset:bool}
     */
    function rule_usage_store(int $firewallId, string $k, array $v, array $run, ?string $rev, ?array $prev, array $st): array
    {
        if ($prev === null) {
            // First sight: the baseline only. Traffic counted before OPNManager saw the rule is never placed in time.
            $st['state']->execute([$firewallId, $k, $v['packets'], $v['bytes'], $run['now'], $run['loaded'], $run['boot'], 1]);
            return ['interval' => false, 'reset' => false];
        }
        if (strtotime((string)$prev['sampled_at']) >= $run['now_ts']) {
            return ['interval' => false, 'reset' => false];   // out of order or repeated report: nothing new
        }
        [$dp, $db, $evidence, $reason] = rule_usage_delta($prev, $v, $run);
        $seg = (int)$prev['segment_no'] + ($reason !== null ? 1 : 0);
        $from = (string)$prev['sampled_at'];
        $st['last']->execute([$firewallId, $k]);
        $li = $st['last']->fetch(PDO::FETCH_ASSOC);
        $merge = $li && $evidence === 'exact' && $li['evidence'] === 'exact' && (string)$li['period_end'] === $from && (int)$li['segment_no'] === $seg
                 && (string)$li['revision'] === (string)$rev && substr((string)$li['period_start'], 0, 10) === substr($run['now'], 0, 10);
        $hit = $dp > 0 ? $run['now'] : null;
        if ($merge) {
            $st['merge']->execute([$run['now'], $dp, $db, $db, $hit, $hit, (int)$li['id']]);
        } else {
            $st['add']->execute([$firewallId, $k, $rev, $seg, $from, $run['now'], $dp, $db, $evidence, $reason, $hit, $hit, 'pf_counters']);
        }
        $st['state']->execute([$firewallId, $k, $v['packets'], $v['bytes'], $run['now'], $run['loaded'], $run['boot'], $seg]);
        return ['interval' => true, 'reset' => $reason !== null];
    }

    /** A window by preset (30/60/90/180/365 days back from now) or custom dates: [from, to] as 'Y-m-d H:i:s'. */
    function rule_usage_window_bounds(string $preset, string $customFrom = '', string $customTo = '', ?int $now = null): ?array
    {
        $now = $now ?? time();
        if (ctype_digit($preset) && in_array((int)$preset, RULE_USAGE_WINDOWS, true)) {
            return [date('Y-m-d H:i:s', $now - (int)$preset * 86400), date('Y-m-d H:i:s', $now)];
        }
        if ($preset === 'custom') {
            $f = DateTime::createFromFormat('!Y-m-d', $customFrom);
            $t = DateTime::createFromFormat('!Y-m-d', $customTo);
            if (!$f || !$t || $f->format('Y-m-d') !== $customFrom || $t->format('Y-m-d') !== $customTo || $f > $t) {
                return null;
            }
            $toTs = min($now, $t->getTimestamp() + 86400);
            if ($f->getTimestamp() >= $toTs || $toTs - $f->getTimestamp() > 3 * 366 * 86400) {
                return null;
            }
            return [$f->format('Y-m-d 00:00:00'), date('Y-m-d H:i:s', $toTs)];
        }
        return null;
    }

    /**
     * Usage of rules in a window, per rule key:
     *   status       hits | observed_zero | zero_in_covered (no hits in the covered part, gaps elsewhere) | no_evidence
     *   hits_min     packets certainly in the window; hits_max packets possibly in it (null when a lower bound is involved)
     *   bytes_min, covered_seconds, window_seconds, coverage (0..1), first_hit_at, last_hit_at, resets, segments, revisions
     * @param string[] $keys
     * @return array<string, array<string, mixed>>
     */
    function rule_usage_window(int $firewallId, array $keys, string $from, string $to): array
    {
        $fromTs = strtotime($from);
        $toTs = strtotime($to);
        $win = max(1, $toTs - $fromTs);
        $out = [];
        foreach ($keys as $k) {
            $out[$k] = ['status' => 'no_evidence', 'hits_min' => 0, 'hits_max' => 0, 'bytes_min' => 0, 'covered_seconds' => 0, 'window_seconds' => $win,
                        'coverage' => 0.0, 'first_hit_at' => null, 'last_hit_at' => null, 'resets' => 0, 'segments' => [], 'revisions' => [], 'lower_bound' => false];
        }
        if (!$keys) {
            return $out;
        }
        foreach (array_chunk(array_values($keys), 500) as $chunk) {
            $in = implode(',', array_fill(0, count($chunk), '?'));
            $q = db()->prepare("SELECT rule_key, revision, segment_no, period_start, period_end, packets, bytes, evidence, reset_reason, first_hit_at, last_hit_at
                                  FROM rule_usage_intervals WHERE firewall_id = ? AND rule_key IN ({$in}) AND period_end > ? AND period_start < ?
                                 ORDER BY period_start");
            $q->execute(array_merge([$firewallId], $chunk, [$from, $to]));
            foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $o = &$out[$r['rule_key']];
                $s = strtotime((string)$r['period_start']);
                $e = strtotime((string)$r['period_end']);
                $inside = $s >= $fromTs && $e <= $toTs;
                $pk = (int)$r['packets'];
                $o['segments'][(int)$r['segment_no']] = true;
                if ($r['revision'] !== null) {
                    $o['revisions'][(string)$r['revision']] = true;
                }
                if ($r['reset_reason'] !== null) {
                    $o['resets']++;
                }
                if ($r['evidence'] === 'exact') {
                    $o['covered_seconds'] += max(0, min($e, $toTs) - max($s, $fromTs));
                    if ($inside) {
                        $o['hits_min'] += $pk;
                        $o['bytes_min'] += (int)$r['bytes'];
                    }
                    if ($o['hits_max'] !== null) {
                        $o['hits_max'] += $pk;
                    }
                } else {
                    $o['lower_bound'] = true;
                    $o['hits_max'] = null;   // the traffic before the reset is unknown
                    if ($inside) {
                        $o['hits_min'] += $pk;
                        $o['bytes_min'] += (int)$r['bytes'];
                    }
                }
                foreach (['first_hit_at' => 'min', 'last_hit_at' => 'max'] as $f => $fn) {
                    $v = $r[$f];
                    if ($v !== null && strtotime((string)$v) > $fromTs && strtotime((string)$v) <= $toTs) {
                        $o[$f] = $o[$f] === null ? (string)$v : ($fn === 'min' ? min($o[$f], (string)$v) : max($o[$f], (string)$v));
                    }
                }
                unset($o);
            }
        }
        foreach ($out as $k => $o) {
            $o['coverage'] = round(min(1.0, $o['covered_seconds'] / $win), 4);
            if ($o['hits_min'] > 0) {
                $o['status'] = 'hits';
            } elseif ($o['hits_max'] === 0 && $o['covered_seconds'] >= $win - RULE_USAGE_ZERO_TOLERANCE_SECONDS) {
                $o['status'] = 'observed_zero';
            } elseif ($o['covered_seconds'] > 0) {
                $o['status'] = 'zero_in_covered';
            }
            $o['segments'] = count($o['segments']);
            $o['revisions'] = array_keys($o['revisions']);
            $out[$k] = $o;
        }
        return $out;
    }

    /**
     * Usage across an HA pair: per node, and combined. 'observed_zero' only when every node observed zero; hits on any
     * node are hits; otherwise the weakest evidence wins.
     * @param int[] $firewallIds
     */
    function rule_usage_window_nodes(array $firewallIds, array $keys, string $from, string $to): array
    {
        $per = [];
        foreach ($firewallIds as $fid) {
            $per[(int)$fid] = rule_usage_window((int)$fid, $keys, $from, $to);
        }
        $combined = [];
        foreach ($keys as $k) {
            $st = array_map(fn($p) => $p[$k]['status'], $per);
            $hits = array_sum(array_map(fn($p) => $p[$k]['hits_min'], $per));
            $status = $hits > 0 ? 'hits' : (count(array_unique($st)) === 1 && $st[array_key_first($st)] === 'observed_zero' ? 'observed_zero'
                     : (in_array('zero_in_covered', $st, true) || in_array('observed_zero', $st, true) ? 'zero_in_covered' : 'no_evidence'));
            $combined[$k] = ['status' => $status, 'hits_min' => $hits, 'nodes' => array_map(fn($p) => $p[$k]['status'], $per)];
        }
        return ['nodes' => $per, 'combined' => $combined];
    }

    /** The HA partner recorded for a firewall, or null. */
    function rule_usage_ha_peer(int $firewallId): ?int
    {
        $q = db()->prepare('SELECT ha_peer_firewall_id FROM firewalls WHERE id = ?');
        $q->execute([$firewallId]);
        $p = $q->fetchColumn();
        return $p ? (int)$p : null;
    }

    /**
     * When a filter rule was last seen matching traffic on this firewall, for its ownership record (rlc_last_use()).
     * The time is the end of the sample interval in which the counter grew, so the traffic came at or before it. Null
     * means no evidence (NAT rules have no counters of their own, or no agent reported any), never "unused".
     * @param string $ref a rule uuid or 'tracker:<n>'
     * @return array{at:string, source:string}|null
     */
    function rule_intel_last_use(int $firewallId, string $kind, string $ref): ?array
    {
        $key = $kind === 'filter' ? rule_usage_key(['native_id' => preg_replace('/^tracker:/', '', $ref)]) : '';
        if ($key === '') {
            return null;
        }
        $q = db()->prepare('SELECT last_hit_at, source FROM rule_usage_intervals
                             WHERE firewall_id = ? AND rule_key = ? AND last_hit_at IS NOT NULL ORDER BY last_hit_at DESC LIMIT 1');
        $q->execute([$firewallId, $key]);
        $r = $q->fetch(PDO::FETCH_ASSOC);
        return $r ? ['at' => (string)$r['last_hit_at'], 'source' => (string)$r['source']] : null;
    }

    /** Status words for pages. */
    function rule_usage_status_label(string $s): string
    {
        return ['hits' => 'used', 'observed_zero' => 'observed zero', 'zero_in_covered' => 'no hits where observed (gaps)', 'no_evidence' => 'no evidence'][$s] ?? $s;
    }

    /** Delete usage intervals and unattributed rows older than the retention period. */
    function rule_usage_prune(int $days = RULE_USAGE_RETENTION_DAYS): int
    {
        $days = max(400, $days);   // a 365-day window must stay answerable
        $n = db()->exec('DELETE FROM rule_usage_intervals WHERE period_end < NOW() - INTERVAL ' . (int)$days . ' DAY');
        db()->exec('DELETE FROM rule_usage_unattributed WHERE day < CURDATE() - INTERVAL ' . (int)$days . ' DAY');
        return (int)$n;
    }
}
