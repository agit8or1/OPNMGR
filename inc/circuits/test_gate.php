<?php
/**
 * Bandwidth-test policy per circuit (roadmap circuits.inventory, docs/CIRCUITS.md "Bandwidth tests").
 *
 * The existing speed test scheduling stays as it is (api/schedule_speedtest.php, on-demand buttons, test sites); every
 * one of those paths queues through speedtest_queue(), which asks circuit_test_gate() first. For a firewall linked to
 * an active circuit a test is refused unless, for EVERY such circuit:
 *   - the customer's consent is recorded (test_consent),
 *   - the local time (circuit time zone) is inside the test window, when one is set,
 *   - fewer than test_max_concurrent speed tests are in flight across the circuit's firewalls,
 *   - the estimated volume of this test fits in what is left of the monthly budget (test_budget_mb, local calendar
 *     month). Used volume = completed tests this month: (download + upload Mbps) x per-direction seconds / 8, plus an
 *     estimate for each test still in flight. The estimate for a new test uses the plan speeds, else the fastest of the
 *     last five results; with neither the test is refused (no budget can be checked).
 * A firewall that no circuit links keeps the behaviour it had before 3.151.0. Every decision on a linked firewall is
 * written to circuit_test_log with its reason.
 */

require_once __DIR__ . '/metrics.php';

if (!function_exists('circuit_test_in_window')) {
    /** Whether $now is inside the local test window. A window may cross midnight; its day is the day it opened. */
    function circuit_test_in_window(?string $from, ?string $to, ?string $days, string $tz, int $now): bool {
        if ($from === null || $from === '' || $to === null || $to === '') { return true; }
        $d = (new DateTimeImmutable('@' . $now))->setTimezone(report_tz($tz));
        $hms = $d->format('H:i:s');
        $allowed = ($days === null || $days === '') ? null : array_map('intval', explode(',', $days));
        $dayOk = fn(DateTimeImmutable $x) => $allowed === null || in_array((int)$x->format('w'), $allowed, true);
        if ($from < $to) { return $hms >= $from && $hms < $to && $dayOk($d); }
        if ($hms >= $from) { return $dayOk($d); }                 // evening part, opened today
        if ($hms < $to) { return $dayOk($d->modify('-1 day')); }   // after midnight, opened yesterday
        return false;
    }
}

if (!function_exists('circuit_test_estimate_mb')) {
    /** MB one test moves: (down + up Mbps) x seconds per direction / 8. Null when no speed is known. */
    function circuit_test_estimate_mb(?float $down, ?float $up, int $secondsPerDirection): ?float {
        if (!$down && !$up) { return null; }
        return round(((float)$down + (float)$up) * max(1, $secondsPerDirection) / 8, 2);
    }
}

if (!function_exists('circuit_test_decide')) {
    /**
     * The policy decision as a pure function of the circuit and measured facts.
     * @param array $f in_flight (int), used_mb (float), estimate_mb (?float), now (int)
     * @return array{allowed:bool, reason:string}
     */
    function circuit_test_decide(array $c, array $f): array {
        $no = fn(string $r) => ['allowed' => false, 'reason' => $r];
        if (empty($c['test_consent'])) { return $no('No consent for bandwidth tests is recorded for circuit ' . $c['name']); }
        if (!circuit_test_in_window($c['test_window_start'] ?? null, $c['test_window_end'] ?? null, $c['test_window_days'] ?? null, $c['timezone'] ?? 'UTC', (int)$f['now'])) {
            return $no('Outside the test window of circuit ' . $c['name'] . ' (' . substr((string)$c['test_window_start'], 0, 5) . '-' . substr((string)$c['test_window_end'], 0, 5) . ' ' . ($c['timezone'] ?? 'UTC') . ')');
        }
        if ((int)$f['in_flight'] >= max(1, (int)$c['test_max_concurrent'])) {
            return $no('Concurrency limit reached on circuit ' . $c['name'] . ' (' . (int)$f['in_flight'] . ' in flight, limit ' . max(1, (int)$c['test_max_concurrent']) . ')');
        }
        $budget = (float)$c['test_budget_mb'];
        if ($budget <= 0) { return $no('Circuit ' . $c['name'] . ' has no monthly test budget'); }
        if ($f['estimate_mb'] === null) { return $no('Cannot estimate the test volume on circuit ' . $c['name'] . ': record plan speeds'); }
        if ((float)$f['used_mb'] + (float)$f['estimate_mb'] > $budget) {
            return $no(sprintf('Monthly test budget of circuit %s would be exceeded (%.0f MB used + %.0f MB estimated > %.0f MB)', $c['name'], $f['used_mb'], $f['estimate_mb'], $budget));
        }
        return ['allowed' => true, 'reason' => sprintf('Allowed: %.0f MB used + %.0f MB estimated of %.0f MB', $f['used_mb'], $f['estimate_mb'], $budget)];
    }
}

if (!function_exists('circuit_test_facts')) {
    /** Measured facts for one circuit: tests in flight, volume used this local month, estimate for the next test. */
    function circuit_test_facts(array $c, int $now, int $secondsPerDirection): array {
        $s = db()->prepare('SELECT firewall_id FROM circuit_links WHERE circuit_id = ?');
        $s->execute([(int)$c['id']]);
        $fws = array_map('intval', $s->fetchAll(PDO::FETCH_COLUMN)) ?: [0];
        $ph = implode(',', array_fill(0, count($fws), '?'));
        $q = db()->prepare("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id IN ($ph) AND command_type = 'speedtest'
                             AND status IN ('pending','sent') AND created_at > DATE_SUB(NOW(), INTERVAL 30 MINUTE)");
        $q->execute($fws);
        $inFlight = (int)$q->fetchColumn();
        $m = (new DateTimeImmutable('@' . $now))->setTimezone(report_tz($c['timezone'] ?? 'UTC'));
        $monthStart = $m->setDate((int)$m->format('Y'), (int)$m->format('n'), 1)->setTime(0, 0)->getTimestamp();
        $q = db()->prepare("SELECT download_speed, upload_speed, test_duration FROM bandwidth_tests WHERE firewall_id IN ($ph)
                             AND test_status = 'completed' AND tested_at >= FROM_UNIXTIME(?) AND tested_at < FROM_UNIXTIME(?)");
        $q->execute([...$fws, $monthStart, $now + 1]);
        $used = 0.0;
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $sec = $r['test_duration'] ? max(1, intdiv((int)$r['test_duration'], 2)) : $secondsPerDirection;
            $used += (float)circuit_test_estimate_mb((float)$r['download_speed'], (float)$r['upload_speed'], $sec);
        }
        $est = circuit_test_estimate_mb($c['plan_down_mbps'] !== null ? (float)$c['plan_down_mbps'] : null,
                                        $c['plan_up_mbps'] !== null ? (float)$c['plan_up_mbps'] : null, $secondsPerDirection);
        if ($est === null) {
            $q = db()->prepare("SELECT MAX(download_speed), MAX(upload_speed) FROM (SELECT download_speed, upload_speed FROM bandwidth_tests
                                 WHERE firewall_id IN ($ph) AND test_status = 'completed' ORDER BY tested_at DESC LIMIT 5) t");
            $q->execute($fws);
            [$d, $u] = $q->fetch(PDO::FETCH_NUM);
            $est = circuit_test_estimate_mb($d !== null ? (float)$d : null, $u !== null ? (float)$u : null, $secondsPerDirection);
        }
        $used += $inFlight * (float)$est;   // tests already queued count against the budget
        return ['in_flight' => $inFlight, 'used_mb' => round($used, 2), 'estimate_mb' => $est, 'now' => $now];
    }
}

if (!function_exists('circuit_test_gate')) {
    /**
     * May a speed test be queued on this firewall now? Allowed when no active circuit links it; otherwise every linked
     * circuit must allow it. Each decision is logged.
     * @return array{allowed:bool, reason:string, circuits:int}
     */
    function circuit_test_gate(int $firewallId, ?int $now = null, int $secondsPerDirection = 10): array {
        $now ??= time();
        try {
            $s = db()->prepare('SELECT c.*, COALESCE(NULLIF(s.timezone, \'\'), NULLIF(cu.timezone, \'\'), \'UTC\') AS timezone
                                  FROM circuit_links l JOIN circuits c ON c.id = l.circuit_id JOIN customers cu ON cu.id = c.customer_id
                                  LEFT JOIN sites s ON s.id = c.site_id
                                 WHERE l.firewall_id = ? AND c.is_active = 1 ORDER BY c.id');
            $s->execute([$firewallId]);
            $circuits = $s->fetchAll(PDO::FETCH_ASSOC);
        } catch (PDOException $e) {
            if ($e->getCode() === '42S02') { return ['allowed' => true, 'reason' => 'circuit tables not installed', 'circuits' => 0]; }
            return ['allowed' => false, 'reason' => 'Circuit test policy could not be read', 'circuits' => 0];
        }
        $verdict = ['allowed' => true, 'reason' => 'No circuit is linked to this firewall', 'circuits' => count($circuits)];
        foreach ($circuits as $c) {
            $f = circuit_test_facts($c, $now, $secondsPerDirection);
            $d = circuit_test_decide($c, $f);
            db()->prepare('INSERT INTO circuit_test_log (circuit_id, firewall_id, verdict, reason, estimated_mb, used_mb) VALUES (?,?,?,?,?,?)')
                ->execute([(int)$c['id'], $firewallId, $d['allowed'] ? 'allowed' : 'refused', mb_substr($d['reason'], 0, 255), $f['estimate_mb'], $f['used_mb']]);
            if (!$d['allowed']) { return ['allowed' => false, 'reason' => $d['reason'], 'circuits' => count($circuits)]; }
            $verdict['reason'] = $d['reason'];
        }
        return $verdict;
    }
}
