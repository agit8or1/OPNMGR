#!/usr/bin/env php
<?php

require_once __DIR__ . '/../inc/cli_guard.php';
opnmgr_block_direct_web_access(__FILE__);

/**
 * Alert evaluator.
 *
 * Runs every few minutes. For each condition it asserts the current truth:
 * alert_raise() while the condition holds, alert_resolve() when it clears.
 * Both are idempotent, so running this more often produces the same incidents,
 * not more of them.
 *
 * This is the only place that decides whether something is wrong. Notification
 * is a separate pass at the end, so suppression during maintenance never loses
 * the detection.
 *
 * Usage:
 *   php cron/evaluate_alerts.php [--dry-run] [--verbose]
 *
 * @since 3.15.0
 */

require_once __DIR__ . '/../inc/bootstrap_agent.php';
require_once __DIR__ . '/../inc/cron_runs.php';

// Report this run - start, outcome and duration - so the scheduled jobs
// page shows what happened instead of the invented rows it used to carry.
// Recording never blocks the job: every failure inside is logged and swallowed.
cron_run_begin('evaluate_alerts');
require_once __DIR__ . '/../inc/alerting.php';
require_once __DIR__ . '/../inc/maintenance.php';
require_once __DIR__ . '/../inc/firewall_health.php';
require_once __DIR__ . '/../inc/alerts.php';
require_once __DIR__ . '/../inc/config_restore.php';
require_once __DIR__ . '/../inc/alert_policy.php';
require_once __DIR__ . '/../inc/integrations/events.php'; // integration_legacy_email_owner()
require_once __DIR__ . '/../inc/pushover.php';

$dryRun  = in_array('--dry-run', $argv, true);
$verbose = in_array('--verbose', $argv, true) || $dryRun;

$raised = 0;
$suppressed = 0;   // conditions a policy declined to raise
$resolved = 0;

function say(string $msg): void {
    global $verbose;
    if ($verbose) {
        echo date('Y-m-d H:i:s') . '  ' . $msg . "\n";
    }
}

/** Raise unless this is a dry run. */
function raise(string $type, array $opts): void {
    global $dryRun, $raised, $suppressed;

    // Policy is enforced here rather than at each condition, because this is the
    // one place every condition passes through and a new condition therefore
    // cannot forget to honour it.
    $fwId = isset($opts['firewall_id']) ? (int) $opts['firewall_id'] : null;
    $key  = $opts['object_key'] ?? null;

    if (!alert_policy_allows($type, $fwId, $key)) {
        $suppressed++;
        say(sprintf('MUTED  %-22s fw=%s %s', $type, $fwId ?? '-', $key ?? ''));
        // Muting must also close what is already open. Otherwise silencing a
        // condition leaves its incident open forever: nothing re-raises it, so
        // nothing resolves it, and it sits in the open count and against the
        // notification repeat limit for good.
        if (!$dryRun && $fwId !== null) {
            resolve($type, $fwId, $key, 'muted by alert policy');
        }
        return;
    }

    $raised++;
    say(sprintf('RAISE  %-22s fw=%s %s', $type, $opts['firewall_id'] ?? '-', $opts['title'] ?? ''));
    if (!$dryRun) {
        alert_raise($type, $opts);
        eval_open_add($fwId, $type, $key === null ? null : substr((string)$key, 0, 128));
    }
}

/*
 * Active incidents of the firewall being evaluated (performance review 2026-12-15, docs/PERFORMANCE.md).
 *
 * Every healthy object resolves its conditions on every run, and alert_resolve() looks the incident up by its dedupe
 * key each time: 43,000 lookups per run for 1,000 firewalls, nearly all finding nothing. The active keys of the
 * firewall are read once (one range read on the unique dedupe_key index, the same rows alert_resolve() would find),
 * and resolve() skips keys that have no active incident. Keys raised during the evaluation are added. Anything not
 * covered (other firewalls, fleet-wide conditions) goes to alert_resolve() as before.
 */
$EVAL_OPEN = ['fw' => null, 'keys' => []];

function eval_open_load(?int $fwId): void {
    global $EVAL_OPEN;
    $EVAL_OPEN = ['fw' => null, 'keys' => []];
    if ($fwId === null) {
        return;
    }
    try {
        $s = db()->prepare('SELECT dedupe_key FROM alert_incidents WHERE dedupe_key LIKE ?');
        $s->execute([$fwId . '|%']);
        $EVAL_OPEN = ['fw' => $fwId, 'keys' => array_fill_keys($s->fetchAll(PDO::FETCH_COLUMN), true)];
    } catch (Throwable $e) {
        // Unknown: every resolve() asks alert_resolve(), as before.
        error_log('OPNMGR: could not read active incidents of firewall #' . $fwId . ': ' . $e->getMessage());
    }
}

function eval_open_add(?int $fwId, string $type, ?string $key): void {
    global $EVAL_OPEN;
    if ($fwId !== null && $EVAL_OPEN['fw'] === $fwId) {
        $EVAL_OPEN['keys'][alert_dedupe_key($fwId, $type, $key)] = true;
    }
}

/** False only when the key is known to have no active incident. */
function eval_open_may_exist(?int $fwId, string $type, ?string $key): bool {
    global $EVAL_OPEN;
    if ($fwId === null || $EVAL_OPEN['fw'] !== $fwId) {
        return true;
    }
    return isset($EVAL_OPEN['keys'][alert_dedupe_key($fwId, $type, $key)]);
}

/** Resolve unless this is a dry run. */
/**
 * Close open incidents whose object is no longer reported at all.
 *
 * Each condition below resolves by iterating what the agent currently reports,
 * so an object that disappears is never visited and its incident stays open
 * forever - still counting toward the notification repeat limit. Services are
 * the clearest case: health_ingest_services() deletes rows the agent stops
 * reporting, precisely so a stale row cannot linger, and the incident it raised
 * then outlived the row that justified it.
 *
 * Eight `service.stopped` incidents were open for services no longer present on
 * either firewall, and they mailed out the moment SMTP started working again.
 *
 * @param array<int,string> $seen object_keys reported in this evaluation
 */
function resolve_vanished(string $type, int $fwId, array $seen, string $reason = 'no longer reported'): void {
    try {
        $stmt = db()->prepare(
            "SELECT object_key FROM alert_incidents
              WHERE alert_type = ? AND firewall_id = ? AND status = 'open'
                AND object_key IS NOT NULL AND object_key <> ''"
        );
        $stmt->execute([$type, $fwId]);
        foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $key) {
            if (!in_array((string)$key, $seen, true)) {
                resolve($type, $fwId, (string)$key, $reason);
            }
        }
    } catch (Throwable $e) {
        error_log('OPNMGR: could not sweep vanished ' . $type . ' incidents: ' . $e->getMessage());
    }
}

function resolve(string $type, ?int $fwId, ?string $key = null, string $reason = 'condition cleared'): void {
    global $dryRun, $resolved;
    if ($dryRun) {
        return;
    }
    if (!eval_open_may_exist($fwId, $type, $key)) {
        return;
    }
    if (alert_resolve($type, $fwId, $key, $reason)) {
        $resolved++;
        say(sprintf('RESOLVE %-21s fw=%s %s', $type, $fwId ?? '-', $key ?? ''));
    }
}

say('Alert evaluation starting' . ($dryRun ? ' [dry run]' : ''));

// Keep window statuses accurate before anything consults them, and drop any
// cached lookups from a previous pass in this process.
maintenance_reset_cache();
$mw = maintenance_refresh_statuses();
if ($mw['activated'] || $mw['completed']) {
    say("Maintenance windows: {$mw['activated']} activated, {$mw['completed']} completed");
}

// Advance any in-flight restores before evaluating health, so a firewall that
// has just come back is not also reported as offline.
$rr = restore_reconcile();
if ($rr['verified'] || $rr['failed']) {
    say(sprintf('Restores: %d verified, %d failed verification', $rr['verified'], $rr['failed']));
}

$thresholds = health_thresholds();
$cpuLimit   = (float)alert_setting('alert_cpu_threshold', 90);
$memLimit   = (float)alert_setting('alert_memory_threshold', 90);
$diskLimit  = (float)alert_setting('alert_disk_threshold', 90);
$sustained  = (int)alert_setting('alert_sustained_minutes', 15);
$minAgent   = (string)alert_setting('alert_agent_min_version', '1.5.0');

$firewalls = db()->query(
    'SELECT id, hostname, status, last_checkin, alerts_enabled, offline_alert_threshold,
            agent_version, agent_flavor, agent_auth_failures, carp_enabled, carp_state,
            last_backup_status, last_backup_error,
            TIMESTAMPDIFF(SECOND, last_checkin, NOW()) AS seconds_since_checkin
       FROM firewalls'
)->fetchAll(PDO::FETCH_ASSOC);

say('Evaluating ' . count($firewalls) . ' firewall(s)');

// "Tunnel down" policy needs each tunnel's role (inc/vpn/alerts.php). Fill the role cache for every firewall with a
// tunnel that is not up in a fixed number of statements, instead of collecting each of those firewalls one by one
// when its tunnel is evaluated (performance review 2026-12-15).
try {
    require_once __DIR__ . '/../inc/vpn/alerts.php';
    vpn_alert_roles_prefetch(array_map('intval', db()->query(
        "SELECT DISTINCT firewall_id FROM firewall_vpn_tunnels WHERE enabled = 1 AND LOWER(status) NOT IN ('up','connected','idle')"
    )->fetchAll(PDO::FETCH_COLUMN)));
} catch (Throwable $e) {
    error_log('OPNMGR: VPN role prefetch failed: ' . $e->getMessage());
}

foreach ($firewalls as $fw) {
    $id = (int)$fw['id'];
    $host = $fw['hostname'];

    // A firewall with alerting switched off is still evaluated for display
    // elsewhere, but produces no incidents.
    if ((int)$fw['alerts_enabled'] !== 1) {
        continue;
    }
    if (!$dryRun) {
        eval_open_load($id);
    }

    // --- offline ------------------------------------------------------------
    $threshold = max(60, (int)$fw['offline_alert_threshold']);
    $silent    = $fw['last_checkin'] === null ? null : (int)$fw['seconds_since_checkin'];

    if ($silent !== null && $silent > $threshold) {
        raise('firewall.offline', [
            'firewall_id' => $id,
            'title'       => sprintf('%s has not checked in for %d minutes', $host, (int)round($silent / 60)),
            'detail'      => sprintf('Last check-in %s. Alert threshold is %d minutes.',
                                     $fw['last_checkin'], (int)round($threshold / 60)),
            'metadata'    => ['seconds_since_checkin' => $silent],
        ]);
    } else {
        resolve('firewall.offline', $id, null, 'firewall is checking in again');
    }

    // Everything below depends on the agent having reported recently; stale
    // health from an offline firewall should not generate its own incidents.
    $stale = $silent === null || $silent > 3600;

    // --- gateways -----------------------------------------------------------
    $gws = db()->prepare('SELECT * FROM firewall_gateways WHERE firewall_id = ?');
    $gws->execute([$id]);
    foreach ($gws->fetchAll(PDO::FETCH_ASSOC) as $gw) {
        $name = $gw['name'];
        $sev  = health_gateway_severity($gw);

        if (!$stale && $sev === 'critical') {
            raise('gateway.down', [
                'firewall_id' => $id, 'object_key' => $name,
                'title'  => sprintf('Gateway %s is down on %s', $name, $host),
                'detail' => sprintf('Status %s, loss %s%%', $gw['status'], $gw['loss_percent'] ?? '?'),
                'metadata' => array_filter([
                    'gateway'      => $name,
                    'address'      => $gw['address'] ?? null,
                    'monitor_ip'   => $gw['monitor'] ?? null,
                    'interface'    => $gw['interface'] ?? null,
                    'latency_ms'   => $gw['latency_ms'] ?? null,
                    'loss_percent' => $gw['loss_percent'] ?? null,
                ], static fn($v) => $v !== null && $v !== ''),
            ]);
            resolve('gateway.degraded', $id, $name, 'superseded by gateway down');
        } elseif (!$stale && $sev === 'warning') {
            raise('gateway.degraded', [
                'firewall_id' => $id, 'object_key' => $name,
                'title'  => sprintf('Gateway %s is degraded on %s', $name, $host),
                'detail' => sprintf('Latency %s ms, loss %s%% (thresholds %s ms / %s%%)',
                                    $gw['latency_ms'] ?? '?', $gw['loss_percent'] ?? '?',
                                    $thresholds['gw_latency'], $thresholds['gw_loss']),
                // Only firewall.offline recorded any metadata, so every other
                // incident reached the page with nothing to inspect: no address,
                // no interface, nothing to act on but the title.
                'metadata' => array_filter([
                    'gateway'      => $name,
                    'address'      => $gw['address'] ?? null,
                    'monitor_ip'   => $gw['monitor'] ?? null,
                    'interface'    => $gw['interface'] ?? null,
                    'latency_ms'   => $gw['latency_ms'] ?? null,
                    'loss_percent' => $gw['loss_percent'] ?? null,
                ], static fn($v) => $v !== null && $v !== ''),
            ]);
            resolve('gateway.down', $id, $name, 'gateway is no longer down');
        } else {
            resolve('gateway.down', $id, $name, 'gateway recovered');
            resolve('gateway.degraded', $id, $name, 'gateway recovered');
        }
    }

    // --- VPN ----------------------------------------------------------------
    $vpns = db()->prepare('SELECT * FROM firewall_vpn_tunnels WHERE firewall_id = ? AND enabled = 1');
    $vpns->execute([$id]);
    $seenTunnels = [];
    foreach ($vpns->fetchAll(PDO::FETCH_ASSOC) as $t) {
        $key = $t['vpn_type'] . '/' . $t['name'];
        $seenTunnels[] = $key;
        // idle is a WireGuard peer that has simply had nothing to send. It is
        // not a fault, and treating it as one raised an incident for every
        // quiet phone and laptop, which the next packet resolved minutes later.
        // health_wireguard_status() is where that line is drawn, at ingest.
        $up  = in_array(strtolower((string)$t['status']), ['up', 'connected', 'idle'], true);

        if (!$stale && !$up) {
            raise('vpn.down', [
                'firewall_id' => $id, 'object_key' => $key,
                'title'  => sprintf('%s tunnel %s is down on %s', ucfirst($t['vpn_type']), $t['name'], $host),
                'detail' => sprintf(
                    'Status %s. Peer %s.%s',
                    $t['status'],
                    $t['peer'] ?: 'unknown',
                    $t['latest_handshake']
                        ? sprintf(' Last handshake %s.', $t['latest_handshake'])
                        : ' No handshake has ever been recorded.'
                ),
                // The endpoint is the address involved, and the last handshake
                // says when it was last working - both are what you want in
                // front of you when the incident opens.
                'metadata' => array_filter([
                    'tunnel'           => $t['name'] ?? null,
                    'vpn_type'         => $t['vpn_type'] ?? null,
                    'peer'             => $t['peer'] ?? null,
                    'endpoint'         => $t['endpoint'] ?? null,
                    'status'           => $t['status'] ?? null,
                    'latest_handshake' => $t['latest_handshake'] ?? null,
                    'connected_since'  => $t['connected_since'] ?? null,
                ], static fn($v) => $v !== null && $v !== ''),
            ]);
        } else {
            resolve('vpn.down', $id, $key, 'tunnel is up');
        }
    }
    // A tunnel that has been deleted or disabled stops being reported, and its
    // incident would otherwise stay open against a tunnel that no longer exists.
    if (!$stale) {
        resolve_vanished('vpn.down', $id, $seenTunnels, 'tunnel is no longer reported');
    }

    // --- CARP ---------------------------------------------------------------
    if (!$stale && (int)$fw['carp_enabled'] === 1 && $fw['carp_state'] === 'INIT') {
        raise('carp.fault', [
            'firewall_id' => $id,
            'title'  => sprintf('CARP on %s is not settled', $host),
            'detail' => 'One or more virtual IPs are in INIT rather than MASTER or BACKUP.',
        ]);
    } else {
        resolve('carp.fault', $id, null, 'CARP has settled');
    }
    // Split brain: both members of the pair MASTER for the same VHID. Raised on
    // the lower-numbered member only, so a pair produces one incident per VHID.
    $seenSplit = [];
    if (!$stale && (int)$fw['carp_enabled'] === 1) {
        foreach (carp_split_brain($id) as $sb) {
            if ($sb['peer_id'] < $id) {
                continue;
            }
            $key = 'split:' . $sb['vhid'];
            $seenSplit[] = $key;
            raise('carp.fault', [
                'firewall_id' => $id,
                'object_key'  => $key,
                'title'  => sprintf('CARP split brain on %s: VHID %s is MASTER on both members', $host, $sb['vhid']),
                'detail' => sprintf('Both %s and its HA partner (firewall #%d) report MASTER for VHID %s%s. Check the pfsync/CARP link between them.',
                    $host, $sb['peer_id'], $sb['vhid'], $sb['address'] ? ' (' . $sb['address'] . ')' : ''),
            ]);
        }
    }
    if (!$stale) {
        $openSplit = db()->prepare("SELECT object_key FROM alert_incidents WHERE alert_type = 'carp.fault' AND firewall_id = ? AND status = 'open' AND object_key LIKE 'split:%'");
        $openSplit->execute([$id]);
        foreach ($openSplit->fetchAll(PDO::FETCH_COLUMN) as $k) {
            if (!in_array($k, $seenSplit, true)) {
                resolve('carp.fault', $id, (string)$k, 'only one member is MASTER');
            }
        }
    }

    // --- services -----------------------------------------------------------
    $svcs = db()->prepare('SELECT * FROM firewall_services WHERE firewall_id = ? AND enabled = 1');
    $svcs->execute([$id]);
    $seenServices = [];
    foreach ($svcs->fetchAll(PDO::FETCH_ASSOC) as $svc) {
        $seenServices[] = (string)$svc['name'];
        if (!$stale && (int)$svc['running'] === 0) {
            raise('service.stopped', [
                'firewall_id' => $id, 'object_key' => $svc['name'],
                'title'  => sprintf('Service %s is stopped on %s', $svc['name'], $host),
                'detail' => $svc['description'] ?: null,
                'metadata' => array_filter([
                    'service'     => $svc['name'] ?? null,
                    'description' => $svc['description'] ?? null,
                    'status'      => $svc['status'] ?? null,
                ], static fn($v) => $v !== null && $v !== ''),
            ]);
        } else {
            resolve('service.stopped', $id, $svc['name'], 'service is running');
        }
    }
    // A service the agent has stopped reporting - disabled, or removed with the
    // package - leaves no row to iterate, so without this its incident never
    // closes.
    if (!$stale) {
        resolve_vanished('service.stopped', $id, $seenServices, 'service is no longer reported');
    }

    // --- certificates -------------------------------------------------------
    $certs = db()->prepare(
        'SELECT * FROM firewall_certificates WHERE firewall_id = ? AND days_remaining IS NOT NULL'
    );
    $certs->execute([$id]);
    foreach ($certs->fetchAll(PDO::FETCH_ASSOC) as $cert) {
        $days = (int)$cert['days_remaining'];
        $name = $cert['name'] ?: $cert['refid'];

        // OPNsense keeps every certificate ever created, including the
        // self-signed one from install and anything ACME has superseded. An
        // expiring leftover is not an incident: on 2026-09-17 one raised a
        // CRITICAL "expires in 4 days" while the certificate the GUI was
        // actually serving had 89.
        //
        // Only suppress when the agent positively reports the certificate as
        // unused. NULL means an agent too old to say, and silently dropping
        // certificate alerts for those firewalls would be worse than the noise.
        if (!health_cert_in_use($cert)) {   // "no" (or 0/false/unused), never NULL; see health_cert_in_use()
            resolve('cert.expiring', $id, $cert['refid'], 'certificate is not in use');
            resolve('cert.expired', $id, $cert['refid'], 'certificate is not in use');
            continue;
        }

        if ($days < 0) {
            raise('cert.expired', [
                'firewall_id' => $id, 'object_key' => $cert['refid'],
                'title'  => sprintf('Certificate %s on %s expired %d days ago', $name, $host, abs($days)),
                'detail' => sprintf('Issuer %s, expired %s', $cert['issuer'] ?: 'unknown', $cert['not_after']),
            ]);
            resolve('cert.expiring', $id, $cert['refid'], 'certificate has now expired');
        } elseif ($days <= $thresholds['cert_medium']) {
            raise('cert.expiring', [
                'firewall_id' => $id, 'object_key' => $cert['refid'],
                'severity' => $days <= $thresholds['cert_critical'] ? 'critical' : 'warning',
                'title'  => sprintf('Certificate %s on %s expires in %d days', $name, $host, $days),
                'detail' => sprintf('Issuer %s, expires %s', $cert['issuer'] ?: 'unknown', $cert['not_after']),
            ]);
        } else {
            resolve('cert.expiring', $id, $cert['refid'], 'certificate renewed or no longer near expiry');
            resolve('cert.expired', $id, $cert['refid'], 'certificate renewed');
        }
    }

    // --- sustained resource pressure ----------------------------------------
    // "Sustained" matters: a single spike during a backup is not an incident.
    $stats = db()->prepare(
        'SELECT AVG(memory_percent) AS mem, AVG(disk_percent) AS disk,
                AVG(cpu_load_5min) AS cpu, COUNT(*) AS samples
           FROM firewall_system_stats
          WHERE firewall_id = ? AND recorded_at >= (NOW() - INTERVAL ? MINUTE)'
    );
    $stats->execute([$id, $sustained]);
    $s = $stats->fetch(PDO::FETCH_ASSOC);

    // --- circuit quality: slow speed tests and sustained latency ---------------
    //
    // Both stay silent until someone sets a threshold for this firewall: see
    // alert_policy_is_opt_in(). Neither has a defensible global default.

    $slowLimit = alert_policy_opt_in_threshold('speedtest.slow', $id);
    if ($slowLimit !== null) {
        // Only a recent test says anything about the circuit now. This
        // installation's speedtest data stopped in December and an average taken
        // over all of it would be reporting on a circuit as it was nine months
        // ago.
        $st = db()->prepare(
            'SELECT download_mbps, upload_mbps, test_date
               FROM firewall_speedtest
              WHERE firewall_id = ? AND test_date >= (NOW() - INTERVAL 7 DAY)
              ORDER BY test_date DESC LIMIT 1'
        );
        $st->execute([$id]);
        $test = $st->fetch(PDO::FETCH_ASSOC);

        if (!$test) {
            // No recent test is not a slow circuit. Saying nothing is correct;
            // an alert here would be about the collector, not the link.
            resolve('speedtest.slow', $id, null, 'no speed test in the last 7 days');
        } elseif ((float) $test['download_mbps'] < $slowLimit) {
            raise('speedtest.slow', [
                'firewall_id' => $id,
                'severity' => 'warning',
                'title'  => sprintf('%s measured %.0f Mbit/s down, below %.0f',
                                    $host, (float) $test['download_mbps'], $slowLimit),
                'detail' => sprintf('Up %.0f Mbit/s, tested %s.',
                                    (float) $test['upload_mbps'], $test['test_date']),
            ]);
        } else {
            resolve('speedtest.slow', $id, null, 'speed back above threshold');
        }
    }

    $latencyLimit = alert_policy_opt_in_threshold('latency.high', $id);
    if ($latencyLimit !== null) {
        // Averaged, for the same reason CPU and memory are: one spike during a
        // backup is not an incident. A circuit is bad when it is bad for a while.
        $lat = db()->prepare(
            'SELECT AVG(latency_ms) AS avg_ms, MAX(latency_ms) AS max_ms, COUNT(*) AS samples
               FROM firewall_latency
              WHERE firewall_id = ? AND measured_at >= (NOW() - INTERVAL ? MINUTE)'
        );
        $lat->execute([$id, $sustained]);
        $l = $lat->fetch(PDO::FETCH_ASSOC);

        if ($l && (int) $l['samples'] >= 3) {
            if ((float) $l['avg_ms'] >= $latencyLimit) {
                raise('latency.high', [
                    'firewall_id' => $id,
                    'severity' => 'warning',
                    'title'  => sprintf('%s averaged %.0f ms over %d minutes, above %.0f',
                                        $host, (float) $l['avg_ms'], $sustained, $latencyLimit),
                    'detail' => sprintf('Peak %.0f ms across %d samples.',
                                        (float) $l['max_ms'], (int) $l['samples']),
                ]);
            } else {
                resolve('latency.high', $id, null, 'latency back below threshold');
            }
        }
    }

    if ($s && (int)$s['samples'] >= 2) {
        foreach ([
            ['memory.high', (float)$s['mem'],  $memLimit,  'Memory'],
            ['disk.high',   (float)$s['disk'], $diskLimit, 'Disk'],
        ] as [$type, $value, $limit, $label]) {
            if ($value >= $limit) {
                raise($type, [
                    'firewall_id' => $id,
                    'title'  => sprintf('%s on %s averaged %.0f%% over %d minutes', $label, $host, $value, $sustained),
                    'detail' => sprintf('Threshold %.0f%%, %d samples.', $limit, (int)$s['samples']),
                ]);
            } else {
                resolve($type, $id, null, 'usage back below threshold');
            }
        }

        if ($s['cpu'] !== null && (float)$s['cpu'] >= $cpuLimit) {
            raise('cpu.high', [
                'firewall_id' => $id,
                'title'  => sprintf('CPU load on %s averaged %.2f over %d minutes', $host, (float)$s['cpu'], $sustained),
                'detail' => sprintf('Threshold %.0f.', $cpuLimit),
            ]);
        } else {
            resolve('cpu.high', $id, null, 'CPU load back below threshold');
        }
    }

    // --- blocked-traffic surge (3.112.0, opt-in) ----------------------------
    // Packets blocked today by OPNManager-managed block rules (agent 1.9.0+ block telemetry). Silent unless a
    // threshold has been set for this firewall, its customer or the fleet.
    $surgeLimit = alert_policy_opt_in_threshold('security.blocked_surge', $id);
    if ($surgeLimit !== null) {
        try {
            $bq = db()->prepare('SELECT COALESCE(SUM(packets), 0) FROM firewall_block_daily WHERE firewall_id = ? AND day = CURDATE()');
            $bq->execute([$id]);
            $blockedToday = (int)$bq->fetchColumn();
            if ($blockedToday >= $surgeLimit) {
                raise('security.blocked_surge', [
                    'firewall_id' => $id,
                    'title'  => sprintf('%s blocked %s packets today', $host, number_format($blockedToday)),
                    'detail' => sprintf('Threshold %s packets per day, managed block rules only.', number_format($surgeLimit)),
                ]);
            } else {
                resolve('security.blocked_surge', $id, null, 'blocked traffic back below threshold');
            }
        } catch (Throwable $e) {
            error_log('evaluate_alerts: blocked surge for firewall ' . $id . ': ' . $e->getMessage());
        }
    }

    // --- vulnerable packages (secmon.firewall_cve, opt-in) ------------------
    // Installed packages with a published advisory, from the agent's pkg audit (1.9.4+). Silent unless a threshold
    // (number of vulnerable packages) has been set; a firewall that has never reported an audit is left alone.
    $vulnLimit = alert_policy_opt_in_threshold('security.vulnerable_packages', $id);
    if ($vulnLimit !== null) {
        try {
            require_once __DIR__ . '/../inc/firewall_vulns.php';
            $vs = vulns_summary([$id])[$id];
            if ($vs['reported'] && $vs['packages'] >= max(1, $vulnLimit)) {
                raise('security.vulnerable_packages', [
                    'firewall_id' => $id,
                    'title'  => sprintf('%s has %d vulnerable package%s', $host, $vs['packages'], $vs['packages'] === 1 ? '' : 's'),
                    'detail' => sprintf('%s. %d advisories, %d CVEs (pkg audit, checked %s).', implode(', ', array_slice($vs['names'], 0, 10)),
                                        $vs['advisories'], $vs['cves'], (string)$vs['checked_at']),
                ]);
            } elseif ($vs['reported']) {
                resolve('security.vulnerable_packages', $id, null, 'no longer above the vulnerable package threshold');
            }
        } catch (Throwable $e) {
            error_log('evaluate_alerts: vulnerable packages for firewall ' . $id . ': ' . $e->getMessage());
        }
    }

    // --- known exploited vulnerabilities (3.131.0, opt-in) -----------------------
    // A reported CVE is in the CISA KEV catalog (inc/cve_intel.php). Silent unless a threshold (number of such CVEs)
    // has been set. Resolved only from a current audit with KEV data loaded, never because the catalog is missing.
    $kevLimit = alert_policy_opt_in_threshold('security.known_exploited', $id);
    if ($kevLimit !== null) {
        try {
            require_once __DIR__ . '/../inc/firewall_vulns.php';
            $vs = vulns_summary([$id])[$id];
            if ($vs['reported'] && $vs['kev'] >= max(1, $kevLimit)) {
                raise('security.known_exploited', [
                    'firewall_id' => $id,
                    'title'  => sprintf('%s has %d known exploited vulnerabilit%s', $host, $vs['kev'], $vs['kev'] === 1 ? 'y' : 'ies'),
                    'detail' => sprintf('In the CISA Known Exploited Vulnerabilities catalog: %s%s. Update these packages first (pkg audit, checked %s).',
                                        implode(', ', array_slice($vs['kev_packages'], 0, 10)),
                                        $vs['kev_ransomware'] ? sprintf('; %d with known ransomware use', $vs['kev_ransomware']) : '',
                                        (string)$vs['checked_at']),
                ]);
            } elseif ($vs['reported'] && cve_intel_loaded('kev')) {
                resolve('security.known_exploited', $id, null, 'no longer above the known exploited vulnerability threshold');
            }
        } catch (Throwable $e) {
            error_log('evaluate_alerts: known exploited for firewall ' . $id . ': ' . $e->getMessage());
        }
    }

    // --- backup failure -----------------------------------------------------
    if ($fw['last_backup_status'] === 'failed') {
        raise('backup.failed', [
            'firewall_id' => $id,
            'title'  => sprintf('Configuration backup failed on %s', $host),
            'detail' => $fw['last_backup_error'] ?: null,
        ]);
    } else {
        resolve('backup.failed', $id, null, 'a backup has since succeeded');
    }

    // --- agent version ------------------------------------------------------
    // The minimum is an OPNsense plugin version. The pfSense agent has its own
    // version line (PFSENSE_AGENT_VERSION), so comparing it here would raise a
    // permanent false "outdated" for every pfSense firewall.
    if (!empty($fw['agent_version']) && ($fw['agent_flavor'] ?? '') !== 'pfsense-agent'
        && version_compare($fw['agent_version'], $minAgent, '<')) {
        raise('agent.outdated', [
            'firewall_id' => $id,
            'title'  => sprintf('%s is running agent %s (minimum %s)', $host, $fw['agent_version'], $minAgent),
        ]);
    } else {
        resolve('agent.outdated', $id, null, 'agent has been updated');
    }

    // --- repeated authentication failures -----------------------------------
    // Someone attempting to impersonate an agent is a security event, not an
    // operational one.
    if ((int)$fw['agent_auth_failures'] >= 5) {
        raise('agent.auth_failures', [
            'firewall_id' => $id,
            'title'  => sprintf('%d consecutive agent authentication failures for %s',
                                (int)$fw['agent_auth_failures'], $host),
            'detail' => 'Repeated failures can indicate a misconfigured agent or an impersonation attempt.',
        ]);
    } else {
        resolve('agent.auth_failures', $id, null, 'agent authenticated successfully');
    }
}

eval_open_load(null);

// --- configuration drift ------------------------------------------------------
// Backups written by any path (agent upload, nightly job, restore) are compared
// before the status is read, so the incident reflects the newest configuration.
require_once __DIR__ . '/../inc/config_drift.php';
drift_refresh_all();

$drift = db()->query(
    'SELECT d.*, f.hostname FROM config_drift d
       JOIN firewalls f ON f.id = d.firewall_id
      WHERE f.alerts_enabled = 1'
)->fetchAll(PDO::FETCH_ASSOC);

foreach ($drift as $d) {
    $id = (int)$d['firewall_id'];
    if ($d['status'] === 'drifted' && $d['acknowledged_at'] === null) {
        $sections = json_decode((string)$d['sections_changed'], true) ?: [];
        $names = array_merge($sections['modified'] ?? [], $sections['added'] ?? [], $sections['removed'] ?? []);
        raise('config.drift', [
            'firewall_id' => $id,
            'title'  => sprintf('Configuration on %s differs from its baseline', $d['hostname']),
            'detail' => $names ? 'Sections changed: ' . implode(', ', array_slice($names, 0, 8)) : null,
            'metadata' => ['sections' => $names],
        ]);
    } else {
        resolve('config.drift', $id, null,
                $d['status'] === 'match' ? 'configuration matches the baseline' : 'drift acknowledged');
    }
}

// --- gateway flapping ---------------------------------------------------------
foreach (health_gateway_flapping() as $flap) {
    raise('gateway.flapping', [
        'firewall_id' => (int)$flap['firewall_id'],
        'object_key'  => $flap['gateway_name'],
        'title'  => sprintf('Gateway %s on %s changed state %d times in 24 hours',
                            $flap['gateway_name'], $flap['hostname'], (int)$flap['transitions']),
        'detail' => 'A flapping gateway is often more disruptive than one cleanly down.',
    ]);
}

// --- scheduled jobs that have stopped running ---------------------------------
// The jobs are what detects everything above, so their own silence has to be
// detected by something. Two of them stopped for three days in September 2026 -
// their crontab lines redirected into a log file their user could no longer
// create, so cron started a shell every cycle and the PHP never ran - and the
// only surface that would have shown it was a settings page nobody opens.
//
// A job is watched from its first recorded run onward. This application does
// not own the crontab, so an unscheduled job must never raise anything.
$watched = [];
foreach (cron_jobs() as $job) {
    $interval = (int) ($job['expected_interval_minutes'] ?? 0);
    if ($interval <= 0 || !empty($job['never_run'])) {
        continue;
    }
    $watched[] = $job['task_name'];

    if (empty($job['stale'])) {
        resolve('job.stale', null, $job['task_name'], 'the job reported a run');
        continue;
    }

    $minutes = (int) round(((int) $job['age_seconds']) / 60);
    raise('job.stale', [
        'object_key' => $job['task_name'],
        'title'  => sprintf('Scheduled job %s has not run for %d minutes', $job['task_name'], $minutes),
        'detail' => sprintf(
            'Expected every %d minute(s); last run %s. The job is scheduled by the system crontab, '
            . 'which this application does not own - check that the entry still exists and that its '
            . 'user can write wherever the line redirects output.',
            $interval,
            (string) $job['last_run']
        ),
        'metadata' => [
            'script'   => $job['script_path'],
            'schedule' => $job['schedule'],
            'interval_minutes' => $interval,
        ],
    ]);
}
say(sprintf('Scheduled jobs: %d watched', count($watched)));

// An incident against a firewall that no longer exists can never be resolved by
// evaluation, because nothing iterates a deleted firewall. One such incident was
// open against `__opnmgr_test_a`, a fixture firewall removed long ago, and it
// mailed out with everything else once SMTP started working.
if (!$dryRun) {
    try {
        $orphans = db()->query(
            "SELECT i.*
               FROM alert_incidents i
          LEFT JOIN firewalls f ON f.id = i.firewall_id
              WHERE i.status IN ('open','acknowledged') AND i.firewall_id IS NOT NULL AND f.id IS NULL"
        )->fetchAll(PDO::FETCH_ASSOC);

        // Through alert_resolve_incident(), not direct SQL, so the resolution
        // emits its integration event and a linked ticket closes too.
        foreach ($orphans as $o) {
            if (alert_resolve_incident($o, 'firewall no longer exists', 'firewall no longer exists')) {
                $resolved++;
                say(sprintf('RESOLVE %-21s fw=%s (firewall no longer exists)',
                    $o['alert_type'], $o['firewall_id']));
            }
        }
    } catch (Throwable $e) {
        error_log('OPNMGR: could not sweep orphaned incidents: ' . $e->getMessage());
    }
}

// --- circuits and lifecycle (3.151.0, opt-in) -----------------------------------
// circuit.outage keeps an outage state machine on the circuit row (hold-down against reconnects), so a dry run skips
// it rather than advance that state. lifecycle.expiring only reads dates and goes through raise()/resolve() as usual.
require_once __DIR__ . '/../inc/circuits/incidents.php';
require_once __DIR__ . '/../inc/lifecycle.php';
if (!$dryRun) {
    $circuitCounts = circuit_incidents_evaluate(time(),
        function (string $t, array $o) { raise($t, $o); },
        function (string $t, int $f, string $k, string $r) { resolve($t, $f, $k, $r); });
    say('Circuits: ' . json_encode($circuitCounts));
}
lifecycle_renewals_evaluate(time(),
    function (string $t, array $o) { raise($t, $o); },
    function (string $t, int $f, string $k, string $r) { resolve($t, $f, $k, $r); });

say(sprintf('Detection complete: %d raised/updated, %d resolved%s',
    $raised, $resolved,
    $suppressed > 0 ? sprintf(', %d muted by policy', $suppressed) : ''));

// ---------------------------------------------------------------------------
// Notification pass
// ---------------------------------------------------------------------------
if ($dryRun) {
    say('Dry run: skipping notification');
    exit(0);
}

$notified = 0;
$suppressed = 0;

$open = db()->query(
    'SELECT i.*, f.hostname FROM alert_incidents i
       LEFT JOIN firewalls f ON f.id = i.firewall_id
      WHERE i.status = "open"'
)->fetchAll(PDO::FETCH_ASSOC);

$pushover = pushover_settings();
// Read once for the run (it was read for every open incident): who owns legacy email does not change mid-run.
$emailHereAll = !(function_exists('integration_legacy_email_owner') && integration_legacy_email_owner() === 'integrations');

foreach ($open as $incident) {
    $decision = alert_should_notify($incident);

    if (!$decision['notify']) {
        // Only maintenance counts as suppression worth recording; a backoff
        // window is normal pacing, not something being withheld.
        if ($decision['reason'] === 'maintenance') {
            alert_mark_suppressed((int)$incident['id'], 'maintenance window active');
            $suppressed++;
        }
        continue;
    }

    // Integrations (3.79.0): once an operator has moved incident email into an
    // integration destination, the legacy mailer stands down so recipients do
    // not receive both. Default owner is 'legacy', i.e. no change. Pushover is
    // a separate channel and is unaffected.
    $emailHere = $emailHereAll;
    $pushReady = pushover_ready($pushover);
    if (!$emailHere && !$pushReady) {
        continue;
    }
    $delivered = false;

    if ($emailHere) {
        $subject = sprintf('[%s] %s', strtoupper($incident['severity']), $incident['title']);
        $body    = generate_alert_email_html(
            $incident['severity'],
            ALERT_TYPES[$incident['alert_type']]['label'] ?? 'Alert',
            nl2br(htmlspecialchars((string)($incident['detail'] ?? $incident['title']))),
            $incident['hostname'] ?? '',
            array_filter([
                'Firewall'   => $incident['hostname'] ?? null,
                'Alert type' => $incident['alert_type'],
                'Severity'   => strtoupper($incident['severity']),
                'First seen' => $incident['first_seen_at'],
                'Occurrences'=> $incident['occurrence_count'],
            ])
        );

        try {
            $result = send_email_alert(
                $incident['severity'],
                $incident['alert_type'],
                $subject,
                $body,
                $incident['firewall_id'] !== null ? (int)$incident['firewall_id'] : null
            );
            if (!empty($result['success'])) {
                $delivered = true;
            } else {
                say('Notification failed for incident ' . $incident['id'] . ': '
                    . implode(', ', $result['errors'] ?? []));
            }
        } catch (Throwable $e) {
            error_log('OPNMGR: notification failed for incident ' . $incident['id'] . ': ' . $e->getMessage());
        }
    }

    // Pushover (3.82.0): the toggle on the alerts page used to be stored and
    // never sent anything.
    if ($pushReady) {
        $pr = pushover_send($pushover, $incident);
        pushover_record($incident, $pr);
        if ($pr['ok']) {
            $delivered = true;
        } else {
            say('Pushover failed for incident ' . $incident['id'] . ': ' . $pr['error']);
        }
    }

    if ($delivered) {
        alert_mark_notified((int)$incident['id'], $decision['reason']);
        $notified++;
    }
}

say(sprintf('Notification complete: %d sent, %d suppressed by maintenance', $notified, $suppressed));
exit(0);
