<?php
/**
 * Customer portal read model (msp.tenant_logins, docs/CUSTOMER_PORTAL.md).
 *
 * Every function takes the customer id from customer_portal_require() and binds it into the query: a row of another
 * customer is never read, so a foreign id is indistinguishable from a missing one. Only the columns listed here leave
 * the database: no addresses (of the firewall or of this server), keys, credentials, configuration, commands, staff
 * names or audit history.
 */

if (!function_exists('portal_live_state')) {
    /**
     * Online / stale / offline / unknown from the last check-in, the same thresholds as the staff dashboard
     * (inc/dashboard/data.php): within 5 minutes online, within a day stale, older offline.
     */
    function portal_live_state(?string $seen, ?int $now = null): string
    {
        $t = $seen ? strtotime($seen) : false;
        if ($t === false) {
            return 'unknown';
        }
        $mins = (($now ?? time()) - $t) / 60;
        return $mins <= 5 ? 'online' : ($mins <= 1440 ? 'stale' : 'offline');
    }
}

if (!function_exists('portal_firewall_select')) {
    /** The firewall columns a customer may see. */
    function portal_firewall_select(): string
    {
        return "SELECT f.id, f.hostname, s.name AS site_name, f.platform_family, f.platform_os_version,
                       COALESCE(NULLIF(f.current_version, ''), NULLIF(f.opnsense_version, ''), f.version) AS os_version,
                       f.agent_version, f.updates_available, f.available_version, f.reboot_required, f.last_update_check,
                       COALESCE(fa.last_checkin, f.last_checkin) AS seen
                  FROM firewalls f
                  LEFT JOIN sites s ON s.id = f.site_id AND s.customer_id = f.customer_id
                  LEFT JOIN firewall_agents fa ON fa.firewall_id = f.id AND fa.agent_type = 'primary'";
    }
}

if (!function_exists('portal_firewall_out')) {
    /** @param array<string,mixed> $r */
    function portal_firewall_out(array $r): array
    {
        $r['id'] = (int)$r['id'];
        $r['live'] = portal_live_state($r['seen'] ?? null);
        $r['updates_available'] = (int)($r['updates_available'] ?? 0) === 1;
        $r['reboot_required'] = (int)($r['reboot_required'] ?? 0) === 1;
        return $r;
    }
}

if (!function_exists('portal_firewalls')) {
    /** The customer's firewalls. @return array<int, array<string,mixed>> */
    function portal_firewalls(int $customerId): array
    {
        $s = db()->prepare(portal_firewall_select() . ' WHERE f.customer_id = ? ORDER BY f.hostname');
        $s->execute([$customerId]);
        return array_map('portal_firewall_out', $s->fetchAll(PDO::FETCH_ASSOC));
    }
}

if (!function_exists('portal_firewall')) {
    /** One of the customer's firewalls, or null (also for another customer's). */
    function portal_firewall(int $customerId, int $firewallId): ?array
    {
        $s = db()->prepare(portal_firewall_select() . ' WHERE f.customer_id = ? AND f.id = ?');
        $s->execute([$customerId, $firewallId]);
        $r = $s->fetch(PDO::FETCH_ASSOC);
        return $r ? portal_firewall_out($r) : null;
    }
}

if (!function_exists('portal_open_alerts')) {
    /**
     * Open and acknowledged incidents of the customer: title, severity, state and times. The detail and metadata
     * (which can hold addresses), the owner and who acknowledged are not read. An incident about a firewall belongs to
     * the firewall's current customer; one without a firewall to its own customer_id.
     *
     * @return array<int, array<string,mixed>>
     */
    function portal_open_alerts(int $customerId, ?int $firewallId = null): array
    {
        $sql = "SELECT i.id, i.title, i.severity, i.status, i.first_seen_at, i.last_seen_at, i.firewall_id, f.hostname
                  FROM alert_incidents i
                  LEFT JOIN firewalls f ON f.id = i.firewall_id
                 WHERE i.status IN ('open','acknowledged')
                   AND ((i.firewall_id IS NOT NULL AND f.customer_id = ?) OR (i.firewall_id IS NULL AND i.customer_id = ?))";
        $params = [$customerId, $customerId];
        if ($firewallId !== null) {
            $sql .= ' AND i.firewall_id = ?';
            $params[] = $firewallId;
        }
        $sql .= " ORDER BY FIELD(i.severity, 'critical', 'warning', 'info'), i.last_seen_at DESC LIMIT 500";
        $s = db()->prepare($sql);
        $s->execute($params);
        return $s->fetchAll(PDO::FETCH_ASSOC);
    }
}

if (!function_exists('portal_alert_counts')) {
    /** @param array<int, array<string,mixed>> $alerts @return array{critical:int, warning:int, info:int, total:int} */
    function portal_alert_counts(array $alerts): array
    {
        $out = ['critical' => 0, 'warning' => 0, 'info' => 0, 'total' => count($alerts)];
        foreach ($alerts as $a) {
            $sev = (string)$a['severity'];
            if (isset($out[$sev])) {
                $out[$sev]++;
            }
        }
        return $out;
    }
}

if (!function_exists('portal_reports')) {
    /** Reports staff published to this customer's portal, newest first. @return array<int, array<string,mixed>> */
    function portal_reports(int $customerId): array
    {
        $s = db()->prepare('SELECT id, report_type, title, timezone, period_start, period_end, generated_at, pdf_path, portal_published_at
                              FROM reports WHERE customer_id = ? AND portal_published_at IS NOT NULL
                             ORDER BY generated_at DESC, id DESC LIMIT 200');
        $s->execute([$customerId]);
        return $s->fetchAll(PDO::FETCH_ASSOC);
    }
}

if (!function_exists('portal_report')) {
    /** A published report of this customer (the full row, for report_serve()), or null. */
    function portal_report(int $customerId, int $reportId): ?array
    {
        $s = db()->prepare('SELECT * FROM reports WHERE id = ? AND customer_id = ? AND portal_published_at IS NOT NULL');
        $s->execute([$reportId, $customerId]);
        $r = $s->fetch(PDO::FETCH_ASSOC);
        return $r ?: null;
    }
}

if (!function_exists('portal_period')) {
    /** A report's period as dates in its own timezone. */
    function portal_period(array $r): string
    {
        try {
            $tz = new DateTimeZone((string)$r['timezone']);
        } catch (Throwable $e) {
            $tz = new DateTimeZone('UTC');
        }
        $from = (new DateTimeImmutable('@' . (int)$r['period_start']))->setTimezone($tz);
        $to = (new DateTimeImmutable('@' . max((int)$r['period_start'], (int)$r['period_end'] - 1)))->setTimezone($tz);
        return $from->format('M j, Y') . ' - ' . $to->format('M j, Y');
    }
}
