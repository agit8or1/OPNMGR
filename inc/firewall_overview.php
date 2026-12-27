<?php
/**
 * Overview tab of firewall_details.php (3.132.0): a summary strip, identity and network details, the security profile
 * (assigned, deployed, compliant), interfaces and the agent. Rendering only; every value is escaped here.
 */

require_once __DIR__ . '/health.php';   // timeAgo()
require_once __DIR__ . '/platform/platform.php';
require_once __DIR__ . '/security/compliance_label.php';

if (!function_exists('fd_overview_data')) {
    /** Everything the overview shows that the page does not already have. */
    function fd_overview_data(array $firewall, array $agents): array
    {
        $id = (int)$firewall['id'];
        $d = ['customer' => null, 'site' => null, 'profile' => null, 'compliance' => null, 'deployment' => null, 'pending' => null];
        try {
            if (!empty($firewall['customer_id'])) {
                $q = db()->prepare('SELECT name FROM customers WHERE id = ?');
                $q->execute([(int)$firewall['customer_id']]);
                $d['customer'] = $q->fetchColumn() ?: null;
            }
            if (!empty($firewall['site_id'])) {
                $q = db()->prepare('SELECT name FROM sites WHERE id = ?');
                $q->execute([(int)$firewall['site_id']]);
                $d['site'] = $q->fetchColumn() ?: null;
            }
        } catch (Throwable $e) {
            // customers/sites absent: shown as not assigned
        }
        try {
            require_once __DIR__ . '/security/profiles.php';
            $p = security_profiles_for_firewalls([['id' => $id, 'customer_id' => $firewall['customer_id'] ?? null, 'site_id' => $firewall['site_id'] ?? null]])[$id] ?? null;
            if ($p) {
                $d['profile'] = $p;
                $tid = (int)$p['template_id'];
                $q = db()->prepare('SELECT s.compliance, s.last_applied_at, s.last_evaluated_at, s.out_of_band_changes, rd.revision AS desired, ra.revision AS applied
                                      FROM policy_firewall_state s
                                      LEFT JOIN policy_template_revisions rd ON rd.id = s.desired_revision_id
                                      LEFT JOIN policy_template_revisions ra ON ra.id = s.last_applied_revision_id
                                     WHERE s.firewall_id = ? AND s.template_id = ?');
                $q->execute([$id, $tid]);
                $d['compliance'] = $q->fetch(PDO::FETCH_ASSOC) ?: null;
                $q = db()->prepare('SELECT d.id, d.status AS deployment_status, d.mode, t.status, t.blockers, t.applied_at, t.change_count, t.plan_json,
                                           d.push_when_ready_user_id, d.push_when_ready_at, d.push_when_ready_result
                                      FROM policy_deployment_targets t JOIN policy_deployments d ON d.id = t.deployment_id
                                     WHERE t.firewall_id = ? AND d.template_id = ? ORDER BY t.id DESC LIMIT 1');
                $q->execute([$id, $tid]);
                $d['deployment'] = $q->fetch(PDO::FETCH_ASSOC) ?: null;
                $d['pending'] = security_profile_pending_changes((int)$p['id']);
            }
        } catch (Throwable $e) {
            error_log('firewall overview: profile for firewall ' . $id . ': ' . $e->getMessage());
        }
        return $d;
    }

    /** [label, tone] for a compliance state (the Security Center's wording; inc/security/compliance_label.php). */
    function fd_compliance_label(?string $state): array
    {
        return security_compliance_label($state);
    }

    function fd_tile(string $label, string $valueHtml, string $metaHtml = '', string $tone = ''): string
    {
        return '<div class="col"><div class="kpi-tile fd-tile' . ($tone !== '' ? ' tone-' . $tone : '') . '"><div class="kpi-label">' . $label . '</div>'
             . '<div class="fd-tile-value">' . $valueHtml . '</div>' . ($metaHtml !== '' ? '<div class="kpi-meta">' . $metaHtml . '</div>' : '') . '</div></div>';
    }

    /** The summary strip: status, platform, agent, addresses, customer, security profile. */
    function fd_overview_summary_html(array $firewall, array $agents, array $d): string
    {
        $primary = $agents['primary'] ?? null;
        $tiles = fd_tile_status($firewall, $primary) . fd_tile_platform($firewall) . fd_tile_agent($firewall, $primary)
               . fd_tile_addresses($firewall, $primary) . fd_tile_customer($d) . fd_tile_profile($firewall, $d);
        return '<div class="row row-cols-2 row-cols-md-3 row-cols-xl-6 g-2 mb-3 fd-summary" aria-label="Summary">' . $tiles . '</div>';
    }

    function fd_h($s): string
    {
        return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
    }

    function fd_tile_status(array $firewall, ?array $primary): string
    {
        $status = (string)($firewall['agent_status'] ?? $firewall['status'] ?? 'unknown');
        $tone = $status === 'online' ? 'success' : ($status === 'offline' ? 'danger' : 'warning');
        $seen = $primary ? fd_seconds_ago((int)$primary['seconds_ago'])
              : (!empty($firewall['last_checkin']) ? strip_tags((string)timeAgo($firewall['last_checkin'])) : 'never');
        return fd_tile('Status', '<span class="status-badge tone-' . $tone . '">' . fd_h(ucfirst($status)) . '</span>', 'Last check-in ' . fd_h($seen),
                       $tone === 'danger' ? 'danger' : '');
    }

    function fd_tile_platform(array $firewall): string
    {
        $platform = ($firewall['platform_family'] ?? '') === 'pfsense' ? 'pfSense' : 'OPNsense';
        $ver = (string)(($firewall['opnsense_version'] ?? '') ?: (($firewall['platform_os_version'] ?? '') ?: ($firewall['version'] ?? '')));
        $upd = (int)($firewall['updates_available'] ?? 0) === 1;
        $checked = !empty($firewall['last_update_check']) ? strtotime((string)$firewall['last_update_check']) : false;
        // Only a successful check says "up to date" (3.138.2: a pfSense without internet access showed it with no check ever made).
        $meta = $upd ? '<span class="text-warning">Update available</span>'
            : ($checked === false ? '<span class="text-muted">Update status not checked yet</span>'
            : ('Up to date' . (time() - $checked > 3 * 86400 ? ' <span class="text-muted">(checked ' . fd_h(fd_seconds_ago(time() - $checked)) . ')</span>' : '')));
        if ((int)($firewall['reboot_required'] ?? 0) === 1) {
            $meta .= ' · <span class="text-warning">reboot required</span>';
        }
        return fd_tile(fd_h($platform), fd_h($ver !== '' ? $ver : 'Unknown'), $meta . fd_update_actions($firewall, $upd), $upd ? 'warning' : '');
    }

    /**
     * Check for updates / Update, on the firewall page as on the firewall list (3.140.0: updates could only be started
     * from the list). Update is offered when an update is reported, and disabled with the reason where the platform cannot
     * install firmware (pfSense: only on a lab firewall until validated).
     */
    function fd_update_actions(array $firewall, bool $upd): string
    {
        $id = (int)($firewall['id'] ?? 0);
        if ($id <= 0 || !function_exists('can') || !can('update.install')) {
            return '';
        }
        if (in_array((string)($firewall['status'] ?? ''), ['updating', 'update_pending'], true)) {
            return '<div class="mt-1"><span class="status-badge tone-info"><i class="fas fa-sync-alt fa-spin me-1" aria-hidden="true"></i>Update in progress</span></div>';
        }
        // Checking stays administrator-only, as on the firewall list (api/check_updates.php).
        $out = function_exists('isAdmin') && isAdmin()
            ? '<button type="button" class="btn btn-sm btn-outline-info" data-fd-click="checkFirmwareUpdates" data-id="' . $id . '" title="Check for updates">'
              . '<i class="fas fa-search me-1" aria-hidden="true"></i>Check</button>'
            : '';
        if ($upd) {
            $allow = ($pfw = platform_firewall($id)) ? platform_capability_allows($pfw, 'firmware.install') : ['allowed' => false, 'reason' => 'Unknown platform'];
            $out .= $allow['allowed']
                ? ' <button type="button" class="btn btn-sm btn-warning" data-fd-click="installFirmwareUpdates" data-id="' . $id . '"'
                  . ' data-version="' . fd_h($firewall['available_version'] ?? '') . '" title="Install the update">'
                  . '<i class="fas fa-download me-1" aria-hidden="true"></i>Update</button>'
                : ' <span class="d-inline-block" tabindex="0" title="' . fd_h($allow['reason']) . '"><button type="button" class="btn btn-sm btn-warning" disabled>'
                  . '<i class="fas fa-download me-1" aria-hidden="true"></i>Update</button></span>';
        }
        return $out === '' ? '' : '<div class="mt-1 d-flex flex-wrap gap-1">' . $out . '</div>';
    }

    function fd_tile_agent(array $firewall, ?array $primary): string
    {
        $av = (string)($primary['agent_version'] ?? $firewall['agent_version'] ?? '');
        if ($av === '') {
            return fd_tile('Agent', 'Not connected');
        }
        $latest = function_exists('latestAgentVersionFor') ? latestAgentVersionFor($firewall) : LATEST_AGENT_VERSION;
        $upd = function_exists('isUpdateAvailable') && isUpdateAvailable($av, $latest);
        return fd_tile('Agent', fd_h('v' . $av), $upd ? '<span class="text-warning">' . fd_h($latest) . ' available</span>' : 'Current');
    }

    function fd_tile_addresses(array $firewall, ?array $primary): string
    {
        $wan = (string)(($primary['wan_ip'] ?? null) ?: ($firewall['wan_ip'] ?? ''));
        $lan = (string)(($primary['lan_ip'] ?? null) ?: ($firewall['lan_ip'] ?? ''));
        return fd_tile('Addresses', '<span class="fd-mono">' . fd_h($wan !== '' ? $wan : '-') . '</span>',
                       'LAN <span class="fd-mono">' . fd_h($lan !== '' ? $lan : '-') . '</span>' . (!empty($firewall['lan_network']) ? ' · ' . fd_h($firewall['lan_network']) : ''));
    }

    function fd_tile_customer(array $d): string
    {
        return fd_tile('Customer', fd_h($d['customer'] ?? 'Not assigned'), $d['site'] ? 'Site ' . fd_h($d['site']) : 'No site');
    }

    function fd_tile_profile(array $firewall, array $d): string
    {
        if (!$d['profile']) {
            return fd_tile('Security profile', '<span class="text-muted">None</span>',
                           can('security.profiles') ? '<a href="#security" data-fd-tab="security">Assign a profile</a>' : '');
        }
        [$cl, $ct] = fd_compliance_label($d['compliance']['compliance'] ?? null);
        return fd_tile('Security profile', '<a href="#security" data-fd-tab="security">' . fd_h($d['profile']['name']) . '</a>',
                       '<span class="status-badge tone-' . $ct . security_compliance_pulse($d['compliance']['compliance'] ?? null) . '">' . fd_h($cl) . '</span>', in_array($ct, ['warning', 'danger'], true) ? $ct : '');
    }

    function fd_seconds_ago(int $s): string
    {
        if ($s < 90) { return $s . 's ago'; }
        if ($s < 5400) { return round($s / 60) . ' min ago'; }
        if ($s < 172800) { return round($s / 3600) . ' h ago'; }
        return round($s / 86400) . ' days ago';
    }

    /** Identity and network, as a definition list in two groups. */
    function fd_details_card_html(array $firewall, array $agents, array $d): string
    {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $primary = $agents['primary'] ?? null;
        $row = fn(string $k, ?string $v, bool $mono = false) => ($v === null || $v === '') ? ''
            : '<dt>' . $k . '</dt><dd' . ($mono ? ' class="fd-mono"' : '') . '>' . $h($v) . '</dd>';
        $tags = '';
        if (!empty($firewall['tag_names'])) {
            $names = array_map('trim', explode(',', (string)$firewall['tag_names']));
            foreach ($names as $i => $n) {
                $tags .= '<span class="status-badge tone-neutral">' . $h($n) . '</span> ';
            }
        }
        $o = '<section class="card h-100" aria-labelledby="fd-details-h"><div class="card-header"><h2 class="section-title mb-0" id="fd-details-h">Details</h2></div>'
           . '<div class="card-body"><div class="fd-details-grid"><div><h3 class="fd-group-title">Identity</h3><dl class="fd-dl mb-0">'
           . $row('Hostname', (string)$firewall['hostname'])
           . $row('Customer', $d['customer'] ?? 'Not assigned')
           . $row('Site', $d['site'])
           . $row('Hardware ID', (string)($firewall['hardware_id'] ?? ''), true)
           . $row('Uptime', (string)($firewall['uptime'] ?? ''))
           . $row('Last backup', !empty($firewall['last_backup_at']) ? strip_tags((string)timeAgo($firewall['last_backup_at'])) . (($firewall['last_backup_status'] ?? '') !== '' ? ' (' . $firewall['last_backup_status'] . ')' : '') : 'None yet')
           . ($tags !== '' ? '<dt>Tags</dt><dd class="fd-tags">' . $tags . '</dd>' : '')
           . '</dl></div><div><h3 class="fd-group-title">Network</h3><dl class="fd-dl mb-0">'
           . $row('WAN IP', (string)(($primary['wan_ip'] ?? null) ?: ($firewall['wan_ip'] ?? '')), true)
           . $row('WAN subnet', (string)($firewall['wan_netmask'] ?? ''), true)
           . $row('WAN gateway', (string)($firewall['wan_gateway'] ?? ''), true)
           . $row('DNS', trim(($firewall['wan_dns_primary'] ?? '') . (!empty($firewall['wan_dns_secondary']) ? ', ' . $firewall['wan_dns_secondary'] : ''), ', '), true)
           . $row('LAN IP', (string)(($primary['lan_ip'] ?? null) ?: ($firewall['lan_ip'] ?? $firewall['ip_address'] ?? '')), true)
           . $row('LAN network', (string)($firewall['lan_network'] ?? ''), true)
           . $row('IPv6', (string)($firewall['ipv6_address'] ?? ''), true)
           . '</dl></div></div></div></section>';
        return $o;
    }

    /** Security profile: which one applies, whether it is deployed, and whether the firewall still matches it. */
    function fd_profile_card_html(array $firewall, array $d): string
    {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $id = (int)$firewall['id'];
        $o = '<section class="card" aria-labelledby="fd-profile-h" id="security-profile"><div class="card-header d-flex align-items-center gap-2">'
           . '<h2 class="section-title mb-0" id="fd-profile-h">Security profile</h2></div><div class="card-body">';
        $p = $d['profile'];
        if (!$p) {
            $o .= '<p class="mb-2">No security profile applies to this firewall.</p><p class="small text-muted mb-' . (can('security.profiles') ? '2' : '0') . '">A profile is a ready-made set of protections (IP reputation, management lockdown, DNS filtering and others), deployed with a plan, approval, backup and automatic rollback.</p>';
            $o .= fd_profile_plan_form_html($id, 0);
            return $o . '</div></section>';
        }
        $c = $d['compliance'];
        [$cl, $ct] = fd_compliance_label($c['compliance'] ?? null);
        $scope = $p['assignment']['scope_type'] ?? '';
        $via = ['customer' => 'assigned to the customer', 'site' => 'assigned to the site', 'firewall' => 'assigned to this firewall', 'global' => 'assigned to every firewall'][$scope] ?? 'assigned';
        $o .= '<div class="d-flex flex-wrap align-items-baseline gap-2 mb-2"><a class="fw-semibold fs-6" href="/security_profile.php?id=' . (int)$p['id'] . '">' . $h($p['name']) . '</a>'
            . '<span class="small text-muted">' . $h($via) . '</span></div>'
            . '<dl class="fd-dl mb-2">'
            . '<dt>Compliance</dt><dd><span class="status-badge tone-' . $ct . security_compliance_pulse($c['compliance'] ?? null) . '">' . $h($cl) . '</span>'
            . (!empty($c['out_of_band_changes']) ? ' <span class="small text-warning">changed on the firewall</span>' : '') . '</dd>'
            . '<dt>Should have</dt><dd>' . ($c && $c['desired'] !== null ? 'revision ' . (int)$c['desired'] : '-') . '</dd>'
            . '<dt>Applied</dt><dd>' . ($c && $c['applied'] !== null ? 'revision ' . (int)$c['applied'] . ($c['last_applied_at'] ? ', ' . $h(strip_tags((string)timeAgo($c['last_applied_at']))) : '') : '<span class="text-muted">never</span>') . '</dd>'
            . ($c && $c['last_evaluated_at'] ? '<dt>Checked</dt><dd>' . $h(strip_tags((string)timeAgo($c['last_evaluated_at']))) . ' <span class="small text-muted">(from the latest backup)</span></dd>' : '')
            . '</dl>';
        $dep = $d['deployment'];
        $o .= fd_push_status_html($dep);
        if ($dep && !in_array($dep['deployment_status'], ['cancelled', 'stopped', 'succeeded', 'completed'], true) && empty($dep['push_when_ready_user_id'])) {
            $blk = json_decode((string)($dep['blockers'] ?? ''), true);
            $o .= '<div class="fd-callout fd-callout-' . ($blk ? 'warning' : 'info') . ' small mb-2">' . (($dep['mode'] ?? 'apply') === 'remove' ? 'Removal' : 'Deployment') . ' #' . (int)$dep['id'] . ': ' . $h(str_replace('_', ' ', (string)$dep['status']))
                . ($blk ? '. ' . $h((string)$blk[0]) : '') . fd_plan_summary_html($dep) . ' <a href="/policy_deploy.php?id=' . (int)$dep['id'] . '">Open the deployment</a></div>';
        }
        if ($d['pending']) {
            $o .= '<div class="fd-callout fd-callout-warning small mb-2">The profile has unpublished changes (draft revision ' . (int)$d['pending']['draft_revision']
                . '). <a href="/security_profile.php?id=' . (int)$p['id'] . '#unpublished">Review</a></div>';
        }
        $o .= fd_profile_plan_form_html($id, (int)$p['id']);
        $o .= fd_profile_remove_form_html($id, $p);
        $o .= '<div class="d-flex flex-wrap gap-2 mt-2"><a class="btn btn-sm btn-outline-secondary" href="/policy_compliance.php">Policy compliance</a>'
            . '<a class="btn btn-sm btn-outline-secondary" href="/security_profile.php?id=' . (int)$p['id'] . '">Edit the profile</a></div>';
        return $o . '</div></section>';
    }

    /**
     * "Push profile" progress on the card (3.143.0): waiting for the fresh backup, pushing, or why it was not pushed.
     * Everything is escaped. While something is in progress the callout asks the page to refresh itself
     * (data-fd-autorefresh, handled in firewall_details.php only while the Security tab is open).
     */
    function fd_push_status_html(?array $dep): string
    {
        if (!$dep) {
            return '';
        }
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $link = ' <a href="/policy_deploy.php?id=' . (int)$dep['id'] . '">Open the plan</a>';
        if (!empty($dep['push_when_ready_user_id']) && $dep['deployment_status'] === 'planned') {
            $form = can('template.apply') ? '<form method="post" action="/policy_deploy.php?id=' . (int)$dep['id'] . '" class="d-inline ms-1">'
                . '<input type="hidden" name="csrf" value="' . $h(function_exists('csrf_token') ? csrf_token() : '') . '"><input type="hidden" name="action" value="push_when_ready_cancel">'
                . '<input type="hidden" name="return" value="firewall"><button class="btn btn-link btn-sm p-0 align-baseline">Withdraw</button></form>' : '';
            return '<div class="fd-callout fd-callout-warning small mb-2" role="status" data-fd-autorefresh="15" data-autoreload-note><span class="status-badge tone-warning status-pulse me-1">Pushing</span>'
                . 'Waiting for a fresh backup from the firewall (asked ' . $h(date('H:i', strtotime((string)$dep['push_when_ready_at']))) . '); the plan is pushed as soon as it arrives, unless it has a blocker. '
                . 'Usually a few minutes; you can leave this page.' . $link . $form . '</div>';
        }
        if ($dep['deployment_status'] === 'running' || in_array($dep['status'], ['approved', 'pre_backup', 'applying', 'verifying', 'awaiting_peers', 'confirming'], true)) {
            $step = ['approved' => 'starting', 'pre_backup' => 'taking a backup first', 'applying' => 'applying the change', 'verifying' => 'checking the change on the firewall',
                     'awaiting_peers' => 'waiting for the other firewalls', 'confirming' => 'confirming'][$dep['status']] ?? str_replace('_', ' ', (string)$dep['status']);
            return '<div class="fd-callout fd-callout-info small mb-2" role="status" data-fd-autorefresh="15" data-autoreload-note><span class="status-badge tone-warning status-pulse me-1">Pushing</span>'
                . (($dep['mode'] ?? 'apply') === 'remove' ? 'Removal' : 'Deployment') . ' #' . (int)$dep['id'] . ': ' . $h($step)
                . '. It rolls back on its own if the firewall stops checking in.' . $link . '</div>';
        }
        if (in_array($dep['status'], ['failed', 'rolled_back'], true)) {
            return '<div class="fd-callout fd-callout-danger small mb-2" role="alert">The last push (#' . (int)$dep['id'] . ') was '
                . ($dep['status'] === 'rolled_back' ? 'rolled back: the firewall is on its configuration from before it' : 'not applied') . '.' . $link . '</div>';
        }
        $res = (string)($dep['push_when_ready_result'] ?? '');
        if ($res !== '' && !str_starts_with($res, 'Pushed') && in_array($dep['deployment_status'], ['planned'], true)) {
            return '<div class="fd-callout fd-callout-warning small mb-2" role="alert">' . $h($res) . $link . '</div>';
        }
        return '';
    }

    /** Interfaces with traffic counters; "up" and "active" are healthy. */
    function fd_interfaces_card_html(array $ifaces): string
    {
        if (!$ifaces) {
            return '';
        }
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $o = '<section class="card" aria-labelledby="fd-if-h"><div class="card-header"><h2 class="section-title mb-0" id="fd-if-h">WAN interfaces</h2></div>'
           . '<ul class="list-group list-group-flush">';
        foreach ($ifaces as $i) {
            $st = strtolower((string)$i['status']);
            $tone = in_array($st, ['up', 'active', 'online'], true) ? 'success' : (in_array($st, ['down', 'no carrier', 'offline'], true) ? 'danger' : 'neutral');
            $o .= '<li class="list-group-item"><div class="d-flex justify-content-between align-items-center gap-2"><div><span class="fw-semibold">' . $h($i['interface_name']) . '</span>'
                . (!empty($i['ip_address']) ? ' <span class="small text-muted fd-mono">' . $h($i['ip_address']) . '</span>' : '') . '</div>'
                . '<span class="status-badge tone-' . $tone . '">' . $h($st !== '' ? $st : 'unknown') . '</span></div>'
                . '<div class="small text-muted mt-1"><i class="fas fa-arrow-down me-1" aria-hidden="true"></i>' . number_format((float)$i['rx_bytes'] / 1073741824, 2) . ' GB received · '
                . '<i class="fas fa-arrow-up me-1" aria-hidden="true"></i>' . number_format((float)$i['tx_bytes'] / 1073741824, 2) . ' GB sent'
                . (((int)$i['rx_errors'] > 0 || (int)$i['tx_errors'] > 0) ? ' · <span class="text-warning">errors ' . number_format((int)$i['rx_errors']) . ' / ' . number_format((int)$i['tx_errors']) . '</span>' : '')
                . '</div></li>';
        }
        return $o . '</ul></section>';
    }

    /** "alias" -> "aliases", "rule" -> "rules", "dnsbl" -> "DNS blocklists" (3.133.1: it printed "aliass"). */
    function fd_plural(string $kind, int $n): string
    {
        $kind = ['dnsbl' => 'DNS blocklist', 'cron' => 'scheduled job', 'nat' => 'NAT rule'][$kind] ?? $kind;
        if ($n === 1) {
            return $kind;
        }
        return preg_match('/(s|x|z|ch|sh)$/', $kind) ? $kind . 'es' : $kind . 's';
    }

    /** "14 changes: 2 aliases, 9 rules, 3 settings" from a deployment target's stored plan. */
    function fd_plan_summary_html(array $dep): string
    {
        $plan = json_decode((string)($dep['plan_json'] ?? ''), true);
        $kinds = [];
        foreach ((array)($plan['changes'] ?? []) as $ch) {
            $k = (string)($ch['kind'] ?? 'change');
            $kinds[$k] = ($kinds[$k] ?? 0) + 1;
        }
        $n = (int)($dep['change_count'] ?? array_sum($kinds));
        if ($n === 0) {
            return '';
        }
        arsort($kinds);
        $parts = array_map(fn($k, $v) => $v . ' ' . fd_plural(str_replace('_', ' ', $k), $v), array_keys($kinds), $kinds);
        return '. ' . $n . ' planned change' . ($n === 1 ? '' : 's') . ($parts ? ' (' . htmlspecialchars(implode(', ', array_slice($parts, 0, 5)), ENT_QUOTES, 'UTF-8') . ')' : '');
    }

    /**
     * Plan a published profile for this firewall from its own page (3.133.0). Posts to the profiles page's deploy action
     * (assign to this firewall, plan, open the plan): the same checks, approval, backup and rollback as from there.
     */
    function fd_profile_plan_form_html(int $firewallId, int $currentProfileId): string
    {
        if (!can('security.profiles')) {
            return '';
        }
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $published = array_values(array_filter(security_profile_list(), fn($p) => $p['published_revision']));
        if (!$published) {
            return '<p class="small mb-0">No profile is published yet. <a href="/security_profiles.php">Publish one on Security profiles</a> to deploy it here.</p>';
        }
        // 3.143.0: one click for the usual case. Offered to those who may approve and push; two-person approval is checked
        // when it is pressed (the plan page opens instead).
        $push = (can('template.approve') && can('template.apply'))
            ? '<button class="btn btn-sm btn-primary" name="then" value="push" data-confirm="Push this profile to the firewall? OPNManager gets a fresh backup, builds the plan and pushes it if it has no blocker. The firewall takes a backup first and rolls back on its own if it stops checking in." data-confirm-label="Push profile">'
              . '<i class="fas fa-paper-plane me-1" aria-hidden="true"></i>Push profile</button>'
            : '';
        $opts = '';
        foreach ($published as $p) {
            $sel = (int)$p['id'] === $currentProfileId || ($currentProfileId === 0 && $p['builtin'] === 'enhanced');
            $opts .= '<option value="' . (int)$p['id'] . '"' . ($sel ? ' selected' : '') . '>' . $h($p['name']) . ' (rev ' . (int)$p['published_revision'] . ')</option>';
        }
        return '<form method="post" action="/security_profiles.php" class="fd-plan-form mt-2" aria-label="Plan a security profile for this firewall">'
            . '<input type="hidden" name="csrf" value="' . $h(function_exists('csrf_token') ? csrf_token() : '') . '">'
            . '<input type="hidden" name="action" value="deploy"><input type="hidden" name="firewall_ids[]" value="' . $firewallId . '">'
            . '<label class="form-label small mb-1" for="fdPlanProfile">' . ($currentProfileId ? 'Deploy or change the profile' : 'Assign a profile') . '</label>'
            . '<div class="d-flex flex-wrap gap-2"><select class="form-select form-select-sm w-auto" id="fdPlanProfile" name="profile_id">' . $opts . '</select>'
            . $push
            . '<button class="btn btn-sm ' . ($push !== '' ? 'btn-outline-secondary' : 'btn-primary') . '"><i class="fas fa-eye me-1" aria-hidden="true"></i>View plan' . ($push !== '' ? ' first' : '') . '</button></div>'
            . '<div class="form-text">' . ($push !== ''
                ? '<strong>Push profile</strong> assigns it, gets a fresh backup and pushes the plan as soon as it is ready, usually within a few minutes. A plan with a blocker is not pushed; the reason shows here. '
                  . 'Every push takes a backup first and rolls back on its own if the firewall stops checking in. <strong>View plan first</strong> shows every change before anything is pushed.'
                : 'Assigns the profile to this firewall and shows the plan: every change, with the safety checks. Nothing changes on the firewall until you press Push plan.') . '</div>'
            . '</form>';
    }

    /**
     * Remove the profile from this firewall (3.134.0): it stops applying here and a removal plan deletes what it put on
     * the firewall, reviewed and applied like any change.
     */
    function fd_profile_remove_form_html(int $firewallId, array $profile): string
    {
        if (!can('security.profiles')) {
            return '';
        }
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $scope = $profile['assignment']['scope_type'] ?? 'firewall';
        $note = $scope === 'firewall' ? 'Removes the assignment' : 'Excepts this firewall from the ' . $scope . '\'s assignment (other firewalls keep the profile)';
        return '<form method="post" action="/security_profiles.php" class="mt-3 pt-3 border-top" data-confirm="Remove ' . $h($profile['name']) . ' from this firewall? The removal plan opens next; nothing changes on the firewall until you press Push plan.">'
            . '<input type="hidden" name="csrf" value="' . $h(function_exists('csrf_token') ? csrf_token() : '') . '">'
            . '<input type="hidden" name="action" value="remove_firewall"><input type="hidden" name="firewall_id" value="' . $firewallId . '">'
            . '<input type="hidden" name="profile_id" value="' . (int)$profile['id'] . '">'
            . '<button class="btn btn-sm btn-outline-danger"><i class="fas fa-circle-minus me-1" aria-hidden="true"></i>Remove from this firewall</button>'
            . '<div class="form-text">' . $h($note) . ' and shows the plan to remove everything the profile put on the firewall; Push plan applies it with a backup and automatic rollback. '
            . 'Every profile starts with rules that keep OPNManager\'s own connection to the firewall open, and a change that is not confirmed is rolled back by the firewall itself.</div></form>';
    }
}
