<?php
/**
 * OPNMGR capability matrix (roadmap: providers.capability_matrix).
 *
 * Every action graded on its own, per target (OPNsense; pfSense CE; pfSense Plus), with separate fields for:
 *
 *   implementation  implemented | unsupported | unknown | license_limited
 *   evidence        none | fixture_tested | lab_verified | production_validated
 *   evidence_date, evidence_environment, evidence_source   where the evidence is written down in this repository
 *   version_range, transport, required_permission, level (1 discovery .. 5 management)
 *
 * Seeded only from facts recorded in the repository (docs/PLATFORMS.md, platform_opnsense_baseline(), the roadmap
 * notes of fleet.pfsense, agent.pfsense, backup.restore, seccenter.emergency_block, policy.deploy, health.reboot,
 * agent.tunnels, updates.single, health.speedtest; the CI suites named per row). A date is given only where the source
 * gives one. pfSense Plus has never been seen by this project, so its implementation is "unknown", not "implemented".
 *
 * The matrix is documentation and display. It never grants anything, and the level number never does: at run time
 * the gates are the provider registry (inc/providers/registry.php) and platform_capability_allows(), which reads the
 * validations recorded on this installation (platform_validations) and the lab-device list. write_policy below states
 * what those gates do with an action of this grade; it is derived from the per-action implementation and evidence,
 * never from the level.
 *
 * docs/CAPABILITY_MATRIX.md is generated from this file by scripts/capability_matrix.php (CI runs --check).
 *
 * @since provider-contract/1
 */

require_once __DIR__ . '/contract.php';

if (!function_exists('provider_capability_targets')) {
    /** @return array<string, array{family:string, edition:?string, label:string, version_range:string}> */
    function provider_capability_targets(): array
    {
        return [
            'opnsense'     => ['family' => 'opnsense', 'edition' => null, 'label' => 'OPNsense',
                               'version_range' => '24.1 or later (agent plugin); production evidence on 26.x'],
            'pfsense-ce'   => ['family' => 'pfsense', 'edition' => 'community', 'label' => 'pfSense CE',
                               'version_range' => '2.x; lab evidence on 2.9.2'],
            'pfsense-plus' => ['family' => 'pfsense', 'edition' => 'plus', 'label' => 'pfSense Plus',
                               'version_range' => 'YY.MM releases; no device seen'],
        ];
    }
}

if (!function_exists('provider_capability_actions')) {
    /**
     * Every graded action: the contract's agent operations plus the manager-side reads built on ingested
     * configuration, and the vendor controller that is deliberately not used.
     *
     * @return array<string, array{label:string, capability:string, class:string, level:int, transport:string, permission:string}>
     */
    function provider_capability_actions(): array
    {
        $labels = [
            'platform_probe' => 'Platform probe (in every check-in)', 'agent_status' => 'Agent status', 'agent_install_verify' => 'Agent install check',
            'service_status' => 'Service status', 'gateway_status' => 'Gateway status', 'check_updates' => 'Firmware update check',
            'ping' => 'Ping', 'traceroute' => 'Traceroute', 'dns_lookup' => 'DNS lookup', 'interface_list' => 'Interface list',
            'speedtest_servers' => 'Speed test server list', 'speedtest_run' => 'Speed test', 'vpn_status' => 'VPN status',
            'vpn_probe' => 'VPN path probe', 'ssh_host_keys' => 'SSH host key fingerprints', 'retrieve_config' => 'Configuration read',
            'backup_upload' => 'Configuration backup', 'service_restart' => 'Service restart', 'service_start' => 'Service start',
            'service_stop' => 'Service stop', 'vpn_restart' => 'VPN service restart', 'reboot' => 'Reboot',
            'install_updates' => 'Firmware installation', 'restore_config' => 'Configuration restore', 'agent_restart' => 'Agent restart',
            'agent_update' => 'Agent update', 'ssh_key_deploy' => 'Manager SSH key install (remote GUI tunnel)',
            'policy_apply' => 'Policy apply', 'policy_confirm' => 'Policy confirm', 'policy_rollback' => 'Policy rollback',
            'emergency_block' => 'Emergency block', 'emergency_unblock' => 'Emergency unblock', 'raw_shell' => 'Raw shell command',
        ];
        $perm = [
            'platform_probe' => 'none (agent check-in)', 'backup_upload' => 'backup.create', 'restore_config' => 'backup.restore',
            'agent_update' => 'agent.update', 'policy_apply' => 'template.apply', 'policy_confirm' => 'template.apply',
            'policy_rollback' => 'template.apply', 'emergency_block' => 'security.emergency_block',
            'emergency_unblock' => 'security.emergency_block', 'speedtest_run' => 'command.diagnostic', 'raw_shell' => 'command.raw',
        ];
        $out = [];
        foreach (provider_operation_catalog() as $op => $m) {
            // Catalogue actions need the capability of their risk (risk_to_capability()); the static copy keeps the
            // generated document independent of what is loaded, and tests/provider_registry_test.php keeps it equal.
            $p = $perm[$op] ?? provider_capability_static_permission($op);
            $out[$op] = ['label' => $labels[$op] ?? $op, 'capability' => $m['capability'], 'class' => $m['class'],
                         'level' => $m['level'], 'transport' => 'agent', 'permission' => $p];
        }
        $out['config.parse']    = ['label' => 'Configuration interpretation', 'capability' => 'config.parse', 'class' => 'read', 'level' => 3, 'transport' => 'manager (stored backup)', 'permission' => 'config.search'];
        $out['snapshot.build']  = ['label' => 'Normalised snapshot (opnmgr-snapshot/1)', 'capability' => 'config.parse', 'class' => 'read', 'level' => 3, 'transport' => 'manager (stored backup)', 'permission' => 'config.search'];
        $out['rules.view']      = ['label' => 'Rule viewer (filter and NAT)', 'capability' => 'config.parse', 'class' => 'read', 'level' => 3, 'transport' => 'manager (stored backup)', 'permission' => 'config.search'];
        $out['rules.explain']   = ['label' => 'Rule explanation (order, section, action)', 'capability' => 'config.parse', 'class' => 'read', 'level' => 4, 'transport' => 'manager (stored backup)', 'permission' => 'config.search'];
        $out['policy.preview']  = ['label' => 'Policy preview (plan)', 'capability' => 'policy.preview', 'class' => 'read', 'level' => 4, 'transport' => 'manager (stored backup)', 'permission' => 'template.view'];
        $out['controller.nexus'] = ['label' => 'Vendor controller (Netgate Nexus)', 'capability' => 'none', 'class' => 'write', 'level' => 5, 'transport' => 'none', 'permission' => 'n/a'];
        return $out;
    }
}

if (!function_exists('provider_capability_static_permission')) {
    /** Risk capability of each catalogue action (agent_command_catalog() risk -> risk_to_capability()). */
    function provider_capability_static_permission(string $op): string
    {
        $low = ['agent_status', 'agent_install_verify', 'service_status', 'gateway_status', 'check_updates', 'ping', 'traceroute',
                'dns_lookup', 'interface_list', 'speedtest_servers', 'vpn_status', 'vpn_probe', 'ssh_host_keys'];
        $medium = ['retrieve_config', 'service_restart', 'service_start', 'agent_restart', 'ssh_key_deploy'];
        return in_array($op, $low, true) ? 'command.diagnostic' : (in_array($op, $medium, true) ? 'command.operational' : 'command.privileged');
    }
}

if (!function_exists('provider_capability_evidence_seed')) {
    /**
     * The recorded evidence, per target: capability-wide grades first, then per-action overrides where the record is
     * about one action. Each entry: [evidence, date|null, environment, source].
     *
     * @return array{by_capability: array<string, array<string, array{0:string,1:?string,2:string,3:string}>>,
     *               by_action: array<string, array<string, array{0:string,1:?string,2:string,3:string}>>}
     */
    function provider_capability_evidence_seed(): array
    {
        $opnProd = ['production_validated', null, 'production: the maintainer\'s two OPNsense 26.x firewalls',
                    'platform_opnsense_baseline(): in production use before mixed-fleet support (3.79.0); no date recorded'];
        $opnCaps = [];
        foreach (['telemetry.checkin', 'telemetry.health', 'telemetry.vpn', 'ha.detect', 'config.backup', 'config.parse',
                  'diagnostics.network', 'vpn.diagnostics', 'firmware.check', 'policy.preview', 'service.control',
                  'system.reboot', 'firmware.install', 'agent.update', 'remote.tunnel', 'command.raw'] as $c) {
            $opnCaps[$c] = $opnProd;
        }
        $opnCaps['config.restore'] = ['fixture_tested', null, 'CI: restore script run with curl and configctl stubbed',
                                      'roadmap backup.restore: not yet run on an OPNsense firewall; tests/config_restore_test.php'];
        $opnCaps['policy.apply'] = ['production_validated', '2026-12-23', 'production OPNsense (owner\'s test push)',
                                    'roadmap policy.deploy: validated in production 2026-12-23'];
        $opnCaps['firewall.emergency_block'] = ['fixture_tested', null, 'CI: tests/emergency_block_test.php',
                                                'roadmap seccenter.emergency_block: the OPNsense path has not run on a device yet'];

        $new = fn(string $tests): array => ['fixture_tested', null, 'CI: ' . $tests . ' (synthetic fixtures)',
                                            'new in provider-contract/1; not yet run against a real backup'];
        $lab = 'lab: pfSense CE 2.9.2 VM (firewall 12132, designated lab firewall)';
        $ce = fn(string $date, string $src): array => ['lab_verified', $date, $lab, $src];
        $ceCaps = [
            'telemetry.checkin'   => $ce('2026-12-22', 'roadmap fleet.pfsense: lab validation recorded with evidence for CE 2.9'),
            'telemetry.health'    => $ce('2026-12-22', 'roadmap fleet.pfsense: lab validation recorded with evidence for CE 2.9'),
            'ha.detect'           => $ce('2026-12-22', 'roadmap fleet.pfsense: lab validation recorded with evidence for CE 2.9'),
            'config.backup'       => $ce('2026-12-22', 'roadmap fleet.pfsense: lab validation recorded with evidence for CE 2.9'),
            'config.parse'        => $ce('2026-12-22', 'roadmap fleet.pfsense: lab validation (exposure assessment on the uploaded config)'),
            'diagnostics.network' => $ce('2026-12-22', 'roadmap fleet.pfsense: lab validation recorded with evidence for CE 2.9'),
            'service.control'     => $ce('2026-12-22', 'roadmap fleet.pfsense: lab validation recorded with evidence for CE 2.9'),
            'system.reboot'       => $ce('2026-12-22', 'roadmap fleet.pfsense; health.reboot: command 14385 came back within 3 minutes'),
            'policy.preview'      => $ce('2026-12-22', 'roadmap fleet.pfsense / policy.rules_editor: deployments 10 and 11'),
            'policy.apply'        => $ce('2026-12-22', 'roadmap policy.rules_editor: rule added (deployment 10) and deleted (11), verified in config.xml and pfctl'),
            'agent.update'        => $ce('2026-12-22', 'roadmap agent.pfsense: 1.0.4 reached the VM through the check-in update'),
            'firmware.check'      => $ce('2026-12-23', 'roadmap fleet.pfsense: lab-validated on firewall 12132 (owner decision 2026-12-23)'),
            'remote.tunnel'       => $ce('2026-12-23', 'roadmap fleet.pfsense: remote GUI tunnel lab-validated on firewall 12132'),
            'config.restore'      => $ce('2026-12-23', 'roadmap backup.restore: restore #3 installed through config_restore()'),
            'firewall.emergency_block' => $ce('2026-12-23', 'roadmap seccenter.emergency_block: block #1 enforced and re-applied after a filter reload (agent 1.0.7)'),
            'telemetry.vpn'       => ['fixture_tested', null, 'CI: tests/pfsense_collector_test.php (stand-in pfSense includes)', 'roadmap fleet.pfsense: no VPN configured on the lab VM'],
            'vpn.diagnostics'     => ['fixture_tested', null, 'CI: tests/vpn_probe_test.php', 'roadmap fleet.pfsense: no VPN configured on the lab VM'],
            'firmware.install'    => ['fixture_tested', null, 'CI: tests/platform_test.php', 'docs/PLATFORMS.md: only the failed-check path has run on a device'],
            'command.raw'         => ['none', null, '', 'roadmap fleet.pfsense: command.raw still untested'],
        ];
        // pfSense Plus: graded per action only; no capability-wide evidence exists.
        $plusCaps = [];
        return [
            'by_capability' => ['opnsense' => $opnCaps, 'pfsense-ce' => $ceCaps, 'pfsense-plus' => $plusCaps],
            'by_action' => [
                'opnsense' => [
                    'reboot' => ['production_validated', '2026-12-23', 'production OPNsense', 'roadmap health.reboot: command 14450 completed and the firewall checked in'],
                    'ssh_key_deploy' => ['production_validated', '2026-12-20', 'production OPNsense', 'roadmap agent.tunnels: Launch session confirmed on production'],
                    'install_updates' => ['production_validated', null, 'production OPNsense', 'roadmap updates.single: 26.1.3 to 26.1.11_10 on a production firewall'],
                    'agent_update' => ['production_validated', null, 'production OPNsense', 'roadmap agent.autoupdate: delivered agent updates to both firewalls'],
                    'speedtest_run' => ['production_validated', null, 'production OPNsense', 'roadmap health.speedtest'],
                    'rules.view' => ['production_validated', null, 'production OPNsense', 'roadmap policy.rules_ui: renders the production firewalls\' real rulesets from their newest backups'],
                    'snapshot.build' => $new('tests/provider_snapshot_test.php, tests/readonly_slice_test.php'),
                    'rules.explain' => $new('tests/readonly_slice_test.php'),
                ],
                'pfsense-ce' => [
                    'speedtest_run' => ['lab_verified', '2026-12-23', $lab, 'roadmap agent.pfsense: speed test queued through the manager completed (agent 1.0.6)'],
                    'vpn_restart' => ['none', null, '', 'roadmap fleet.pfsense: no VPN configured on the lab VM; WireGuard/IPsec restart is built by OpnmgrPfsenseAdapter, OpenVPN is not offered'],
                    'emergency_unblock' => $ce('2026-12-23', 'roadmap seccenter.emergency_block: Undo removed the entry from the table and the list'),
                    'rules.view' => ['fixture_tested', null, 'CI: tests/rules_viewer_test.php', 'roadmap policy.rules_ui: pfSense tested on synthetic fixtures only'],
                    'snapshot.build' => $new('tests/provider_snapshot_test.php, tests/readonly_slice_test.php'),
                    'rules.explain' => $new('tests/readonly_slice_test.php'),
                ],
                'pfsense-plus' => [
                    'platform_probe' => ['fixture_tested', null, 'CI: tests/platform_test.php (Plus edition detection)', 'docs/PLATFORMS.md: no pfSense Plus device has been available'],
                    'config.parse' => ['fixture_tested', null, 'CI: tests/platform_test.php parses tests/fixtures/configs/pfsense-plus-25.07-synthetic.xml', 'synthetic fixture only; no Plus export seen'],
                    'snapshot.build' => ['none', null, '', 'new in provider-contract/1; no Plus fixture is run through it'],
                    'rules.view' => ['none', null, '', 'no Plus fixture is run through the rule viewer'],
                    'rules.explain' => ['none', null, '', 'no Plus fixture is run through the rule viewer'],
                ],
            ],
        ];
    }
}

if (!function_exists('provider_capability_matrix')) {
    /**
     * The graded matrix: one row per action per target.
     *
     * @return list<array<string, mixed>>
     */
    function provider_capability_matrix(): array
    {
        $seed = provider_capability_evidence_seed();
        $rows = [];
        foreach (provider_capability_actions() as $action => $a) {
            foreach (provider_capability_targets() as $tid => $t) {
                $impl = 'implemented';
                $why = '';
                if ($action === 'controller.nexus') {
                    $impl = $tid === 'pfsense-plus' ? 'license_limited' : 'unsupported';
                    $why = $tid === 'pfsense-plus'
                        ? 'Netgate Nexus is a separately licensed Plus-only controller; OPNManager does not use it (docs/PLATFORMS.md section 8).'
                        : 'No vendor controller exists or is used for this target.';
                } elseif ($tid === 'pfsense-plus') {
                    $impl = 'unknown';
                    $why = 'Shares the pfSense CE code path, but no pfSense Plus device has been seen, so whether it works there is unknown.';
                }
                $ev = $seed['by_action'][$tid][$action] ?? $seed['by_capability'][$tid][$a['capability']] ?? ['none', null, '', ''];
                if ($impl !== 'implemented' && $ev[0] !== 'fixture_tested') {
                    $ev = ['none', null, '', $ev[3]];
                }
                $basis = isset($seed['by_action'][$tid][$action]) ? 'action' : (isset($seed['by_capability'][$tid][$a['capability']]) ? 'capability' : 'none');
                $rows[] = [
                    'action' => $action, 'label' => $a['label'], 'capability' => $a['capability'], 'class' => $a['class'],
                    'level' => $a['level'], 'target' => $tid, 'family' => $t['family'], 'edition' => $t['edition'],
                    'target_label' => $t['label'], 'version_range' => $t['version_range'], 'transport' => $a['transport'],
                    'required_permission' => $a['permission'], 'implementation' => $impl, 'evidence' => $ev[0],
                    'evidence_date' => $ev[1], 'evidence_environment' => $ev[2], 'evidence_source' => $ev[3], 'evidence_basis' => $basis,
                    'write_policy' => provider_capability_write_policy($a['class'], $impl, $ev[0]),
                    'unavailable_reason' => $why,
                ];
            }
        }
        return $rows;
    }
}

if (!function_exists('provider_capability_write_policy')) {
    /**
     * What the run-time gates do with an action of this grade. From the action's own implementation and evidence only.
     *   read             not a write
     *   validated        a write with lab or production evidence (still subject to the run-time gates)
     *   lab_devices_only a write without that evidence: refused except on designated lab firewalls
     *   refused          unsupported or licence-limited
     */
    function provider_capability_write_policy(string $class, string $implementation, string $evidence): string
    {
        if (in_array($implementation, ['unsupported', 'license_limited'], true)) {
            return 'refused';
        }
        if ($class === 'read') {
            return 'read';
        }
        return in_array($evidence, ['lab_verified', 'production_validated'], true) && $implementation === 'implemented'
            ? 'validated' : 'lab_devices_only';
    }
}

if (!function_exists('provider_capability_level_names')) {
    /** @return array<int, string> */
    function provider_capability_level_names(): array
    {
        return [1 => 'Discovery', 2 => 'Monitoring', 3 => 'Configuration', 4 => 'Intelligence', 5 => 'Management'];
    }
}

if (!function_exists('provider_capability_filter')) {
    /**
     * Filter matrix rows. Unknown filter values match nothing rather than everything.
     *
     * @param array{family?:string, target?:string, level?:int|string, evidence?:string, implementation?:string, q?:string} $f
     * @return list<array<string, mixed>>
     */
    function provider_capability_filter(array $rows, array $f): array
    {
        $q = strtolower(trim((string)($f['q'] ?? '')));
        return array_values(array_filter($rows, function (array $r) use ($f, $q): bool {
            foreach (['family', 'target', 'evidence', 'implementation'] as $k) {
                if (($f[$k] ?? '') !== '' && $r[$k] !== $f[$k]) {
                    return false;
                }
            }
            if (($f['level'] ?? '') !== '' && (int)$f['level'] !== (int)$r['level']) {
                return false;
            }
            if ($q !== '' && !str_contains(strtolower($r['action'] . ' ' . $r['label'] . ' ' . $r['capability'] . ' ' . $r['evidence_source']), $q)) {
                return false;
            }
            return true;
        }));
    }
}

if (!function_exists('provider_capability_device_rows')) {
    /**
     * Per-action availability for one firewall (device details card): the matrix grade for its target next to what
     * the run-time gates say now, with the reason when it is not available.
     *
     * @return list<array{action:string, label:string, level:int, class:string, available:bool, reason:string, category:?string, evidence:string}>
     */
    function provider_capability_device_rows(array $fw): array
    {
        require_once __DIR__ . '/registry.php';
        $family = $fw['platform_family'] ?? null;
        $target = $family === 'opnsense' ? 'opnsense' : ($family === 'pfsense' ? (($fw['platform_edition'] ?? '') === 'plus' ? 'pfsense-plus' : 'pfsense-ce') : null);
        $grades = [];
        foreach (provider_capability_matrix() as $r) {
            if ($r['target'] === $target) {
                $grades[$r['action']] = $r;
            }
        }
        $avail = provider_operation_availability($fw);
        $actions = provider_capability_actions();
        $out = [];
        foreach ($avail as $op => $a) {
            $out[] = ['action' => $op, 'label' => $actions[$op]['label'] ?? $op, 'level' => $a['level'], 'class' => $a['class'],
                      'available' => $a['available'], 'reason' => $a['reason'], 'category' => $a['category'],
                      'evidence' => $grades[$op]['evidence'] ?? 'none'];
        }
        return $out;
    }
}

if (!function_exists('provider_capability_markdown')) {
    /** docs/CAPABILITY_MATRIX.md, generated. Deterministic: no timestamps. */
    function provider_capability_markdown(): string
    {
        $rows = provider_capability_matrix();
        $levels = provider_capability_level_names();
        $md = "<!-- Generated by scripts/capability_matrix.php from inc/providers/capabilities.php. Do not edit by hand; CI runs --check. -->\n\n";
        $md .= "# Capability matrix\n\n";
        $md .= "Each action is graded on its own for each target. **Implementation** (implemented, unsupported, unknown, license_limited) and "
             . "**evidence** (none, fixture_tested, lab_verified, production_validated) are separate: implemented code with no evidence is "
             . "not validated. Levels group actions for reading only (" . implode(', ', array_map(fn($k, $v) => "$k $v", array_keys($levels), $levels)) . ") "
             . "and never grant anything.\n\n";
        $md .= "**Write policy** is derived from the action's own grade: `validated` writes still pass the run-time gates; `lab_devices_only` "
             . "writes run only on designated lab firewalls; `refused` never runs. At run time the provider registry "
             . "(`inc/providers/registry.php`, contract `" . PROVIDER_CONTRACT_VERSION . "`) and `platform_capability_allows()` decide, "
             . "using the validations recorded on each installation; this table is the repository's record of evidence, not a gate.\n\n";
        $md .= "Evidence marked *(capability)* was recorded for the capability the action exercises (for example one network diagnostic "
             . "for ping, traceroute and DNS lookup), not for that action by itself; *(action)* was recorded for the action. "
             . "Sources are the roadmap notes and documents named per row. Dates appear only where the source gives one. "
             . "pfSense Plus has never been seen by this project: every Plus action is `unknown`.\n\n";
        $md .= "## Targets\n\n| Target | Family | Edition | Version range |\n|---|---|---|---|\n";
        foreach (provider_capability_targets() as $id => $t) {
            $md .= "| {$t['label']} (`{$id}`) | {$t['family']} | " . ($t['edition'] ?? '-') . " | {$t['version_range']} |\n";
        }
        $md .= "\n## Summary\n\n| Target | Actions | production_validated | lab_verified | fixture_tested | none |\n|---|---|---|---|---|---|\n";
        foreach (provider_capability_targets() as $id => $t) {
            $sub = array_filter($rows, fn($r) => $r['target'] === $id);
            $c = array_count_values(array_column($sub, 'evidence'));
            $md .= sprintf("| %s | %d | %d | %d | %d | %d |\n", $t['label'], count($sub), $c['production_validated'] ?? 0,
                           $c['lab_verified'] ?? 0, $c['fixture_tested'] ?? 0, $c['none'] ?? 0);
        }
        foreach (provider_capability_targets() as $id => $t) {
            $md .= "\n## {$t['label']}\n\n| Level | Action | Class | Permission | Implementation | Evidence | Date | Write policy | Source |\n|---|---|---|---|---|---|---|---|---|\n";
            foreach ($rows as $r) {
                if ($r['target'] !== $id) {
                    continue;
                }
                $src = $r['evidence_source'] !== '' ? $r['evidence_source'] : $r['unavailable_reason'];
                if ($r['evidence_environment'] !== '' && $r['evidence'] !== 'none') {
                    $src = $r['evidence_environment'] . '. ' . $src;
                }
                $ev = $r['evidence'] . ($r['evidence'] !== 'none' && $r['evidence_basis'] !== 'none' ? ' *(' . $r['evidence_basis'] . ')*' : '');
                $md .= sprintf("| %d %s | `%s` %s | %s | `%s` | %s | %s | %s | %s | %s |\n", $r['level'], $levels[$r['level']], $r['action'],
                    $r['label'], $r['class'], $r['required_permission'], $r['implementation'], $ev, $r['evidence_date'] ?? '-',
                    $r['write_policy'], str_replace('|', '/', $src));
            }
        }
        return $md;
    }
}

if (!function_exists('provider_capability_device_card_html')) {
    /**
     * The Capabilities card on a firewall's page: every contract operation with whether it may be queued now, and the
     * reason when not. The same answers the gates give (provider_operation_availability()).
     */
    function provider_capability_device_card_html(array $fw): string
    {
        require_once __DIR__ . '/../platform/platform.php';
        $h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
        $rows = provider_capability_device_rows($fw);
        $levels = provider_capability_level_names();
        $ok = count(array_filter($rows, fn($r) => $r['available']));
        $res = provider_resolve($fw);
        $id = (int)($fw['id'] ?? 0);
        $who = $res['provider'] !== null ? 'the ' . $res['provider']->id . ' provider (' . PROVIDER_CONTRACT_VERSION . ')'
            : 'no provider: ' . ($res['error'] !== null ? $res['error']->message : 'unknown platform');
        $o = '<section class="card mb-3" aria-labelledby="fd-caps-h"><div class="card-header d-flex justify-content-between align-items-center flex-wrap gap-2">'
           . '<h2 class="section-title mb-0" id="fd-caps-h">Capabilities</h2>'
           . '<span class="small"><a href="/firewall_capabilities.php?id=' . $id . '">Platform details</a> · <a href="/capabilities.php">Capability matrix</a></span></div>'
           . '<div class="card-body"><p class="mb-2">' . $ok . ' of ' . count($rows) . ' actions available now, through ' . $h($who) . '.</p>'
           . '<details class="fd-caps"><summary>Every action, with the reason when it is not available</summary>'
           . '<div class="table-responsive"><table class="table table-sm mb-0"><caption class="visually-hidden">Actions on this firewall</caption>'
           . '<thead><tr><th scope="col">Action</th><th scope="col">Level</th><th scope="col">Now</th><th scope="col">Evidence</th><th scope="col">Reason</th></tr></thead><tbody>';
        foreach ($rows as $r) {
            $o .= '<tr><th scope="row" class="fw-normal">' . $h($r['label']) . ' <code class="small">' . $h($r['action']) . '</code></th>'
                . '<td>' . (int)$r['level'] . ' ' . $h($levels[$r['level']] ?? '') . '</td>'
                . '<td><span class="status-badge ' . ($r['available'] ? 'tone-success">Available' : 'tone-neutral">Not available') . '</span></td>'
                . '<td>' . $h(str_replace('_', ' ', $r['evidence'])) . '</td>'
                . '<td class="small">' . ($r['available'] ? '' : $h(($r['category'] !== null ? '[' . $r['category'] . '] ' : '') . $r['reason'])) . '</td></tr>';
        }
        return $o . '</tbody></table></div></details></div></section>';
    }
}
