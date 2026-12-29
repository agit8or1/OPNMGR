<?php
/**
 * OPNMGR provider registry (roadmap: providers.registry).
 *
 * Two providers are registered, both on the existing agent path ("path A": the device's own agent polls the manager
 * over signed HTTPS and runs what it is handed):
 *
 *   opnsense-agent   OPNsense, os-opnmanager-agent plugin   -> OpnmgrOpnsenseAdapter
 *   pfsense-agent    pfSense CE / Plus, agent/pfsense       -> OpnmgrPfsenseAdapter
 *
 * They describe what already exists; they do not replace it. Shell text is still built by the platform adapters, and
 * every existing gate (platform_capability_allows(): unsupported / unavailable / stale / untested-outside-the-lab, the
 * foreign-tool check, the service allow-list) still runs. The registry adds one gate in front of them, in
 * platform_delivery_verdict() and platform_action_verdict(), so it runs both when a command is queued
 * (queue_firewall_command(), build_structured_command()) and when an agent collects it (agent_checkin.php
 * platform_filter_deliverable()). It fails closed with a typed category:
 *
 *   unknown_family        the platform is not verified: only level-1/2 discovery reads (the ones the legacy unknown
 *                         adapter already allowed, which are how a platform gets verified) pass
 *   conflicting_family    the evidence disagrees, or the reporting agent is the other product's: same restriction
 *   unsupported_action    the operation is not in the contract, or not implemented by this provider
 *   incompatible_version  the agent is older than the lowest version that handles this operation correctly
 *                         (rolling upgrades: an old agent is refused instead of handed something it misreads)
 *
 * policy_confirm and policy_rollback are exempt, exactly as in platform_delivery_verdict(): withholding a confirmation
 * triggers a rollback, and withholding a rollback leaves an unverified change.
 *
 * @since provider-contract/1
 */

require_once __DIR__ . '/contract.php';

if (!function_exists('provider_registry')) {
    /**
     * Every registered provider, by id. Built once per request.
     *
     * @return array<string, ProviderDescriptor>
     */
    function provider_registry(): array
    {
        static $reg = null;
        if ($reg !== null) {
            return $reg;
        }
        $all = array_keys(provider_operation_catalog());
        $agentAuth = [
            'method' => 'Per-device API key plus HMAC-SHA256 request signing (inc/agent_auth.php); enrolment by a single-use 24 h token',
            'storage' => 'agent_api_key / agent_api_secret encrypted at rest (inc/crypto.php)',
            'expiry' => 'none: credentials are rotated by re-enrolment, never time-limited',
        ];
        $reg = [
            'opnsense-agent' => new ProviderDescriptor(
                id: 'opnsense-agent',
                family: 'opnsense',
                editions: [''],
                transport: 'agent',
                agentFlavor: 'opnsense-plugin',
                deviceIdentity: [
                    'evidence' => ['agent:opnsense-version binary', 'config root <opnsense>', 'legacy plugin version output (medium)'],
                    'function' => 'platform_detect()',
                ],
                authentication: $agentAuth,
                inventory: ['source' => 'check-in payload: product/FreeBSD/config versions, interfaces, packages, probes'],
                telemetry: ['source' => 'check-in every checkin_interval seconds: health, gateways, services, VPN, CPU, latency'],
                configIngestion: [
                    'source' => 'config.xml uploaded by the agent (backup_upload)',
                    'raw_storage' => 'inc/backup_storage.php (outside the document root, checksummed)',
                    'normalised' => 'inc/platform/config_model.php -> inc/providers/snapshot.php',
                ],
                policyTranslation: ['engine' => 'inc/policy/render*.php: OPNsense MVC and legacy sections'],
                preview: ['function' => 'policy_preview_firewall()', 'source' => 'newest stored backup, never the live device'],
                application: ['mechanism' => 'OPNsense\\Core\\Config::restoreBackup() then a detached reload, with an on-device recovery timer',
                              'adapter' => 'OpnmgrOpnsenseAdapter::installConfigShell()'],
                verification: ['mechanism' => 'read-back backup re-planned against the revision; an unchanged plan confirms'],
                recovery: ['mechanism' => 'on-device timer reinstalls the previous config unless confirmed; manager rollback command'],
                operations: $all,
                minAgentVersion: [
                    // inc/policy/deploy.php policy_agent_apply_ready(): older agents killed the recovery timer at 300 s.
                    'policy_apply' => '1.9.1',
                ],
            ),
            'pfsense-agent' => new ProviderDescriptor(
                id: 'pfsense-agent',
                family: 'pfsense',
                editions: ['community', 'plus', 'unknown'],
                transport: 'agent',
                agentFlavor: 'pfsense-agent',
                deviceIdentity: [
                    'evidence' => ['agent:/etc/inc/globals.inc (xml_rootobj pfsense)', 'config root <pfsense>',
                                   'edition: globals.plus.inc, else 2.x = CE, YY.MM = Plus, else unknown'],
                    'function' => 'platform_detect(), platform_pfsense_edition()',
                ],
                authentication: $agentAuth,
                inventory: ['source' => 'check-in payload from agent/pfsense (opnmgr_collect.php, pfSense PHP includes, read-only)'],
                telemetry: ['source' => 'check-in: health, gateways, services, CPU, package audit, latency'],
                configIngestion: [
                    'source' => 'config.xml uploaded by the agent (backup_upload)',
                    'raw_storage' => 'inc/backup_storage.php (outside the document root, checksummed)',
                    'normalised' => 'inc/platform/config_model.php -> inc/providers/snapshot.php',
                ],
                policyTranslation: ['engine' => 'inc/policy/render*.php: pfSense <filter> section by tracker'],
                preview: ['function' => 'policy_preview_firewall()', 'source' => 'newest stored backup, never the live device'],
                application: ['mechanism' => 'config_restore() from config.lib.inc then a detached reload, with an on-device recovery timer',
                              'adapter' => 'OpnmgrPfsenseAdapter::installConfigShell()'],
                verification: ['mechanism' => 'read-back backup re-planned against the revision; an unchanged plan confirms'],
                recovery: ['mechanism' => 'on-device timer reinstalls the previous config unless confirmed; manager rollback command'],
                operations: $all,
                minAgentVersion: [
                    'policy_apply'    => '1.0.1',   // policy_agent_apply_ready(): timeout --foreground keeps the recovery timer
                    'speedtest_run'   => '1.0.6',   // inc/speedtest.php SPEEDTEST_PFSENSE_MIN_AGENT
                    'emergency_block' => '1.0.7',   // inc/security/emergency.php EMERGENCY_PFSENSE_MIN_AGENT
                ],
            ),
        ];
        return $reg;
    }
}

if (!function_exists('provider_for_family')) {
    function provider_for_family(?string $family): ?ProviderDescriptor
    {
        foreach (provider_registry() as $p) {
            if ($p->family === $family) {
                return $p;
            }
        }
        return null;
    }
}

if (!function_exists('provider_resolve')) {
    /**
     * The provider for a firewall row, or why there is none.
     *
     * @return array{provider:?ProviderDescriptor, error:?ProviderError}
     */
    function provider_resolve(array $fw): array
    {
        $family = $fw['platform_family'] ?? null;
        $flavor = (string)($fw['agent_flavor'] ?? '');
        if (!empty($fw['platform_detection_conflict'])) {
            return ['provider' => null, 'error' => new ProviderError(ProviderErrorCategory::ConflictingFamily,
                'Platform evidence conflicts (' . substr((string)$fw['platform_detection_conflict'], 0, 200) . '); read-only until resolved.')];
        }
        $provider = provider_for_family(is_string($family) ? $family : null);
        if ($provider === null) {
            return ['provider' => null, 'error' => new ProviderError(ProviderErrorCategory::UnknownFamily,
                'Platform not verified; only discovery reads are allowed until the agent reports it.')];
        }
        // An agent of the other product reporting for this firewall is a conflict, not a detail.
        $other = array_filter(provider_registry(), fn(ProviderDescriptor $p) => $p->family !== $provider->family && $p->agentFlavor === $flavor);
        if ($flavor !== '' && $other) {
            return ['provider' => null, 'error' => new ProviderError(ProviderErrorCategory::ConflictingFamily,
                sprintf('The firewall is recorded as %s but its agent is %s; read-only until resolved.', $provider->family, $flavor),
                ['family' => $provider->family, 'agent_flavor' => $flavor])];
        }
        return ['provider' => $provider, 'error' => null];
    }
}

if (!function_exists('provider_operation_for_command')) {
    /** The contract operation a firewall_commands row (or a would-be row) is: raw shell, a catalogue action, or null. */
    function provider_operation_for_command(array $cmd): ?string
    {
        if ((int)($cmd['is_raw'] ?? 1) === 1) {
            return 'raw_shell';
        }
        $action = (string)($cmd['action'] ?? '');
        return isset(provider_operation_catalog()[$action]) ? $action : null;
    }
}

if (!function_exists('provider_agent_version_ok')) {
    /** Whether a reported agent version is at least $min. An unknown or unparseable version is not. */
    function provider_agent_version_ok(?string $reported, string $min): bool
    {
        $v = preg_replace('/[^0-9.]/', '', (string)$reported);
        return $v !== '' && preg_match('/^\d+(\.\d+)*$/', $v) === 1 && version_compare($v, $min, '>=');
    }
}

if (!function_exists('provider_discovery_capabilities')) {
    /**
     * The read capabilities a firewall without a verified provider may still use: the same three the legacy unknown
     * platform was allowed (platform_capabilities()), because a check-in, a backup and base diagnostics are how its
     * platform gets established.
     */
    function provider_discovery_capabilities(): array
    {
        return ['telemetry.checkin', 'config.backup', 'diagnostics.network'];
    }
}

if (!function_exists('provider_gate')) {
    /**
     * The registry's verdict on one command for one firewall: null to continue to the existing gates, or the typed
     * reason it must not be queued or delivered.
     *
     * @param array $fw  firewall row
     * @param array $cmd command row or would-be row: action, is_raw
     */
    function provider_gate(array $fw, array $cmd): ?ProviderError
    {
        $op = provider_operation_for_command($cmd);
        if ($op === null) {
            return new ProviderError(ProviderErrorCategory::UnsupportedAction,
                sprintf('Action %s is not an operation in %s.', substr((string)($cmd['action'] ?? ''), 0, 64), PROVIDER_CONTRACT_VERSION),
                ['action' => substr((string)($cmd['action'] ?? ''), 0, 64)]);
        }
        $meta = provider_operation_catalog()[$op];
        $res = provider_resolve($fw);
        $provider = $res['provider'];
        if ($provider === null) {
            if ($meta['class'] === 'read' && in_array($meta['capability'], provider_discovery_capabilities(), true)) {
                return null;
            }
            return $res['error'];
        }
        if (!$provider->implements($op)) {
            return new ProviderError(ProviderErrorCategory::UnsupportedAction,
                sprintf('%s is not implemented by the %s provider.', $op, $provider->id), ['operation' => $op]);
        }
        $min = $provider->minAgentVersion[$op] ?? null;
        if ($min !== null && !provider_agent_version_ok($fw['agent_version'] ?? null, $min)) {
            $have = trim((string)($fw['agent_version'] ?? ''));
            return new ProviderError(ProviderErrorCategory::IncompatibleVersion,
                sprintf('%s needs %s agent %s or later; this firewall reports %s.', $op, $provider->family, $min, $have !== '' ? $have : 'no version'),
                ['operation' => $op, 'min_agent_version' => $min, 'agent_version' => substr($have, 0, 32)]);
        }
        return null;
    }
}

if (!function_exists('provider_operation_availability')) {
    /**
     * Capability discovery for one firewall: every contract operation with whether it may be queued now and why not.
     * Combines the registry gate with the existing platform gate, so it never claims more than the dispatcher allows.
     *
     * @return array<string, array{available:bool, class:string, level:int, capability:string, category:?string, reason:string}>
     */
    function provider_operation_availability(array $fw): array
    {
        $out = [];
        foreach (provider_operation_catalog() as $op => $meta) {
            $cmd = $op === 'raw_shell' ? ['is_raw' => 1, 'action' => null] : ['is_raw' => 0, 'action' => $op];
            $row = ['available' => true, 'class' => $meta['class'], 'level' => $meta['level'], 'capability' => $meta['capability'],
                    'category' => null, 'reason' => ''];
            $err = in_array($op, ['policy_confirm', 'policy_rollback'], true) ? null : provider_gate($fw, $cmd);
            if ($err !== null) {
                $row['available'] = false;
                $row['category'] = $err->category->value;
                $row['reason'] = $err->message;
            } elseif (function_exists('platform_capability_allows')) {
                $allow = platform_capability_allows($fw, $meta['capability']);
                if (!$allow['allowed']) {
                    $row['available'] = false;
                    $row['category'] = 'platform_' . $allow['state'];
                    $row['reason'] = $allow['reason'];
                }
            }
            $out[$op] = $row;
        }
        return $out;
    }
}

if (!class_exists('AgentQueueTransport')) {
    /**
     * The agent path as a typed transport: a ProviderRequest for a catalogue action becomes a queued command through
     * build_structured_command() (platform adapter, parameter validation, platform gate) and queue_firewall_command()
     * (registry gate, platform gate, audit). Operations with a pipeline of their own (backups, restore, policy
     * deployments, emergency blocks, agent updates, speed tests) are refused here with unsupported_action: they must keep
     * going through that pipeline and its approvals. The acting user needs the action's risk capability.
     */
    final class AgentQueueTransport implements ProviderTransport
    {
        public function kind(): string
        {
            return 'agent';
        }

        public function request(ProviderRequest $request): ProviderResponse
        {
            require_once __DIR__ . '/../permissions.php';
            require_once __DIR__ . '/../agent_commands.php';
            $catalog = agent_command_catalog();
            $op = $request->operation;
            if (!isset($catalog[$op]) || agent_action_is_internal($op)) {
                return ProviderResponse::failure(ProviderErrorCategory::UnsupportedAction,
                    "{$op} is not offered through the typed agent transport; it has its own pipeline.", ['operation' => $op]);
            }
            $need = risk_to_capability((string)$catalog[$op]['risk']);
            if (!can($need)) {
                return ProviderResponse::failure(ProviderErrorCategory::PermissionDenied,
                    "Queuing {$op} needs the {$need} capability.", ['operation' => $op, 'capability' => $need]);
            }
            require_once __DIR__ . '/../scope.php';
            $fw = platform_firewall($request->firewallId);
            // Outside the user's customer scope answers exactly like a missing firewall, so ids cannot be probed.
            if ($fw === null || !scope_can_firewall($request->firewallId)) {
                return ProviderResponse::failure(ProviderErrorCategory::TransportFailure, 'Firewall not found.');
            }
            $gate = provider_gate($fw, ['action' => $op, 'is_raw' => 0]);
            if ($gate !== null) {
                return ProviderResponse::failure($gate->category, $gate->message, $gate->context);
            }
            $built = build_structured_command($op, $request->params, $fw);
            if (!$built['ok']) {
                return ProviderResponse::failure(ProviderErrorCategory::UnsupportedAction, $built['error'], ['operation' => $op]);
            }
            $q = queue_firewall_command($request->firewallId, $built['command'], $built['label'],
                ['is_raw' => false, 'action' => $op, 'parameters' => $built['params'], 'risk' => $built['risk']]);
            if (!$q['ok']) {
                $cat = ProviderErrorCategory::tryFrom((string)($q['error_category'] ?? '')) ?? ProviderErrorCategory::TransportFailure;
                return ProviderResponse::failure($cat, $q['error'], ['operation' => $op]);
            }
            return ProviderResponse::success(['command_id' => $q['command_id'], 'transport' => 'agent',
                                              'delivery' => 'queued; collected at the agent\'s next check-in']);
        }
    }
}
