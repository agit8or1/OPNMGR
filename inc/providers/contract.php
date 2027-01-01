<?php
/**
 * OPNMGR provider contract, version 1 (roadmap: providers.registry).
 *
 * A provider is what OPNManager knows about one kind of managed device and the path it reaches it by. The contract
 * describes that knowledge as data, separately for each concern a multi-vendor manager has to answer:
 *
 *   device identity     how the family/edition/version is established, and from what evidence
 *   transport           how a request reaches the device (here only "agent": the device's own agent polls the manager)
 *   authentication      how the device proves who it is, and how its credentials are held
 *   inventory           what the device reports about itself
 *   telemetry           what it reports on a schedule
 *   config ingestion    how its configuration reaches the manager (and where the raw original stays)
 *   policy translation  how a manager-side policy becomes device configuration
 *   preview             how a change is shown before anything is sent
 *   application         how a change is installed
 *   verification        how the manager checks the change took effect
 *   recovery            what happens when it did not
 *
 * Requests and responses are immutable objects: a request names one operation from a fixed allow-list and carries
 * already-validated parameters; a response is ok with data, or an error with a category from a closed set. There is
 * no free-form shell anywhere in this contract: shell text is an implementation detail of the agent path (the
 * existing platform adapters build it), never part of a request.
 *
 * Written when PHP 8.1 was the floor (8.3 since 3.152.0), so immutability uses readonly promoted properties on final classes
 * rather than PHP 8.2 readonly classes; the effect is the same (every property is write-once).
 *
 * @since provider-contract/1
 */

if (!defined('PROVIDER_CONTRACT_VERSION')) {
    define('PROVIDER_CONTRACT_VERSION', 'provider-contract/1');
}

if (!enum_exists('ProviderErrorCategory')) {
    /** The only reasons a provider may give for not doing something. Closed set: callers switch on it. */
    enum ProviderErrorCategory: string
    {
        case UnsupportedAction   = 'unsupported_action';
        case UnknownFamily       = 'unknown_family';
        case ConflictingFamily   = 'conflicting_family';
        case IncompatibleVersion = 'incompatible_version';
        case CredentialExpired   = 'credential_expired';
        case TransportFailure    = 'transport_failure';
        case PermissionDenied    = 'permission_denied';
    }
}

if (!class_exists('ProviderError')) {
    final class ProviderError
    {
        /** @param array<string, scalar|null> $context */
        public function __construct(
            public readonly ProviderErrorCategory $category,
            public readonly string $message,
            public readonly array $context = [],
        ) {
        }

        /** @return array{category:string, message:string, context:array<string, scalar|null>} */
        public function toArray(): array
        {
            return ['category' => $this->category->value, 'message' => $this->message, 'context' => $this->context];
        }
    }
}

if (!function_exists('provider_operation_catalog')) {
    /**
     * Every operation a provider request may name, with the platform capability it exercises (inc/platform/platform.php
     * platform_action_capability()), its class and the capability level it belongs to:
     *
     *   1 discovery     identity and agent presence
     *   2 monitoring    status, telemetry, read-only diagnostics
     *   3 configuration configuration ingestion and read-only interpretation
     *   4 intelligence  manager-side analysis of ingested data (preview, explanation)
     *   5 management    anything that changes the device
     *
     * The level is a grouping for people. It never grants anything: whether a write may run is decided per action
     * (inc/providers/capabilities.php) and by the existing gates.
     *
     * The agent operations are exactly the actions platform_action_capability() maps (tests/provider_registry_test.php
     * keeps the two in step); 'raw_shell' is the operation a free-form queued command (is_raw = 1) is graded as.
     *
     * @return array<string, array{capability:string, class:string, level:int, transport:string}>
     */
    function provider_operation_catalog(): array
    {
        $a = fn(string $cap, string $class, int $level): array => ['capability' => $cap, 'class' => $class, 'level' => $level, 'transport' => 'agent'];
        return [
            // 1 discovery
            'platform_probe'       => $a('telemetry.checkin', 'read', 1),
            'agent_status'         => $a('telemetry.checkin', 'read', 1),
            'agent_install_verify' => $a('telemetry.checkin', 'read', 1),
            // 2 monitoring
            'service_status'       => $a('telemetry.checkin', 'read', 2),
            'gateway_status'       => $a('telemetry.health', 'read', 2),
            'check_updates'        => $a('firmware.check', 'read', 2),
            'ping'                 => $a('diagnostics.network', 'read', 2),
            'traceroute'           => $a('diagnostics.network', 'read', 2),
            'dns_lookup'           => $a('diagnostics.network', 'read', 2),
            'interface_list'       => $a('diagnostics.network', 'read', 2),
            'speedtest_servers'    => $a('diagnostics.network', 'read', 2),
            'speedtest_run'        => $a('diagnostics.network', 'read', 2),
            'vpn_status'           => $a('vpn.diagnostics', 'read', 2),
            'vpn_probe'            => $a('vpn.diagnostics', 'read', 2),
            'ssh_host_keys'        => $a('remote.tunnel', 'read', 2),
            // 3 configuration (ingestion)
            'retrieve_config'      => $a('config.backup', 'read', 3),
            'backup_upload'        => $a('config.backup', 'read', 3),
            // 5 management
            'service_restart'      => $a('service.control', 'write', 5),
            'service_start'        => $a('service.control', 'write', 5),
            'service_stop'         => $a('service.control', 'write', 5),
            'vpn_restart'          => $a('service.control', 'write', 5),
            'reboot'               => $a('system.reboot', 'write', 5),
            'install_updates'      => $a('firmware.install', 'write', 5),
            'restore_config'       => $a('config.restore', 'write', 5),
            'agent_restart'        => $a('agent.update', 'write', 5),
            'agent_update'         => $a('agent.update', 'write', 5),
            'ssh_key_deploy'       => $a('remote.tunnel', 'write', 5),
            'policy_apply'         => $a('policy.apply', 'write', 5),
            'policy_confirm'       => $a('policy.apply', 'write', 5),
            'policy_rollback'      => $a('policy.apply', 'write', 5),
            'emergency_block'      => $a('firewall.emergency_block', 'write', 5),
            'emergency_unblock'    => $a('firewall.emergency_block', 'write', 5),
            'raw_shell'            => $a('command.raw', 'write', 5),
        ];
    }
}

if (!class_exists('ProviderRequest')) {
    /**
     * One request to a provider. Immutable; the operation must be in provider_operation_catalog() or the constructor
     * throws, so an unlisted operation cannot even be represented.
     */
    final class ProviderRequest
    {
        /** @param array<string, scalar|null> $params already validated against the action catalogue */
        public function __construct(
            public readonly string $operation,
            public readonly int $firewallId,
            public readonly array $params = [],
            public readonly string $contractVersion = PROVIDER_CONTRACT_VERSION,
        ) {
            if (!isset(provider_operation_catalog()[$operation])) {
                throw new InvalidArgumentException('Operation is not in the provider contract: ' . substr($operation, 0, 64));
            }
            if ($contractVersion !== PROVIDER_CONTRACT_VERSION) {
                throw new InvalidArgumentException('Unsupported provider contract version');
            }
            if ($firewallId < 1) {
                throw new InvalidArgumentException('A provider request needs a firewall id');
            }
            foreach ($params as $k => $v) {
                if (!is_string($k) || !(is_scalar($v) || $v === null)) {
                    throw new InvalidArgumentException('Provider request parameters are a flat map of scalars');
                }
            }
        }
    }
}

if (!class_exists('ProviderResponse')) {
    final class ProviderResponse
    {
        /** @param array<string, mixed> $data */
        private function __construct(
            public readonly bool $ok,
            public readonly array $data,
            public readonly ?ProviderError $error,
        ) {
        }

        /** @param array<string, mixed> $data */
        public static function success(array $data = []): self
        {
            return new self(true, $data, null);
        }

        /** @param array<string, scalar|null> $context */
        public static function failure(ProviderErrorCategory $category, string $message, array $context = []): self
        {
            return new self(false, [], new ProviderError($category, $message, $context));
        }

        /** @return array<string, mixed> */
        public function toArray(): array
        {
            return ['ok' => $this->ok, 'data' => $this->data, 'error' => $this->error?->toArray()];
        }
    }
}

if (!interface_exists('ProviderTransport')) {
    /**
     * How a request reaches a device. Typed in and out; no shell text crosses this boundary. The only implementation
     * is the existing agent command queue (AgentQueueTransport, inc/providers/registry.php). Vendor HTTP APIs are not
     * implemented: none has been exercised against a real device here, and the contract forbids guessing one.
     */
    interface ProviderTransport
    {
        /** "agent" (the device's agent polls the manager). */
        public function kind(): string;

        public function request(ProviderRequest $request): ProviderResponse;
    }
}

if (!class_exists('ProviderDescriptor')) {
    /**
     * What one provider is and does, concern by concern. Pure data; immutable.
     */
    final class ProviderDescriptor
    {
        /**
         * @param string[]              $editions        editions this provider covers
         * @param array<string, mixed>  $deviceIdentity
         * @param array<string, mixed>  $authentication
         * @param array<string, mixed>  $inventory
         * @param array<string, mixed>  $telemetry
         * @param array<string, mixed>  $configIngestion
         * @param array<string, mixed>  $policyTranslation
         * @param array<string, mixed>  $preview
         * @param array<string, mixed>  $application
         * @param array<string, mixed>  $verification
         * @param array<string, mixed>  $recovery
         * @param string[]              $operations      operations this provider implements (subset of the catalogue)
         * @param array<string, string> $minAgentVersion operation => lowest agent version that handles it correctly
         */
        public function __construct(
            public readonly string $id,
            public readonly string $family,
            public readonly array $editions,
            public readonly string $transport,
            public readonly string $agentFlavor,
            public readonly array $deviceIdentity,
            public readonly array $authentication,
            public readonly array $inventory,
            public readonly array $telemetry,
            public readonly array $configIngestion,
            public readonly array $policyTranslation,
            public readonly array $preview,
            public readonly array $application,
            public readonly array $verification,
            public readonly array $recovery,
            public readonly array $operations,
            public readonly array $minAgentVersion,
            public readonly string $contractVersion = PROVIDER_CONTRACT_VERSION,
        ) {
            $unknown = array_diff($operations, array_keys(provider_operation_catalog()));
            if ($unknown) {
                throw new InvalidArgumentException('Provider ' . $id . ' lists operations outside the contract: ' . implode(', ', $unknown));
            }
            $stray = array_diff(array_keys($minAgentVersion), $operations);
            if ($stray) {
                throw new InvalidArgumentException('Provider ' . $id . ' sets agent minimums for operations it does not implement');
            }
        }

        public function implements(string $operation): bool
        {
            return in_array($operation, $this->operations, true);
        }

        /** @return array<string, mixed> */
        public function toArray(): array
        {
            return [
                'id' => $this->id, 'contract_version' => $this->contractVersion, 'family' => $this->family,
                'editions' => $this->editions, 'transport' => $this->transport, 'agent_flavor' => $this->agentFlavor,
                'device_identity' => $this->deviceIdentity, 'authentication' => $this->authentication,
                'inventory' => $this->inventory, 'telemetry' => $this->telemetry,
                'config_ingestion' => $this->configIngestion, 'policy_translation' => $this->policyTranslation,
                'preview' => $this->preview, 'application' => $this->application,
                'verification' => $this->verification, 'recovery' => $this->recovery,
                'operations' => $this->operations, 'min_agent_version' => $this->minAgentVersion,
            ];
        }
    }
}
