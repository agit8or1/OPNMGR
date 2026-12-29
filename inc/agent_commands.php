<?php
/**
 * OPNMGR Remote Operations
 *
 * OPNMGR legitimately needs to run things on managed firewalls, so this module
 * does not remove that capability - it splits it in two:
 *
 *   A. Structured actions. A fixed catalogue of operations addressed by id
 *      ('service_restart') with typed, validated parameters. The shell text is
 *      built here from a template; nothing an operator types is ever
 *      concatenated into it unescaped.
 *
 *   B. Raw shell. Still available, because this is an MSP administrator tool,
 *      but it is now an explicitly privileged path: admin-only by default,
 *      gated by a setting, and always written to the audit log with the user,
 *      source IP, target firewall and (later) the result.
 *
 * Every queue goes through queue_firewall_command(), which is the only place
 * that inserts into firewall_commands, so a command can never be attributed to
 * the wrong firewall or escape the audit trail.
 *
 * @since 3.12.0
 */

require_once __DIR__ . '/audit.php';
require_once __DIR__ . '/platform/platform.php';

if (!function_exists('agent_service_allowlist')) {
    /**
     * Services a structured action may act on.
     *
     * An allowlist rather than a pattern: these are the service names OPNsense
     * ships, and anything outside the list is rejected instead of escaped.
     *
     * @return string[]
     */
    function agent_service_allowlist(): array {
        return [
            'unbound', 'dnsmasq', 'dhcpd', 'kea-dhcp4', 'kea-dhcp6',
            'openvpn', 'ipsec', 'strongswan', 'wireguard', 'frr',
            'nginx', 'lighttpd', 'openssh', 'sshd', 'ntpd', 'chronyd',
            'syslog-ng', 'cron', 'configd', 'suricata', 'zabbix-agent',
            'haproxy', 'squid', 'radvd', 'miniupnpd', 'telegraf',
            'monit', 'netdata', 'collectd', 'apcupsd', 'pf', 'filter',
        ];
    }
}

if (!function_exists('agent_command_catalog')) {
    /**
     * The structured operation catalogue.
     *
     * Each entry:
     *   label     - what the UI shows
     *   category  - grouping
     *   risk      - LOW | MEDIUM | HIGH | CRITICAL
     *   params    - name => ['type' => ..., 'required' => bool]
     *   internal  - optional; true for actions only the manager itself queues.
     *               agent_action_is_internal() lets request handlers refuse them.
     *   build     - fn(array $params): string  returns the shell command
     *
     * Parameter types are validated by validate_action_params() before build()
     * is called, and every interpolation inside build() uses escapeshellarg().
     *
     * @return array<string, array>
     */
    function agent_command_catalog(): array {
        static $catalog = null;
        if ($catalog !== null) {
            return $catalog;
        }

        $catalog = [
            // --- system ------------------------------------------------------
            'reboot' => [
                'label'    => 'Reboot firewall',
                'category' => 'system',
                'risk'     => 'HIGH',
                'params'   => ['delay_minutes' => ['type' => 'int', 'min' => 0, 'max' => 60, 'required' => false]],
                'build'    => fn(array $p) => sprintf(
                    '/sbin/shutdown -r +%d "Reboot requested via OPNManager"',
                    $p['delay_minutes'] ?? 1
                ),
            ],
            'service_status' => [
                'label'    => 'Service status',
                'category' => 'services',
                'risk'     => 'LOW',
                'params'   => ['service' => ['type' => 'service', 'required' => true]],
                'build'    => fn(array $p) => '/usr/local/sbin/configctl ' . escapeshellarg($p['service']) . ' status',
            ],
            'service_restart' => [
                'label'    => 'Restart service',
                'category' => 'services',
                'risk'     => 'MEDIUM',
                'params'   => ['service' => ['type' => 'service', 'required' => true]],
                'build'    => fn(array $p) => '/usr/local/sbin/configctl ' . escapeshellarg($p['service']) . ' restart',
            ],
            'service_start' => [
                'label'    => 'Start service',
                'category' => 'services',
                'risk'     => 'MEDIUM',
                'params'   => ['service' => ['type' => 'service', 'required' => true]],
                'build'    => fn(array $p) => '/usr/local/sbin/configctl ' . escapeshellarg($p['service']) . ' start',
            ],
            'service_stop' => [
                'label'    => 'Stop service',
                'category' => 'services',
                'risk'     => 'HIGH',
                'params'   => ['service' => ['type' => 'service', 'required' => true]],
                'build'    => fn(array $p) => '/usr/local/sbin/configctl ' . escapeshellarg($p['service']) . ' stop',
            ],

            // --- updates -----------------------------------------------------
            'check_updates' => [
                'label'    => 'Check for updates',
                'category' => 'packages',
                'risk'     => 'LOW',
                'params'   => [],
                'build'    => fn(array $p) => '/usr/local/sbin/opnsense-update -c',
            ],
            'install_updates' => [
                'label'    => 'Install updates',
                'category' => 'packages',
                'risk'     => 'HIGH',
                'params'   => [],
                // Redirect the updater's own output to a log rather than letting
                // it stream back through the agent.
                //
                // The agent executes commands as `eval "$cmd" 2>&1 | head -1000`.
                // A real upgrade emits far more than 1000 lines (fw48's
                // 26.1.3 -> 26.1.11 run pulled 99 packages), and when head exits
                // the writer gets SIGPIPE - which can kill opnsense-update
                // partway through an upgrade. Writing to a file keeps the
                // updater's stdout off that pipe entirely, and the bounded tail
                // below is all that ever reaches head.
                //
                // The exit code is captured and echoed as a parseable marker
                // because the agent hardcodes "status":"completed" when it
                // reports back, so the transport cannot tell us whether the
                // upgrade actually succeeded. It is written into the log too, so
                // the outcome survives a reboot that cuts the report short.
                'build'    => fn(array $p) =>
                    'LOG=/var/log/opnmanager_update.log; '
                    . ': >"$LOG" 2>/dev/null; '
                    . '/usr/local/sbin/opnsense-update -bkp >>"$LOG" 2>&1; '
                    . 'rc=$?; '
                    . 'echo "OPNMGR_UPDATE_EXIT=$rc" >>"$LOG"; '
                    . 'echo "OPNMGR_UPDATE_EXIT=$rc"; '
                    . 'echo "--- opnsense-update output (last 80 lines) ---"; '
                    . 'tail -n 80 "$LOG"',
            ],

            // --- diagnostics -------------------------------------------------
            'ping' => [
                'label'    => 'Ping host',
                'category' => 'network',
                'risk'     => 'LOW',
                'params'   => [
                    'target' => ['type' => 'host', 'required' => true],
                    'count'  => ['type' => 'int', 'min' => 1, 'max' => 20, 'required' => false],
                ],
                'build'    => fn(array $p) => sprintf(
                    '/sbin/ping -c %d -t 10 %s',
                    $p['count'] ?? 4,
                    escapeshellarg($p['target'])
                ),
            ],
            'traceroute' => [
                'label'    => 'Traceroute',
                'category' => 'network',
                'risk'     => 'LOW',
                'params'   => ['target' => ['type' => 'host', 'required' => true]],
                'build'    => fn(array $p) => '/usr/sbin/traceroute -w 2 -q 1 -m 20 ' . escapeshellarg($p['target']),
            ],
            'dns_lookup' => [
                'label'    => 'DNS lookup',
                'category' => 'network',
                'risk'     => 'LOW',
                'params'   => [
                    'target' => ['type' => 'host', 'required' => true],
                    'type'   => ['type' => 'enum', 'values' => ['A','AAAA','MX','TXT','NS','CNAME','SOA','PTR'], 'required' => false],
                ],
                'build'    => fn(array $p) => sprintf(
                    '/usr/bin/drill %s %s',
                    escapeshellarg($p['target']),
                    escapeshellarg($p['type'] ?? 'A')
                ),
            ],
            // 3.110.2 (roadmap security.direct_queue_writes): actions for commands that used to be inserted as raw shell.
            'ssh_key_deploy' => [
                'label'    => 'Install the manager\'s SSH public key',
                'category' => 'agent',
                'risk'     => 'MEDIUM',
                // Internal only: the manager queues this itself (scripts/manage_ssh_keys.php,
                // cron/tunnel_health_monitor.php). A caller-supplied key from the web would
                // let any operator add their own key to root's authorized_keys.
                'internal' => true,
                'params'   => ['public_key' => ['type' => 'ssh_pubkey', 'required' => true]],
                'build'    => function (array $p) {
                    require_once __DIR__ . '/ssh_authorized_key.php';
                    return (string)opnmgr_authorized_key_command($p['public_key'], 'SSH_KEY_DEPLOYED');
                },
            ],
            'ssh_host_keys' => [
                'label'    => 'Report SSH host key fingerprints',
                'category' => 'agent',
                'risk'     => 'LOW',
                'params'   => [],
                'build'    => fn(array $p) => 'for f in /conf/sshd/ssh_host_*_key.pub /usr/local/etc/ssh/ssh_host_*_key.pub /etc/ssh/ssh_host_*_key.pub; '
                                            . 'do [ -f "$f" ] && ssh-keygen -lf "$f"; done',
            ],
            'speedtest_servers' => [
                'label'    => 'List nearby Ookla speed test servers',
                'category' => 'network',
                'risk'     => 'LOW',
                'params'   => [],
                'build'    => fn(array $p) => OpnmgrBaseAdapter::SPEEDTEST_SERVERS_SHELL,
            ],
            'gateway_status' => [
                'label'    => 'Gateway diagnostics',
                'category' => 'network',
                'risk'     => 'LOW',
                'params'   => [],
                'build'    => fn(array $p) => '/usr/local/sbin/configctl interface gateways status',
            ],
            'interface_list' => [
                'label'    => 'Interface list',
                'category' => 'network',
                'risk'     => 'LOW',
                'params'   => [],
                'build'    => fn(array $p) => '/sbin/ifconfig -a',
            ],

            // --- VPN ----------------------------------------------------------
            'vpn_status' => [
                'label'    => 'VPN status',
                'category' => 'network',
                'risk'     => 'LOW',
                'params'   => ['vpn_type' => ['type' => 'enum', 'values' => ['wireguard','openvpn','ipsec'], 'required' => true]],
                'build'    => function (array $p) {
                    return match ($p['vpn_type']) {
                        'wireguard' => '/usr/local/bin/wg show all',
                        'openvpn'   => '/usr/local/sbin/configctl openvpn status',
                        'ipsec'     => '/usr/local/sbin/configctl ipsec status',
                    };
                },
            ],
            'vpn_probe' => [
                'label'    => 'VPN bounded probe',
                'category' => 'network',
                'risk'     => 'LOW',
                // One bounded probe, sourced from an address inside the tunnel's
                // protected network. Built by OpnmgrBaseAdapter::vpnProbeShell()
                // so the catalogue and both platform adapters share one shape.
                // A probe from the firewall is not client traffic: it does not
                // traverse the LAN rule set a client's packets would.
                'params'   => [
                    'method' => ['type' => 'enum', 'values' => ['icmp','tcp','udp','traceroute'], 'required' => true],
                    'target' => ['type' => 'ip', 'required' => true],
                    'source' => ['type' => 'ip', 'required' => false],
                    'port'   => ['type' => 'int', 'min' => 1, 'max' => 65535, 'required' => false],
                    'size'   => ['type' => 'int', 'min' => 0, 'max' => 1472, 'required' => false],
                ],
                'build'    => fn(array $p) => OpnmgrBaseAdapter::vpnProbeShell($p),
            ],
            'vpn_restart' => [
                'label'    => 'Restart VPN',
                'category' => 'network',
                'risk'     => 'HIGH',
                'params'   => ['vpn_type' => ['type' => 'enum', 'values' => ['wireguard','openvpn','ipsec'], 'required' => true]],
                'build'    => function (array $p) {
                    return match ($p['vpn_type']) {
                        'wireguard' => '/usr/local/sbin/configctl wireguard restart',
                        'openvpn'   => '/usr/local/sbin/configctl openvpn restart',
                        'ipsec'     => '/usr/local/sbin/configctl ipsec restart',
                    };
                },
            ],

            // --- configuration -------------------------------------------------
            'retrieve_config' => [
                'label'    => 'Retrieve configuration',
                'category' => 'backup',
                'risk'     => 'MEDIUM',
                'params'   => [],
                // The real work is done by the backup upload builder; this entry
                // exists so the action shows up in the catalogue and audit log.
                'build'    => fn(array $p) => '/bin/cat /conf/config.xml | /usr/bin/head -c 1',
            ],

            // --- agent ----------------------------------------------------------
            'agent_status' => [
                'label'    => 'Agent status',
                'category' => 'agent',
                'risk'     => 'LOW',
                'params'   => [],
                'build'    => fn(array $p) => '/usr/local/etc/rc.d/opnmanager_agent status 2>&1 || pgrep -lf opnmanager_agent',
            ],
            'agent_restart' => [
                'label'    => 'Restart agent',
                'category' => 'agent',
                'risk'     => 'MEDIUM',
                'params'   => [],
                'build'    => fn(array $p) => '/usr/local/etc/rc.d/opnmanager_agent restart',
            ],
            'agent_install_verify' => [
                'label'    => 'Verify agent installation',
                'category' => 'agent',
                'risk'     => 'LOW',
                'params'   => [],
                // Read-only. The 1.5.5 and 1.5.6 packages shipped without their
                // etc/ tree, and the installer does not check the cp exit code,
                // so a fresh install from either leaves the OPNsense plugin hook
                // and the rc.d startup script absent while appearing to succeed.
                // Parsed by scripts/check_agent_install.php - keep the marker and
                // the key=value shape in step with it.
                'build'    => fn(array $p) =>
                    'printf \'OPNMGR_INSTALL_PROBE_V1\\n\'; '
                  . 'for f in /usr/local/etc/inc/plugins.inc.d/opnmanageragent.inc '
                  . '/usr/local/etc/rc.d/opnmanager_agent; do '
                  . 'if [ -f "$f" ]; then printf \'%s=present\\n\' "$f"; '
                  . 'else printf \'%s=MISSING\\n\' "$f"; fi; done; '
                  . 'printf \'rc_enable=%s\\n\' "$(/usr/sbin/sysrc -n opnmanager_agent_enable 2>/dev/null || echo unset)"',
            ],
        ];

        return $catalog;
    }
}

if (!function_exists('agent_action_is_internal')) {
    /**
     * Whether a catalogue action is reserved for the manager's own scripts.
     * Endpoints that take an action id from a request (api/queue_action.php)
     * refuse these and leave them out of the catalogue they publish.
     */
    function agent_action_is_internal(string $action): bool {
        return !empty(agent_command_catalog()[$action]['internal']);
    }
}

if (!function_exists('validate_action_params')) {
    /**
     * Validate and normalise parameters for a structured action.
     *
     * Rejects rather than sanitises: an out-of-range value is an error, not
     * something to silently clamp, so an operator is never surprised by a
     * command that did something other than what they asked for.
     *
     * @param string $action
     * @param array  $params
     * @return array{ok:bool, error:string, params:array}
     */
    function validate_action_params(string $action, array $params): array {
        $catalog = agent_command_catalog();
        if (!isset($catalog[$action])) {
            return ['ok' => false, 'error' => 'Unknown action', 'params' => []];
        }

        $spec  = $catalog[$action]['params'];
        $clean = [];

        // Reject unexpected parameters outright.
        foreach (array_keys($params) as $given) {
            if (!isset($spec[$given])) {
                return ['ok' => false, 'error' => "Unexpected parameter '{$given}'", 'params' => []];
            }
        }

        foreach ($spec as $name => $rule) {
            $present = array_key_exists($name, $params)
                && $params[$name] !== null
                && $params[$name] !== '';

            if (!$present) {
                if (!empty($rule['required'])) {
                    return ['ok' => false, 'error' => "Missing required parameter '{$name}'", 'params' => []];
                }
                continue;
            }

            $value = $params[$name];

            switch ($rule['type']) {
                case 'int':
                    if (!is_numeric($value) || (int)$value != $value) {
                        return ['ok' => false, 'error' => "Parameter '{$name}' must be an integer", 'params' => []];
                    }
                    $value = (int)$value;
                    if (isset($rule['min']) && $value < $rule['min']) {
                        return ['ok' => false, 'error' => "Parameter '{$name}' is below the minimum of {$rule['min']}", 'params' => []];
                    }
                    if (isset($rule['max']) && $value > $rule['max']) {
                        return ['ok' => false, 'error' => "Parameter '{$name}' exceeds the maximum of {$rule['max']}", 'params' => []];
                    }
                    break;

                case 'service':
                    // Union of the per-platform lists; platform_action_verdict()
                    // then checks the name against the target's own list.
                    $known = array_merge(agent_service_allowlist(),
                        (new OpnmgrPfsenseAdapter())->serviceAllowlist());
                    if (!in_array($value, $known, true)) {
                        return ['ok' => false, 'error' => "Service '{$value}' is not in the allowed list", 'params' => []];
                    }
                    break;

                case 'enum':
                    if (!in_array($value, $rule['values'], true)) {
                        return [
                            'ok'     => false,
                            'error'  => "Parameter '{$name}' must be one of: " . implode(', ', $rule['values']),
                            'params' => [],
                        ];
                    }
                    break;

                case 'ip':
                    // A literal address only: probes must never resolve names,
                    // and a hostname would let the target change under us.
                    $value = trim((string)$value);
                    if (filter_var($value, FILTER_VALIDATE_IP) === false) {
                        return ['ok' => false, 'error' => "Parameter '{$name}' must be an IP address", 'params' => []];
                    }
                    break;

                case 'ssh_pubkey':
                    // One well-formed public key line (3.110.2, ssh_key_deploy); the builder quotes it again.
                    require_once __DIR__ . '/ssh_authorized_key.php';
                    if (!is_string($value) || !opnmgr_valid_public_key($value)) {
                        return ['ok' => false, 'error' => "Parameter '{$name}' must be one SSH public key line", 'params' => []];
                    }
                    $value = trim($value);
                    break;

                case 'host':
                    $value = trim((string)$value);
                    $isIp   = filter_var($value, FILTER_VALIDATE_IP) !== false;
                    // Hostname: labels of alphanumerics and hyphens, max 253 chars.
                    $isHost = strlen($value) <= 253
                        && preg_match('/^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$/', $value) === 1;
                    if (!$isIp && !$isHost) {
                        return ['ok' => false, 'error' => "Parameter '{$name}' is not a valid host or IP address", 'params' => []];
                    }
                    break;

                default:
                    return ['ok' => false, 'error' => "Unsupported parameter type for '{$name}'", 'params' => []];
            }

            $clean[$name] = $value;
        }

        return ['ok' => true, 'error' => '', 'params' => $clean];
    }
}

if (!function_exists('build_structured_command')) {
    /**
     * Turn a validated action into the shell text the agent will run.
     *
     * @return array{ok:bool, error:string, command:string, risk:string, label:string, params:array}
     */
    function build_structured_command(string $action, array $params, ?array $firewall = null): array {
        $validated = validate_action_params($action, $params);
        if (!$validated['ok']) {
            return ['ok' => false, 'error' => $validated['error'], 'command' => '',
                    'risk' => 'LOW', 'label' => '', 'params' => []];
        }

        $entry = agent_command_catalog()[$action];

        // With a target firewall the shell comes from its platform adapter, and
        // an action the platform cannot take is refused with the reason. The
        // two-argument form is the OPNsense build, kept for existing callers;
        // queue_firewall_command() still gates whatever it is handed.
        if ($firewall !== null) {
            $verdict = platform_action_verdict($firewall, $action, $validated['params']);
            if (!$verdict['ok']) {
                return ['ok' => false, 'error' => $verdict['error'], 'command' => '',
                        'risk' => $entry['risk'], 'label' => $entry['label'], 'params' => []];
            }
            $command = $verdict['command'];
        } else {
            $command = ($entry['build'])($validated['params']);
        }

        return [
            'ok'      => true,
            'error'   => '',
            'command' => $command,
            'risk'    => $entry['risk'],
            'label'   => $entry['label'],
            'params'  => $validated['params'],
        ];
    }
}

if (!function_exists('queue_firewall_command')) {
    /**
     * The only place a command is inserted into firewall_commands.
     *
     * Verifies the target firewall exists (so a manipulated id cannot queue
     * work against a firewall that is not there, or against the wrong one via
     * a stale reference), records the acting user, and writes an audit entry.
     *
     * @param int    $firewallId
     * @param string $command     Shell text
     * @param string $description Human-readable summary
     * @param array  $opts        action, parameters, is_raw, risk
     * @return array{ok:bool, error:string, command_id:int, hostname:string, error_category?:?string}
     */
    function queue_firewall_command(int $firewallId, string $command, string $description, array $opts = []): array {
        $isRaw = (bool)($opts['is_raw'] ?? true);
        $risk  = $opts['risk'] ?? ($isRaw ? 'CRITICAL' : 'MEDIUM');
        $action = $opts['action'] ?? null;

        if ($command === '') {
            return ['ok' => false, 'error' => 'Empty command', 'command_id' => 0, 'hostname' => ''];
        }

        $stmt = db()->prepare('SELECT * FROM firewalls WHERE id = ?');
        $stmt->execute([$firewallId]);
        $firewall = $stmt->fetch(PDO::FETCH_ASSOC);

        if (!$firewall) {
            audit_log('command.queue', [
                'success'     => false,
                'object_type' => 'firewall',
                'object_id'   => (string)$firewallId,
                'message'     => 'Attempt to queue a command against a firewall that does not exist',
            ]);
            return ['ok' => false, 'error' => 'Firewall not found', 'command_id' => 0, 'hostname' => ''];
        }

        // An offboarded customer's firewall (agent access disabled, migration 0095): its agent is refused, so nothing
        // queued for it could ever be collected. Refuse instead of letting work pile up for a later replay.
        if (!empty($firewall['agent_disabled_at'])) {
            audit_log('command.queue', [
                'success' => false, 'object_type' => 'firewall', 'object_id' => (string)$firewallId, 'firewall_id' => $firewallId,
                'message' => 'Refused: agent access to this firewall is disabled (customer offboarded)',
            ]);
            return ['ok' => false, 'error' => 'Agent access to this firewall is disabled (customer offboarded)', 'command_id' => 0,
                    'hostname' => $firewall['hostname']];
        }

        // Platform gate. The same check runs again at delivery (agent_checkin),
        // which also catches rows inserted by endpoints that bypass this
        // function; refusing here gives the operator the reason immediately.
        $verdict = platform_delivery_verdict($firewall, [
            'command' => $command, 'action' => $action, 'is_raw' => $isRaw ? 1 : 0,
        ]);
        if (!$verdict['deliver']) {
            $reason = preg_replace('/^Not delivered(?: \([a-z_]+\))?: /', '', $verdict['reason']);
            audit_log('command.queue', [
                'success'     => false,
                'object_type' => 'firewall',
                'object_id'   => (string)$firewallId,
                'firewall_id' => $firewallId,
                'message'     => 'Refused by platform gate: ' . substr($reason, 0, 400),
                'metadata'    => ['action' => $action, 'is_raw' => $isRaw, 'category' => $verdict['category'] ?? null],
            ]);
            return ['ok' => false, 'error' => $reason, 'command_id' => 0, 'hostname' => $firewall['hostname'],
                    'error_category' => $verdict['category'] ?? null];
        }

        $params = isset($opts['parameters']) && is_array($opts['parameters'])
            ? json_encode($opts['parameters'])
            : null;

        db()->prepare(
            'INSERT INTO firewall_commands
                (firewall_id, command, command_type, description, status,
                 action, parameters, is_raw, risk_level,
                 queued_by_user_id, queued_by_username, queued_from_ip)
             VALUES (?,?,?,?,"pending",?,?,?,?,?,?,?)'
        )->execute([
            $firewallId,
            $command,
            // command_type may be named by the caller (3.110.2: speed tests keep 'speedtest', which the scheduler's
            // duplicate check and the result handler read); otherwise it follows is_raw.
            in_array($opts['command_type'] ?? '', ['speedtest'], true) ? $opts['command_type'] : ($isRaw ? 'shell' : 'structured'),
            substr($description, 0, 255),
            $action,
            $params,
            $isRaw ? 1 : 0,
            $risk,
            $_SESSION['user_id']  ?? null,
            $_SESSION['username'] ?? null,
            audit_client_ip(),
        ]);

        $commandId = (int)db()->lastInsertId();

        audit_log($isRaw ? 'command.raw' : 'command.action', [
            'success'     => true,
            'object_type' => 'command',
            'object_id'   => (string)$commandId,
            'firewall_id' => $firewallId,
            'message'     => sprintf(
                '%s queued against %s: %s',
                $isRaw ? 'Raw shell command' : ('Action ' . $action),
                $firewall['hostname'],
                substr($description !== '' ? $description : $command, 0, 200)
            ),
            'metadata'    => [
                'action'     => $action,
                'is_raw'     => $isRaw,
                'risk'       => $risk,
                'parameters' => $opts['parameters'] ?? null,
                // The raw command text is recorded deliberately: the spec
                // requires the executed command to be in the audit log.
                'command'    => substr($command, 0, 2000),
            ],
        ]);

        return ['ok' => true, 'error' => '', 'command_id' => $commandId, 'hostname' => $firewall['hostname']];
    }
}

if (!function_exists('raw_command_mode')) {
    /**
     * How much of the raw shell path is available: 'off', 'approved' (only
     * commands matching the approved command catalogue, inc/approved_commands.php)
     * or 'any'. Set under Settings > Security policy.
     *
     * raw_command_mode (3.83.0) wins when it holds a valid value. Otherwise the
     * older raw_command_enabled switch decides: '1' meant unrestricted, so it
     * maps to 'any'. No row at all means off (3.80.1): installs from schema.sql
     * seed no settings, and the old `$v === false` default gave every fresh
     * install root shell on the fleet.
     */
    function raw_command_mode(): string {
        try {
            $stmt = db()->prepare('SELECT `name`, `value` FROM settings WHERE `name` IN (?, ?)');
            $stmt->execute(['raw_command_mode', 'raw_command_enabled']);
            $rows = $stmt->fetchAll(PDO::FETCH_KEY_PAIR);
            $mode = (string)($rows['raw_command_mode'] ?? '');
            if (in_array($mode, ['off', 'approved', 'any'], true)) {
                return $mode;
            }
            return (string)($rows['raw_command_enabled'] ?? '0') === '1' ? 'any' : 'off';
        } catch (Throwable $e) {
            // Fail closed: a settings read error must not grant root shell.
            error_log('OPNMGR: could not read the raw command mode, refusing raw commands: ' . $e->getMessage());
            return 'off';
        }
    }
}

if (!function_exists('raw_commands_enabled')) {
    /**
     * Whether the raw shell path is available at all (in either mode).
     *
     * An administrator can turn it off entirely without losing structured
     * operations.
     */
    function raw_commands_enabled(): bool {
        return raw_command_mode() !== 'off';
    }
}

/**
 * Determine the real outcome of an install_updates command from its output.
 *
 * The agent reports every command as "completed" regardless of exit status, so
 * a failed upgrade is indistinguishable from a successful one at the transport
 * level. install_updates therefore echoes its own exit code, which this reads.
 *
 * @param string $result Decoded command output
 * @return array{known:bool, exit_code:?int, ok:bool, started?:bool}
 * @since 3.19.1
 */
function interpret_update_result(string $result): array {
    if (preg_match('/OPNMGR_UPDATE_EXIT=(\d{1,3})\b/', $result, $m)) {
        $code = (int)$m[1];
        return ['known' => true, 'exit_code' => $code, 'ok' => $code === 0];
    }
    // pfSense (3.140.0): the upgrade was started detached and reboots the box when done; its outcome is the
    // version reported after the reboot, not this command.
    if (strpos($result, 'OPNMGR_UPDATE_STARTED') !== false) {
        return ['known' => false, 'exit_code' => null, 'ok' => false, 'started' => true];
    }
    // No marker: an older agent, or the box rebooted before it could report.
    // Say so rather than assuming the upgrade worked.
    return ['known' => false, 'exit_code' => null, 'ok' => false];
}

/**
 * SQL fragment matching commands that take the firewall down as they run.
 *
 * A reboot, halt or poweroff can never report a result: the box stops
 * executing partway through, so the agent that was going to POST the outcome
 * dies with it. Any retry logic keyed on "no result within N minutes" will
 * therefore see these as stuck forever and redeliver them on every check-in -
 * which is a reboot loop, not a retry. This fragment is how both the settling
 * and the timeout paths in agent_checkin.php agree on which commands those are.
 *
 * Matched against the command text rather than description or risk level,
 * because those are optional and operator-supplied while the command text is
 * what actually runs.
 *
 * @return string A parenthesised SQL boolean over the `command` column
 * @since 3.19.5
 */
function agent_unacknowledgeable_command_sql(): string {
    return "(command LIKE '%/sbin/reboot%'"
         . " OR command LIKE '%/sbin/halt%'"
         . " OR command LIKE '%/sbin/poweroff%'"
         . " OR command LIKE '%shutdown -r%'"
         . " OR command LIKE '%shutdown -h%'"
         . " OR command LIKE '%shutdown -p%'"
         // An agent install stops the agent, unpacks, and starts it again. The
         // process executing the command is killed partway through, so a result
         // can never arrive - the same property as a reboot, and it was not in
         // this list. The command sat in 'sent', the ten-minute sweep returned
         // it to 'pending', and the firewall reinstalled its agent again. One
         // firewall was lost to that loop on 2026-09-15.
         . " OR command LIKE '%install_opnmanager_agent.sh%'"
         . " OR command LIKE '%pkg install%os-opnmanager-agent%'"
         . " OR command LIKE '%opnmanager_agent restart%')";
}

/**
 * Keeps agent update commands out of the stuck-command sweeps (GitHub issue #77).
 *
 * An agent update's text restarts the agent, so the sweep above settled an
 * unanswered one as completed, and an update that is installed but not yet
 * confirmed is deliberately left 'sent'. Neither is "done" nor "to be
 * redelivered": inc/agent_update_result.php (agent_update_settle()) decides
 * them from the new agent's own report, or fails them after
 * AGENT_UPDATE_CONFIRM_MINUTES.
 *
 * @return string A parenthesised SQL boolean over the `action` column
 * @since agent 1.9.7 (GitHub issue #77)
 */
function agent_update_sweep_exclusion_sql(): string {
    return "(action IS NULL OR action <> 'agent_update')";
}

/**
 * PHP counterpart of agent_unacknowledgeable_command_sql().
 *
 * @param string|null $command The queued shell text
 * @return bool True if the firewall goes down executing it
 * @since 3.19.5
 */
function agent_command_is_unacknowledgeable(?string $command): bool {
    $c = strtolower((string)$command);
    if ($c === '') {
        return false;
    }
    foreach (['/sbin/reboot', '/sbin/halt', '/sbin/poweroff',
              'shutdown -r', 'shutdown -h', 'shutdown -p',
              // Restarting or replacing the agent kills the process that would
              // have reported the result; see the SQL counterpart above.
              'install_opnmanager_agent.sh', 'os-opnmanager-agent',
              'opnmanager_agent restart'] as $needle) {
        if (strpos($c, $needle) !== false) {
            return true;
        }
    }
    return false;
}

/**
 * Close out down-the-box commands that have been sent and cannot answer.
 *
 * Called before the stuck-command timeout resets anything, so a reboot is
 * settled as done instead of being handed back to the firewall that just
 * carried it out. The absence of a result is the expected outcome here, not a
 * failure, so these are marked completed with a note explaining why no output
 * was ever captured.
 *
 * @param int $firewall_id  Firewall whose queue to settle
 * @param int $timeout_mins How long to wait before concluding it went down
 * @return int Number of commands settled
 * @since 3.19.5
 */
function settle_unacknowledgeable_commands(int $firewall_id, int $timeout_mins = 10): int {
    $mins = max(1, $timeout_mins);
    $sql = "UPDATE firewall_commands
               SET status = 'completed',
                   completed_at = NOW(),
                   result = COALESCE(result, 'No result: the firewall went down executing this command, which is the expected outcome. Settled automatically so it is not redelivered.')
             WHERE firewall_id = ?
               AND status = 'sent'
               AND sent_at < DATE_SUB(NOW(), INTERVAL {$mins} MINUTE)
               AND " . agent_unacknowledgeable_command_sql() . "
               AND " . agent_update_sweep_exclusion_sql();

    $stmt = db()->prepare($sql);
    $stmt->execute([$firewall_id]);
    $n = $stmt->rowCount();
    if ($n > 0) {
        error_log("Settled $n unacknowledgeable command(s) for firewall $firewall_id (reboot/halt: no result expected)");
    }
    return $n;
}
