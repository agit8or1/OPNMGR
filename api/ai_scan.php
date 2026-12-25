<?php
/**
 * AI Config Scan API
 * Analyzes firewall configuration and generates security report
 */

require_once __DIR__ . '/../inc/bootstrap.php';
require_once __DIR__ . '/../inc/ai_redaction.php';

require_once __DIR__ . '/../inc/agent_version.php';
require_once __DIR__ . '/../inc/firewall_policy.php';
require_once __DIR__ . '/../inc/secrets.php';

/**
 * Run one scan and return its outcome.
 *
 * This was the body of the endpoint, executed on include. Including the file to
 * reach fetchFirewallConfig() - which is what scripts/run_auto_scans.php needs -
 * therefore ran a whole scan with no firewall id, sent headers, and exited. So
 * scheduled scanning could not be built on it, and was not: the script called a
 * performAIScan() that has never existed.
 *
 * It is a function now, called by the endpoint below and by the scheduler, so
 * the two cannot drift apart.
 *
 * `http_code` is advisory for the web caller and ignored elsewhere.
 */
function opnmgr_run_ai_scan(int $firewall_id, string $scan_type = 'config_only', ?string $provider = null): array
{
    $response = ['success' => false, 'error' => '', 'http_code' => 200];

    try {
    // Get firewall details
    $stmt = db()->prepare("SELECT * FROM firewalls WHERE id = ?");
    $stmt->execute([$firewall_id]);
    $firewall = $stmt->fetch();

    if (!$firewall) {
        throw new Exception('Firewall not found');
    }

    // Get agent version
    $agent_stmt = db()->prepare("SELECT agent_version FROM firewall_agents WHERE firewall_id = ? AND agent_type = 'primary' LIMIT 1");
    $agent_stmt->execute([$firewall_id]);
    $agent_data = $agent_stmt->fetch();
    if ($agent_data) {
        $firewall['agent_version'] = $agent_data['agent_version'];
    }
    
    // Get AI provider settings
    if ($provider) {
        $stmt = db()->prepare("SELECT * FROM ai_settings WHERE provider = ? AND is_active = TRUE");
        $stmt->execute([$provider]);
    } else {
        // ORDER BY id: if more than one row is somehow active, the same provider
        // must run every time. Silently alternating between two LLMs would be
        // worse than picking the wrong one.
        $stmt = db()->query("SELECT * FROM ai_settings WHERE is_active = TRUE ORDER BY id LIMIT 1");
    }
    $ai_settings = $stmt->fetch();

    if (!$ai_settings) {
        throw new Exception('No active AI provider configured. Please configure an AI provider in Settings > AI Configuration.');
    }
    
    // Fetch firewall configuration
    // AI is opt-in and can be switched off entirely. Nothing else in the
    // product depends on it: configuration search, security checks, health,
    // updates, drift, alerting and backups all work without it.
    if (!ai_enabled()) {
        // Naming the page is not enough when the page is not in the menu:
        // "Enable it in AI Settings" was answered with "where?". The path is
        // the answer.
        $response['http_code'] = 403;
        $response['error'] = 'AI analysis is disabled. Enable it at Settings > AI Analysis (/ai_settings.php), '
                           . 'after reviewing what is transmitted to the provider.';
        $response['settings_url'] = '/ai_settings.php';
        return $response;
    }

    $config_data = fetchFirewallConfig($firewall);

    if (!$config_data) {
        throw new Exception('Failed to fetch firewall configuration. Check SSH connectivity.');
    }
    
    // Fetch logs if requested
    $log_data = null;
    if ($scan_type === 'config_with_logs') {
        $log_data = fetchFirewallLogs($firewall, ['filter', 'system', 'resolver']);
    }
    
    // Create config snapshot
    $config_hash = hash('sha256', json_encode($config_data));
    $stmt = db()->prepare("INSERT INTO config_snapshots (firewall_id, config_hash, config_data, rule_count, interface_count) VALUES (?, ?, ?, ?, ?)");
    $stmt->execute([
        $firewall_id,
        $config_hash,
        json_encode($config_data),
        $config_data['rule_count'] ?? 0,
        $config_data['interface_count'] ?? 0
    ]);
    $snapshot_id = db()->lastInsertId();
    
    // Perform AI analysis
    $start_time = microtime(true);
    $analysis = performAIAnalysis($ai_settings, $config_data, $firewall, $scan_type, $log_data);
    $scan_duration = round((microtime(true) - $start_time) * 1000);

    // Add log analysis summary if logs were analyzed
    if ($scan_type === 'config_with_logs' && $log_data) {
        $log_count = count($log_data);
        $total_lines = 0;
        foreach ($log_data as $log_content) {
            if (!empty($log_content) && $log_content !== "Log not available") {
                $total_lines += count(explode("\n", $log_content));
            }
        }

        if ($total_lines > 0) {
            $log_summary = "\n\n**Log Analysis:** Analyzed $total_lines lines from " . $log_count . " log file(s) (" . implode(", ", array_keys($log_data)) . "). ";

            // Check for threats - handle both arrays and strings
            $active_threats_count = 0;
            if (isset($analysis['active_threats'])) {
                if (is_array($analysis['active_threats'])) {
                    $active_threats_count = count($analysis['active_threats']);
                }
            }

            if ($active_threats_count > 0) {
                $log_summary .= "Detected " . $active_threats_count . " active threat(s). ";
            } else {
                $log_summary .= "No active threats detected. ";
            }

            // Check for suspicious IPs - handle both arrays and strings
            $suspicious_ips_count = 0;
            if (isset($analysis['suspicious_ips'])) {
                if (is_array($analysis['suspicious_ips'])) {
                    $suspicious_ips_count = count($analysis['suspicious_ips']);
                }
            }

            if ($suspicious_ips_count > 0) {
                $log_summary .= $suspicious_ips_count . " suspicious IP(s) identified.";
            } else {
                $log_summary .= "No suspicious activity detected in logs.";
            }

            $analysis['summary'] .= $log_summary;
        }
    }

    // Save scan report
    $usage = last_token_usage();
    $stmt = db()->prepare("
        INSERT INTO ai_scan_reports (
            firewall_id, config_snapshot_id, scan_type, provider, model,
            overall_grade, security_score, risk_level, summary, 
            recommendations, concerns, improvements, full_report, scan_duration,
            prompt_tokens, completion_tokens, total_tokens
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ");
    $stmt->execute([
        $firewall_id,
        $snapshot_id,
        $scan_type,
        $ai_settings['provider'],
        $ai_settings['model'],
        $analysis['grade'],
        $analysis['score'],
        $analysis['risk_level'],
        report_section_text($analysis['summary'] ?? ''),
        report_section_text($analysis['recommendations'] ?? ''),
        report_section_text($analysis['concerns'] ?? ''),
        report_section_text($analysis['improvements'] ?? ''),
        report_section_text($analysis['full_report'] ?? ''),
        $scan_duration,
        $usage['prompt'],
        $usage['completion'],
        $usage['total']
    ]);
    $report_id = db()->lastInsertId();
    
    // Save log analysis results if logs were analyzed
    if ($scan_type === 'config_with_logs' && $log_data) {
        foreach ($log_data as $log_type => $log_content) {
            if (empty($log_content) || $log_content === "Log not available") {
                continue;
            }
            
            $lines_analyzed = count(explode("\n", $log_content));

            // Ensure proper JSON array format
            $active_threats_data = $analysis['active_threats'] ?? [];
            if (is_string($active_threats_data)) {
                $active_threats_data = []; // Convert string to empty array
            }
            $active_threats = json_encode($active_threats_data);

            $suspicious_ips_data = $analysis['suspicious_ips'] ?? [];
            if (is_string($suspicious_ips_data)) {
                $suspicious_ips_data = []; // Convert string to empty array
            }
            $suspicious_ips = json_encode($suspicious_ips_data);
            
            $stmt = db()->prepare("
                INSERT INTO log_analysis_results (
                    report_id, log_type, lines_analyzed, active_threats, suspicious_ips,
                    blocked_attempts, failed_auth_attempts, anomaly_score, threat_level
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ");
            $stmt->execute([
                $report_id,
                $log_type,
                $lines_analyzed,
                $active_threats,
                $suspicious_ips,
                $analysis['blocked_attempts'] ?? 0,
                $analysis['failed_auth_attempts'] ?? 0,
                $analysis['anomaly_score'] ?? 0,
                $analysis['threat_level'] ?? 'low'
            ]);
        }
    }
    
    // Save individual findings
    if (!empty($analysis['findings'])) {
        $stmt = db()->prepare("
            INSERT INTO ai_scan_findings (report_id, source, category, severity, title, description, recommendation, affected_rules)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ");
        foreach ($analysis['findings'] as $finding) {
            $stmt->execute([
                $report_id,
                $finding['source'] ?? 'config',  // Default to 'config' if not specified
                $finding['category'] ?? 'General',
                $finding['severity'] ?? 'info',
                $finding['title'],
                $finding['description'],
                $finding['recommendation'] ?? '',
                $finding['affected_rules'] ?? ''
            ]);
        }
    }
    
    // Update firewall AI settings
    $stmt = db()->prepare("
        INSERT INTO firewall_ai_settings (firewall_id, last_scan_at)
        VALUES (?, NOW())
        ON DUPLICATE KEY UPDATE last_scan_at = NOW()
    ");
    $stmt->execute([$firewall_id]);
    
    $response['success'] = true;
    $response['data'] = [
        'report_id' => $report_id,
        'grade' => $analysis['grade'],
        'score' => $analysis['score'],
        'risk_level' => $analysis['risk_level'],
        'findings_count' => count($analysis['findings']),
        'scan_duration' => $scan_duration
    ];
    
    } catch (Exception $e) {
        $response['error'] = 'Internal server error';
        $error_msg = "AI Scan Error: " . $e->getMessage();
        error_log($error_msg);

        // Also write to dedicated AI scan log for easier debugging
        $log_file = '/var/log/opnmgr_ai_scan.log';
        $timestamp = date('Y-m-d H:i:s');
        file_put_contents($log_file, "[$timestamp] $error_msg\n", FILE_APPEND);
    }

    return $response;
}

// Web entry point. Guarded so the file can be included from the CLI for its
// functions without running a scan or sending headers.
if (PHP_SAPI !== 'cli') {
    header('Content-Type: application/json');

    if (!isLoggedIn()) {
        http_response_code(401);
        echo json_encode(['success' => false, 'error' => 'Unauthorized']);
        exit;
    }
    // A scan sends the firewall's configuration to the AI provider and stores
    // the result; the same capability as changing its AI scan settings (3.80.3).
    require_permission('firewall.manage');

    // A JSON body is the CSRF defence here: a cross-site form can only send
    // text/plain, urlencoded or multipart, and was read as JSON regardless.
    if (stripos((string)($_SERVER['CONTENT_TYPE'] ?? ''), 'application/json') !== 0) {
        http_response_code(415);
        echo json_encode(['success' => false, 'error' => 'Expected application/json']);
        exit;
    }

    $input = json_decode(file_get_contents('php://input'), true);

    if (!isset($input['firewall_id'])) {
        echo json_encode(['success' => false, 'error' => 'Firewall ID is required']);
        exit;
    }
    require_firewall_scope((int)$input['firewall_id']);

    $result = opnmgr_run_ai_scan(
        (int) $input['firewall_id'],
        $input['scan_type'] ?? 'config_only',
        $input['provider'] ?? null
    );

    $code = $result['http_code'] ?? 200;
    unset($result['http_code']);
    if ($code !== 200) {
        http_response_code($code);
    }
    echo json_encode($result);
}

/**
 * Fetch firewall configuration via SSH
 */
function fetchFirewallConfig($firewall) {
    // Use wan_ip if ip_address is empty or 0.0.0.0
    $ip = $firewall['ip_address'];
    error_log("[AI_SCAN] fetchFirewallConfig called: ip_address='{$ip}', wan_ip='{$firewall['wan_ip']}'");

    if (empty($ip) || $ip === '0.0.0.0') {
        $ip = $firewall['wan_ip'];
        error_log("[AI_SCAN] Using wan_ip fallback: '{$ip}'");
    }

    if (empty($ip) || $ip === '0.0.0.0') {
        error_log("[AI_SCAN] No valid IP address for firewall {$firewall['hostname']} - ip_address: '{$firewall['ip_address']}', wan_ip: '{$firewall['wan_ip']}'");
        return null;
    }

    // Use SSH key authentication instead of password
    $key_file = '/etc/opnmgr/keys/id_firewall_' . $firewall['id'];
    if (!file_exists($key_file)) {
        error_log("[AI_SCAN] No SSH key found for firewall {$firewall['id']}");
        return null;
    }

    // Fetch config.xml from firewall
    $escaped_ip = escapeshellarg($ip);
    $escaped_key = escapeshellarg($key_file);
    $command = "ssh -i {$escaped_key} -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/etc/opnmgr/known_hosts -o ConnectTimeout=10 root@{$escaped_ip} 'cat /conf/config.xml' 2>&1";
    $output = shell_exec($command);

    if (empty($output) || strpos($output, 'Permission denied') !== false || strpos($output, 'Connection refused') !== false) {
        error_log("[AI_SCAN] Failed to fetch config from {$ip}: " . substr($output, 0, 200));
        return null;
    }

    // Return raw XML config - AI will analyze it
    return [
        'firewall_name' => $firewall['hostname'],
        'ip_address' => $ip,
        'version' => $firewall['opnsense_version'] ?? 'Unknown',
        'config_xml' => $output,
        'config_size' => strlen($output)
    ];
}

/**
 * Fetch firewall logs via SSH
 * Default to 30 lines to stay within AI API token limits (especially OpenAI's 30k TPM limit)
 */
function fetchFirewallLogs($firewall, $log_types = ['filter', 'system', 'resolver'], $lines = 30) {
    // Use wan_ip if ip_address is empty or 0.0.0.0
    $ip = $firewall['ip_address'];
    if (empty($ip) || $ip === '0.0.0.0') {
        $ip = $firewall['wan_ip'];
    }

    if (empty($ip) || $ip === '0.0.0.0') {
        error_log("[AI_SCAN] No valid IP address for firewall {$firewall['hostname']}");
        return [];
    }

    // Use SSH key authentication instead of password
    $key_file = '/etc/opnmgr/keys/id_firewall_' . $firewall['id'];
    if (!file_exists($key_file)) {
        error_log("[AI_SCAN] No SSH key found for firewall {$firewall['id']}");
        return [];
    }
    $escaped_ip = escapeshellarg($ip);
    $escaped_key = escapeshellarg($key_file);

    // OPNsense stores logs in subdirectories with latest.log symlinks
    $log_paths = [
        'filter' => '/var/log/filter/latest.log',     // Firewall traffic logs
        'system' => '/var/log/system/latest.log',     // System events
        'resolver' => '/var/log/resolver/latest.log', // DNS/resolver logs
        'dhcp' => '/var/log/dhcpd.log'                // DHCP logs (if exists)
    ];

    $logs = [];

    foreach ($log_types as $log_type) {
        if (!isset($log_paths[$log_type])) {
            continue;
        }

        $log_path = escapeshellarg($log_paths[$log_type]);
        $escaped_lines = (int)$lines;
        $command = "ssh -i {$escaped_key} -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/etc/opnmgr/known_hosts -o ConnectTimeout=10 root@{$escaped_ip} 'tail -n {$escaped_lines} {$log_path}' 2>/dev/null";
        $output = shell_exec($command);

        if (!empty($output) && strpos($output, 'Permission denied') === false && strpos($output, 'not found') === false) {
            $logs[$log_type] = $output;
            $line_count = count(explode("\n", trim($output)));
            error_log("[AI_SCAN] Successfully fetched {$log_type} log from {$ip}: {$line_count} lines");
        } else {
            error_log("[AI_SCAN] Failed to fetch {$log_type} log from {$ip} (file may not exist)");
        }
    }

    return $logs;
}

/**
 * Perform AI analysis using configured provider
 */
function performAIAnalysis($ai_settings, $config_data, $firewall, $scan_type, $log_data = null) {
    $provider = $ai_settings['provider'];
    // Stored encrypted at rest; legacy plaintext passes through unchanged.
    $api_key = opnmgr_decrypt((string)$ai_settings['api_key']) ?? '';
    $model = $ai_settings['model'];
    
    // Build prompt for AI
    $prompt = buildAnalysisPrompt($config_data, $firewall, $scan_type, $log_data);
    
    // Call appropriate AI provider
    switch ($provider) {
        case 'openai':
            $result = callOpenAI($api_key, $model, $prompt);
            break;
        case 'anthropic':
            $result = callAnthropic($api_key, $model, $prompt);
            break;
        case 'google':
            $result = callGoogleGemini($api_key, $model, $prompt);
            break;
        case 'ollama':
            $result = callOllama($api_key, $model, $prompt);
            break;
        default:
            throw new Exception("Unsupported AI provider: {$provider}");
    }
    
    // Parse AI response
    return parseAIResponse($result);
}

/**
 * Build analysis prompt for AI
 */
function buildAnalysisPrompt($config_data, $firewall, $scan_type, $log_data = null) {
    $prompt = "You are a cybersecurity expert analyzing an OPNsense firewall ";

    if ($scan_type === 'config_with_logs') {
        $prompt .= "configuration AND recent log files. ";
    } else {
        $prompt .= "configuration. ";
    }

    // CRITICAL RULES - MUST BE AT THE TOP BEFORE ANY DATA
    $prompt .= "\n\n==========================================================\n";
    $prompt .= "CRITICAL SECURITY ANALYSIS RULES - READ FIRST:\n";
    $prompt .= "==========================================================\n\n";

    // "ABSOLUTE PROHIBITION" over a list whose entries carry conditions is the
    // defect itself: the heading is unconditional, the entries are not, and the
    // heading wins.
    $prompt .= "**CONDITIONAL EXEMPTIONS - do not create findings for the following, PROVIDED the stated condition holds. Verify each condition against the rule table above; do not assume it.**:\n";
    // Items 1 and 3 each stated a condition - "when SSH rules restrict source
    // IPs" - under a heading reading ABSOLUTE PROHIBITION. The heading won: root
    // login was suppressed whether or not the condition held. The condition was
    // also unverifiable until the rule digest existed, because the model saw an
    // empty <filter/> and had no rules to check against, so it assumed the
    // exemption applied. A firewall with permitrootlogin=1 AND port 22 open to
    // any source therefore scanned clean on the most dangerous combination there
    // is - the same inversion as the false-positive patterns that once matched
    // "SSH is unrestricted" and deleted it.
    //
    // Item 3 was item 1 restated, which added emphasis without adding meaning.
    $prompt .= "1. SSH root login (<permitrootlogin>1</permitrootlogin>) ONLY when the rule table above shows SSH reachable solely from specific source addresses. "
             . "This exemption is conditional and you must verify it against that table. "
             . "If any enabled pass rule allows port 22 from \"any\" to (self), root login IS a finding - report it as CRITICAL and cite the rule. "
             . "If the rule table does not settle the question, say so in the finding rather than assuming the exemption.\n";
    $prompt .= "2. SSH access restricted to specific source IP addresses - THIS IS EXCELLENT SECURITY\n";
    $prompt .= "3. Root login over SSH when the rule table shows SSH limited to management addresses - this is the same condition as 1, verified the same way\n";
    // "DO NOT MENTION LOGS AT ALL" sat directly above a section that sends log
    // excerpts and asks for threats found in them. The model was told both to
    // analyse the logs and to say nothing about them.
    $prompt .= "4. Log retention or log completeness - only a short sample is sent, so it cannot be judged from here\n";
    $prompt .= "5. Any service (SSH, HTTP, HTTPS) with source IP restrictions to specific management IPs\n";
    // "NEVER FLAG NAT RULES" was absolute, and a port forward is how an
    // administrative interface usually reaches the internet. The intent was to
    // stop the scan flagging ordinary service publishing; as written it also
    // suppressed the exposure of management interfaces, which is the thing most
    // worth reporting.
    $prompt .= "6. Ordinary service NAT port forwards (web, mail, media, game servers) - these are intentional publishing, do not flag them. "
             . "DO flag a forward or rule that exposes an ADMINISTRATIVE or MANAGEMENT interface to an unrestricted source: "
             . "firewall or router GUIs, Proxmox, Webmin, cPanel, IPMI/iDRAC/iLO, database admin panels, or remote-access daemons.\n\n";

    // Stated after the list, not inside it: an entry in an exemption list that
    // says "this is not exempt" reads as an exemption to anything skimming.
    $prompt .= "\nNOT exempt, and to be judged on their own merits: SSH password authentication "
             . "(<passwordauth>1</passwordauth>), management interfaces reachable from unrestricted sources, "
             . "and any rule whose source is \"any\" and whose destination is (self).\n\n";

    $prompt .= "**SECURE CONFIGURATION EXAMPLE**:\n";
    $prompt .= "If you see <permitrootlogin>1</permitrootlogin> AND firewall rules showing SSH restricted to specific IPs:\n";
    $prompt .= "- This is SECURE and PROPERLY CONFIGURED\n";
    $prompt .= "- DO NOT create any finding about this\n";
    $prompt .= "- DO NOT recommend disabling root login\n";
    $prompt .= "- DO NOT mention this in concerns or recommendations\n";
    $prompt .= "- Instead, PRAISE this as good security practice in your summary\n\n";

    $prompt .= "**WHAT TO FLAG vs WHAT NOT TO FLAG**:\n";
    $prompt .= "FLAG: SSH open to 0.0.0.0/0 or 'any' source = CRITICAL ISSUE\n";
    // The manager's own address, not a literal: a scan on any other install
    // was being told that the maintainer's IP is a trusted SSH source.
    $manager_ip = opnmgr_manager_address();
    $prompt .= $manager_ip !== ''
        ? "DO NOT FLAG: SSH restricted to {$manager_ip} (this manager) or other specific IPs = SECURE\n"
        : "DO NOT FLAG: SSH restricted to specific IPs = SECURE\n";
    $prompt .= "FLAG: Web interface open to internet without source restrictions = HIGH RISK\n";
    $prompt .= "DO NOT FLAG: Web interface restricted to LAN or specific management IPs = SECURE\n\n";

    $prompt .= "**CRITICAL: BEFORE FLAGGING SSH AS A CONCERN**:\n";
    $prompt .= "1. You MUST carefully examine the firewall rules in the <filter> section\n";
    $prompt .= "2. Look for rules with <descr> containing 'SSH' or destination port 22\n";
    $prompt .= "3. Check the <source><address> field - if it contains a specific IP (NOT 'any'), SSH is SECURE\n";
    $prompt .= "4. ONLY flag SSH if you find a rule with destination port 22 AND source 'any' or no source restriction\n";
    $prompt .= "5. If SSH has source IP restrictions, DO NOT create any finding, concern, or recommendation about SSH\n";
    $prompt .= "6. NEVER assume SSH is unrestricted - you must verify in the firewall rules XML\n\n";

    $prompt .= "==========================================================\n\n";

    $prompt .= "Provide a comprehensive security analysis with the following structure:\n\n";
    $prompt .= "1. Overall Grade (A+ to F)\n";
    $prompt .= "2. Security Score (0-100)\n";
    $prompt .= "3. Risk Level (low, medium, high, critical)\n";
    $prompt .= "4. Executive Summary\n";
    $prompt .= "5. Key Concerns (list specific issues)\n";
    $prompt .= "6. Recommendations (actionable steps)\n";
    $prompt .= "7. Improvement Opportunities\n\n";

    // Each finding should be checkable. A concern with no evidence cannot be
    // confirmed or dismissed by the person reading it, which is how a report
    // ends up feeling like an opinion rather than an analysis.
    $prompt .= "For every finding, give:\n";
    $prompt .= "- severity: critical, high, medium, low or info\n";
    $prompt .= "- title: what is wrong, in one line\n";
    $prompt .= "- evidence: the specific configuration element you based it on - the rule\n";
    $prompt .= "  description, interface, port, or XML element. Quote it. If you cannot point\n";
    $prompt .= "  at something in the configuration above, do not raise the finding.\n";
    $prompt .= "- impact: what an attacker or an outage could do with it, concretely\n";
    $prompt .= "- remediation: the specific change to make, not a general principle\n\n";
    $prompt .= "Be specific to THIS configuration. Generic hardening advice that would apply\n";
    $prompt .= "to any firewall is not useful; the reader has this firewall in front of them.\n\n";

    $prompt .= "Firewall: {$firewall['hostname']} ({$firewall['ip_address']})\n";
    $prompt .= "OPNsense Version: {$config_data['version']}\n";

    // Add agent version info
    $agent_version = $firewall['agent_version'] ?? 'Unknown';
    $latest_agent_version = defined('LATEST_AGENT_VERSION') ? LATEST_AGENT_VERSION : '1.2.7';
    $prompt .= "OPNManager Agent Version: {$agent_version}";
    if ($agent_version !== 'Unknown' && $agent_version === $latest_agent_version) {
        $prompt .= " (Latest Version - Up to Date ✓)";
    } elseif ($agent_version !== 'Unknown' && version_compare($agent_version, $latest_agent_version, '<')) {
        $prompt .= " (Update available: {$latest_agent_version})";
    }
    $prompt .= "\n\n";

    $prompt .= "FIREWALL CONFIGURATION (config.xml):\n";
    $prompt .= "Analyze the following OPNsense configuration XML for security issues, misconfigurations, and best practices:\n\n";
    // Redact credential material before any of this leaves the server. This is
    // not optional: an OPNsense configuration carries password hashes, X.509
    // and WireGuard private keys, IPsec pre-shared keys and SNMP communities,
    // none of which help a model reason about whether a rule set is safe.
    $redacted = ai_prepare_config((string)($config_data['config_xml'] ?? ''),
                                  isset($firewall['id']) ? (int)$firewall['id'] : null);

    if (!$redacted['ok']) {
        // No fallback to the raw document: a parse failure must not become a
        // disclosure.
        throw new RuntimeException('Configuration could not be redacted: ' . $redacted['error']);
    }

    // The rule set first, normalised, because it is the part the analysis is
    // actually about and the XML buries it under a heading that does not
    // announce itself. See ai_rule_digest().
    $digest = ai_rule_digest($redacted['xml']);
    if ($digest !== '') {
        $prompt .= $digest;
        $prompt .= "FULL CONFIGURATION XML (for everything else):\n";
    }

    $prompt .= $redacted['xml'] . "\n\n";
    
    if ($log_data) {
        $prompt .= "LOG FILE ANALYSIS:\n";
        $prompt .= "Analyze the following log files for security incidents, suspicious activity, and threats:\n\n";
        
        foreach ($log_data as $log_type => $log_content) {
            if (empty($log_content) || $log_content === "Log not available") {
                continue;
            }
            
            $lines = explode("\n", $log_content);
            $line_count = count($lines);
            $sample_size = min($line_count, 30); // Limit to stay under API token limits (especially OpenAI's 30k TPM)
            $sample_lines = array_slice($lines, -$sample_size);
            
            $prompt .= "=== {$log_type} log (last {$sample_size} of {$line_count} lines) ===\n";
            $prompt .= implode("\n", $sample_lines) . "\n\n";
        }
        
        $prompt .= "For log analysis, identify:\n";
        $prompt .= "- Active security threats or attacks\n";
        $prompt .= "- Suspicious IP addresses or patterns\n";
        $prompt .= "- Failed authentication attempts\n";
        $prompt .= "- Blocked connections and their sources\n";
        $prompt .= "- Traffic anomalies or unusual patterns\n";
        $prompt .= "- Potential data exfiltration attempts\n";
        $prompt .= "- Denial of service indicators\n\n";
    }
    
    $prompt .= "Focus on:\n";
    $prompt .= "- Security misconfigurations\n";
    $prompt .= "- Overly permissive rules\n";
    $prompt .= "- Missing security features\n";
    $prompt .= "- Best practice violations\n";
    $prompt .= "- Performance optimization\n";

    if ($log_data) {
        $prompt .= "- Active threats detected in logs\n";
        $prompt .= "- Security incident patterns\n";
    }

    $prompt .= "\n**CRITICAL - THINGS YOU MUST NOT FLAG AS CONCERNS**:\n";
    $prompt .= "NEVER include these in concerns, recommendations, or findings:\n";
    $prompt .= "1. SSH root login when restricted to specific source IPs - THIS IS SECURE\n";
    $prompt .= "2. SSH access when restricted to specific source IPs - THIS IS SECURE\n";
    $prompt .= "3. Absence of logs in the scan - only a sample is sent\n";
    $prompt .= "4. Log retention settings - not visible from the sample\n";
    $prompt .= "5. Any service with source IP restrictions to management networks\n";
    $prompt .= "6. HTTP web interface when restricted to specific management IPs - THIS IS ACCEPTABLE for management access\n";
    $prompt .= "7. Web GUI access when limited to trusted management servers or networks\n";
    $prompt .= "8. OPNManager Agent updates when agent is already at the latest version (shown above as 'Up to Date ✓')\n";
    $prompt .= "   - If the agent version shows 'Latest Version - Up to Date ✓', DO NOT recommend updating the agent\n";
    $prompt .= "   - NEVER recommend agent updates, monitoring agent updates, or checking agent versions when already up to date\n";
    $prompt .= "   - Focus ONLY on firewall security configuration, not on agent management\n\n";

    $prompt .= "**CRITICAL - Firewall Rule Analysis Guidelines**:\n";
    $prompt .= "When analyzing firewall rules, PAY CLOSE ATTENTION to source IP restrictions:\n\n";

    $prompt .= "**SSH Management Access**:\n";
    $prompt .= "- SSH on WAN with SOURCE IP RESTRICTION to management IPs = EXCELLENT SECURITY (DO NOT FLAG)\n";
    $prompt .= "- SSH root login WITH IP restrictions to management servers = ACCEPTABLE and SECURE (DO NOT FLAG)\n";
    $prompt .= "- This is INDUSTRY STANDARD for secure remote firewall management\n";
    $prompt .= "- NEVER EVER flag SSH or root login when source IP is restricted to specific management IPs\n";
    $prompt .= "- NEVER recommend disabling root login when SSH already restricted to trusted management IPs\n";
    $prompt .= "- ONLY flag SSH if truly open to 0.0.0.0/0 (any source) with NO source restrictions\n\n";

    $prompt .= "**HTTP/HTTPS Web Interface**:\n";
    $prompt .= "- Web GUI should typically be LAN-only or restricted to specific management IPs\n";
    $prompt .= "- If web interface is on WAN, it MUST have source IP restrictions to be acceptable\n";
    $prompt .= "- Web interface open to any source on WAN = CRITICAL security concern\n\n";

    $prompt .= "**Logging and Log Availability**:\n";
    $prompt .= "- NEVER flag logging as a concern - assume logging is properly configured\n";
    $prompt .= "- NEVER recommend enabling logging - it is already enabled\n";
    $prompt .= "- NEVER mention 'logs not available', 'enable logging', or 'log retention' in ANY section\n";
    $prompt .= "- If logs are not in the scan, they may exist but were not included - this is NOT a concern\n";
    $prompt .= "- Focus ONLY on firewall rules and configuration, NOT on logging infrastructure\n";
    $prompt .= "- Logging concerns are STRICTLY FORBIDDEN from appearing in the report\n\n";

    $prompt .= "**General Rule Analysis**:\n";
    $prompt .= "- A rule with SOURCE IP restrictions (specific IPs/subnets) = SECURE, even on WAN\n";
    $prompt .= "- LAN-only access (192.168.x.x, 10.x.x.x, 172.16.x.x) = ACCEPTABLE for internal services\n";
    $prompt .= "- Rules open to 'any', '0.0.0.0/0', or 'internet' = MAJOR CONCERN (flag these)\n";
    $prompt .= "- PRAISE properly restricted management access - this shows good security practices\n";
    $prompt .= "- Focus your concerns ONLY on rules truly exposed to the entire internet without restrictions\n";

    $prompt .= "\n**Grading Guidelines**:\n";
    $prompt .= "Grade firewalls fairly based on ACTUAL security posture:\n";
    $prompt .= "- A/A+ (90-100): Properly configured with source restrictions, no services open to internet, good security practices\n";
    $prompt .= "- B (80-89): Minor improvements possible but generally secure\n";
    $prompt .= "- C (70-79): Some concerns that should be addressed\n";
    $prompt .= "- D (60-69): Significant security issues\n";
    $prompt .= "- F (below 60): Critical security problems\n";
    $prompt .= "A firewall with SSH/HTTP restricted to management IPs should receive A or B grade, NOT C or below\n";
    $prompt .= "Do NOT penalize for things on the forbidden list above\n\n";

    // Severity had no rubric at all: the grade bands were described and the
    // severity of individual findings was left to the model, which rated
    // hardening gaps as medium and high and then graded down against its own
    // inflation. Severity is anchored to reachability now - what an attacker on
    // the internet can actually do with it - and the grade follows from the
    // severities rather than being a separate judgement.
    $prompt .= "**SEVERITY - assign by what an attacker can reach, not by how tidy the setting is**:\n";
    $prompt .= "- CRITICAL: reachable from any internet source AND grants administrative control or unauthenticated access. "
             . "Examples: the firewall's own web GUI open to any source; Proxmox, Webmin, IPMI or a database admin panel published to the internet without source restriction.\n";
    $prompt .= "- HIGH: reachable from the internet but authenticated or limited in scope, or a credential weakness ON an internet-reachable service. "
             . "Example: SSH permitting password authentication WHEN the rule table shows port 22 open to any source.\n";
    $prompt .= "- MEDIUM: exploitable only from a position an attacker must already hold - the local network, or an authenticated VPN session - or a material weakening of defence in depth.\n";
    $prompt .= "- LOW: a hardening or best-practice gap with no direct path from the internet. This is where most configuration preferences belong.\n";
    $prompt .= "- INFO: an observation worth stating that needs no action.\n\n";

    $prompt .= "**Calibration - these are LOW, not medium or high**:\n";
    $prompt .= "- DNSSEC validation disabled (in Unbound, Dnsmasq or both). It is resolver-integrity hardening, not an exposure; a resolver bound to the LAN is not reachable from the internet.\n";
    $prompt .= "- A permissive any-to-any policy on a VPN interface such as WireGuard or OpenVPN. Peers are admitted by cryptographic key, so the interface is not open to the internet - it is open to people you have already given a key. Say so and recommend narrowing it, but do not rate it medium or higher unless the VPN itself accepts unauthenticated connections.\n";
    $prompt .= "- The web GUI on plain HTTP when the rule table shows NO internet-facing rule permitting it. Plaintext administration on a trusted LAN is worth fixing and is not an internet exposure.\n";
    $prompt .= "- WAN responding to ICMP echo.\n";
    $prompt .= "- Optional hardening not enabled: IDS/IPS, outbound lockdown, additional plugins.\n";
    $prompt .= "- Certificates that are expiring or expired but not referenced by any running service.\n\n";

    $prompt .= "**The grade must follow from the findings you actually raised**:\n";
    $prompt .= "- any CRITICAL -> D or F\n";
    $prompt .= "- no critical, one or more HIGH -> C\n";
    $prompt .= "- no critical or high, some MEDIUM -> B\n";
    $prompt .= "- only LOW and INFO -> A, and a firewall with nothing but hardening preferences outstanding is an A, not a B\n";
    $prompt .= "Do not grade down for the same issue twice, and do not grade down for intentional publishing of non-administrative services "
             . "(web, mail, DNS, media, game servers) that the operator clearly meant to expose.\n\n";

    $prompt .= "\n**SECURITY ENHANCEMENT RECOMMENDATIONS**:\n";
    $prompt .= "ALWAYS include these as optional recommendations for improving security (DO NOT reduce grade if not implemented):\n\n";
    $prompt .= "1. Secure Outbound Lockdown:\n";
    $prompt .= "   \"Consider enabling Secure Outbound Lockdown (available under Overview tab).\n";
    $prompt .= "   This feature limits outbound traffic, filters DNS queries, and prevents unauthorized VPN and application access.\n";
    $prompt .= "   It provides an additional layer of security by controlling egress traffic patterns.\"\n\n";
    $prompt .= "2. Intrusion Detection/Prevention (IDS/IPS):\n";
    $prompt .= "   \"Consider enabling Suricata or Snort IDS/IPS plugins for real-time threat detection.\n";
    $prompt .= "   These systems can identify and block malicious traffic patterns and known attack signatures.\"\n\n";
    $prompt .= "3. Additional Security Plugins:\n";
    $prompt .= "   \"Consider implementing additional security plugins such as:\n";
    $prompt .= "   - CrowdSec for collaborative threat intelligence\n";
    $prompt .= "   - Sensei for advanced network intelligence and visibility\n";
    $prompt .= "   - Maltrail for malicious traffic detection\n";
    $prompt .= "   - These are optional enhancements and not required for a secure configuration.\"\n\n";
    $prompt .= "**IMPORTANT**: The absence of IDS/IPS or optional security plugins should NOT negatively impact the security grade.\n";
    $prompt .= "Grade based on actual firewall configuration security, not on optional enhancement features.\n\n";

    $prompt .= "\n**IMPORTANT**: Return ONLY raw JSON (no markdown, no code blocks, no formatting).\n";
    $prompt .= "Format response as JSON with keys: grade, score, risk_level, summary, concerns, recommendations, improvements, findings\n";
    $prompt .= "Each finding should have: source (either 'config' or 'logs'), category, severity, title, description, recommendation, affected_rules\n";
    // affected_rules came back as pasted XML fragments and headerless column
    // dumps - accurate, and unreadable. What is wanted is a citation: which rule,
    // on which interface, from where, to what. One short line each.
    $prompt .= "affected_rules must be an array of SHORT citation strings, one per rule or setting, each on the pattern:\n";
    $prompt .= "    <interface> | <action> <proto> <source> -> <destination>:<port> | <description>\n";
    $prompt .= "  for example:  wan | pass TCP any -> (self):443 | HTTPS Allow\n";
    $prompt .= "  or, for a setting rather than a rule:  system | webgui protocol=https port=443\n";
    $prompt .= "Do NOT paste XML fragments, and do NOT repeat the column headings from the rule table. "
             . "Cite at most 4 entries per finding - the ones that actually establish it.\n";
    $prompt .= "IMPORTANT: Tag each finding with 'source':\n";
    $prompt .= "- Use 'config' for findings from firewall configuration analysis (rules, settings, etc.)\n";
    $prompt .= "- Use 'logs' for findings from log file analysis (threats, suspicious activity, attacks)";

    if ($log_data) {
        $prompt .= "\nAlso include: active_threats (array), suspicious_ips (array), blocked_attempts (count)";
    }

    $prompt .= "\nReturn the JSON object directly without wrapping in markdown code blocks.";

    return $prompt;
}

/**
 * Call OpenAI API
 */
/**
 * What the last provider call actually consumed.
 *
 * Cost was previously shown as a hand-written guess, which cannot be right for a
 * given account: pricing differs per account and changes without this file
 * changing. The provider reports its own usage on every response and it was
 * being decoded and thrown away. It is recorded against the report now, so the
 * figure on the page is measured rather than assumed.
 */
$GLOBALS['opnmgr_last_usage'] = ['prompt' => null, 'completion' => null, 'total' => null];

function record_token_usage(array $usage): void
{
    $GLOBALS['opnmgr_last_usage'] = [
        'prompt'     => isset($usage['prompt']) ? (int) $usage['prompt'] : null,
        'completion' => isset($usage['completion']) ? (int) $usage['completion'] : null,
        'total'      => isset($usage['total']) ? (int) $usage['total'] : null,
    ];
}

function last_token_usage(): array
{
    return $GLOBALS['opnmgr_last_usage'] ?? ['prompt' => null, 'completion' => null, 'total' => null];
}

function callOpenAI($api_key, $model, $prompt, $max_tokens = 8000, array $overrides = []) {
    // The name of the completion-limit parameter, and whether the model accepts a
    // temperature at all, differ by model generation. The API names the parameter
    // it wants when it refuses, so the request adapts rather than carrying a table
    // of model names that would go stale the way the model catalogue twice did.
    // 3.148.1: max_completion_tokens first. OpenAI deprecated max_tokens and current models (GPT-5, o-series)
    // refuse it, so every scan spent one refused request before the retry below. A model that still wants
    // max_tokens says so in the same "Use '...' instead" form and gets the same one retry.
    $limit_param = $overrides['limit_param'] ?? 'max_completion_tokens';
    $send_temperature = $overrides['temperature'] ?? true;

    $payload = [
        'model' => $model,
        'messages' => [
            ['role' => 'system', 'content' => 'You are a cybersecurity expert specializing in firewall configuration analysis.'],
            ['role' => 'user', 'content' => $prompt]
        ],
        // 2000 was the ceiling on the whole report - grade, summary, concerns,
        // recommendations, improvements and log analysis - which is most of why
        // the output read as thin. The request is a few thousand tokens of
        // configuration; the answer should not be capped below what the question
        // deserves.
        $limit_param => $max_tokens,
    ];
    if ($send_temperature) {
        $payload['temperature'] = 0.7;
    }

    // OPNMGR_OPENAI_API_URL exists for tests/ai_openai_request_test.php, which defines it in its own process (a local
    // stand-in); nothing in the application defines it.
    $ch = curl_init(defined('OPNMGR_OPENAI_API_URL') ? (string)constant('OPNMGR_OPENAI_API_URL') : 'https://api.openai.com/v1/chat/completions');
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST => true,
        CURLOPT_HTTPHEADER => [
            'Content-Type: application/json',
            'Authorization: Bearer ' . $api_key
        ],
        CURLOPT_POSTFIELDS => json_encode($payload)
    ]);
    
    $response = curl_exec($ch);
    $http_code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($http_code !== 200) {
        $error_data = json_decode($response, true);
        $error_message = $error_data['error']['message'] ?? 'Unknown error';

        // Each model has its own completion ceiling and they differ widely, so a
        // fixed number is wrong for somebody. The API says what the limit is
        // when it refuses; take it at its word and ask again, once.
        if ($http_code === 400
            && preg_match('/max_(?:completion_)?tokens is too large[^0-9]*[0-9]+[^0-9]+at most ([0-9]+)/i', $error_message, $m)) {
            $allowed = (int) $m[1];
            if ($allowed > 0 && $allowed < $max_tokens) {
                error_log("[AI_SCAN] {$model} allows {$allowed} completion tokens; retrying at that limit");
                return callOpenAI($api_key, $model, $prompt, $allowed, $overrides);
            }
        }

        // "Unsupported parameter: 'max_tokens' is not supported with this model.
        // Use 'max_completion_tokens' instead." - the GPT-5 generation renamed it.
        // The message names the replacement, so use the name it asked for (either way round).
        if ($http_code === 400
            && preg_match("/Unsupported parameter: '([a-z_]+)'[^']*Use '([a-z_]+)' instead/i", $error_message, $m)
            && $m[1] === $limit_param
            && $m[2] !== $limit_param) {
            error_log("[AI_SCAN] {$model} wants {$m[2]} rather than {$m[1]}; retrying");
            return callOpenAI($api_key, $model, $prompt, $max_tokens,
                ['limit_param' => $m[2], 'temperature' => $send_temperature]);
        }

        // Some models accept only their default temperature and refuse the
        // parameter outright. It is an optional nicety here, so drop it and ask
        // again rather than failing the scan over it.
        if ($http_code === 400 && $send_temperature
            && preg_match("/'temperature'/i", $error_message)
            && preg_match('/unsupported|not supported|does not support/i', $error_message)) {
            error_log("[AI_SCAN] {$model} refuses a temperature; retrying without one");
            return callOpenAI($api_key, $model, $prompt, $max_tokens,
                ['limit_param' => $limit_param, 'temperature' => false]);
        }

        throw new Exception("OpenAI API error: HTTP {$http_code} - {$error_message}");
    }

    $data = json_decode($response, true);
    record_token_usage([
        'prompt'     => $data['usage']['prompt_tokens'] ?? null,
        'completion' => $data['usage']['completion_tokens'] ?? null,
        'total'      => $data['usage']['total_tokens'] ?? null,
    ]);
    return $data['choices'][0]['message']['content'] ?? '';
}

/**
 * Call Anthropic Claude API
 */
function callAnthropic($api_key, $model, $prompt) {
    $ch = curl_init('https://api.anthropic.com/v1/messages');
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST => true,
        CURLOPT_HTTPHEADER => [
            'Content-Type: application/json',
            'x-api-key: ' . $api_key,
            'anthropic-version: 2023-06-01'
        ],
        CURLOPT_POSTFIELDS => json_encode([
            'model' => $model,
            'max_tokens' => 8000, // see the note on the OpenAI call above
            'messages' => [
                ['role' => 'user', 'content' => $prompt]
            ]
        ])
    ]);
    
    $response = curl_exec($ch);
    $http_code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    
    if ($http_code !== 200) {
        throw new Exception("Anthropic API error: HTTP {$http_code}");
    }
    
    $data = json_decode($response, true);
    $in  = $data['usage']['input_tokens'] ?? null;
    $out = $data['usage']['output_tokens'] ?? null;
    record_token_usage([
        'prompt'     => $in,
        'completion' => $out,
        'total'      => ($in === null && $out === null) ? null : (int) $in + (int) $out,
    ]);
    return $data['content'][0]['text'] ?? '';
}

/**
 * Call Google Gemini API
 */
/**
 * The Gemini request, built without sending it (tests inspect it).
 *
 * The API key travels in the x-goog-api-key header. It used to be a ?key=
 * query parameter, where it lands in any proxy or server access log and in
 * error messages that quote the URL. The model name is path-encoded.
 *
 * @return array{url:string, headers:string[], body:string}
 */
function gemini_build_request(string $api_key, string $model, string $prompt): array {
    return [
        'url'     => 'https://generativelanguage.googleapis.com/v1/models/' . rawurlencode($model) . ':generateContent',
        'headers' => ['Content-Type: application/json', 'x-goog-api-key: ' . $api_key],
        'body'    => json_encode([
            'contents' => [
                ['parts' => [['text' => $prompt]]]
            ]
        ]),
    ];
}

function callGoogleGemini($api_key, $model, $prompt) {
    $req = gemini_build_request((string)$api_key, (string)$model, (string)$prompt);
    $ch = curl_init($req['url']);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST => true,
        CURLOPT_HTTPHEADER => $req['headers'],
        CURLOPT_POSTFIELDS => $req['body'],
    ]);

    // Errors carry the status only: never the URL, headers or the key.
    $response = curl_exec($ch);
    $http_code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    
    if ($http_code !== 200) {
        throw new Exception("Google Gemini API error: HTTP {$http_code}");
    }
    
    $data = json_decode($response, true);
    return $data['candidates'][0]['content']['parts'][0]['text'] ?? '';
}

/**
 * Call Ollama (self-hosted). $endpoint is the administrator-set base URL; the request goes through the integrations
 * SSRF guard (inc/ai_ollama.php), which refuses internal addresses unless ai_ollama_allow_private is on.
 */
function callOllama($endpoint, $model, $prompt) {
    require_once __DIR__ . '/../inc/ai_ollama.php';
    $r = ai_ollama_request((string)$endpoint, '/api/generate', [
        'model' => $model,
        'prompt' => $prompt,
        'stream' => false
    ]);
    if (!$r['ok']) {
        throw new Exception('Ollama request failed: ' . $r['error']);
    }

    $data = json_decode($r['body'], true);
    return $data['response'] ?? '';
}

/**
 * Parse AI response into structured data
 */
function parseAIResponse($ai_response) {
    // Strip markdown code blocks if present
    $cleaned_response = $ai_response;
    if (preg_match('/```(?:json)?\s*(\{.*\})\s*(\n```)?/s', $ai_response, $matches)) {
        $cleaned_response = $matches[1];
    }

    // Try to parse as JSON first
    $json_data = json_decode($cleaned_response, true);

    if ($json_data && isset($json_data['grade'])) {
        // POST-PROCESSING: Remove prohibited findings FIRST (before converting arrays)
        $json_data = filterProhibitedFindings($json_data);

        // Then recursively convert ALL remaining arrays to formatted strings
        $json_data = convertAllArraysToStrings($json_data);

        return $json_data;
    }
    
    // Fallback: parse text response
    return [
        'grade' => extractGrade($ai_response),
        'score' => extractScore($ai_response),
        'risk_level' => extractRiskLevel($ai_response),
        'summary' => extractSection($ai_response, 'summary'),
        'concerns' => extractSection($ai_response, 'concerns'),
        'recommendations' => extractSection($ai_response, 'recommendations'),
        'improvements' => extractSection($ai_response, 'improvements'),
        'full_report' => $ai_response,
        'findings' => extractFindings($ai_response)
    ];
}

function extractGrade($text) {
    if (preg_match('/grade[:\s]+([A-F][+\-]?)/i', $text, $matches)) {
        return $matches[1];
    }
    return 'B';
}

function extractScore($text) {
    if (preg_match('/score[:\s]+(\d+)/i', $text, $matches)) {
        return (int)$matches[1];
    }
    return 75;
}

function extractRiskLevel($text) {
    if (preg_match('/risk[:\s]+(low|medium|high|critical)/i', $text, $matches)) {
        return strtolower($matches[1]);
    }
    return 'medium';
}

function extractSection($text, $section) {
    $pattern = '/' . $section . '[:\s]+(.+?)(?=\n\n|\z)/is';
    if (preg_match($pattern, $text, $matches)) {
        return trim($matches[1]);
    }
    return '';
}


/**
 * Convert array to formatted string for display
 */
function formatArrayToString($arr) {
    if (!is_array($arr)) {
        return $arr;
    }
    $result = [];
    foreach ($arr as $key => $value) {
        $result[] = is_numeric($key) ? "• $value" : "• $key: $value";
    }
    return implode("\n", $result);
}

/**
 * Filter out prohibited findings (SSH root login, logging concerns)
 */
function filterProhibitedFindings($data) {
    // Phrases that indicate a finding this installation has decided is a false
    // positive. Matched on word boundaries, as whole phrases.
    //
    // These were substrings, and the list included 'log' and 'nat'. stripos()
    // against the JSON of the whole finding meant "Alternate gateway lacks
    // failover monitoring" and "Designated management VLAN is not isolated"
    // were both deleted for containing 'nat', and anything mentioning 'login',
    // 'technology' or 'catalog' went the same way. Findings were being removed
    // after the model produced them, silently, which is a large part of why the
    // analysis read as thin.
    //
    // 'log' and 'nat' are gone entirely: a bare noun cannot distinguish "NAT
    // rules are intentional here" from "the NAT rule exposes the LAN".
    $prohibited_keywords = [
        // Retained: this installation only ever sends a 30-line sample, so the
        // model cannot judge retention or completeness and should not try.
        'log retention', 'log availability',
    ];

    // These matched the dangerous case, not the safe one.
    //
    //   'ssh.*0\.0\.0\.0'  ->  "SSH is exposed to 0.0.0.0/0 on the WAN"
    //   'ssh.*unrestricted' ->  "SSH is unrestricted and reachable from the internet"
    //   'ssh access.*from any' -> "SSH access allowed from any source address"
    //
    // Every one of those is the finding the prompt explicitly instructs the
    // model to raise as CRITICAL, and every one was deleted before it reached
    // the report. A firewall with SSH open to the world scanned clean.
    //
    // The intended suppression - "SSH restricted to specific source IPs is
    // fine" - is a judgement about the rule set, which the model makes from the
    // configuration and the prompt explains at length. A regex over the finding
    // text cannot tell restricted from unrestricted, and here it got it exactly
    // backwards. There is nothing left to keep.
    $ssh_false_positive_patterns = [];

    // Same inversion: 'web interface.*http' deletes "Web interface is exposed
    // over plain HTTP to the internet" as readily as it deletes a note about a
    // management-only GUI. The prompt states the distinction; a substring match
    // cannot make it.
    $web_gui_false_positive_patterns = [];

    // Agent update patterns to filter when agent is already up to date
    $agent_false_positive_patterns = [
        'agent.*updat',
        'agent.*version',
        'monitoring agent',
        'opnmanager agent',
        'check.*agent',
        'agent.*current',
        'agent.*latest'
    ];

    // Filter findings array if it exists
    if (isset($data['findings']) && is_array($data['findings'])) {
        $filtered_findings = [];

        foreach ($data['findings'] as $finding) {
            $finding_text = strtolower(json_encode($finding));
            $is_prohibited = false;

            // Whole-phrase, word-boundary matching. A substring search here is
            // what deleted findings for containing 'nat' inside 'Alternate'.
            foreach ($prohibited_keywords as $keyword) {
                if (preg_match('/\b' . preg_quote($keyword, '/') . '\b/i', $finding_text)) {
                    $is_prohibited = true;
                    error_log('[AI_SCAN] Filtered finding matching "' . $keyword . '": '
                              . substr($finding_text, 0, 120));
                    break;
                }
            }

            // Check SSH false positive patterns
            if (!$is_prohibited) {
                foreach ($ssh_false_positive_patterns as $pattern) {
                    if (preg_match('/' . $pattern . '/i', $finding_text)) {
                        $is_prohibited = true;
                        error_log("[AI_SCAN] Filtered SSH false positive: " . substr($finding_text, 0, 100));
                        break;
                    }
                }
            }

            // Check Web GUI false positive patterns
            if (!$is_prohibited) {
                foreach ($web_gui_false_positive_patterns as $pattern) {
                    if (preg_match('/' . $pattern . '/i', $finding_text)) {
                        $is_prohibited = true;
                        error_log("[AI_SCAN] Filtered Web GUI false positive: " . substr($finding_text, 0, 100));
                        break;
                    }
                }
            }

            // Check Agent false positive patterns
            if (!$is_prohibited) {
                foreach ($agent_false_positive_patterns as $pattern) {
                    if (preg_match('/' . $pattern . '/i', $finding_text)) {
                        $is_prohibited = true;
                        error_log("[AI_SCAN] Filtered Agent false positive: " . substr($finding_text, 0, 100));
                        break;
                    }
                }
            }

            if (!$is_prohibited) {
                $filtered_findings[] = $finding;
            }
        }

        $data['findings'] = $filtered_findings;
    }

    // Filter concerns text
    if (isset($data['concerns']) && is_string($data['concerns'])) {
        $lines = explode("\n", $data['concerns']);
        $filtered_lines = [];

        foreach ($lines as $line) {
            $is_prohibited = false;

            // Check prohibited keywords
            foreach ($prohibited_keywords as $keyword) {
                if (stripos($line, $keyword) !== false) {
                    $is_prohibited = true;
                    break;
                }
            }

            // Check SSH false positive patterns
            if (!$is_prohibited) {
                foreach ($ssh_false_positive_patterns as $pattern) {
                    if (preg_match('/' . $pattern . '/i', $line)) {
                        $is_prohibited = true;
                        break;
                    }
                }
            }

            // Check Web GUI false positive patterns
            if (!$is_prohibited) {
                foreach ($web_gui_false_positive_patterns as $pattern) {
                    if (preg_match('/' . $pattern . '/i', $line)) {
                        $is_prohibited = true;
                        break;
                    }
                }
            }

            // Check Agent false positive patterns
            if (!$is_prohibited) {
                foreach ($agent_false_positive_patterns as $pattern) {
                    if (preg_match('/' . $pattern . '/i', $line)) {
                        $is_prohibited = true;
                        break;
                    }
                }
            }

            if (!$is_prohibited && !empty(trim($line))) {
                $filtered_lines[] = $line;
            }
        }

        $data['concerns'] = implode("\n", $filtered_lines);
    }

    // Filter recommendations text
    if (isset($data['recommendations']) && is_string($data['recommendations'])) {
        $lines = explode("\n", $data['recommendations']);
        $filtered_lines = [];

        foreach ($lines as $line) {
            $is_prohibited = false;

            // Check prohibited keywords
            foreach ($prohibited_keywords as $keyword) {
                if (stripos($line, $keyword) !== false) {
                    $is_prohibited = true;
                    break;
                }
            }

            // Check SSH false positive patterns
            if (!$is_prohibited) {
                foreach ($ssh_false_positive_patterns as $pattern) {
                    if (preg_match('/' . $pattern . '/i', $line)) {
                        $is_prohibited = true;
                        break;
                    }
                }
            }

            // Check Web GUI false positive patterns
            if (!$is_prohibited) {
                foreach ($web_gui_false_positive_patterns as $pattern) {
                    if (preg_match('/' . $pattern . '/i', $line)) {
                        $is_prohibited = true;
                        break;
                    }
                }
            }

            // Check Agent false positive patterns
            if (!$is_prohibited) {
                foreach ($agent_false_positive_patterns as $pattern) {
                    if (preg_match('/' . $pattern . '/i', $line)) {
                        $is_prohibited = true;
                        break;
                    }
                }
            }

            if (!$is_prohibited && !empty(trim($line))) {
                $filtered_lines[] = $line;
            }
        }

        $data['recommendations'] = implode("\n", $filtered_lines);
    }

    return $data;
}

/**
 * Recursively convert all arrays to formatted strings
 */
/**
 * Render a report section as text, whatever shape the model returned.
 *
 * concerns and recommendations were bound to the INSERT exactly as parsed. When
 * the model returned a list of objects - which is what asking for severity,
 * evidence, impact and remediation per finding encourages - convertAllArrays\
 * ToStrings() recursed and handed back an array, PDO stringified it, and the
 * column ended up containing the five characters "Array".
 *
 * The analysis was being produced and then thrown away at the last step.
 */
function report_section_text($value): string
{
    if ($value === null) {
        return '';
    }
    if (is_string($value)) {
        return $value;
    }
    if (is_scalar($value)) {
        return (string) $value;
    }
    if (!is_array($value)) {
        return '';
    }

    $lines = [];
    foreach ($value as $key => $item) {
        if (is_scalar($item) || $item === null) {
            $text = trim((string) $item);
            if ($text !== '') {
                $lines[] = is_string($key) ? ucfirst($key) . ': ' . $text : '- ' . $text;
            }
            continue;
        }
        if (is_array($item)) {
            // An object per entry: keep the labels, they are the useful part.
            $parts = [];
            foreach ($item as $k => $v) {
                if (is_array($v)) {
                    $v = implode(', ', array_filter(array_map('strval', $v), 'strlen'));
                }
                $v = trim((string) $v);
                if ($v !== '') {
                    $parts[] = ucfirst(str_replace('_', ' ', (string) $k)) . ': ' . $v;
                }
            }
            if ($parts) {
                $lines[] = '- ' . implode("\n  ", $parts);
            }
        }
    }
    return implode("\n", $lines);
}

function convertAllArraysToStrings($data) {
    if (!is_array($data)) {
        return $data;
    }

    foreach ($data as $key => $value) {
        if (is_array($value)) {
            // Special handling for findings array
            if ($key === 'findings') {
                $data[$key] = array_map(function($finding) {
                    // Convert affected_rules specifically
                    if (isset($finding['affected_rules'])) {
                        if (is_array($finding['affected_rules'])) {
                            if (empty($finding['affected_rules'])) {
                                $finding['affected_rules'] = 'N/A';
                            } else {
                                $finding['affected_rules'] = formatArrayToString($finding['affected_rules']);
                            }
                        } elseif (empty($finding['affected_rules'])) {
                            $finding['affected_rules'] = 'N/A';
                        }
                    }
                    // Recursively convert other fields
                    return convertAllArraysToStrings($finding);
                }, $value);
            }
            // Check if it's an indexed array of primitives
            elseif (array_values($value) === $value && !empty($value) && !is_array($value[0])) {
                // Simple indexed array - convert to formatted string
                $data[$key] = formatArrayToString($value);
            }
            // Empty array
            elseif (empty($value)) {
                $data[$key] = '';
            }
            // Nested structure - recurse
            else {
                $data[$key] = convertAllArraysToStrings($value);
            }
        }
    }

    return $data;
}

function extractFindings($text) {
    // Simple extraction - in production would be more sophisticated
    return [
        [
            'category' => 'Security',
            'severity' => 'medium',
            'title' => 'Configuration Review Needed',
            'description' => 'Full configuration analysis completed',
            'recommendation' => 'Review detailed report for specific recommendations'
        ]
    ];
}
