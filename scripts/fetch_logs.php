<?php

require_once __DIR__ . '/../inc/cli_guard.php';
opnmgr_block_direct_web_access(__FILE__);
/**
 * Firewall Log Fetcher
 * Fetches logs from firewall via SSH for AI analysis
 */

require_once __DIR__ . '/../inc/bootstrap_agent.php';

require_once __DIR__ . '/../inc/secrets.php';
function fetchFirewallLogs($firewall_id, $log_types = ['filter', 'dhcp', 'system'], $lines = 1000) {
    // Get firewall details
    $stmt = db()->prepare("SELECT * FROM firewalls WHERE id = ?");
    $stmt->execute([$firewall_id]);
    $firewall = $stmt->fetch();
    
    if (!$firewall) {
        throw new Exception("Firewall not found");
    }
    
    $logs = [];
    $ssh_key = "/etc/opnmgr/keys/id_firewall_{$firewall['id']}";
    
    if (!file_exists($ssh_key)) {
        throw new Exception("SSH key not found for firewall");
    }
    
    foreach ($log_types as $log_type) {
        $log_data = fetchLogType($firewall, $ssh_key, $log_type, $lines);
        if ($log_data) {
            $logs[$log_type] = $log_data;
        }
    }
    
    return $logs;
}

function fetchLogType($firewall, $ssh_key, $log_type, $lines) {
    $ip = $firewall['ip_address'];

    // `firewalls` has no ssh_username column and never has, so this lookup was
    // always undefined and the ?? always chose 'root'. Everything else that
    // reaches a firewall over SSH - scripts/manage_ssh_tunnel.php included -
    // hardcodes root, which is the account OPNsense provides. Say so, rather
    // than implying a per-firewall setting exists.
    $username = 'root';
    
    // Map log types to actual log files
    $log_paths = [
        'filter' => '/var/log/filter.log',
        'dhcp' => '/var/log/dhcpd.log',
        'system' => '/var/log/system.log',
        'auth' => '/var/log/auth.log',
        'vpn' => '/var/log/openvpn.log',
        'squid' => '/var/log/squid/access.log',
        'suricata' => '/var/log/suricata/suricata.log'
    ];
    
    if (!isset($log_paths[$log_type])) {
        return null;
    }
    
    $log_path = $log_paths[$log_type];
    
    // Fetch last N lines via SSH
    // The address comes from the firewall row (agent-reported) and went into the shell line unquoted, so a value
    // such as "198.51.100.1;cmd" ran cmd on this host. Refuse anything that is not an address, and quote every part.
    if (!filter_var((string)$ip, FILTER_VALIDATE_IP)) {
        error_log("Not fetching {$log_type} log: firewall {$firewall['id']} has no valid address");
        return null;
    }
    $remote = 'tail -n ' . (int)$lines . ' ' . $log_path . ' 2>/dev/null || echo "Log not available"';
    $command = 'ssh -i ' . escapeshellarg((string)$ssh_key)
        . ' -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/etc/opnmgr/known_hosts -o ConnectTimeout=10 '
        . escapeshellarg($username . '@' . $ip) . ' ' . escapeshellarg($remote);
    
    $output = [];
    $return_code = 0;
    exec($command, $output, $return_code);
    
    if ($return_code !== 0) {
        error_log("Failed to fetch {$log_type} log from {$ip}: return code {$return_code}");
        return null;
    }
    
    return implode("\n", $output);
}

function compressLogs($logs) {
    $compressed = [];
    
    foreach ($logs as $type => $content) {
        if (empty($content) || $content === "Log not available") {
            continue;
        }
        
        // Compress using gzip
        $compressed[$type] = gzencode($content, 9);
    }
    
    return $compressed;
}

function saveLogs($firewall_id, $logs, $compressed = true) {
    $logs_dir = "/var/www/opnsense/logs/fetched";
    if (!is_dir($logs_dir)) {
        mkdir($logs_dir, 0755, true);
    }
    
    $timestamp = date('Ymd_His');
    $log_files = [];
    
    foreach ($logs as $type => $content) {
        $filename = "firewall_{$firewall_id}_{$type}_{$timestamp}." . ($compressed ? 'gz' : 'log');
        $filepath = "{$logs_dir}/{$filename}";
        
        if ($compressed) {
            file_put_contents($filepath, $content);
        } else {
            file_put_contents($filepath, $content);
        }
        
        $log_files[$type] = $filepath;
    }
    
    return $log_files;
}

// 3.148.1: analyzeLogsWithAI() and its prompt, OpenAI, Anthropic and parsing helpers were removed. Nothing called
// them (log analysis runs through api/ai_scan.php and log_analysis.php), and they built the prompt before redacting
// the logs and configuration, so a future caller would have sent them unredacted.

// If called from command line
if (php_sapi_name() === 'cli' && isset($argv[1])) {
    $firewall_id = $argv[1];
    echo "Fetching logs for firewall ID: {$firewall_id}\n";
    
    try {
        $logs = fetchFirewallLogs($firewall_id);
        $compressed = compressLogs($logs);
        $saved_files = saveLogs($firewall_id, $compressed, true);
        
        echo "Logs fetched and saved:\n";
        foreach ($saved_files as $type => $file) {
            echo "  - {$type}: {$file}\n";
        }
    } catch (Exception $e) {
        echo "Error: " . $e->getMessage() . "\n";
        exit(1);
    }
}
