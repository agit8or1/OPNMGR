<?php
/**
 * Background Snyk Scan Runner
 * Supports all Snyk scan types: SCA, Code (SAST), Container, IaC, License
 * Runs scans in background and updates progress file for real-time UI updates
 */

require_once __DIR__ . '/inc/env.php';

// CLI only — block web access
if (php_sapi_name() !== 'cli') {
    http_response_code(403);
    die('CLI only');
}

require_once __DIR__ . '/inc/snyk_scan.php';

// Get parameters
$scan_type = $argv[1] ?? 'dependencies';
$scan_id   = $argv[2] ?? uniqid('scan_');
$types_csv = $argv[3] ?? '';  // comma-separated list for 'multi' mode

// The id names the progress file; refuse anything that could leave the temp directory.
if (!snyk_valid_scan_id($scan_id)) {
    fwrite(STDERR, "Invalid scan id\n");
    exit(1);
}

$progress_file = "/tmp/snyk_scan_{$scan_id}.json";
$log_file      = __DIR__ . '/logs/snyk_scan_' . date('Y-m-d_His') . '.log';

// Ensure logs directory exists
if (!is_dir(__DIR__ . '/logs')) {
    @mkdir(__DIR__ . '/logs', 0755, true);
}

// ---------------------------------------------------------------------------
// Progress helpers
// ---------------------------------------------------------------------------
function updateProgress($progress_file, $status, $message, $percent = 0, $output = '', $steps = []) {
    $data = [
        'status'    => $status,
        'message'   => $message,
        'percent'   => $percent,
        'output'    => $output,
        'steps'     => $steps,
        'timestamp' => time()
    ];
    file_put_contents($progress_file, json_encode($data));
}

function writeLog($log_file, $line) {
    file_put_contents($log_file, '[' . date('Y-m-d H:i:s') . '] ' . $line . "\n", FILE_APPEND);
}

// ---------------------------------------------------------------------------
// Load SNYK_TOKEN. It is passed to the CLI in its environment only, never on a
// command line (inc/snyk_scan.php).
// ---------------------------------------------------------------------------
$snyk_token = (string)env('SNYK_TOKEN', '');
if ($snyk_token === 'your-snyk-api-token-here') { $snyk_token = ''; }   // the .env.example placeholder is not a token
if ($snyk_token === '') {
    updateProgress($progress_file, 'error', 'SNYK_TOKEN not configured in .env', 0);
    exit(1);
}

$base_dir  = __DIR__;
$scan_defs = snyk_scan_definitions();

// ---------------------------------------------------------------------------
// Determine which scans to run
// ---------------------------------------------------------------------------
$selection = snyk_select_scans($scan_type, $types_csv);
if ($selection['error'] !== null) {
    updateProgress($progress_file, 'error', $selection['error'], 0);
    exit(1);
}
$scans_to_run = $selection['scans'];

$total_scans = count($scans_to_run);
if ($total_scans === 0) {
    updateProgress($progress_file, 'error', 'No valid scan types selected', 0);
    exit(1);
}

// ---------------------------------------------------------------------------
// Build initial steps list for UI
// ---------------------------------------------------------------------------
$steps = [];
foreach ($scans_to_run as $key => $def) {
    $steps[] = [
        'key'    => $key,
        'label'  => $def['label'],
        'status' => 'pending',
        'detail' => '',
    ];
}

writeLog($log_file, "Starting scan: type=$scan_type scans=" . implode(',', array_keys($scans_to_run)));
updateProgress($progress_file, 'running', 'Initializing scan...', 5, '', $steps);

// ---------------------------------------------------------------------------
// Execute each scan
// ---------------------------------------------------------------------------
$start_time    = microtime(true);
$all_output    = '';
$total_vulns   = 0;
$total_critical = 0;
$total_high    = 0;
$total_medium  = 0;
$total_low     = 0;
$had_errors    = false;
$had_vulns     = false;
$scan_index    = 0;
$results       = [];

foreach ($scans_to_run as $key => $def) {
    $scan_index++;
    $pct_base  = intval(5 + ($scan_index - 1) * (85 / $total_scans));
    $pct_mid   = intval(5 + ($scan_index - 0.5) * (85 / $total_scans));
    $pct_end   = intval(5 + $scan_index * (85 / $total_scans));

    // Mark this step as running
    foreach ($steps as &$s) {
        if ($s['key'] === $key) { $s['status'] = 'running'; break; }
    }
    unset($s);

    updateProgress($progress_file, 'running', "Running {$def['label']}...", $pct_base, $all_output, $steps);
    writeLog($log_file, "Running: {$def['label']} ({$key})");

    if (empty($def['args'])) {
        // Skip if no command defined (shouldn't happen)
        foreach ($steps as &$s) {
            if ($s['key'] === $key) { $s['status'] = 'skipped'; $s['detail'] = 'No command'; break; }
        }
        unset($s);
        continue;
    }

    $run = snyk_run_cli($def['args'], $snyk_token, $base_dir);
    $return_code = $run['rc'];
    $output_text = $run['output'];

    $all_output .= "\n========================================\n";
    $all_output .= "  {$def['label']}\n";
    $all_output .= "========================================\n";
    $all_output .= $output_text . "\n";

    writeLog($log_file, "Completed: {$def['label']} exit_code=$return_code");

    // -----------------------------------------------------------------------
    // Parse results (inc/snyk_scan.php)
    // -----------------------------------------------------------------------
    $parsed = snyk_parse_result($key, $output_text, $return_code);
    $results[] = $parsed;
    $vuln_count  = $parsed['vulns'];
    $crit = $parsed['critical']; $high = $parsed['high']; $med = $parsed['medium']; $low = $parsed['low'];
    $step_status = $parsed['status'];
    $step_detail = $parsed['detail'];
    if ($parsed['error']) {
        $had_errors = true;
        writeLog($log_file, 'Error: ' . $step_detail);
    } elseif ($vuln_count > 0) {
        $had_vulns = true;
    }

    // Accumulate totals
    $total_vulns    += $vuln_count;
    $total_critical += $crit;
    $total_high     += $high;
    $total_medium   += $med;
    $total_low      += $low;

    // Update step status
    foreach ($steps as &$s) {
        if ($s['key'] === $key) {
            $s['status'] = $step_status;
            $s['detail'] = $step_detail;
            break;
        }
    }
    unset($s);

    updateProgress($progress_file, 'running', "Completed {$def['label']}", $pct_end, $all_output, $steps);
}

// ---------------------------------------------------------------------------
// Build final summary
// ---------------------------------------------------------------------------
$duration = round(microtime(true) - $start_time, 2);

$summary = "Scan completed in {$duration}s\n";
$summary .= "Scans run: $total_scans\n\n";

if ($total_vulns > 0) {
    $summary .= "Found $total_vulns total issue(s):\n";
    if ($total_critical > 0) $summary .= "  Critical: $total_critical\n";
    if ($total_high > 0)     $summary .= "  High:     $total_high\n";
    if ($total_medium > 0)   $summary .= "  Medium:   $total_medium\n";
    if ($total_low > 0)      $summary .= "  Low:      $total_low\n";
} else {
    $summary .= "No vulnerabilities found.\n";
}

if ($had_errors) {
    $summary .= "\nSome scans encountered errors -- see step details above.\n";
}

// Determine final status: error only when every scan failed and nothing was found.
$final_status = snyk_final_status($results);
if ($had_errors && $final_status !== 'error') {
    $summary .= "\nNote: Some scan types failed but others completed.\n";
}

writeLog($log_file, "Final: status=$final_status vulns=$total_vulns duration={$duration}s");
updateProgress($progress_file, $final_status, $summary, 100, $all_output, $steps);

// ---------------------------------------------------------------------------
// Save scan results to database
// ---------------------------------------------------------------------------
require_once __DIR__ . '/inc/bootstrap_agent.php';
try { $dbAvailable = (bool)db(); } catch (Exception $e) { $dbAvailable = false; }
if ($dbAvailable) {
    try {
        // Determine DB scan type
        if ($scan_type === 'multi') {
            $db_scan_type = 'full';
            // If only one type, use its specific db_type
            if ($total_scans === 1) {
                $first_key = array_key_first($scans_to_run);
                $db_scan_type = $scans_to_run[$first_key]['db_type'] ?? 'full';
            }
        } else {
            $db_scan_type = $scan_defs[$scan_type]['db_type'] ?? 'full';
        }

        // A scan where every step failed is recorded as failed, not as a completed scan with no findings (the
        // dashboard shows the latest completed scan, and used to show a failed one as clean).
        $stmt = db()->prepare('INSERT INTO snyk_scan_results (scan_type, status, total_vulnerabilities, critical_count, high_count, medium_count, low_count, duration_seconds, scan_output, error_message, completed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())');
        $stmt->execute([
            $db_scan_type,
            $final_status === 'error' ? 'failed' : 'completed',
            $total_vulns,
            $total_critical,
            $total_high,
            $total_medium,
            $total_low,
            (int)$duration,
            substr($all_output, 0, 65000), // Truncate to fit longtext safely
            $had_errors ? substr(implode('; ', array_map(fn($st) => $st['label'] . ': ' . $st['detail'],
                array_filter($steps, fn($st) => $st['status'] === 'error'))), 0, 1000) : null,
        ]);

        writeLog($log_file, "Saved results to database");
    } catch (Exception $e) {
        writeLog($log_file, "Failed to save to database: " . $e->getMessage());
        error_log("Failed to save scan results: " . $e->getMessage());
    }
}

writeLog($log_file, "Scan runner finished");
exit($final_status === 'error' ? 1 : 0);
