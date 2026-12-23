<?php
/**
 * SSH Tunnel Reverse Proxy
 * Proxies requests to localhost tunnel ports based on session ID
 * Includes automatic timeout and activity tracking
 *
 * VERSION: 2.0.2 - Fixed HTTPS protocol detection for tunnels
 */

// Force opcache to reload this file
clearstatcache(true, __FILE__);

// bootstrap.php rather than bootstrap_agent.php: this proxy is driven by a
// signed-in operator's browser, so it needs the session and auth helpers.
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/logging.php';

// Access control.
//
// This endpoint previously authenticated callers with nothing but
// ssh_access_sessions.id, described here as "unguessable". That id is a plain
// AUTO_INCREMENT integer, so while any session was active an anonymous caller
// could enumerate it and reach a managed firewall's web UI through the tunnel.
//
// A caller must now be a signed-in MSP user, and either own the session or be
// an administrator. A per-session access_token is accepted as an alternative
// for callers that genuinely cannot carry a login.
//
// Separate origin (security.tunnel_origin): when tunnel_origin_url is set, the firewall UI is served only on that
// origin. On the manager origin a signed-in request is handed over there with a one-time token; on the tunnel origin
// the request is authenticated by the host-only grant cookie that the hand-over set, never by the manager session.
$session_id = (int)($_GET['session'] ?? 0);
$tunnelOrigin = tunnel_origin();
$onTunnelOrigin = $tunnelOrigin && tunnel_origin_is_request($tunnelOrigin);
if ($onTunnelOrigin) {
    $grantUser = $session_id ? tunnel_origin_grant_user($session_id) : null;
    if ($grantUser === null || !tunnel_origin_become($grantUser)) {
        http_response_code(403);
        header('Content-Type: text/plain');
        die('Open this firewall from OPNManager again; this browser has no valid hand-over for the session.');
    }
} else {
    requireLogin();
}

if (!$session_id) {
    http_response_code(400);
    die('Missing session ID. Use: /tunnel_proxy.php?session=X');
}

// For static resources (CSS, JS, images), skip full auth check
// Just validate the session exists and is active
// Path is extracted properly from $_GET['path'] after session lookup (line ~100)
$path = $_GET['path'] ?? '';
$is_static = preg_match('/\.(css|js|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot)$/i', $path);

// Get session from database (include API credentials for authentication)
$stmt = db()->prepare("
    SELECT s.*, f.hostname as firewall_hostname, f.web_port, f.api_key, f.api_secret
    FROM ssh_access_sessions s
    JOIN firewalls f ON s.firewall_id = f.id
    WHERE s.id = ?
");
$stmt->execute([$session_id]);
$session = $stmt->fetch();

if (!$session) {
    http_response_code(404);
    die('Session not found');
}

// Ownership check. A session with no recorded owner (created before 3.12.0)
// is reachable by admins only; it used to be open to any signed-in user.
$supplied_token = (string)($_GET['token'] ?? '');
$session_owner  = $session['created_by_user_id'] ?? null;
$token_ok       = !empty($session['access_token'])
                  && $supplied_token !== ''
                  && hash_equals((string)$session['access_token'], $supplied_token);

if (!$token_ok
    && ($session_owner === null || (int)$session_owner !== (int)($_SESSION['user_id'] ?? 0))
    && !isAdmin()) {
    audit_log('tunnel.proxy.denied', [
        'success'     => false,
        'object_type' => 'ssh_session',
        'object_id'   => (string)$session_id,
        'firewall_id' => (int)$session['firewall_id'],
        'message'     => 'User attempted to use a tunnel session opened by another user',
    ]);
    http_response_code(403);
    die('This tunnel session belongs to another user');
}
require_firewall_scope((int)$session['firewall_id']);

if ($tunnelOrigin && !$onTunnelOrigin && $session['status'] === 'active') {
    // Hand the operator over to the tunnel origin; nothing of the firewall UI is served on the manager origin.
    $qs = $_GET;
    unset($qs['token']);
    $next = '/tunnel_proxy.php?' . http_build_query($qs);
    $to = tunnel_origin_handoff_issue($session_id, (int)$_SESSION['user_id'], $next);
    audit_log('tunnel.origin.handoff', ['object_type' => 'ssh_session', 'object_id' => (string)$session_id,
        'firewall_id' => (int)$session['firewall_id'], 'message' => 'Handed over to the separate tunnel origin']);
    header('Cache-Control: no-store');
    header('Location: ' . $to, true, 302);
    exit;
}

// Check if session is still active
if ($session['status'] !== 'active') {
    http_response_code(410);
    die('Session is no longer active (Status: ' . htmlspecialchars($session['status']) . ')');
}

// Check if session has expired
if ($session['expires_at'] && strtotime($session['expires_at']) < time()) {
    // Mark as expired
    $upd = db()->prepare("UPDATE ssh_access_sessions SET status = 'expired', closed_reason = 'Timeout' WHERE id = ?");
    $upd->execute([$session_id]);
    
    http_response_code(410);
    die('Session has expired. Please start a new connection.');
}

// Update last activity
$upd = db()->prepare("UPDATE ssh_access_sessions SET last_activity = NOW() WHERE id = ?");
$upd->execute([$session_id]);

// Release the PHP session lock (3.108.1). Nothing below writes to $_SESSION, and holding the lock for the whole request
// serialised every request from the operator's browser behind the firewall dashboard's never-ending event streams:
// requests queued for the lock, the browser abandoned them (nginx 499), and the waiting workers filled PHP-FPM's pool
// (pm.max_children) about a minute into a session, so the firewall UI - and OPNManager - stopped responding.
session_write_close();

// Get target URL
$tunnel_port = $session['tunnel_port'];
$web_port = $session['web_port'] ?: 80;
$protocol = ($web_port == 443) ? 'https' : 'http';

// Get the request path using proper query parameter parsing
$path = $_GET['path'] ?? '';

// If no explicit path parameter, try to extract from URI. Only when "path" is absent altogether: an empty path= is the
// root (3.139.1: pfSense answers a login with "Location: /", rewritten to path=, which this turned into the literal
// "path=" and requested /path= - a 404 and a broken window after signing in).
if (!array_key_exists('path', $_GET)) {
    $request_uri = $_SERVER['REQUEST_URI'];
    if (preg_match('/session=\d+(.*)$/', $request_uri, $matches)) {
        $path = $matches[1];
        $path = ltrim($path, '&');
        $path = preg_replace('/&?fresh=1/', '', $path);
        $path = ltrim($path, '&');
    }
}

// Normalize path - resolve .. and . references (e.g., /ui/css/../webfonts/font.woff2)
$path_parts = explode('/', $path);
$normalized = [];
foreach ($path_parts as $part) {
    if ($part === '.' || $part === '') continue;
    if ($part === '..') { array_pop($normalized); }
    else { $normalized[] = $part; }
}
$path = '/' . implode('/', $normalized);

// Collect additional query parameters to forward (exclude proxy-specific ones)
$forward_query_params = [];
foreach ($_GET as $key => $value) {
    if (!in_array($key, ['session', 'path', 'fresh'])) {
        $forward_query_params[$key] = $value;
    }
}
$query_string_suffix = !empty($forward_query_params) ? '?' . http_build_query($forward_query_params) : '';

// Sanitize tunnel_port (remove any whitespace/newlines)
$tunnel_port = trim($tunnel_port);
$tunnel_port = (int)$tunnel_port;  // Force to integer

// Build target URL - use correct protocol based on web_port
// The SSH tunnel forwards to the firewall's web interface, so we need to match the protocol
$target_url = "{$protocol}://127.0.0.1:" . $tunnel_port . $path . $query_string_suffix;
error_log("Tunnel proxy session {$session_id}: Target URL = {$target_url} (protocol={$protocol}, web_port={$web_port})");

// Debug POST requests
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $post_data = file_get_contents('php://input');
    error_log("Tunnel proxy session {$session_id}: POST request, data length=" . strlen($post_data) . " bytes");
}

// Cookie jar for session persistence

// Initialize cURL
$ch = curl_init($target_url);

// Buffer for content rewriting
$response_body = '';
$response_headers = [];
$content_type = '';

// Cookie jar file - unique per session to isolate different tunnel sessions
$cookie_dir = sys_get_temp_dir() . '/opnmgr_tunnel_cookies';
if (!is_dir($cookie_dir)) {
    @mkdir($cookie_dir, 0700, true);
}
@chmod($cookie_dir, 0700);
$cookie_jar = $cookie_dir . "/tunnel_cookies_{$session_id}.txt";

// Check if we should force fresh login (delete cookies)
// ONLY delete cookies on GET requests with fresh=1, NOT on POST (login submission)
$force_fresh = isset($_GET['fresh']) && $_GET['fresh'] == '1' && $_SERVER['REQUEST_METHOD'] === 'GET';

// Delete cookie file ONLY if:
// 1. fresh=1 parameter is present AND it's a GET request (initial page load, not POST login)
// 2. Cookie is older than the session (left over from previous session with same ID)
if (file_exists($cookie_jar) && $force_fresh) {
    // Only delete on explicit fresh=1 parameter on GET requests
    error_log("Tunnel proxy session {$session_id}: Deleting cookie file (fresh=1 on GET request)");
    @unlink($cookie_jar);
} elseif (file_exists($cookie_jar)) {
    $cookie_age = time() - filemtime($cookie_jar);
    $session_age_seconds = time() - strtotime($session['created_at']);
    
    // Delete if cookie is older than session (orphaned from previous session)
    if ($cookie_age > $session_age_seconds + 60) {
        error_log("Tunnel proxy session {$session_id}: Deleting orphaned cookie file (cookie age: {$cookie_age}s, session age: {$session_age_seconds}s)");
        @unlink($cookie_jar);
    }
}

// Set cURL options
curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,  // Changed to true for content rewriting
    CURLOPT_HEADER => false,
    CURLOPT_FOLLOWLOCATION => false,
    CURLOPT_MAXREDIRS => 5,  // Limit redirect hops
    CURLOPT_ENCODING => '',
    CURLOPT_TIMEOUT => 120,   // ordinary requests; event streams set their own limit below
    CURLOPT_CONNECTTIMEOUT => 30,  // Increased from 10 to 30 seconds
    CURLOPT_BUFFERSIZE => 131072,  // 128KB buffer to prevent transfer interruptions
    CURLOPT_TCP_NODELAY => true,   // Disable Nagle's algorithm for faster small transfers
    CURLOPT_SSL_VERIFYPEER => false,
    CURLOPT_SSL_VERIFYHOST => false,
    // NOTE: NOT using CURLOPT_COOKIEJAR/CURLOPT_COOKIEFILE because of domain mismatch
    // We manually handle cookies in headers to avoid domain issues (127.0.0.1 vs the firewall's own hostname)
    
    // Forward request method (but convert HEAD to GET since we need to process the body)
    CURLOPT_CUSTOMREQUEST => ($_SERVER['REQUEST_METHOD'] === 'HEAD' ? 'GET' : $_SERVER['REQUEST_METHOD']),
    
    // Forward POST/PUT data
    CURLOPT_POSTFIELDS => ($post_data = file_get_contents('php://input')),
    
    // Capture and forward headers
    CURLOPT_HEADERFUNCTION => function($ch, $header) use (&$response_headers, &$content_type, $cookie_jar) {
        $len = strlen($header);
        $header = trim($header);
        
        if (empty($header)) {
            return $len;
        }
        
        // Capture content-type (but we'll validate it later based on file extension)
        if (stripos($header, 'content-type:') === 0) {
            $content_type = trim(substr($header, 13));
        }
        
        // Manually save Set-Cookie headers to cookie jar
        // This fixes the domain mismatch issue with curl's automatic cookie handling
        if (stripos($header, 'set-cookie:') === 0) {
            $cookie = trim(substr($header, 11));
            // Parse cookie: "name=value; path=/; HttpOnly"
            $parts = explode(';', $cookie);
            $name_value = explode('=', $parts[0], 2);
            if (count($name_value) == 2) {
                $name = trim($name_value[0]);
                $value = trim($name_value[1]);
                
                // Read existing cookies to avoid duplicates
                $existing_cookies = [];
                if (file_exists($cookie_jar)) {
                    $cookie_lines = file($cookie_jar, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
                    foreach ($cookie_lines as $line) {
                        if (empty($line) || $line[0] === '#') continue;
                        $cookie_parts = preg_split('/\s+/', $line);
                        if (count($cookie_parts) >= 7) {
                            $existing_name = $cookie_parts[5];
                            // Skip this cookie if we're about to replace it
                            if ($existing_name !== $name) {
                                $existing_cookies[] = $line;
                            }
                        }
                    }
                }
                
                // Add new/updated cookie
                $cookie_line = "127.0.0.1\tFALSE\t/\tFALSE\t0\t{$name}\t{$value}";
                $existing_cookies[] = $cookie_line;
                
                // Write all cookies back to file
                file_put_contents($cookie_jar, implode("\n", $existing_cookies) . "\n");
                @chmod($cookie_jar, 0600);
            }
        }
        
        // Skip certain headers
        $skip_headers = ['transfer-encoding', 'connection', 'content-length'];
        $header_lower = strtolower($header);
        
        foreach ($skip_headers as $skip) {
            if (strpos($header_lower, $skip . ':') === 0) {
                return $len;
            }
        }
        
        // Store headers to forward later
        if (strpos($header, ':') !== false) {
            $response_headers[] = $header;
        } elseif (strpos($header, 'HTTP/') === 0) {
            // Store HTTP status line
            $parts = explode(' ', $header, 3);
            if (count($parts) >= 2) {
                http_response_code((int)$parts[1]);
            }
        }
        
        return $len;
    }
]);

// Forward request headers
$forward_headers = [];
foreach ($_SERVER as $key => $value) {
    if (strpos($key, 'HTTP_') === 0) {
        $header_name = str_replace('_', '-', substr($key, 5));
        
        // Skip certain headers that we'll set manually
        // IMPORTANT: Must skip 'cookie' - browser sends OPNManager cookies which conflict
        // with the firewall's PHPSESSID from the cookie jar
        $skip_headers = ['host', 'connection', 'accept-encoding', 'referer', 'cookie'];
        if (in_array(strtolower($header_name), $skip_headers)) {
            continue;
        }
        
        $forward_headers[] = "{$header_name}: {$value}";
    }
}

// Set Host header to the firewall's actual hostname/IP
// This makes the firewall think the request came directly to it
$forward_headers[] = "Host: " . ($session['firewall_hostname'] ?? '127.0.0.1');

// Set Referer to match the firewall's hostname and protocol
// OPNsense validates Referer matches the Host - must use firewall's actual hostname
$firewall_host = $session['firewall_hostname'] ?? '127.0.0.1';
$forward_headers[] = "Referer: {$protocol}://{$firewall_host}/";

// Add X-Forwarded headers for logging purposes
$forward_headers[] = "X-Forwarded-For: " . ($_SERVER['REMOTE_ADDR'] ?? 'unknown');
$forward_headers[] = "X-Forwarded-Proto: https";
$forward_headers[] = "X-Real-IP: " . ($_SERVER['REMOTE_ADDR'] ?? 'unknown');

// Preserve User-Agent to prevent session regeneration
if (isset($_SERVER['HTTP_USER_AGENT'])) {
    $forward_headers[] = "User-Agent: " . $_SERVER['HTTP_USER_AGENT'];
}

// Manually read and forward cookies from cookie jar
// This fixes the domain mismatch issue where cookies are issued for the firewall's own hostname
// but curl connects to "127.0.0.1" and won't send them automatically
if (file_exists($cookie_jar)) {
    $cookie_lines = file($cookie_jar, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    $cookies = [];
    foreach ($cookie_lines as $line) {
        // Skip comments and empty lines
        if (empty($line) || $line[0] === '#') {
            continue;
        }
        // Parse Netscape cookie format: domain, flag, path, secure, expiration, name, value
        $parts = preg_split('/\s+/', $line);
        if (count($parts) >= 7) {
            $name = $parts[5];
            $value = $parts[6];
            $cookies[] = "{$name}={$value}";
        }
    }
    if (!empty($cookies)) {
        $cookie_header = "Cookie: " . implode('; ', $cookies);
        $forward_headers[] = $cookie_header;
    }
}

curl_setopt($ch, CURLOPT_HTTPHEADER, $forward_headers);

// Debug POST data for troubleshooting
if ($_SERVER['REQUEST_METHOD'] === 'POST' && !empty($post_data)) {
    error_log("Tunnel proxy session {$session_id}: POST data length=" . strlen($post_data) . " bytes, Content-Type=" . ($_SERVER['CONTENT_TYPE'] ?? 'none'));
}

// Detect streaming endpoints (Server-Sent Events / EventSource)
$is_streaming = (strpos($path, '/stream') !== false || strpos($path, 'stream_log') !== false);

if ($is_streaming) {
    // For streaming endpoints, we need to stream the response in real-time
    // Disable output buffering and set appropriate headers
    if (ob_get_level()) ob_end_clean();

    // Set SSE headers
    header('Content-Type: text/event-stream');
    header('Cache-Control: no-cache');
    header('Connection: keep-alive');
    header('X-Accel-Buffering: no'); // Disable nginx buffering

    // Flush headers immediately
    if (function_exists('apache_setenv')) {
        apache_setenv('no-gzip', '1');
    }
    ini_set('zlib.output_compression', 0);
    ini_set('implicit_flush', 1);
    ob_implicit_flush(1);

    // Use WRITEFUNCTION to stream data as it arrives
    curl_setopt($ch, CURLOPT_WRITEFUNCTION, function($ch, $data) {
        echo $data;
        if (ob_get_level()) ob_flush();
        flush();
        // A closed browser tab is only noticed when output fails; stop then instead of holding a worker.
        return connection_aborted() ? 0 : strlen($data);
    });

    // Bound each stream (3.108.1): EventSource reconnects by itself, so a 5-minute stream costs nothing, while the old
    // 30-minute limit let abandoned streams pin PHP workers. A quiet stream gets an SSE comment every 15 s, which the
    // browser ignores, so a departed client is detected even when the firewall sends nothing.
    $lastBeat = time();
    curl_setopt($ch, CURLOPT_TIMEOUT, 300);
    curl_setopt($ch, CURLOPT_NOPROGRESS, false);
    curl_setopt($ch, CURLOPT_XFERINFOFUNCTION, function () use (&$lastBeat) {
        if (time() - $lastBeat >= 15) {
            $lastBeat = time();
            echo ": keepalive\n\n";
            if (ob_get_level()) ob_flush();
            flush();
        }
        return connection_aborted() ? 1 : 0;
    });

    curl_setopt($ch, CURLOPT_RETURNTRANSFER, false);

    // Execute and stream
    curl_exec($ch);
    curl_close($ch);
    exit; // End script immediately for streaming responses
}

// Execute request (non-streaming)
$response_body = curl_exec($ch);

// Follow redirects internally to preserve session continuity
// This is critical for login flow: POST / → 302 /index.php → 302 /ui/core/dashboard
$http_code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
$redirect_count = 0;
$max_redirects = 3;

while ($redirect_count < $max_redirects && in_array($http_code, [301, 302, 303, 307, 308])) {
    // Find Location header
    $redirect_location = null;
    foreach ($response_headers as $hdr) {
        if (stripos($hdr, 'location:') === 0) {
            $redirect_location = trim(substr($hdr, 9));
            break;
        }
    }
    
    if (!$redirect_location || $redirect_location[0] !== '/') {
        // No location or absolute URL - stop following
        break;
    }

    // Don't follow login-page redirects (/?url=...) - means session is invalid
    // Following these just returns the dashboard HTML instead of the expected response
    if (strpos($redirect_location, '/?url=') === 0 || $redirect_location === '/') {
        error_log("Tunnel proxy session {$session_id}: Login redirect detected ({$redirect_location}) - stopping redirect chain");
        break;
    }
    
    $redirect_count++;
    error_log("Tunnel proxy session {$session_id}: Auto-following redirect #{$redirect_count} to {$redirect_location}");
    
    // Reset response variables
    $response_headers = [];
    $content_type = '';
    $path = $redirect_location; // Update path for next request
    
    // Re-init curl for redirect
    curl_close($ch);
    $ch = curl_init("{$protocol}://127.0.0.1:{$tunnel_port}{$path}");
    
    // Copy curl options but change POST to GET for 303 redirects
    $is_get_redirect = ($http_code == 303) || ($_SERVER['REQUEST_METHOD'] !== 'POST');
    
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HEADER => false,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_MAXREDIRS => 5,
        CURLOPT_ENCODING => '',
        CURLOPT_TIMEOUT => 120,
        CURLOPT_CONNECTTIMEOUT => 30,
        CURLOPT_BUFFERSIZE => 131072,
        CURLOPT_TCP_NODELAY => true,
        CURLOPT_SSL_VERIFYPEER => false,
        CURLOPT_SSL_VERIFYHOST => false,
        CURLOPT_HEADERFUNCTION => function($ch, $header) use (&$response_headers, &$content_type, $cookie_jar) {
            $len = strlen($header);
            $header = trim($header);
            if (empty($header)) return $len;
            
            if (stripos($header, 'content-type:') === 0) {
                $content_type = trim(substr($header, 13));
            }
            
            if (stripos($header, 'set-cookie:') === 0) {
                $cookie = trim(substr($header, 11));
                $parts = explode(';', $cookie);
                $name_value = explode('=', $parts[0], 2);
                if (count($name_value) == 2) {
                    $name = trim($name_value[0]);
                    $value = trim($name_value[1]);
                    $existing_cookies = [];
                    if (file_exists($cookie_jar)) {
                        foreach (file($cookie_jar, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
                            if (empty($line) || $line[0] === '#') continue;
                            $cookie_parts = preg_split('/\s+/', $line);
                            if (count($cookie_parts) >= 7 && $cookie_parts[5] !== $name) {
                                $existing_cookies[] = $line;
                            }
                        }
                    }
                    $existing_cookies[] = "127.0.0.1\tFALSE\t/\tFALSE\t0\t{$name}\t{$value}";
                    file_put_contents($cookie_jar, implode("\n", $existing_cookies) . "\n");
                @chmod($cookie_jar, 0600);
                }
            }
            
            $skip = ['transfer-encoding', 'connection', 'content-length'];
            $hl = strtolower($header);
            foreach ($skip as $s) {
                if (strpos($hl, $s.':') === 0) return $len;
            }
            
            if (strpos($header, ':') !== false) {
                $response_headers[] = $header;
            } elseif (strpos($header, 'HTTP/') === 0) {
                $parts = explode(' ', $header, 3);
                if (count($parts) >= 2) http_response_code((int)$parts[1]);
            }
            return $len;
        }
    ]);
    
    // Build redirect headers - must include Host, Referer, User-Agent, and Cookies
    $redirect_headers = [];
    $redirect_headers[] = "Host: " . ($session['firewall_hostname'] ?? '127.0.0.1');
    $redirect_headers[] = "Referer: {$protocol}://" . ($session['firewall_hostname'] ?? '127.0.0.1') . "/";
    if (isset($_SERVER['HTTP_USER_AGENT'])) {
        $redirect_headers[] = "User-Agent: " . $_SERVER['HTTP_USER_AGENT'];
    }
    $redirect_headers[] = "X-Forwarded-For: " . ($_SERVER['REMOTE_ADDR'] ?? 'unknown');
    $redirect_headers[] = "X-Requested-With: XMLHttpRequest";

    // Re-send cookies from jar
    if (file_exists($cookie_jar)) {
        $cookies = [];
        foreach (file($cookie_jar, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
            if (empty($line) || $line[0] === '#') continue;
            $parts = preg_split('/\s+/', $line);
            if (count($parts) >= 7) {
                $cookies[] = "{$parts[5]}={$parts[6]}";
            }
        }
        if (!empty($cookies)) {
            $redirect_headers[] = "Cookie: " . implode('; ', $cookies);
        }
    }

    // Apply redirect headers to curl handle
    curl_setopt($ch, CURLOPT_HTTPHEADER, $redirect_headers);

    // Execute redirect
    $response_body = curl_exec($ch);
    $http_code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
}

if ($redirect_count > 0) {
    error_log("Tunnel proxy session {$session_id}: Completed {$redirect_count} internal redirects, final HTTP {$http_code}");
}

// Check for errors
if ($response_body === false) {
    $error = curl_error($ch);
    $info = curl_getinfo($ch);
    
    // Debug to file FIRST before any output
    $debug_msg = date('[Y-m-d H:i:s] ') . "Session {$session_id} ERROR:\n";
    $debug_msg .= "  Error: {$error}\n";
    $debug_msg .= "  tunnel_port: [{$tunnel_port}]\n";
    $debug_msg .= "  path: [{$path}]\n";
    $debug_msg .= "  target_url: [{$protocol}://127.0.0.1:{$tunnel_port}{$path}]\n";
    $debug_msg .= "  EFFECTIVE_URL: " . curl_getinfo($ch, CURLINFO_EFFECTIVE_URL) . "\n";
    $debug_msg .= "  curl_getinfo: " . print_r($info, true) . "\n\n";
    // To the PHP error log: this used to append to a fixed /tmp/tunnel_debug.log, a file any local user could read
    // (or pre-create), with the full curl_getinfo() of every failed request.
    error_log($debug_msg);
    
    http_response_code(502);
    echo "Proxy Error: Unable to connect to tunnel. ";
    echo "The SSH tunnel may have closed or the firewall may be unreachable.\n\n";
    echo "Technical details: " . htmlspecialchars($error);
    
    // Enhanced logging
    log_error("TUNNEL", "Proxy error on session #{$session_id}: {$error}");

    // DON'T immediately close session on single connection error - just log it
    // The tunnel might recover, or it might be a transient network issue
    // Let the cleanup script handle expired/dead sessions
    // $upd = db()->prepare("UPDATE ssh_access_sessions SET status = 'closed', closed_reason = ? WHERE id = ?");
    // $upd->execute(['Connection failed: ' . $error, $session_id]);
    curl_close($ch);
    exit;
}

curl_close($ch);

// Fix Content-Type based on file extension BEFORE processing
// (OPNsense sometimes sends wrong MIME types, especially for .js files)
$path_lower = strtolower($path);
$correct_type = null;

if (preg_match('/\.js($|\?)/', $path_lower)) {
    $correct_type = 'application/javascript; charset=utf-8';
} elseif (preg_match('/\.css($|\?)/', $path_lower)) {
    $correct_type = 'text/css; charset=utf-8';
} elseif (preg_match('/\.json($|\?)/', $path_lower)) {
    $correct_type = 'application/json; charset=utf-8';
} elseif (preg_match('/\.(png|jpg|jpeg|gif|svg|ico|webp)($|\?)/', $path_lower)) {
    $ext = preg_replace('/\?.*$/', '', pathinfo($path_lower, PATHINFO_EXTENSION));
    // SVG requires special mime type
    if ($ext === 'svg') {
        $correct_type = 'image/svg+xml';
    } else {
        $correct_type = 'image/' . $ext;
    }
} elseif (preg_match('/\.(woff|woff2|ttf|eot)($|\?)/', $path_lower)) {
    $ext = preg_replace('/\?.*$/', '', pathinfo($path_lower, PATHINFO_EXTENSION));
    $correct_type = 'font/' . $ext;
}

// Use correct type if detected, override server's incorrect Content-Type
if ($correct_type) {
    $content_type = $correct_type;
} elseif (empty($content_type)) {
    $content_type = 'text/html; charset=utf-8';
}

// Rewrite content if HTML/CSS/JavaScript
$is_html = stripos($content_type, 'text/html') !== false;
$is_css = stripos($content_type, 'text/css') !== false;
$is_js = stripos($content_type, 'javascript') !== false;

// Force HTML rewriting if no specific content type
if (empty($content_type) && strlen($response_body) > 100 && stripos($response_body, '<html') !== false) {
    $is_html = true;
}

if ($is_html || $is_css || $is_js) {
    // Rewrite URLs to go through proxy
    $proxy_url = opnmgr_server_url() . "/tunnel_proxy.php?session={$session_id}&path=";
    
    // Replace various URL patterns (href, src, action attributes)
    // ONLY for HTML - do NOT run on JavaScript as it corrupts template literals
    if ($is_html) {
        $response_body = preg_replace_callback(
            '/(href|src|action)=["\'](?!http|\/\/|data:|#|\/tunnel_proxy\.php)([^"\']+)["\']/i',
            function($matches) use ($proxy_url) {
                $attr = $matches[1];
                $url = ltrim($matches[2], '/');

                // Skip URLs that are already proxied
                if (strpos($url, 'tunnel_proxy.php') !== false) {
                    return $matches[0]; // Return original match unchanged
                }

                // For form actions, NEVER include fresh=1 parameter
                // This prevents cookies from being deleted on POST submissions
                if (strtolower($attr) === 'action') {
                    return "{$attr}=\"{$proxy_url}{$url}\"";
                }

                return "{$attr}=\"{$proxy_url}{$url}\"";
            },
            $response_body
        );
    }
    
    // Fix CSS url() references
    if ($is_css) {
        $response_body = preg_replace_callback(
            '/url\(["\']?(?!http|\/\/|data:)([^)"\'"]+)["\']?\)/i',
            function($matches) use ($proxy_url, $path) {
                $url = $matches[1];
                
                // A relative url() is relative to the stylesheet, not the page (3.139.2: pfSense's
                // css/fonts/roboto.css names its fonts bare - url(Roboto-Regular.woff2) - and those
                // were requested from the web root, a 404 for every font). Only /-rooted urls skip this.
                if (strpos($url, '/') !== 0) {
                    $css_dir = dirname(explode('?', (string)$path, 2)[0]);
                    $resolved_parts = $css_dir === '.' ? [] : explode('/', $css_dir);
                    foreach (explode('/', $url) as $part) {
                        if ($part === '..') {
                            array_pop($resolved_parts);
                        } elseif ($part !== '.' && $part !== '') {
                            $resolved_parts[] = $part;
                        }
                    }
                    $url = implode('/', $resolved_parts);
                } else {
                    $url = ltrim($url, '/');
                }

                return "url('{$proxy_url}{$url}')";
            },
            $response_body
        );
    }
    
    // Fix JavaScript location references and AJAX calls
    // ONLY rewrite in HTML, NOT in .js files (they have template literals that break)
    if ($is_html) {
        // Rewrite <script src="..."> and <link href="..."> tags
        $response_body = preg_replace_callback(
            '/<(script|link)\s+([^>]*?)(src|href)=["\'](?!https?:\/\/|data:)([^"\']+)["\']/i',
            function($matches) use ($proxy_url) {
                $tag = $matches[1];
                $attrs = $matches[2];
                $attr_name = $matches[3];
                $url = ltrim($matches[4], '/');
                return "<{$tag} {$attrs}{$attr_name}=\"{$proxy_url}{$url}\"";
            },
            $response_body
        );
        
        // Rewrite location.href assignments
        $response_body = preg_replace(
            '/location\.href\s*=\s*["\'](?!http)([^"\']+)["\']/i',
            "location.href=\"{$proxy_url}$1\"",
            $response_body
        );
        
        // Rewrite dynamic import() statements (ES6 modules)
        // Skip this for .js files - let the interceptor handle it
        if (stripos($path, '.js') === false) {
            $response_body = preg_replace_callback(
                '/import\s*\(\s*["\'](?!http|\/\/)([^"\']+)["\']/i',
                function($matches) use ($proxy_url) {
                    $url = ltrim($matches[1], '/');
                    return "import('{$proxy_url}{$url}'";
                },
                $response_body
            );
        }
        
        // For HTML pages, inject custom styling and script to intercept fetch() and XMLHttpRequest
        if ($is_html && stripos($response_body, '</head>') !== false) {
            $intercept_script = <<<SCRIPT
<!-- OPNManager Tunnel Proxy Customizations -->
<script>
(function() {
    const proxyUrl = '{$proxy_url}';
    
    // Helper function to rewrite URLs
    function rewriteUrl(url) {
        // Don't rewrite if not a string
        if (typeof url !== 'string') return url;

        // If it's already a full proxy URL, return as-is
        // Check multiple patterns to catch all variations
        if (url.includes('tunnel_proxy.php')) {
            console.log('[Tunnel] Already proxied URL, skipping:', url);
            return url;
        }
        
        // If it's a full external URL (http/https), return as-is
        if (url.startsWith('http://') || url.startsWith('https://')) {
            console.log('[Tunnel] External URL, skipping:', url);
            return url;
        }
        
        // If it's a protocol-relative URL (//), return as-is
        if (url.startsWith('//')) {
            console.log('[Tunnel] Protocol-relative URL, skipping:', url);
            return url;
        }
        
        // If it's a data: or blob: or # anchor, return as-is
        if (url.startsWith('data:') || url.startsWith('blob:') || url.startsWith('#')) {
            return url;
        }
        
        // Rewrite absolute paths that start with /
        // But skip /tunnel_proxy.php itself to prevent double-wrapping
        if (url.startsWith('/')) {
            // Don't rewrite references to tunnel_proxy.php itself
            if (url.startsWith('/tunnel_proxy.php')) {
                console.log('[Tunnel] Skipping tunnel_proxy.php reference:', url);
                return url;
            }
            // Remove leading slash since proxyUrl already ends with path=
            const rewritten = proxyUrl + url.substring(1);
            console.log('[Tunnel] Rewriting absolute:', url, '→', rewritten);
            return rewritten;
        }

        // CRITICAL: Also rewrite relative API paths
        // OPNsense JavaScript makes AJAX calls to relative URLs like 'api/core/system/status'
        // These need to be rewritten to go through the proxy
        if (url.match(/^(api|ui)\//)) {
            const rewritten = proxyUrl + url;
            console.log('[Tunnel] Rewriting relative API/UI path:', url, '→', rewritten);
            return rewritten;
        }
        
        // Return unchanged for other relative URLs (like '../css/style.css')
        console.log('[Tunnel] Relative URL, skipping:', url);
        return url;
    }
    
    // CRITICAL: Override dynamic import() to rewrite URLs
    // Store the original import
    const originalImport = window.import;
    
    // Create a proxy for import that rewrites URLs
    const importHandler = {
        apply: function(target, thisArg, args) {
            if (args.length > 0 && typeof args[0] === 'string') {
                args[0] = rewriteUrl(args[0]);
            }
            return Reflect.apply(target, thisArg, args);
        }
    };
    
    // Try to wrap import (won't work but we try)
    try {
        if (typeof window.import === 'function') {
            window.import = new Proxy(window.import, importHandler);
        }
    } catch(e) {}
    
    // Alternative: Monkey-patch URL construction for import()
    // Override the URL constructor to rewrite paths
    const OriginalURL = window.URL;
    window.URL = new Proxy(OriginalURL, {
        construct: function(target, args) {
            if (args.length > 0 && typeof args[0] === 'string') {
                // Don't rewrite URLs that already contain tunnel_proxy.php
                // This prevents double-wrapping and duplicate path parameters
                if (!args[0].includes('tunnel_proxy.php')) {
                    console.log('[Tunnel] URL constructor rewriting:', args[0]);
                    args[0] = rewriteUrl(args[0]);
                    console.log('[Tunnel] URL constructor rewritten to:', args[0]);
                } else {
                    console.log('[Tunnel] URL constructor skipping tunnel_proxy.php URL:', args[0]);
                }
            }
            return new target(...args);
        }
    });
    
    // Fix form actions on page load - remove 'fresh=1' parameter from form submissions
    // This prevents cookies from being deleted during POST login attempts
    document.addEventListener('DOMContentLoaded', function() {
        // Find all forms and strip fresh=1 from their action URLs
        document.querySelectorAll('form').forEach(function(form) {
            if (form.action && form.action.includes('fresh=1')) {
                form.action = form.action.replace(/[?&]fresh=1/, '');
                console.log('[Tunnel] Removed fresh=1 from form action:', form.action);
            }
        });
    });
    
    // Helper to fix malformed URLs with duplicate path parameters
    function fixMalformedUrl(url) {
        if (typeof url !== 'string') return url;

        // Check if URL has duplicate path parameters
        // Pattern: tunnel_proxy.php?session=X&path=Y&...&path=Z
        // The regex needs to handle any parameters between the two path= parameters
        if (url.includes('tunnel_proxy.php') && url.includes('&path=')) {
            const parts = url.split('&path=');
            if (parts.length > 2) {
                // Multiple path parameters detected - keep only the first occurrence
                const fixedUrl = parts[0] + '&path=' + parts[1];
                console.log('[Tunnel] Fixed malformed URL with duplicate path:', url, '→', fixedUrl);
                return fixedUrl;
            }
        }
        return url;
    }

    // Intercept fetch()
    const originalFetch = window.fetch;
    window.fetch = function(url, options) {
        let processedUrl = rewriteUrl(url);
        processedUrl = fixMalformedUrl(processedUrl);
        return originalFetch(processedUrl, options);
    };

    // Intercept XMLHttpRequest
    const originalOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function(method, url, ...rest) {
        let processedUrl = rewriteUrl(url);
        processedUrl = fixMalformedUrl(processedUrl);
        return originalOpen.call(this, method, processedUrl, ...rest);
    };
    
    // Intercept EventSource (for streaming endpoints)
    if (window.EventSource) {
        const OriginalEventSource = window.EventSource;
        window.EventSource = function(url, config) {
            return new OriginalEventSource(rewriteUrl(url), config);
        };
    }
    
    // Intercept dynamic script loading
    const originalSetAttribute = Element.prototype.setAttribute;
    Element.prototype.setAttribute = function(name, value) {
        if ((name === 'src' || name === 'href') && this.tagName) {
            value = rewriteUrl(value);
        }
        return originalSetAttribute.call(this, name, value);
    };
    
    // Intercept createElement for scripts
    const originalCreateElement = document.createElement.bind(document);
    document.createElement = function(tagName) {
        const element = originalCreateElement(tagName);
        if (tagName.toLowerCase() === 'script' || tagName.toLowerCase() === 'link') {
            const originalSrcSetter = Object.getOwnPropertyDescriptor(element.constructor.prototype, 'src');
            const originalHrefSetter = Object.getOwnPropertyDescriptor(element.constructor.prototype, 'href');
            
            if (originalSrcSetter) {
                Object.defineProperty(element, 'src', {
                    set: function(value) {
                        originalSrcSetter.set.call(this, rewriteUrl(value));
                    },
                    get: originalSrcSetter.get
                });
            }
            if (originalHrefSetter) {
                Object.defineProperty(element, 'href', {
                    set: function(value) {
                        originalHrefSetter.set.call(this, rewriteUrl(value));
                    },
                    get: originalHrefSetter.get
                });
            }
        }
        return element;
    };
    
    // Intercept jQuery.ajax if jQuery is loaded
    if (window.jQuery) {
        const originalAjax = jQuery.ajax;
        jQuery.ajax = function(url, options) {
            if (typeof url === 'string') {
                url = rewriteUrl(url);
            } else if (typeof url === 'object' && url.url) {
                url.url = rewriteUrl(url.url);
            }
            return originalAjax.call(this, url, options);
        };
        
        // Also intercept $.getScript
        if (jQuery.getScript) {
            const originalGetScript = jQuery.getScript;
            jQuery.getScript = function(url, callback) {
                return originalGetScript.call(this, rewriteUrl(url), callback);
            };
        }
    }
})();
</script>
SCRIPT;
            $response_body = str_replace('</head>', $intercept_script . '</head>', $response_body);
        }
    }
    
    // Rewrite import() statements and URL constructions in JavaScript files
    if ($is_js) {
        $has_imports = stripos($response_body, 'import(') !== false;
        
        // Only modify JavaScript files that actually use import() to avoid corrupting other code
        if ($has_imports) {
            // CRITICAL: Rewrite path strings that are concatenated in import() statements
            // E.g., import('/ui/js/widgets/' + module) becomes import(proxyUrl + 'ui/js/widgets/' + module)
            
            // First, inject a proxyUrl constant at the top of the file (only if not already defined)
            $proxy_url_js = "if (typeof __PROXY_URL__ === 'undefined') { var __PROXY_URL__ = '{$proxy_url}'; }";
            $response_body = $proxy_url_js . "\n" . $response_body;
        
            // Rewrite import() calls with path concatenation
            // Match: import('/path' + ...) or import("/path" + ...) or import(`/path` + ...)
            $response_body = preg_replace_callback(
                '/import\s*\(\s*([\'"`])(\/[^\'"`]+)\1\s*\+/i',
                function($matches) {
                    $quote = $matches[1];
                    $path = $matches[2]; // e.g., '/ui/js/widgets/'
                    $clean_path = ltrim($path, '/');
                    return "import(__PROXY_URL__ + {$quote}{$clean_path}{$quote} +";
                },
                $response_body
            );
            
            // Also rewrite standalone import() statements with complete paths
            $response_body = preg_replace_callback(
                '/import\s*\(\s*([\'"`])([^\'"`]+)\1\s*\)/i',
                function($matches) {
                    $quote = $matches[1];
                    $url = $matches[2];
                    
                    // Skip if it's already proxied or uses __PROXY_URL__
                    if (strpos($url, 'tunnel_proxy.php') !== false || strpos($url, '__PROXY_URL__') !== false) {
                        return $matches[0];
                    }
                    
                    // Rewrite absolute URLs pointing to this firewall
                    if ($url[0] === '/' || strpos($url, './') === 0 || strpos($url, '../') === 0) {
                        $clean_path = ltrim($url, '/');
                        return "import(__PROXY_URL__ + {$quote}{$clean_path}{$quote})";
                    }
                    
                    // Leave external imports unchanged
                    return $matches[0];
                },
                $response_body
            );
            
            // Rewrite window.location.origin in JavaScript to return proxied URLs
            $response_body = preg_replace(
                '/\bwindow\.location\.origin\b/',
                '__PROXY_URL__',
                $response_body
            );
            
            // Also rewrite location.origin without window
            $response_body = preg_replace(
                '/\blocation\.origin\b/',
                '__PROXY_URL__',
                $response_body
            );
        }  // End of if(import check)
    }
}

// Send response headers (but skip certain headers if we modified the content)
$content_was_modified = $is_html || $is_css || $is_js;  // Modify HTML, CSS, and JS files
$proxy_url = opnmgr_server_url() . "/tunnel_proxy.php?session={$session_id}&path=";

foreach ($response_headers as $header) {
    $header_lower = strtolower($header);
    
    // Rewrite Location header for redirects
    if (stripos($header_lower, 'location:') === 0) {
        $location = trim(substr($header, 9));
        $original_location = $location;
        
        // If it's a relative URL or starts with /, rewrite it through proxy
        if ($location[0] === '/' || !preg_match('/^https?:\/\//', $location)) {
            $location = ltrim($location, '/');
            $header = "Location: {$proxy_url}{$location}";
            error_log("Tunnel proxy session {$session_id}: Rewrote Location header from '{$original_location}' to '{$header}'");
        } else {
            error_log("Tunnel proxy session {$session_id}: NOT rewriting Location header (absolute URL): '{$location}'");
        }
    }
    
    // DO NOT send Set-Cookie headers to the browser - they're stored in the curl cookie jar
    // Sending them would interfere with the OPNManager session cookies
    if (stripos($header_lower, 'set-cookie:') === 0) {
        continue; // Skip this header entirely
    }
    
    // ALWAYS skip Content-Encoding and Content-Length - curl auto-decompresses, we send uncompressed
    if (stripos($header_lower, 'content-encoding:') === 0) {
        // Skip - curl automatically decompresses gzip/deflate, we're sending uncompressed
        continue;
    }
    if (stripos($header_lower, 'content-length:') === 0) {
        // Skip - we'll set correct length below
        continue;
    }
    
    // Skip Content-Type - we set it ourselves based on file extension (server often sends wrong type)
    if (stripos($header_lower, 'content-type:') === 0) {
        continue; // Skip - we'll set our own corrected Content-Type below
    }
    
    header($header, false);
}

// Always set correct Content-Length for uncompressed content
header('Content-Length: ' . strlen($response_body));

// Content-Type was already set earlier based on file extension
header("Content-Type: {$content_type}");

// Prevent browser caching of proxied content to avoid stale MIME type issues
header("Cache-Control: no-cache, no-store, must-revalidate");
header("Pragma: no-cache");
header("Expires: 0");

// For HEAD requests, don't send the body
if ($_SERVER['REQUEST_METHOD'] === 'HEAD') {
    exit;
}

// Send content
echo $response_body;
