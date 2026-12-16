<?php
/**
 * On-Demand Secure Tunnel Proxy for Firewall Access
 * Creates a direct SSH tunnel via start_tunnel_async.php, then routes through tunnel_proxy.php
 */

require_once __DIR__ . '/inc/bootstrap.php';
requireLogin();
requireAdmin();
// The strict script policy of inc/csp.php (a per-request nonce, no 'unsafe-inline'). This page is only the manager's own
// "Connecting..." screen: it never relays firewall HTML. It starts the tunnel by fetch and then navigates the window
// to tunnel_proxy.php, a separate response with its own headers (a navigation is not governed by this policy), so the
// firewall's web interface is not affected.
require_once __DIR__ . '/inc/csp.php';
csp_send_strict();

// Get firewall ID
$firewall_id = (int)($_GET['id'] ?? 0);
require_firewall_scope($firewall_id);

if (!$firewall_id) {
    http_response_code(400);
    die('Missing firewall ID');
}

// Verify firewall exists
$stmt = db()->prepare('SELECT id, hostname FROM firewalls WHERE id = ?');
$stmt->execute([$firewall_id]);
$firewall = $stmt->fetch(PDO::FETCH_ASSOC);

if (!$firewall) {
    http_response_code(404);
    die('Firewall not found');
}

?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Connecting to <?php echo htmlspecialchars($firewall['hostname']); ?></title>
    <?php require __DIR__ . '/inc/head_assets.php'; /* 3.108.1: the design system, not the pre-3.91 purple page */ ?>
    <link rel="stylesheet" href="/assets/css/pages/firewall_proxy_ondemand.css?v=<?= rawurlencode(APP_VERSION) ?>">
</head>
<body class="connect-page">
    <main class="card connect-card shadow-sm" aria-live="polite">
        <div class="card-body p-4 text-center vstack gap-3">
            <h1 class="h4 mb-0"><i class="fas fa-lock me-2 text-primary" aria-hidden="true"></i>Connecting to <?php echo htmlspecialchars($firewall['hostname']); ?></h1>
            <div class="spinner-border text-primary mx-auto" id="spinner" role="status"><span class="visually-hidden">Connecting</span></div>
            <div id="statusText" class="fw-medium" role="status">Creating a secure SSH tunnel&hellip;</div>
            <div class="small text-muted text-start border rounded p-3">
                <div><span class="fw-semibold">Firewall:</span> <?php echo htmlspecialchars($firewall['hostname']); ?></div>
                <div><span class="fw-semibold">Status:</span> <span id="tunnelStatus">Initializing</span></div>
            </div>
        </div>
    </main>

    <script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
        const firewallId = <?php echo $firewall_id; ?>;
        function escapeHtml(t) { const d = document.createElement('div'); d.textContent = String(t); return d.innerHTML; }

        function startTunnel() {
            document.getElementById('tunnelStatus').textContent = 'Creating tunnel...';

            const formData = new FormData();
            formData.append('firewall_id', firewallId);
            formData.append('csrf', <?php echo json_encode(csrf_token()); ?>);

            // Accept declares what we can handle, which is what requireLogin()
            // keys off: without it an expired session returns a 302 to the login
            // page, res.json() throws on the HTML, and the catch below reported
            // "Network error" for what was actually "log in again".
            fetch('/start_tunnel_async.php', {
                method: 'POST',
                credentials: 'include',
                headers: { 'Accept': 'application/json' },
                body: formData
            })
            .then(res => {
                if (res.status === 401) {
                    throw new Error('Your session has expired. Sign in again to open a tunnel.');
                }
                return res.json();
            })
            .then(data => {
                if (data.success && data.url) {
                    document.getElementById('statusText').innerHTML = '<span class="text-success"><i class="fas fa-circle-check me-1" aria-hidden="true"></i>Tunnel established. Opening the firewall&hellip;</span>';
                    document.getElementById('tunnelStatus').textContent = 'Connected - Session ' + (data.session_id || 'active');
                    document.getElementById('spinner').classList.add('d-none');

                    // Redirect to the tunnel proxy URL
                    setTimeout(() => {
                        window.location.href = data.url;
                    }, 1000);
                } else {
                    document.getElementById('statusText').innerHTML = '<span class="text-danger">' + escapeHtml(data.error || 'Connection failed') + '</span>';
                    document.getElementById('tunnelStatus').textContent = 'Failed';
                    document.getElementById('spinner').classList.add('d-none');

                    // Return to firewall details after 5 seconds
                    setTimeout(() => {
                        window.location.href = '/firewall_details.php?id=' + firewallId;
                    }, 5000);
                }
            })
            .catch(err => {
                console.error('Tunnel creation error:', err);
                // Show what actually went wrong where we know it. "Network
                // error" was shown for an expired session and for a server-side
                // fatal alike, which is how a PHP error in the tunnel path looked
                // like a connectivity problem.
                const msg = (err && err.message) ? err.message : 'Network error - please try again';
                document.getElementById('statusText').innerHTML = '<span class="text-danger">' + escapeHtml(msg) + '</span>';
                document.getElementById('tunnelStatus').textContent = 'Error';
                document.getElementById('spinner').classList.add('d-none');

                setTimeout(() => {
                    window.location.href = '/firewall_details.php?id=' + firewallId;
                }, 5000);
            });
        }

        // Start tunnel creation immediately
        startTunnel();
    </script>
</body>
</html>
