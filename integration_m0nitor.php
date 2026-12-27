<?php
/**
 * m0nitor destinations: which managed firewalls each m0nitor reports on, the webhook address to give m0nitor, and the
 * findings received. Viewing needs integration.view; linking firewalls needs integration.manage. Staff scoped to
 * customers see only their customers' destinations and firewalls.
 *
 * @since roadmap integ.m0nitor
 */

require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/alerting.php';
require_once __DIR__ . '/inc/integrations/ui.php';
require_once __DIR__ . '/inc/integrations/m0nitor.php';

require_permission('integration.view');

$message = '';
$canManage = can('integration.manage');
$username = $_SESSION['username'] ?? 'unknown';
$dests = m0nitor_destinations();
$destIds = array_map(fn($d) => (int)$d['id'], $dests);
// The selected destination is taken from the visible list, never from the request itself.
$wantDest = (int)($_POST['destination'] ?? $_GET['destination'] ?? 0);
$destId = $destIds[0] ?? 0;
foreach ($destIds as $candidate) { if ($candidate === $wantDest) { $destId = $candidate; } }
if ($wantDest !== 0 && $wantDest !== $destId && $_SERVER['REQUEST_METHOD'] === 'POST') { $destId = 0; }

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $err = integration_page_guard_post('integration.manage');
    $act = $_POST['action'] ?? '';
    $fwId = (int)($_POST['firewall_id'] ?? 0);
    if ($err) {
        $message = $err;
    } elseif ($destId === 0) {
        $message = '<div class="alert alert-warning">Unknown m0nitor destination.</div>';
    } elseif ($act === 'save_link') {
        $r = m0nitor_link_save($destId, $fwId, (string)($_POST['site_id'] ?? ''), (string)($_POST['match_values'] ?? ''), $username);
        $message = $r['ok'] ? '<div class="alert alert-success">Firewall link saved.</div>' : '<div class="alert alert-danger">' . htmlspecialchars($r['error'], ENT_QUOTES, 'UTF-8') . '</div>';
    } elseif ($act === 'remove_link') {
        $message = m0nitor_link_delete($destId, $fwId, $username)
            ? '<div class="alert alert-success">Link removed. Incidents already raised stay as they are.</div>'
            : '<div class="alert alert-warning">Link not found.</div>';
    }
}

$dest = $destId ? integration_destination_load($destId) : null;
$links = $dest ? m0nitor_links($dest) : [];
$base = $dest ? m0nitor_base_url($dest['config']) : '';
$serverUrl = function_exists('opnmgr_server_url') ? rtrim(opnmgr_server_url(), '/') : '';

// Firewalls that may be linked: in the user's scope and, for a customer-bound destination, that customer's.
$firewalls = [];
if ($dest) {
    [$sw, $sp] = scope_sql('customer_id');
    $sql = "SELECT id, hostname FROM firewalls WHERE {$sw}";
    if ($dest['customer_id'] !== null) { $sql .= ' AND customer_id = ?'; $sp[] = (int)$dest['customer_id']; }
    $s = db()->prepare($sql . ' ORDER BY hostname');
    $s->execute($sp);
    $firewalls = $s->fetchAll(PDO::FETCH_KEY_PAIR) ?: [];
}
$links = array_values(array_filter($links, fn($l) => scope_can_firewall((int)$l['firewall_id'])));

$findings = $log = [];
if ($dest) {
    $s = db()->prepare('SELECT m.*, f.hostname, i.status AS incident_status FROM m0nitor_findings m
                          LEFT JOIN firewalls f ON f.id = m.firewall_id LEFT JOIN alert_incidents i ON i.id = m.incident_id
                         WHERE m.destination_id = ? ORDER BY m.last_received_at DESC, m.id DESC LIMIT 50');
    $s->execute([$destId]);
    $findings = array_values(array_filter($s->fetchAll(PDO::FETCH_ASSOC),
        fn($f) => $f['customer_id'] === null || integration_can_see_customer((int)$f['customer_id'])));
    $s = db()->prepare('SELECT received_at, remote_ip, result, action, external_id, detail FROM integration_inbound_log
                         WHERE destination_id = ? ORDER BY id DESC LIMIT 20');
    $s->execute([$destId]);
    $log = $s->fetchAll(PDO::FETCH_ASSOC);
}
$stateTone = ['open' => 'warning', 'resolved' => 'success', 'unmatched' => 'neutral', 'muted' => 'neutral'];
$wantEdit = (int)($_GET['edit'] ?? 0);
$editFw = 0;
$editLink = null;
foreach ($links as $l) { if ((int)$l['firewall_id'] === $wantEdit) { $editLink = $l; $editFw = (int)$l['firewall_id']; } }

include __DIR__ . '/inc/header.php';
?>
<div class="container-fluid">
    <div class="page-header"><h1>m0nitor</h1>
        <p class="page-description">Findings from m0nitor become incidents on the firewall they belong to, and the firewall page links to it in m0nitor. m0nitor does not accept data from OPNManager, so nothing is sent to it.</p></div>
    <?php integration_nav(''); echo $message; ?>

    <?php if (!$dests): ?>
        <div class="card mb-3"><div class="card-body">
            <p class="mb-2">No m0nitor destination yet.</p>
            <?php if ($canManage): ?><a class="btn btn-sm btn-primary" href="/integrations.php?new=m0nitor">Add a m0nitor destination</a><?php endif; ?>
        </div></div>
    <?php else: ?>
        <form method="get" class="d-flex gap-2 align-items-center mb-3">
            <label class="form-label mb-0" for="m0n-dest">Destination</label>
            <select id="m0n-dest" name="destination" class="form-select form-select-sm w-auto">
                <?php foreach ($dests as $d): ?><option value="<?php echo (int)$d['id']; ?>" <?php echo (int)$d['id'] === $destId ? 'selected' : ''; ?>><?php echo ih($d['name']); ?><?php echo $d['enabled'] ? '' : ' (disabled)'; ?></option><?php endforeach; ?>
            </select>
            <button class="btn btn-sm btn-outline-secondary">Show</button>
        </form>
    <?php endif; ?>

    <?php if ($dest): ?>
    <div class="card mb-3"><div class="card-body">
        <h2 class="h6">Connect m0nitor</h2>
        <ol class="small mb-2">
            <li>In m0nitor: Settings, Notifications, add a <strong>Generic webhook (JSON, HMAC-signed)</strong> channel.</li>
            <li>URL: <code><?php echo ih($serverUrl . '/api/m0nitor_inbound.php?destination=' . $destId); ?></code></li>
            <li>HMAC secret: the value stored on this destination<?php echo isset($dest['secrets']['auth_header']) ? ', and the same Authorization header value' : ''; ?>. m0nitor sends to https URLs only.</li>
            <li>Choose the categories and minimum severity there, then use m0nitor's test button. The test appears under <em>Received</em> below.</li>
        </ol>
        <p class="small text-muted mb-0">m0nitor's webhook carries no timestamp, so a freshness window cannot be enforced; identical messages are accepted once, and a resolved finding is never reopened. m0nitor sends a recovery only for health findings; security findings stay open here until acknowledged or resolved in OPNManager.
            <?php if ($base !== ''): ?> m0nitor: <a href="<?php echo ih($base . '/netmon/'); ?>" target="_blank" rel="noopener noreferrer"><?php echo ih($base); ?></a><?php endif; ?></p>
    </div></div>

    <div class="card mb-3"><div class="card-body">
        <h2 class="h6">Linked firewalls</h2>
        <p class="small text-muted">A finding is attached to a linked firewall when its asset equals the firewall's hostname or one of its addresses, equals a match value, or falls inside a match CIDR. A link with <code>*</code> takes every finding nothing else matched (one per m0nitor). Findings matching no firewall, or more than one, are recorded as unmatched and raise nothing.</p>
        <div class="table-responsive"><table class="table table-sm align-middle mb-0">
            <thead><tr><th scope="col">Firewall</th><th scope="col">m0nitor site id</th><th scope="col">Match values</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead><tbody>
            <?php foreach ($links as $l): ?>
                <tr>
                    <td><a href="/firewall_details.php?id=<?php echo (int)$l['firewall_id']; ?>"><?php echo ih($l['hostname']); ?></a></td>
                    <td><?php echo $l['site_id'] !== null ? '<code>' . ih($l['site_id']) . '</code>' : '<span class="text-muted">none</span>'; ?></td>
                    <td class="small"><?php echo $l['match_values'] !== null ? nl2br(ih($l['match_values'])) : '<span class="text-muted">hostname and addresses only</span>'; ?></td>
                    <td class="text-end text-nowrap">
                        <?php if ($base !== ''): ?><a class="btn btn-sm btn-outline-secondary" target="_blank" rel="noopener noreferrer" href="<?php echo ih($base . '/netmon/' . ($l['site_id'] !== null ? '?site=' . rawurlencode($l['site_id']) : '')); ?>">Open in m0nitor</a><?php endif; ?>
                        <?php if ($canManage): ?>
                            <a class="btn btn-sm btn-outline-secondary" href="?destination=<?php echo $destId; ?>&amp;edit=<?php echo (int)$l['firewall_id']; ?>">Edit</a>
                            <form method="post" class="d-inline" data-confirm="Remove this firewall's link to m0nitor? New findings will no longer attach to it.">
                                <input type="hidden" name="csrf" value="<?php echo ih(csrf_token()); ?>"><input type="hidden" name="action" value="remove_link">
                                <input type="hidden" name="destination" value="<?php echo $destId; ?>"><input type="hidden" name="firewall_id" value="<?php echo (int)$l['firewall_id']; ?>">
                                <button class="btn btn-sm btn-outline-danger">Remove</button></form>
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; if (!$links): ?><tr><td colspan="4" class="text-muted">No firewall linked yet; findings are recorded as unmatched.</td></tr><?php endif; ?>
        </tbody></table></div>

        <?php if ($canManage): ?>
        <form method="post" class="row g-2 mt-3" autocomplete="off">
            <input type="hidden" name="csrf" value="<?php echo ih(csrf_token()); ?>"><input type="hidden" name="action" value="save_link">
            <input type="hidden" name="destination" value="<?php echo $destId; ?>">
            <div class="col-md-3"><label class="form-label" for="m0n-fw">Firewall</label>
                <select id="m0n-fw" name="firewall_id" class="form-select" required>
                    <?php foreach ($firewalls as $fid => $host): ?><option value="<?php echo (int)$fid; ?>" <?php echo (int)$fid === $editFw ? 'selected' : ''; ?>><?php echo ih($host); ?></option><?php endforeach; ?>
                </select></div>
            <div class="col-md-3"><label class="form-label" for="m0n-site">m0nitor site id</label>
                <input id="m0n-site" class="form-control" name="site_id" maxlength="64" value="<?php echo ih($editLink['site_id'] ?? ''); ?>">
                <div class="form-text">Optional; the id in m0nitor's Firewalls &amp; sites. Used for the link only.</div></div>
            <div class="col-md-4"><label class="form-label" for="m0n-match">Match values</label>
                <textarea id="m0n-match" class="form-control" rows="3" name="match_values"><?php echo ih($editLink['match_values'] ?? ''); ?></textarea>
                <div class="form-text">One per line: m0nitor device id, address, CIDR (e.g. a LAN 192.168.1.0/24), or <code>*</code>.</div></div>
            <div class="col-md-2 pt-md-4"><button class="btn btn-primary mt-md-2"><?php echo $editLink ? 'Save link' : 'Link firewall'; ?></button></div>
        </form>
        <?php endif; ?>
    </div></div>

    <div class="card mb-3"><div class="card-body">
        <h2 class="h6">Findings</h2>
        <div class="table-responsive"><table class="table table-sm align-middle mb-0">
            <thead><tr><th scope="col">Last received</th><th scope="col">Finding</th><th scope="col">Rule</th><th scope="col">Asset</th><th scope="col">Severity</th><th scope="col">State</th><th scope="col">Firewall</th><th scope="col">Incident</th></tr></thead><tbody>
            <?php foreach ($findings as $f): ?>
                <tr>
                    <td class="small text-nowrap"><?php echo ih($f['last_received_at']); ?></td>
                    <td><?php if ($f['link']): ?><a href="<?php echo ih($f['link']); ?>" target="_blank" rel="noopener noreferrer"><?php echo ih($f['title']); ?></a><?php else: echo ih($f['title']); endif; ?></td>
                    <td class="small"><?php echo ih($f['rule']); ?></td>
                    <td class="small"><?php echo ih($f['asset']); ?></td>
                    <td><?php echo ih($f['severity']); ?></td>
                    <td><span class="status-badge tone-<?php echo $stateTone[$f['state']] ?? 'neutral'; ?>"><?php echo ih($f['state']); ?></span>
                        <?php if ($f['state'] === 'unmatched' && $f['match_reason']): ?><div class="small text-muted"><?php echo ih($f['match_reason']); ?></div><?php endif; ?></td>
                    <td><?php echo $f['firewall_id'] ? '<a href="/firewall_details.php?id=' . (int)$f['firewall_id'] . '">' . ih($f['hostname'] ?? ('#' . $f['firewall_id'])) . '</a>' : '<span class="text-muted">none</span>'; ?></td>
                    <td><?php echo $f['incident_id'] ? '<a href="/incidents.php?incident=' . (int)$f['incident_id'] . '">#' . (int)$f['incident_id'] . '</a> <span class="small text-muted">' . ih($f['incident_status'] ?? '') . '</span>' : ''; ?></td>
                </tr>
            <?php endforeach; if (!$findings): ?><tr><td colspan="8" class="text-muted">No findings received yet.</td></tr><?php endif; ?>
        </tbody></table></div>
    </div></div>

    <div class="card mb-3"><div class="card-body">
        <h2 class="h6">Received</h2>
        <div class="table-responsive"><table class="table table-sm align-middle mb-0">
            <thead><tr><th scope="col">Time</th><th scope="col">From</th><th scope="col">Message</th><th scope="col">Result</th><th scope="col">Detail</th></tr></thead><tbody>
            <?php foreach ($log as $r): ?>
                <tr><td class="small text-nowrap"><?php echo ih($r['received_at']); ?></td><td class="small"><?php echo ih($r['remote_ip']); ?></td>
                    <td class="small"><?php echo ih(trim(($r['action'] ?? '') . ' ' . ($r['external_id'] ?? ''))); ?></td>
                    <td><?php echo ih($r['result']); ?></td><td class="small"><?php echo ih($r['detail']); ?></td></tr>
            <?php endforeach; if (!$log): ?><tr><td colspan="5" class="text-muted">Nothing received yet.</td></tr><?php endif; ?>
        </tbody></table></div>
    </div></div>
    <?php endif; ?>
</div>
<?php include __DIR__ . '/inc/footer.php'; ?>
