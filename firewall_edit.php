<?php
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/customers.php';
requireLogin();

// Check if user is logged in
if (!isset($_SESSION['user_id'])) {
    header('Location: login.php');
    exit;
}

// Get firewall ID from URL
// An integer from here on (3.128.0): the raw parameter was echoed into the page, and MySQL matched '1"><b>' as id 1.
$firewall_id = (int)($_GET['id'] ?? 0);
require_firewall_scope($firewall_id);
if (!$firewall_id) {
    header('Location: firewalls.php');
    exit;
}

// Fetch firewall data
$stmt = db()->prepare("
    SELECT f.*, 
           pa.last_checkin, pa.agent_version, pa.status as agent_status, pa.wan_ip, pa.ipv6_address, pa.opnsense_version,
           ua.agent_version as update_agent_version
    FROM firewalls f
    LEFT JOIN firewall_agents pa ON f.id = pa.firewall_id AND pa.agent_type = 'primary'
    LEFT JOIN firewall_agents ua ON f.id = ua.firewall_id AND ua.agent_type = 'update'
    WHERE f.id = ?
");
$stmt->execute([$firewall_id]);
$firewall = $stmt->fetch(PDO::FETCH_ASSOC);

if (!$firewall) {
    header('Location: firewalls.php');
    exit;
}

// Fetch available tags for dropdown
$available_tags = db()->query("SELECT id, name, color FROM tags ORDER BY name")->fetchAll(PDO::FETCH_ASSOC);

// Fetch customers for customer group dropdown
$customers = customer_list();

// Get current firewall's tags as array from firewall_tags junction table
$stmt = db()->prepare("
    SELECT t.id, t.name 
    FROM tags t
    INNER JOIN firewall_tags ft ON t.id = ft.tag_id
    WHERE ft.firewall_id = ?
");
$stmt->execute([$firewall_id]);
$current_tags = $stmt->fetchAll(PDO::FETCH_ASSOC);
$current_tag_ids = array_column($current_tags, 'id');
$current_tag_names = array_column($current_tags, 'name');

// Handle form submission
// Saving changes a firewall's name, customer, tags and test parameters, which
// is firewall.manage; it used to need only a login, so a read-only account
// could save it. Viewing stays open to every role, as before.
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    require_permission('firewall.manage');
    // Was a hand-rolled !== against the session value. csrf_verify() compares
    // with hash_equals() instead, and is the one implementation the rest of the
    // application uses - a second copy is a second thing to get wrong.
    if (!csrf_verify($_POST['csrf_token'] ?? ($_POST['csrf'] ?? ''))) {
        die('CSRF token validation failed');
    }

    $hostname = trim($_POST['hostname'] ?? '');
    $notes = trim($_POST['notes'] ?? '');
    $customer_id = (int)($_POST['customer_id'] ?? 0);
    $site_id     = (int)($_POST['site_id'] ?? 0);
    $tags_array = $_POST['tags'] ?? [];

    // Bandwidth test parameters (3.79.2). Empty means "use the global setting".
    require_once __DIR__ . '/inc/speedtest.php';
    $st_server = trim((string)($_POST['speedtest_server'] ?? ''));
    $st_streams = trim((string)($_POST['speedtest_streams'] ?? ''));
    $link_down = trim((string)($_POST['wan_link_down_mbps'] ?? ''));
    $link_up = trim((string)($_POST['wan_link_up_mbps'] ?? ''));
    // WAN provider label (3.150.0): only groups one upstream outage across this customer's sites on the incident timeline.
    $upstream_provider = trim(preg_replace('/\s+/', ' ', (string)($_POST['upstream_provider'] ?? '')));
    $st_servers_ok = $st_server === '' || count(array_filter(explode(',', $st_server), fn($e) => !speedtest_valid_server(trim($e)))) === 0;
    $st_engine = ($_POST['speedtest_engine'] ?? 'iperf3') === 'ookla' ? 'ookla' : 'iperf3';
    $st_ookla_server = trim((string)($_POST['speedtest_ookla_server_id'] ?? ''));
    // Recording acceptance of Ookla's terms is an administrator decision for
    // the whole installation, made with the licence text in front of them.
    if (!empty($_POST['ookla_accept_terms']) && can('settings.manage') && speedtest_ookla_terms() === null) {
        speedtest_ookla_accept_terms(true);
    }
    $tags_list = is_array($tags_array) ? array_filter(array_map('trim', $tags_array)) : array_filter(array_map('trim', explode(',', $tags_array)));

    // A scoped user may only assign to a customer (or a site of a customer)
    // in their scope; checked before anything is written.
    $siteCustomer = null;
    if ($site_id) {
        $sc = db()->prepare('SELECT customer_id FROM sites WHERE id = ?');
        $sc->execute([$site_id]);
        $siteCustomer = $sc->fetchColumn();
    }
    $assignOutOfScope = scope_customer_ids() !== null
        && (!scope_can_customer($customer_id ?: null)
            || ($site_id && ($siteCustomer === false || !scope_can_customer((int)$siteCustomer))));

    if ($assignOutOfScope) {
        $error = 'That customer or site is outside your customer scope';
    } elseif (empty($hostname)) {
        $error = 'Firewall hostname is required';
    } elseif (!$st_servers_ok || strlen($st_server) > 255) {
        $error = 'Speedtest server must be host or host:port, comma separated';
    } elseif ($st_streams !== '' && (!ctype_digit($st_streams) || (int)$st_streams < 1 || (int)$st_streams > 128)) {
        $error = 'Speedtest streams must be between 1 and 128';
    } elseif (($link_down !== '' && (!ctype_digit($link_down) || (int)$link_down > 400000))
           || ($link_up !== '' && (!ctype_digit($link_up) || (int)$link_up > 400000))) {
        $error = 'Provisioned link speed must be a whole number of Mbps';
    } elseif (mb_strlen($upstream_provider) > 100) {
        $error = 'The WAN provider label can be at most 100 characters';
    } elseif ($st_ookla_server !== '' && (!ctype_digit($st_ookla_server) || (int)$st_ookla_server > 9999999)) {
        $error = 'Ookla server id must be a number';
    } elseif ($st_engine === 'ookla' && speedtest_ookla_terms() === null) {
        $error = "Ookla tests need an administrator to accept Ookla's terms first";
    } else {
        try {
            // Update firewall basic info (no tag_names column exists)
            $stmt = db()->prepare("
                UPDATE firewalls
                SET hostname = ?, notes = ?
                WHERE id = ?
            ");
            $stmt->execute([$hostname, $notes, $firewall_id]);

            db()->prepare('UPDATE firewalls SET upstream_provider = ? WHERE id = ?')
                ->execute([$upstream_provider !== '' ? $upstream_provider : null, $firewall_id]);

            db()->prepare('UPDATE firewalls SET speedtest_server = ?, speedtest_streams = ?,
                                  wan_link_down_mbps = ?, wan_link_up_mbps = ?,
                                  speedtest_engine = ?, speedtest_ookla_server_id = ? WHERE id = ?')
                ->execute([$st_server !== '' ? $st_server : null, $st_streams !== '' ? (int)$st_streams : null,
                           $link_down !== '' ? (int)$link_down : null, $link_up !== '' ? (int)$link_up : null,
                           $st_engine === 'ookla' ? 'ookla' : null, $st_ookla_server !== '' ? (int)$st_ookla_server : null,
                           $firewall_id]);

            // Customer/site assignment goes through the service layer, which
            // writes customer_id/site_id, keeps the legacy customer_name and
            // customer_group strings in step for the pages that still read
            // them, and rejects a site belonging to a different customer.
            $assign = save_firewall_assignment(
                $firewall_id,
                $customer_id ?: null,
                $site_id ?: null
            );
            if (!$assign['ok']) {
                $error = $assign['error'];
                throw new RuntimeException($assign['error']);
            }

            // Map location (3.90.1): automatic = site address, then customer address, then WAN IP; or manual.
            require_once __DIR__ . '/inc/firewall_location.php';
            $locMode = (string)($_POST['location_mode'] ?? '');
            if ($locMode === 'manual') {
                $lat = trim((string)($_POST['latitude'] ?? ''));
                $lon = trim((string)($_POST['longitude'] ?? ''));
                $loc = (is_numeric($lat) && is_numeric($lon)) ? location_set_manual($firewall_id, (float)$lat, (float)$lon)
                    : ['ok' => false, 'error' => 'Enter a latitude and longitude for a manual location'];
                if (!$loc['ok']) {
                    $error = $loc['error'];
                    throw new RuntimeException($loc['error']);
                }
            } elseif ($locMode === 'auto' && ($firewall['location_source'] ?? null) === 'manual') {
                location_set_manual($firewall_id, null, null);
            }

            // Handle tags - clear existing and insert checked ones
            $stmt = db()->prepare("DELETE FROM firewall_tags WHERE firewall_id = ?");
            $stmt->execute([$firewall_id]);

            foreach ($tags_list as $tag_name) {
                $stmt = db()->prepare("SELECT id FROM tags WHERE name = ?");
                $stmt->execute([$tag_name]);
                $tag_id = $stmt->fetchColumn();

                if ($tag_id) {
                    $stmt = db()->prepare("INSERT IGNORE INTO firewall_tags (firewall_id, tag_id) VALUES (?, ?)");
                    $stmt->execute([$firewall_id, $tag_id]);
                }
            }

            header('Location: firewall_details.php?id=' . $firewall_id . '&success=1');
            exit;
        } catch (Exception $e) {
            error_log("firewall_edit.php error: " . $e->getMessage());
            $error = 'An internal error occurred while updating the firewall.';
        }
    }
}

// Generate CSRF token
$_SESSION['csrf_token'] = bin2hex(random_bytes(32));

$page_title = 'Edit Firewall - ' . htmlspecialchars($firewall['hostname']);
include __DIR__ . '/inc/header.php';
?>

<div class="page-header"><h1>Edit Firewall</h1></div>

<div class="container-fluid">
    <div class="row">
        <div class="col-12">
            <div class="card">
                <div class="card-body">
                    <?php if (isset($error)): ?>
                        <div class="alert alert-danger">
                            <i class="fas fa-exclamation-triangle"></i> <?php echo htmlspecialchars($error); ?>
                        </div>
                    <?php endif; ?>

                    <form method="POST">
                        <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">

                        <div class="row">
                            <div class="col-md-6">
                                <div class="mb-3">
                                    <label for="hostname" class="form-label">Firewall Hostname *</label>
                                    <input type="text" class="form-control" id="hostname" name="hostname"
                                           value="<?php echo htmlspecialchars($firewall['hostname']); ?>" required
                                          >
                                </div>
                            </div>
                            <div class="col-md-6">
                                <?php
                                $fw_customer_id = (int)($firewall['customer_id'] ?? 0);
                                $fw_site_id     = (int)($firewall['site_id'] ?? 0);
                                $all_sites      = site_list();
                                ?>
                                <div class="mb-3">
                                    <label for="customer_id" class="form-label">Customer</label>
                                    <select class="form-select" id="customer_id" name="customer_id">
                                        <option value="">-- Unassigned --</option>
                                        <?php foreach (customer_list() as $customer): ?>
                                            <option value="<?php echo (int)$customer['id']; ?>"
                                                <?php echo $fw_customer_id === (int)$customer['id'] ? 'selected' : ''; ?>>
                                                <?php echo htmlspecialchars($customer['name']); ?>
                                                <?php echo $customer['is_active'] ? '' : ' (inactive)'; ?>
                                            </option>
                                        <?php endforeach; ?>
                                    </select>
                                </div>
                                <div class="mb-3">
                                    <label for="site_id" class="form-label">Site <span class="text-muted">(optional)</span></label>
                                    <select class="form-select" id="site_id" name="site_id">
                                        <option value="">-- None --</option>
                                        <?php foreach ($all_sites as $st): ?>
                                            <option value="<?php echo (int)$st['id']; ?>"
                                                    data-customer="<?php echo (int)$st['customer_id']; ?>"
                                                <?php echo $fw_site_id === (int)$st['id'] ? 'selected' : ''; ?>>
                                                <?php echo htmlspecialchars($st['customer_name'] . ' / ' . $st['name']); ?>
                                            </option>
                                        <?php endforeach; ?>
                                    </select>
                                    <div class="form-text">Sites are managed on the Customers page.</div>
                                </div>
                                <script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
                                // Only offer sites belonging to the selected customer, so an
                                // impossible pairing cannot be submitted in the first place.
                                (function () {
                                  var cust = document.getElementById('customer_id');
                                  var site = document.getElementById('site_id');
                                  if (!cust || !site) return;
                                  function sync() {
                                    var id = cust.value;
                                    Array.prototype.forEach.call(site.options, function (o) {
                                      if (!o.value) return;
                                      var match = !id || o.dataset.customer === id;
                                      o.hidden = !match;
                                      if (!match && o.selected) { site.value = ''; }
                                    });
                                  }
                                  cust.addEventListener('change', sync);
                                  sync();
                                })();
                                </script>
                                <?php
                                $locSrc = $firewall['location_source'] ?? null;
                                $locText = [
                                    'manual' => 'Set manually',
                                    'site' => 'From the site address',
                                    'customer' => 'From the customer address',
                                    'geoip' => 'From the WAN IP address (approximate)',
                                ][$locSrc] ?? 'Not located yet';
                                ?>
                                <div class="mb-3 mt-3">
                                    <label class="form-label">Map location</label>
                                    <div class="small mb-2">
                                        <?php echo htmlspecialchars($locText); ?>
                                        <?php if (!empty($firewall['latitude']) || !empty($firewall['longitude'])): ?>
                                            <span class="text-muted">(<?php echo htmlspecialchars(number_format((float)$firewall['latitude'], 5) . ', ' . number_format((float)$firewall['longitude'], 5)); ?>)</span>
                                        <?php endif; ?>
                                        <?php if (!empty($firewall['location_label']) && $locSrc !== 'manual'): ?><br><span class="text-muted"><?php echo htmlspecialchars($firewall['location_label']); ?></span><?php endif; ?>
                                    </div>
                                    <div class="form-check form-check-inline">
                                        <input class="form-check-input" type="radio" name="location_mode" id="loc_auto" value="auto" <?php echo $locSrc !== 'manual' ? 'checked' : ''; ?>>
                                        <label class="form-check-label" for="loc_auto">Automatic (site address, then customer address, then WAN IP)</label>
                                    </div>
                                    <div class="form-check form-check-inline">
                                        <input class="form-check-input" type="radio" name="location_mode" id="loc_manual" value="manual" <?php echo $locSrc === 'manual' ? 'checked' : ''; ?>>
                                        <label class="form-check-label" for="loc_manual">Manual</label>
                                    </div>
                                    <div class="row g-2 mt-1">
                                        <div class="col-6"><input class="form-control" name="latitude" placeholder="Latitude" aria-label="Latitude"
                                            value="<?php echo $locSrc === 'manual' ? htmlspecialchars((string)$firewall['latitude']) : ''; ?>"></div>
                                        <div class="col-6"><input class="form-control" name="longitude" placeholder="Longitude" aria-label="Longitude"
                                            value="<?php echo $locSrc === 'manual' ? htmlspecialchars((string)$firewall['longitude']) : ''; ?>"></div>
                                    </div>
                                    <div class="form-text">Addresses are located with OpenStreetMap Nominatim; set the address on the Customers page (customer or site).</div>
                                </div>
                        </div>                        <div class="mb-3">
                            <label for="notes" class="form-label">Notes</label>
                            <textarea class="form-control" id="notes" name="notes" rows="3"
                                     ><?php echo htmlspecialchars($firewall['notes'] ?? ''); ?></textarea>
                        </div>

                        <div class="mb-3">
                            <label for="upstream_provider" class="form-label">WAN provider</label>
                            <input class="form-control" id="upstream_provider" name="upstream_provider" maxlength="100"
                                   placeholder="e.g. ExampleNet fibre (optional)"
                                   value="<?php echo htmlspecialchars((string)($firewall['upstream_provider'] ?? '')); ?>">
                            <div class="form-text">Used only to group one provider outage across this customer's sites on the incident timeline.</div>
                        </div>

                        <div class="mb-3">
                            <label class="form-label">Bandwidth test</label>
                            <div class="row g-2">
                                <div class="col-md-6"><input class="form-control" name="speedtest_server" maxlength="255"
                                    placeholder="iperf3 server(s): host[:port], comma separated (blank = default)"
                                    value="<?php echo htmlspecialchars($firewall['speedtest_server'] ?? ''); ?>"></div>
                                <div class="col-md-2"><input class="form-control" name="speedtest_streams" inputmode="numeric"
                                    placeholder="streams" value="<?php echo htmlspecialchars((string)($firewall['speedtest_streams'] ?? '')); ?>"></div>
                                <div class="col-md-2"><input class="form-control" name="wan_link_down_mbps" inputmode="numeric"
                                    placeholder="down Mbps" value="<?php echo htmlspecialchars((string)($firewall['wan_link_down_mbps'] ?? '')); ?>"></div>
                                <div class="col-md-2"><input class="form-control" name="wan_link_up_mbps" inputmode="numeric"
                                    placeholder="up Mbps" value="<?php echo htmlspecialchars((string)($firewall['wan_link_up_mbps'] ?? '')); ?>"></div>
                            </div>
                            <?php require_once __DIR__ . '/inc/speedtest.php'; $ookla_terms = speedtest_ookla_terms(); ?>
                            <div class="row g-2 mt-1">
                                <div class="col-md-4">
                                    <select class="form-select" name="speedtest_engine" aria-label="Speed test engine">
                                        <option value="iperf3" <?php echo ($firewall['speedtest_engine'] ?? '') !== 'ookla' ? 'selected' : ''; ?>>Engine: iperf3 (default)</option>
                                        <option value="ookla" <?php echo ($firewall['speedtest_engine'] ?? '') === 'ookla' ? 'selected' : ''; ?> <?php echo $ookla_terms ? '' : 'disabled'; ?>>Engine: Ookla Speedtest CLI<?php echo $ookla_terms ? '' : ' (terms not accepted)'; ?></option>
                                    </select>
                                </div>
                                <div class="col-md-3"><input class="form-control" name="speedtest_ookla_server_id" id="ookla-server-id" inputmode="numeric"
                                    placeholder="Ookla server id (blank = nearest)" value="<?php echo htmlspecialchars((string)($firewall['speedtest_ookla_server_id'] ?? '')); ?>"></div>
                                <div class="col-md-5 small text-muted">
                                    <?php if ($ookla_terms): ?>
                                        Ookla terms accepted <?php echo htmlspecialchars($ookla_terms['at']); ?> by <?php echo htmlspecialchars($ookla_terms['by']); ?>.
                                    <?php elseif (can('settings.manage')): ?>
                                        <label><input type="checkbox" name="ookla_accept_terms" value="1">
                                        I accept Ookla's <a href="https://www.speedtest.net/about/eula" target="_blank" rel="noopener">EULA</a>,
                                        <a href="https://www.speedtest.net/about/terms" target="_blank" rel="noopener">Terms</a> and
                                        <a href="https://www.speedtest.net/about/privacy" target="_blank" rel="noopener">Privacy Policy</a> for this installation,
                                        and confirm our use is permitted (Ookla licenses the CLI for personal, non-commercial use).</label>
                                    <?php else: ?>
                                        An administrator must accept Ookla's terms before the Ookla engine can be used.
                                    <?php endif; ?>
                                </div>
                            </div>
                            <?php if ($ookla_terms): ?>
                            <div class="row g-2 mt-1 align-items-start" id="ookla-picker">
                                <div class="col-md-4">
                                    <button type="button" class="btn btn-secondary btn-sm" id="ookla-find"><i class="fas fa-magnifying-glass me-1" aria-hidden="true"></i>Find nearby servers</button>
                                    <div class="form-text">Asks the firewall for the Ookla servers nearest to it (takes up to one check-in, about 2 minutes). Pick a large carrier server to test faster links.</div>
                                </div>
                                <div class="col-md-8">
                                    <label class="visually-hidden" for="ookla-list">Nearby Ookla servers</label>
                                    <select class="form-select form-select-sm d-none" id="ookla-list"></select>
                                    <div class="small text-muted" id="ookla-status" aria-live="polite"></div>
                                </div>
                            </div>
                            <script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
                            (function () {
                                var btn = document.getElementById('ookla-find'), list = document.getElementById('ookla-list'),
                                    status = document.getElementById('ookla-status'), input = document.getElementById('ookla-server-id');
                                var fid = <?php echo (int)$firewall['id']; ?>, csrf = <?php echo json_encode(csrf_token()); ?>;
                                function say(t) { status.textContent = t; }
                                btn.addEventListener('click', function () {
                                    btn.disabled = true; list.classList.add('d-none'); say('Asking the firewall...');
                                    var body = new FormData(); body.append('firewall_id', fid); body.append('csrf', csrf);
                                    fetch('/api/speedtest_servers.php', { method: 'POST', body: body, credentials: 'same-origin', headers: { Accept: 'application/json' } })
                                        .then(function (r) { return r.json(); })
                                        .then(function (d) {
                                            if (!d.ok) { throw new Error(d.error || 'Could not ask the firewall'); }
                                            var tries = 0;
                                            (function poll() {
                                                fetch('/api/speedtest_servers.php?firewall_id=' + fid + '&command_id=' + d.command_id, { credentials: 'same-origin', headers: { Accept: 'application/json' } })
                                                    .then(function (r) { return r.json(); })
                                                    .then(function (p) {
                                                        if (!p.done) {
                                                            if (++tries > 80) { throw new Error('The firewall has not answered yet; try again in a few minutes.'); }
                                                            say('Waiting for the firewall\u2019s next check-in...'); setTimeout(poll, 3000); return;
                                                        }
                                                        if (!p.ok) { throw new Error(p.error || 'No servers returned'); }
                                                        list.replaceChildren(new Option('Choose a server (' + p.servers.length + ' nearest)', ''));
                                                        p.servers.forEach(function (sv) {
                                                            var o = new Option('#' + sv.id + ' \u00b7 ' + sv.name + ' \u00b7 ' + sv.location + (sv.country ? ', ' + sv.country : ''), String(sv.id));
                                                            if (String(sv.id) === input.value) { o.selected = true; }
                                                            list.add(o);
                                                        });
                                                        list.classList.remove('d-none'); btn.disabled = false;
                                                        say('Picking one fills the server id; save to pin it.');
                                                    })
                                                    .catch(function (e) { btn.disabled = false; say(e.message); });
                                            })();
                                        })
                                        .catch(function (e) { btn.disabled = false; say(e.message); });
                                });
                                list.addEventListener('change', function () { if (list.value) { input.value = list.value; } });
                            })();
                            </script>
                            <?php endif; ?>
                            <small class="text-muted">The Ookla engine downloads Ookla's own FreeBSD binary (checksum-pinned) onto this firewall only.
                                Ookla picks a nearby server from its network, which includes multi-gigabit servers.</small><br>
                            <small class="text-muted">A test measures the path to that server, not only the circuit. For a 10 Gbps
                                link use a nearby iperf3 server that can itself sustain 10 Gbps, and 16–32 streams.
                                Down/up Mbps is the provisioned speed, used to show results as a share of the circuit.</small>
                        </div>

                        <div class="mb-3">
                            <label class="form-label">Tags</label>
                            <div class="border rounded p-2">
                                <?php foreach ($available_tags as $tag): ?>
                                <div class="form-check">
                                    <input class="form-check-input" type="checkbox" name="tags[]"
                                           value="<?php echo htmlspecialchars($tag['name']); ?>"
                                           id="tag_<?php echo $tag['id']; ?>"
                                           <?php echo in_array($tag['id'], $current_tag_ids) ? 'checked' : ''; ?>>
                                    <label class="form-check-label" for="tag_<?php echo $tag['id']; ?>">
                                        <span class="badge me-1" style="background-color: <?php echo htmlspecialchars($tag['color']); ?>;">&nbsp;</span>
                                        <?php echo htmlspecialchars($tag['name']); ?>
                                    </label>
                                </div>
                                <?php endforeach; ?>
                            </div>
                            <div class="form-text">Check tags to assign to this firewall.</div>
                        </div>

                        <div class="row mt-4">
                            <div class="col-12">
                                <button type="submit" class="btn btn-success">
                                    <i class="fas fa-save"></i> Save Changes
                                </button>
                                <a href="firewall_details.php?id=<?php echo $firewall_id; ?>" class="btn btn-secondary ms-2">
                                    <i class="fas fa-times"></i> Cancel
                                </a>
                            </div>
                        </div>
                    </form>
                </div>
            </div>

            <!-- Agent Information (Read-only) -->
            <div class="card mt-4">
                <div class="card-header bg-info">
                    <h2 class="h6 mb-0"><i class="fas fa-info-circle"></i> Agent Information</h2>
                </div>
                <div class="card-body">
                    <div class="row">
                        <div class="col-md-3">
                            <strong>Status:</strong>
                            <?php
                            $status = $firewall['agent_status'] ?? 'unknown';
                            $status_class = $status === 'online' ? 'text-success' : ($status === 'offline' ? 'text-danger' : 'text-warning');
                            ?>
                            <span class="<?php echo $status_class; ?> ms-2">
                                <i class="fas fa-circle"></i> <?php echo ucfirst($status); ?>
                            </span>
                        </div>
                        <div class="col-md-3">
                            <strong>Primary Agent:</strong>
                            <span class="ms-2"><?php echo htmlspecialchars($firewall['agent_version'] ?? 'N/A'); ?></span>
                        </div>
                        <div class="col-md-3">
                            <strong>Update Agent:</strong>
                            <span class="ms-2"><?php echo htmlspecialchars($firewall['update_agent_version'] ?? 'Not Deployed'); ?></span>
                        </div>
                        <div class="col-md-3">
                            <strong>OPNsense Version:</strong>
                            <span class="ms-2"><?php 
                                // Parse JSON version data
                                $version_data = json_decode($firewall['opnsense_version'] ?? '{}', true);
                                if ($version_data && isset($version_data['product_version'])) {
                                    echo htmlspecialchars($version_data['product_version']);
                                } else {
                                    echo htmlspecialchars($firewall['opnsense_version'] ?? 'N/A');
                                }
                            ?></span>
                        </div>
                    </div>
                    <div class="row mt-2">
                        <div class="col-md-4">
                            <strong>WAN IPv4:</strong>
                            <span class="ms-2"><?php echo htmlspecialchars($firewall['wan_ip'] ?? 'N/A'); ?></span>
                        </div>
                        <div class="col-md-4">
                            <strong>WAN IPv6:</strong>
                            <span class="ms-2"><?php echo htmlspecialchars($firewall['ipv6_address'] ?? 'N/A'); ?></span>
                        </div>
                        <div class="col-md-4">
                            <strong>Last Check-in:</strong>
                            <span class="ms-2"><?php echo $firewall['last_checkin'] ? date('Y-m-d H:i:s', strtotime($firewall['last_checkin'])) : 'Never'; ?></span>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include __DIR__ . '/inc/footer.php'; ?>
