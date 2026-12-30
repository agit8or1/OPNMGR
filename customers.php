<?php
/**
 * Customers and Sites.
 *
 * A customer is an MSP customer organisation used to group the firewalls you
 * manage for them. Customers have no accounts and do not log in. Sites sit
 * optionally beneath a customer: Customer -> Site -> Firewall(s).
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/customers.php';
require_once __DIR__ . '/inc/window_updates.php';
require_once __DIR__ . '/inc/offboarding.php';

// Authorise BEFORE any output. inc/header.php was previously included first,
// so the page shell was already on the wire by the time requireLogin() tried to
// send a Location header - the redirect silently failed and a half-rendered
// page was returned instead.
require_permission('customer.view');

$message = '';
$can_manage = can('customer.manage');

/** Whether a customers.php POST touches only customers in the user's scope. */
function customers_post_in_scope(array $post): bool
{
    if (isset($post['edit_customer']) || isset($post['delete_customer'])) {
        return customers_scope_allows((int)($post['customer_id'] ?? 0));
    }
    if (isset($post['add_site'])) {
        return customers_scope_allows((int)($post['customer_id'] ?? 0));
    }
    if (isset($post['edit_site']) || isset($post['delete_site'])) {
        $s = db()->prepare('SELECT customer_id FROM sites WHERE id = ?');
        $s->execute([(int)($post['site_id'] ?? 0)]);
        $cid = $s->fetchColumn();
        if ($cid === false || !customers_scope_allows((int)$cid)) {
            return false;
        }
        // Nor may an edit move the site to a customer outside the scope.
        return !isset($post['customer_id']) || customers_scope_allows((int)$post['customer_id']);
    }
    return true; // adding a customer
}

/** What happened to map locations after an address was saved (3.90.1). */
function customers_location_note(string $address): string
{
    if (trim($address) === '') {
        return '';
    }
    require_once __DIR__ . '/inc/firewall_location.php';
    if (location_setting('address_geocoding_enabled', '1') !== '1') {
        return ' Address lookups are turned off, so firewall map locations do not follow it.';
    }
    return location_geocode($address)
        ? ' Firewall map locations now follow this address.'
        : ' The address could not be found on the map; firewalls keep their WAN-IP location until it can be. Try a fuller address (street, city, postcode, country).';
}

// Handle customer and site actions
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $message = '<div class="alert alert-danger">Invalid CSRF token.</div>';
    } elseif (!$can_manage) {
        $message = '<div class="alert alert-danger">Your role does not permit changing customers.</div>';
    } elseif (!customers_post_in_scope($_POST)) {
        // Editing or deleting a customer or site outside the user's scope, or
        // adding a site under one. Answered like a missing record.
        $message = '<div class="alert alert-danger">Customer not found.</div>';
    } elseif (isset($_POST['add_customer']) || isset($_POST['edit_customer'])) {
        $editing = isset($_POST['edit_customer']);
        $result  = customer_save($_POST, $editing ? (int)$_POST['customer_id'] : null);
        if ($result['ok']) {
            wu_save_policy_from_post('customer', (int)$result['id'], $_POST);
        }

        $message = $result['ok']
            ? '<div class="alert alert-success">Customer ' . ($editing ? 'updated' : 'added') . '.' . customers_location_note((string)($_POST['address'] ?? '')) . '</div>'
            : '<div class="alert alert-danger">' . htmlspecialchars($result['error']) . '</div>';

    } elseif (isset($_POST['add_site']) || isset($_POST['edit_site'])) {
        $editing = isset($_POST['edit_site']);
        $result  = site_save($_POST, $editing ? (int)$_POST['site_id'] : null);
        if ($result['ok']) {
            wu_save_policy_from_post('site', (int)$result['id'], $_POST);
        }

        $message = $result['ok']
            ? '<div class="alert alert-success">Site ' . ($editing ? 'updated' : 'added') . '.' . customers_location_note((string)($_POST['address'] ?? '')) . '</div>'
            : '<div class="alert alert-danger">' . htmlspecialchars($result['error']) . '</div>';

    } elseif (isset($_POST['delete_customer'])) {
        $customer_id = (int)$_POST['customer_id'];

        try {
            // Counted through customer_id. The previous guard matched
            // firewalls.customer_name against the customer name, which is empty
            // on firewalls linked via customer_group - so a customer with
            // firewalls could be deleted and orphan them.
            $stmt = db()->prepare('SELECT COUNT(*) FROM firewalls WHERE customer_id = ?');
            $stmt->execute([$customer_id]);
            $firewall_count = (int)$stmt->fetchColumn();

            $stmt = db()->prepare('SELECT COUNT(*) FROM sites WHERE customer_id = ?');
            $stmt->execute([$customer_id]);
            $site_count = (int)$stmt->fetchColumn();

            if ($firewall_count > 0) {
                $message = '<div class="alert alert-danger">Cannot delete: ' . $firewall_count
                         . ' firewall(s) are assigned to this customer. Reassign them first.</div>';
            } elseif (offb_customer_on_hold($customer_id)) {
                // Legal hold (customer.offboard, inc/offboarding.php): retention overrides deletion.
                $message = '<div class="alert alert-danger">Cannot delete: this customer is on legal hold.</div>';
            } else {
                $customer = customer_get($customer_id);
                db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$customer_id]);
                // A deleted customer keeps no customer-directory link or export selection (3.138.0); the hub is not told.
                try {
                    db()->prepare('DELETE FROM connect_directory_links WHERE customer_id = ?')->execute([$customer_id]);
                    db()->prepare('DELETE FROM connect_directory_exports WHERE customer_id = ?')->execute([$customer_id]);
                } catch (Throwable $e) {
                    // Before migration 0084.
                }
                audit_log('customer.delete', [
                    'object_type' => 'customer', 'object_id' => (string)$customer_id,
                    'customer_id' => $customer_id,
                    'message' => 'Customer deleted: ' . ($customer['name'] ?? $customer_id)
                              . ($site_count ? " (and {$site_count} site(s))" : ''),
                ]);
                $message = '<div class="alert alert-success">Customer deleted.</div>';
            }
        } catch (PDOException $e) {
            error_log('customers.php delete: ' . $e->getMessage());
            $message = '<div class="alert alert-danger">Could not delete the customer.</div>';
        }

    } elseif (isset($_POST['delete_site'])) {
        $r = site_delete((int)$_POST['site_id']);
        $message = $r['ok'] ? '<div class="alert alert-success">Site deleted.</div>'
                            : '<div class="alert alert-danger">Cannot delete: ' . htmlspecialchars($r['error']) . '</div>';
    }
}

// customer_list() counts firewalls through customer_id. The previous query
// joined on c.name = f.customer_name, which was empty for every firewall linked
// by customer_group, so the page reported zero firewalls for customers that had
// them.
$customers = customer_list();
$sites_by_customer = [];
foreach (site_list() as $site) {
    $sites_by_customer[(int)$site['customer_id']][] = $site;
}
$highlight = (int)($_GET['highlight'] ?? 0);

require_once __DIR__ . '/inc/header.php';
?>

<div class="page-header"><h1>Customer Management</h1>
    <p class="page-description">Customers group firewalls and sites; each customer links to its sites.</p></div>

<div class="container-fluid">
    <div class="row">
        <div class="col-12">
            <div class="card">
                <div class="card-body">
                    <?php echo $message; ?>
                    
                    <!-- Add Customer Section -->
                    <?php if ($can_manage): ?>
                    <div class="mb-4">
                        <h2 class="h6">Add New Customer</h2>
                        <form method="post" class="row g-3">
                            <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">
                            <div class="col-md-3">
                                <input type="text" class="form-control" name="name" placeholder="Customer Name" required>
                            </div>
                            <div class="col-md-3">
                                <input type="text" class="form-control" name="contact_person" placeholder="Contact Person">
                            </div>
                            <div class="col-md-2">
                                <input type="email" class="form-control" name="email" placeholder="Email">
                            </div>
                            <div class="col-md-2">
                                <input type="text" class="form-control" name="phone" placeholder="Phone">
                            </div>
                            <div class="col-md-2">
                                <button type="submit" name="add_customer" class="btn btn-success">
                                    <i class="fa fa-plus me-2"></i>Add Customer
                                </button>
                            </div>
                            <div class="col-md-2">
                                <input type="text" class="form-control" name="code" placeholder="Code (e.g. ACME)" maxlength="32">
                            </div>
                            <div class="col-md-3">
                                <select class="form-select" name="timezone" aria-label="Timezone (optional)">
                                    <option value="">Timezone (optional)</option>
                                    <?php foreach (timezone_identifiers_list() as $tz): ?>
                                        <option value="<?php echo htmlspecialchars($tz); ?>"><?php echo htmlspecialchars($tz); ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                            <div class="col-md-3">
                                <input type="text" class="form-control" name="tags" placeholder="Tags (comma separated)">
                            </div>
                            <div class="col-md-4">
                                <input type="text" class="form-control" name="address" placeholder="Address">
                            </div>
                            <div class="col-md-8">
                                <input type="text" class="form-control" name="notes" placeholder="Notes">
                            </div>
                            <div class="col-md-3">
                                <label class="form-label small mb-1 text-muted">Default maintenance window</label>
                                <div class="input-group input-group-sm">
                                    <input type="time" class="form-control" name="maintenance_window_start" aria-label="Maintenance window start">
                                    <span class="input-group-text">to</span>
                                    <input type="time" class="form-control" name="maintenance_window_end" aria-label="Maintenance window end">
                                </div>
                            </div>
                            <div class="col-12 small">
                                <?php echo wu_days_fields('addDay', 'add-day'); ?>
                                <?php echo wu_policy_fields('addWu', 'customer'); ?>
                            </div>
                            <div class="col-md-3 d-flex align-items-end">
                                <div class="form-check">
                                    <input class="form-check-input" type="checkbox" name="is_active" id="addActive" value="1" checked>
                                    <label class="form-check-label" for="addActive">Active</label>
                                </div>
                            </div>
                        </form>
                    </div>
                    <?php endif; ?>

                    <hr>
                    
                    <!-- Customers List -->
                    <h2 class="h6">Current Customers</h2>
                    <div class="table-responsive">
                        <table class="table table-hover">
                            <thead>
                                <tr>
                                    <th scope="col">Name</th>
                                    <th scope="col">Code</th>
                                    <th scope="col">Contact</th>
                                    <th scope="col">Timezone</th>
                                    <th scope="col">Maintenance</th>
                                    <th scope="col">Sites</th>
                                    <th scope="col">Firewalls</th>
                                    <th scope="col">Actions</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php
                                // Customers linked to a connected hub through the customer directory (3.138.0).
                                $dirLinked = [];
                                try {
                                    foreach (db()->query('SELECT l.customer_id, MAX(c.peer_display_name) AS peer FROM connect_directory_links l
                                                          JOIN connect_connections c ON c.id = l.connection_id GROUP BY l.customer_id') as $dl) {
                                        $dirLinked[(int)$dl['customer_id']] = (string)$dl['peer'];
                                    }
                                } catch (Throwable $e) {
                                    // Before migration 0084.
                                }
                                foreach ($customers as $customer):
                                    $cid = (int)$customer['id'];
                                    $csites = $sites_by_customer[$cid] ?? [];
                                ?>
                                <tr<?php echo $highlight === $cid ? ' class="table-active"' : ''; ?>>
                                    <td>
                                        <?php echo htmlspecialchars($customer['name']); ?>
                                        <?php if (!$customer['is_active']): ?>
                                            <span class="status-badge tone-warning ms-1">Inactive</span>
                                        <?php endif; ?>
                                        <?php if (isset($dirLinked[$cid])): ?>
                                            <span class="status-badge tone-info ms-1" title="Linked in the customer directory">Linked: <?php echo htmlspecialchars($dirLinked[$cid] ?: 'hub'); ?></span>
                                        <?php endif; ?>
                                        <?php foreach (array_filter(explode(',', (string)$customer['tags'])) as $t): ?>
                                            <span class="status-badge tone-neutral ms-1"><?php echo htmlspecialchars($t); ?></span>
                                        <?php endforeach; ?>
                                    </td>
                                    <td class="small"><?php echo htmlspecialchars($customer['code'] ?? ''); ?></td>
                                    <td class="small">
                                        <?php echo htmlspecialchars($customer['contact_person'] ?? ''); ?>
                                        <?php if (!empty($customer['email'])): ?>
                                            <br><span class="text-muted"><?php echo htmlspecialchars($customer['email']); ?></span>
                                        <?php endif; ?>
                                        <?php if (!empty($customer['phone'])): ?>
                                            <br><span class="text-muted"><?php echo htmlspecialchars($customer['phone']); ?></span>
                                        <?php endif; ?>
                                    </td>
                                    <td class="small text-muted"><?php echo htmlspecialchars($customer['timezone'] ?: '—'); ?></td>
                                    <td class="small text-muted">
                                        <?php if ($customer['maintenance_window_start']): ?>
                                            <?php echo htmlspecialchars(substr($customer['maintenance_window_start'], 0, 5)); ?>&ndash;<?php echo htmlspecialchars(substr($customer['maintenance_window_end'], 0, 5)); ?>
                                        <?php else: ?>—<?php endif; ?>
                                    </td>
                                    <td class="small">
                                        <?php if ($csites): ?>
                                            <?php foreach ($csites as $st): ?>
                                                <div class="d-flex justify-content-between align-items-center">
                                                    <span><i class="fas fa-location-dot me-1 text-muted"></i><?php echo htmlspecialchars($st['name']); ?>
                                                        <span class="text-muted">(<?php echo (int)$st['firewall_count']; ?>)</span>
                                                        <?php if (!empty($st['address'])): ?><br><span class="text-muted ms-3"><?php echo htmlspecialchars($st['address']); ?></span><?php endif; ?></span>
                                                    <?php if ($can_manage): ?>
                                                    <button type="button" class="btn btn-link btn-sm p-0 ms-2" title="Edit site" aria-label="Edit site <?php echo htmlspecialchars($st['name']); ?>"
                                                            data-site="<?php echo htmlspecialchars(json_encode(array_intersect_key($st, array_flip(['id', 'customer_id', 'name', 'code', 'address', 'timezone', 'notes', 'is_active', 'maintenance_window_start', 'maintenance_window_end', 'maintenance_window_days', 'window_auto_update', 'window_auto_reboot'])))); ?>"
                                                            data-edit-site="1"><i class="fa fa-pen"></i></button>
                                                    <?php endif; ?>
                                                    <?php if ($can_manage && (int)$st['firewall_count'] === 0): ?>
                                                    <form method="post" class="d-inline ms-2" data-confirm="Delete this site?">
                                                        <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">
                                                        <input type="hidden" name="site_id" value="<?php echo (int)$st['id']; ?>">
                                                        <button type="submit" name="delete_site" class="btn btn-link btn-sm p-0 text-danger" title="Delete site">
                                                            <i class="fa fa-times"></i>
                                                        </button>
                                                    </form>
                                                    <?php endif; ?>
                                                </div>
                                            <?php endforeach; ?>
                                        <?php else: ?>
                                            <span class="text-muted">None</span>
                                        <?php endif; ?>
                                        <?php if (can('security.emergency_block')): ?><a class="btn btn-sm btn-outline-danger mt-1" href="/security_emergency.php?customer_id=<?php echo $cid; ?>"><i class="fas fa-ban" aria-hidden="true"></i> Emergency block</a><?php endif; ?>
                                        <a class="btn btn-sm btn-secondary mt-1" href="/sites.php?customer=<?php echo $cid; ?>">
                                            <i class="fas fa-location-dot" aria-hidden="true"></i><?php echo $can_manage ? 'Manage sites' : 'View sites'; ?>
                                        </a>
                                    </td>
                                    <td>
                                        <a class="status-badge tone-info text-decoration-none"
                                           href="search.php?q=<?php echo urlencode('customer:' . $customer['name']); ?>"
                                           title="Show these firewalls"><?php echo (int)$customer['firewall_count']; ?></a>
                                    </td>
                                    <td>
                                        <?php if ($can_manage): ?>
                                        <button type="button" class="btn btn-sm btn-primary me-1" data-edit-customer="<?php echo (int)$customer['id']; ?>">
                                            <i class="fa fa-edit"></i> Edit
                                        </button>
                                        <?php endif; ?>
                                        <?php if ($can_manage && $customer['firewall_count'] == 0): ?>
                                        <form method="post" class="d-inline" data-confirm="Are you sure you want to delete this customer?">
                                            <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">
                                            <input type="hidden" name="customer_id" value="<?php echo $customer['id']; ?>">
                                            <button type="submit" name="delete_customer" class="btn btn-sm btn-danger">
                                                <i class="fa fa-trash"></i> Delete
                                            </button>
                                        </form>
                                        <?php elseif ($customer['firewall_count'] > 0): ?>
                                        <span class="text-muted small">Has firewalls</span>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- Edit Customer Modal -->
<div class="modal fade" id="editCustomerModal" tabindex="-1" aria-labelledby="editCustomerModal-title">
    <div class="modal-dialog">
        <div class="modal-content">
            <div class="modal-header">
                <h2 id="editCustomerModal-title" class="h5 modal-title">Edit Customer</h2>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <div class="modal-body">
                <form id="editCustomerForm" method="post">
                    <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">
                    <input type="hidden" name="customer_id" id="editCustomerId">
                    <div class="mb-3">
                        <label for="editName" class="form-label fw-bold">Customer Name</label>
                        <input type="text" class="form-control" id="editName" name="name" required>
                    </div>
                    <div class="mb-3">
                        <label for="editContactPerson" class="form-label fw-bold">Contact Person</label>
                        <input type="text" class="form-control" id="editContactPerson" name="contact_person">
                    </div>
                    <div class="mb-3">
                        <label for="editEmail" class="form-label fw-bold">Email</label>
                        <input type="email" class="form-control" id="editEmail" name="email">
                    </div>
                    <div class="mb-3">
                        <label for="editPhone" class="form-label fw-bold">Phone</label>
                        <input type="text" class="form-control" id="editPhone" name="phone">
                    </div>
                    <div class="mb-3">
                        <label for="editAddress" class="form-label fw-bold">Address</label>
                        <input type="text" class="form-control" id="editAddress" name="address">
                        <div class="form-text">Street, city, postcode, country. Firewalls of this customer are placed on the map here unless their site has its own address or a manual location.</div>
                    </div>
                    <div class="mb-3">
                        <label for="editCode" class="form-label fw-bold">Customer Code</label>
                        <input type="text" class="form-control" id="editCode" name="code" maxlength="32">
                    </div>
                    <div class="mb-3">
                        <label for="editTimezone" class="form-label fw-bold">Timezone</label>
                        <select class="form-select" id="editTimezone" name="timezone">
                            <option value="">Not set</option>
                            <?php foreach (timezone_identifiers_list() as $tz): ?>
                                <option value="<?php echo htmlspecialchars($tz); ?>"><?php echo htmlspecialchars($tz); ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="mb-3">
                        <label for="editTags" class="form-label fw-bold">Tags</label>
                        <input type="text" class="form-control" id="editTags" name="tags" placeholder="comma separated">
                    </div>
                    <div class="mb-3">
                        <label class="form-label fw-bold">Default Maintenance Window</label>
                        <div class="input-group">
                            <input type="time" class="form-control" id="editMwStart" name="maintenance_window_start" aria-label="Maintenance window start">
                            <span class="input-group-text">to</span>
                            <input type="time" class="form-control" id="editMwEnd" name="maintenance_window_end" aria-label="Maintenance window end">
                        </div>
                        <?php echo wu_days_fields('editDay', 'edit-day'); ?>
                        <div class="form-text">Firewall updates can run in this window; it does not mute alerts, which the Maintenance page does.</div>
                        <?php echo wu_policy_fields('editWu', 'customer'); ?>
                    </div>
                    <div class="mb-3 form-check">
                        <input class="form-check-input" type="checkbox" id="editIsActive" name="is_active" value="1">
                        <label class="form-check-label" for="editIsActive">Active</label>
                    </div>
                    <div class="mb-3">
                        <label for="editNotes" class="form-label fw-bold">Notes</label>
                        <textarea class="form-control" id="editNotes" name="notes" rows="3"></textarea>
                    </div>
                </form>
            </div>
            <div class="modal-footer">
                <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Cancel</button>
                <button type="submit" form="editCustomerForm" name="edit_customer" class="btn btn-primary">Save Changes</button>
            </div>
        </div>
    </div>
</div>


<!-- Edit Site Modal (3.90.1) -->
<div class="modal fade" id="editSiteModal" tabindex="-1" aria-labelledby="editSiteModal-title">
    <div class="modal-dialog">
        <div class="modal-content">
            <div class="modal-header">
                <h2 id="editSiteModal-title" class="h5 modal-title">Edit Site</h2>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <div class="modal-body">
                <form id="editSiteForm" method="post">
                    <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">
                    <input type="hidden" name="site_id" id="siteId">
                    <input type="hidden" name="customer_id" id="siteCustomerId">
                    <div class="mb-3"><label for="siteName" class="form-label fw-bold">Site name</label>
                        <input type="text" class="form-control" id="siteName" name="name" required></div>
                    <div class="mb-3"><label for="siteAddress" class="form-label fw-bold">Address</label>
                        <input type="text" class="form-control" id="siteAddress" name="address" placeholder="Street, city, postcode, country">
                        <div class="form-text">Firewalls at this site are placed on the map at this address (it takes precedence over the customer's address).</div></div>
                    <div class="mb-3"><label for="siteCode" class="form-label fw-bold">Site code</label>
                        <input type="text" class="form-control" id="siteCode" name="code" maxlength="32"></div>
                    <div class="mb-3"><label for="siteTimezone" class="form-label fw-bold">Timezone</label>
                        <select class="form-select" id="siteTimezone" name="timezone"><option value="">Not set</option>
                        <?php foreach (timezone_identifiers_list() as $tz): ?><option value="<?php echo htmlspecialchars($tz); ?>"><?php echo htmlspecialchars($tz); ?></option><?php endforeach; ?></select></div>
                    <div class="mb-3"><label class="form-label fw-bold">Default maintenance window</label>
                        <div class="input-group"><input type="time" class="form-control" id="siteMwStart" name="maintenance_window_start" aria-label="Window start">
                        <span class="input-group-text">to</span><input type="time" class="form-control" id="siteMwEnd" name="maintenance_window_end" aria-label="Window end"></div>
                        <?php echo wu_days_fields('siteDay', 'site-day'); ?>
                        <?php echo wu_policy_fields('siteWu', 'site'); ?></div>
                    <div class="mb-3 form-check"><input class="form-check-input" type="checkbox" id="siteIsActive" name="is_active" value="1">
                        <label class="form-check-label" for="siteIsActive">Active</label></div>
                    <div class="mb-3"><label for="siteNotes" class="form-label fw-bold">Notes</label>
                        <textarea class="form-control" id="siteNotes" name="notes" rows="2"></textarea></div>
                </form>
            </div>
            <div class="modal-footer">
                <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Cancel</button>
                <button type="submit" form="editSiteForm" name="edit_site" class="btn btn-primary">Save site</button>
            </div>
        </div>
    </div>
</div>

<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
document.addEventListener('click', function (e) {
    var s = e.target.closest('[data-edit-site]');
    if (s) { editSite(s); return; }
    var c = e.target.closest('[data-edit-customer]');
    if (c) { editCustomer(parseInt(c.getAttribute('data-edit-customer'), 10)); }
});
// Stored automatic-update policy (NULL, 0, 1) as the form's select value (3.130.0).
function wuPolicy(v, unset) { return v === null || v === undefined || v === '' ? unset : (String(v) === '1' ? 'on' : 'off'); }
function editSite(btn) {
    var d = JSON.parse(btn.getAttribute('data-site'));
    document.getElementById('siteId').value = d.id;
    document.getElementById('siteCustomerId').value = d.customer_id;
    document.getElementById('siteName').value = d.name || '';
    document.getElementById('siteAddress').value = d.address || '';
    document.getElementById('siteCode').value = d.code || '';
    document.getElementById('siteTimezone').value = d.timezone || '';
    document.getElementById('siteNotes').value = d.notes || '';
    document.getElementById('siteMwStart').value = (d.maintenance_window_start || '').substring(0, 5);
    document.getElementById('siteMwEnd').value = (d.maintenance_window_end || '').substring(0, 5);
    document.getElementById('siteIsActive').checked = String(d.is_active) === '1';
    var sdays = d.maintenance_window_days ? String(d.maintenance_window_days).split(',') : [];
    document.querySelectorAll('.site-day').forEach(function (c) { c.checked = sdays.indexOf(c.value) !== -1; });
    if (document.getElementById('siteWuAuto')) {
        document.getElementById('siteWuAuto').value = wuPolicy(d.window_auto_update, 'inherit');
        document.getElementById('siteWuReboot').value = wuPolicy(d.window_auto_reboot, 'inherit');
    }
    new bootstrap.Modal(document.getElementById('editSiteModal')).show();
}

function editCustomer(customerId) {
    // Get customer data via AJAX
    fetch('/get_customer.php?id=' + customerId)
        .then(response => response.json())
        .then(data => {
            document.getElementById('editCustomerId').value = data.id;
            document.getElementById('editName').value = data.name || '';
            document.getElementById('editContactPerson').value = data.contact_person || '';
            document.getElementById('editEmail').value = data.email || '';
            document.getElementById('editPhone').value = data.phone || '';
            document.getElementById('editAddress').value = data.address || '';
            document.getElementById('editNotes').value = data.notes || '';
            document.getElementById('editCode').value = data.code || '';
            document.getElementById('editTimezone').value = data.timezone || '';
            document.getElementById('editTags').value = data.tags || '';
            // TIME columns come back as HH:MM:SS; a time input wants HH:MM.
            document.getElementById('editMwStart').value = (data.maintenance_window_start || '').substring(0, 5);
            document.getElementById('editMwEnd').value = (data.maintenance_window_end || '').substring(0, 5);
            document.getElementById('editIsActive').checked = String(data.is_active) === '1';
            var cdays = data.maintenance_window_days ? String(data.maintenance_window_days).split(',') : [];
            document.querySelectorAll('.edit-day').forEach(function (c) { c.checked = cdays.indexOf(c.value) !== -1; });
            if (document.getElementById('editWuAuto')) {
                document.getElementById('editWuAuto').value = wuPolicy(data.window_auto_update, 'off');
                document.getElementById('editWuReboot').value = wuPolicy(data.window_auto_reboot, 'off');
            }

            new bootstrap.Modal(document.getElementById('editCustomerModal')).show();
        })
        .catch(error => {
            console.error('Error:', error);
            alert('Error loading customer data');
        });
}
</script>

<?php require_once __DIR__ . '/inc/footer.php'; ?>