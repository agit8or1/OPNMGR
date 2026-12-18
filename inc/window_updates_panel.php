<?php
/**
 * "Updates in the maintenance window" card on a firewall's Commands tab (3.130.0). The actions post back to
 * firewall_details.php (window_update_action), which requires update.install; see inc/window_updates.php.
 */

require_once __DIR__ . '/window_updates.php';

if (!function_exists('window_updates_panel')) {
    function window_updates_panel(array $fw, bool $canUpdate): void
    {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $id = (int)$fw['id'];
        $row = wu_firewall_row($id);
        if (!$row) {
            return;
        }
        $win = wu_window_from_row($row);
        $state = $win ? wu_window_state($win) : null;
        $pol = wu_policy_from_row($row);
        $active = wu_active_job($id);
        $jobs = wu_jobs($id, 6);
        $csrf = function_exists('csrf_token') ? csrf_token() : '';
        $hidden = '<input type="hidden" name="csrf" value="' . $h($csrf) . '"><input type="hidden" name="window_update_action" value="1">';
        ?>
        <div class="row mb-4">
          <div class="col-md-12">
            <section class="card p-4 border border-secondary" aria-labelledby="wu-heading">
              <h2 class="h6 fw-bold mb-3 text-xl" id="wu-heading"><i class="fas fa-calendar-check me-2" aria-hidden="true"></i>Updates in the maintenance window</h2>
              <dl class="row small mb-3">
                <dt class="col-sm-3">Window</dt>
                <dd class="col-sm-9">
                  <?php if ($win): ?>
                    <?= $h(wu_describe_window($win)) ?><br>
                    <?php if ($state['open']): ?>
                      <span class="badge bg-success">Open</span> until <?= $h(wu_when($state['closes_at'])) ?>
                    <?php else: ?>
                      <span class="text-muted">Next opens <?= $h(wu_when($state['next_open'])) ?></span>
                    <?php endif; ?>
                  <?php else: ?>
                    <span class="text-warning">No maintenance window.</span> Set one on this firewall's
                    <a href="/sites.php">site</a> or <a href="/customers.php">customer</a> to schedule updates.
                  <?php endif; ?>
                </dd>
                <dt class="col-sm-3">Automatic updates</dt>
                <dd class="col-sm-9"><?= $pol['auto'] ? '<span class="badge bg-warning text-dark">On</span>' : 'Off' ?>
                  <span class="text-muted">(<?= $h($pol['auto_source'] === 'default' ? 'not switched on anywhere' : 'set on the ' . $pol['auto_source']) ?>)</span>;
                  reboot if required: <?= $pol['reboot'] ? 'yes' : 'no' ?>
                  <span class="text-muted">(<?= $h($pol['reboot_source'] === 'default' ? 'default' : 'set on the ' . $pol['reboot_source']) ?>)</span></dd>
                <dt class="col-sm-3">Update available</dt>
                <dd class="col-sm-9"><?= (int)$row['updates_available'] === 1 ? 'Yes' : 'No' ?></dd>
              </dl>

              <?php if ($active): ?>
                <div class="alert alert-<?= $h(wu_status_tone($active['status'])) ?> py-2 small mb-3" role="status">
                  <strong><?= $h(ucfirst($active['kind'])) ?> update #<?= (int)$active['id'] ?>: <?= $h(wu_status_label($active['status'])) ?></strong>
                  <?php if ((int)$active['reboot_if_required'] === 1): ?> (reboot if required)<?php endif; ?>
                  <?php if ($active['hold_reason']): ?><br><?= $h($active['hold_reason']) ?><?php endif; ?>
                  <?php if ($canUpdate && in_array($active['status'], ['pending', 'reboot_wait'], true)): ?>
                    <form method="post" action="?id=<?= $id ?>#commands" class="d-inline ms-2" data-confirm="Cancel this maintenance-window update?">
                      <?= $hidden ?><input type="hidden" name="wu_op" value="cancel"><input type="hidden" name="job_id" value="<?= (int)$active['id'] ?>">
                      <button class="btn btn-sm btn-outline-secondary">Cancel</button>
                    </form>
                  <?php endif; ?>
                </div>
              <?php endif; ?>

              <?php if ($canUpdate) { window_updates_panel_forms($fw, $row, $hidden, (bool)$win, (bool)$active); } ?>

              <?php window_updates_panel_jobs($jobs); ?>
            </section>
          </div>
        </div>
        <?php
    }

    /** The schedule and automatic-policy forms (update.install only). */
    function window_updates_panel_forms(array $fw, array $row, string $hidden, bool $hasWindow, bool $hasActive): void
    {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $id = (int)$fw['id'];
        $win = $hasWindow;
        $active = $hasActive;
        $own = fn($v) => $v === null ? 'inherit' : ((int)$v === 1 ? 'on' : 'off');
        ?>
              <div class="row g-3">
                <div class="col-lg-5">
                  <form method="post" action="?id=<?= $id ?>#commands" class="vstack gap-2" data-confirm="Install updates on <?= $h($fw['hostname']) ?> in its next maintenance window?">
                    <?= $hidden ?><input type="hidden" name="wu_op" value="schedule">
                    <div class="form-check">
                      <input class="form-check-input" type="checkbox" name="reboot_if_required" value="1" id="wuReboot">
                      <label class="form-check-label small" for="wuReboot">Reboot in the window if the update requires it</label>
                    </div>
                    <div><button class="btn btn-sm btn-primary" <?= ($win && !$active) ? '' : 'disabled' ?>>Install in next window</button></div>
                    <div class="form-text">Runs once, when the window opens and the firewall is online. If no update is available by then it is skipped.</div>
                  </form>
                </div>
                <div class="col-lg-7">
                  <form method="post" action="?id=<?= $id ?>#commands" class="row g-2 align-items-end">
                    <?= $hidden ?><input type="hidden" name="wu_op" value="policy">
                    <div class="col-sm-5">
                      <label class="form-label small mb-1" for="wuAuto">Install automatically in the window</label>
                      <select class="form-select form-select-sm" name="auto" id="wuAuto">
                        <?php foreach (['inherit' => 'Inherit from site/customer', 'on' => 'On', 'off' => 'Off'] as $v => $l): ?>
                          <option value="<?= $v ?>" <?= $own($row['f_auto']) === $v ? 'selected' : '' ?>><?= $h($l) ?></option>
                        <?php endforeach; ?>
                      </select>
                    </div>
                    <div class="col-sm-4">
                      <label class="form-label small mb-1" for="wuAutoReboot">Reboot if required</label>
                      <select class="form-select form-select-sm" name="reboot" id="wuAutoReboot">
                        <?php foreach (['inherit' => 'Inherit', 'on' => 'Yes', 'off' => 'No'] as $v => $l): ?>
                          <option value="<?= $v ?>" <?= $own($row['f_reboot']) === $v ? 'selected' : '' ?>><?= $h($l) ?></option>
                        <?php endforeach; ?>
                      </select>
                    </div>
                    <div class="col-sm-3"><button class="btn btn-sm btn-outline-primary w-100">Save</button></div>
                    <div class="col-12 form-text">When on, an available update installs in each window with no further action. HA partners are never updated together.</div>
                  </form>
                </div>
              </div>
        <?php
    }

    /** Recent jobs for the firewall. */
    function window_updates_panel_jobs(array $jobs): void
    {
        if (!$jobs) {
            return;
        }
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        ?>
              <div class="table-responsive mt-3">
                <table class="table table-sm small mb-0 align-middle">
                  <caption class="visually-hidden">Recent maintenance-window updates</caption>
                  <thead><tr><th scope="col">#</th><th scope="col">Requested</th><th scope="col">Kind</th><th scope="col">Status</th><th scope="col">Version</th><th scope="col">Result</th></tr></thead>
                  <tbody>
                  <?php foreach ($jobs as $j): ?>
                    <tr>
                      <td><?= (int)$j['id'] ?></td>
                      <td class="text-nowrap"><?= $h($j['created_at']) ?><div class="text-muted text-xs"><?= $h($j['created_by_username']) ?></div></td>
                      <td><?= $h($j['kind']) ?><?= (int)$j['reboot_if_required'] === 1 ? '<div class="text-muted text-xs">reboot if required</div>' : '' ?></td>
                      <td><span class="badge bg-<?= $h(wu_status_tone($j['status'])) ?>"><?= $h(wu_status_label($j['status'])) ?></span></td>
                      <td class="text-nowrap"><?= $h($j['version_before'] ?: '—') ?><?= $j['version_after'] ? ' → ' . $h($j['version_after']) : '' ?></td>
                      <td><?= $h($j['result'] ?: ($j['hold_reason'] ?: '')) ?></td>
                    </tr>
                  <?php endforeach; ?>
                  </tbody>
                </table>
              </div>
        <?php
    }
}
