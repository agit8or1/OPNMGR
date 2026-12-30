<?php
/**
 * System backup > Recovery: recovery readiness of this installation, encrypted off-host copies, and the instance
 * pause / dispatch lease (docs/MANAGER_RECOVERY.md).
 *
 * Administrators only (system.recovery). The readiness inventory shows names, counts and fingerprint prefixes,
 * never a value from .env, a key or a decrypted secret (inc/manager_recovery.php). Every change needs a CSRF token
 * and is written to the audit log. Restoring a backup stays on System backup (database only; files by hand), and
 * restore rehearsals run from the command line (scripts/manager_restore_rehearsal.php).
 */
require_once __DIR__ . '/inc/bootstrap.php';
requireAdmin();
require_permission('system.recovery');
require_once __DIR__ . '/inc/manager_recovery.php';

$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$actor = (string)($_SESSION['username'] ?? 'unknown');
$notice = '';
$noticeType = 'success';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string)($_POST['action'] ?? '');
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        http_response_code(400);
        [$notice, $noticeType] = ['Invalid CSRF token. Nothing was changed.', 'danger'];
    } elseif ($action === 'offhost_save') {
        $r = offhost_save_settings(!empty($_POST['enabled']), (string)($_POST['dir'] ?? ''), (string)($_POST['public_key'] ?? ''), (int)($_POST['retention'] ?? 7), __DIR__);
        audit_log('system_backup.offhost_settings', ['object_type' => 'system_backup', 'success' => $r['ok'],
            'metadata' => ['enabled' => !empty($_POST['enabled']), 'error' => $r['error'] ?? '']]);
        [$notice, $noticeType] = $r['ok'] ? ['Off-host copy settings saved.', 'success'] : [$r['error'], 'danger'];
    } elseif ($action === 'offhost_copy') {
        $r = offhost_run(__DIR__, ['host' => DB_HOST, 'user' => DB_USER, 'pass' => DB_PASS, 'name' => DB_NAME], defined('APP_VERSION') ? APP_VERSION : 'unknown');
        [$notice, $noticeType] = !empty($r['skipped']) ? ['Off-host copies are not enabled.', 'warning']
            : ($r['ok'] ? ['Sealed copy written: ' . $r['name'], 'success'] : ['Off-host copy failed: ' . $r['error'], 'danger']);
    } elseif ($action === 'pause') {
        $why = trim((string)($_POST['reason'] ?? ''));
        if (mb_strlen($why) < 5) {
            [$notice, $noticeType] = ['Give a reason (at least 5 characters).', 'danger'];
        } else {
            instance_set_paused(true, $why, $actor);
            $notice = 'This instance is paused: nothing is sent to firewalls, integrations or alert channels.';
        }
    } elseif ($action === 'resume') {
        if (empty($_POST['reconciled'])) {
            [$notice, $noticeType] = ['Confirm that the queue was reconciled and the other installation is stopped.', 'danger'];
        } else {
            instance_set_paused(false, 'resumed after reconciliation', $actor);
            $taken = instance_lease_acquire(null, OPNMGR_INSTANCE_LEASE_TTL, !empty($_POST['takeover']));
            $notice = 'This instance is resumed.' . ($taken === false ? ' Another instance still holds the dispatch lease; it takes over when that lease expires, or tick "take over" to take it now.' : '');
            $noticeType = $taken === false ? 'warning' : 'success';
        }
    } else {
        [$notice, $noticeType] = ['Unknown action.', 'danger'];
    }
}

$readiness = recovery_readiness(__DIR__);
$summary = recovery_summary($readiness);
$cfg = offhost_settings();
$paused = instance_pause_detail();
$csrf = csrf_token();
$tone = ['ok' => 'success', 'warn' => 'warning', 'fail' => 'danger', 'unknown' => 'neutral'];
$label = ['ok' => 'OK', 'warn' => 'Attention', 'fail' => 'Problem', 'unknown' => 'Unknown'];

$page_title = 'Recovery readiness';
include __DIR__ . '/inc/header.php';
?>
<div class="page-header"><h1>Recovery readiness</h1>
  <p class="page-description">What a recovery of this OPNManager installation needs, and whether it is in place. Names, counts and fingerprints only:
    no configuration value, key or secret is shown. The step-by-step guide, written to be followed from a clean host, is <code>docs/MANAGER_RECOVERY.md</code> in the repository.</p></div>
<ul class="nav nav-tabs mb-3" aria-label="System backup">
  <li class="nav-item"><a class="nav-link" href="/system_backup.php">Backups</a></li>
  <li class="nav-item"><a class="nav-link active" aria-current="page" href="/manager_recovery.php">Recovery</a></li>
</ul>
<?php if ($notice): ?><div class="alert alert-<?= $h($noticeType) ?>" role="status"><?= $h($notice) ?></div><?php endif; ?>
<?php if ($paused['paused']): ?>
<div class="alert alert-warning" role="status" id="mr-paused"><strong>This instance is paused.</strong> Queued commands and proxy requests are held, scheduled jobs do not run,
  and no alert, integration or Connect message is sent. <?= $h($paused['reason']) ?> (<?= $h($paused['by']) ?>, <?= $h($paused['at']) ?>)</div>
<?php endif; ?>

<div class="row g-3 mb-3">
  <?php foreach (['fail', 'warn', 'unknown', 'ok'] as $k): ?>
  <div class="col-6 col-md-3"><div class="card card-body h-100"><div class="small text-muted"><?= $h($label[$k]) ?></div>
    <div class="fs-3 fw-semibold"><?= (int)$summary['counts'][$k] ?></div></div></div>
  <?php endforeach; ?>
</div>

<?php foreach ($readiness as $section => $items): $sid = 'mr-' . preg_replace('/[^a-z0-9]+/', '-', strtolower($section)); ?>
<section class="card mb-3" aria-labelledby="<?= $h($sid) ?>">
  <div class="card-body pb-0"><h2 class="h5" id="<?= $h($sid) ?>"><?= $h($section) ?></h2></div>
  <div class="table-responsive"><table class="table mb-0 align-middle">
    <caption class="visually-hidden"><?= $h($section) ?></caption>
    <thead><tr><th scope="col">Item</th><th scope="col">Value</th><th scope="col">State</th><th scope="col">Note</th></tr></thead>
    <tbody><?php foreach ($items as $i): ?>
      <tr><th scope="row"><?= $h($i['label']) ?></th><td class="text-mono"><?= $h($i['value']) ?></td>
        <td><span class="status-badge tone-<?= $h($tone[$i['state']] ?? 'neutral') ?>"><?= $h($label[$i['state']] ?? $i['state']) ?></span></td>
        <td class="small"><?= $h($i['note']) ?></td></tr>
    <?php endforeach; ?></tbody></table></div>
</section>
<?php endforeach; ?>

<section class="card mb-3" aria-labelledby="mr-offhost"><div class="card-body">
  <h2 class="h5" id="mr-offhost">Off-host copies</h2>
  <p class="small text-muted">A fresh backup (database, <code>.env</code>, keys) sealed with libsodium to a public key whose private half you keep away from this host,
    written to a directory you mount here (NFS, SMB, sshfs, removable disk), keeping the newest copies. This host can write copies but cannot open them.
    Generate the key pair on another machine: <code>php scripts/manager_offhost.php keygen --out offhost.key</code>, and paste only the public key here.</p>
  <form method="post" class="row g-2">
    <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="offhost_save">
    <div class="col-12 form-check ms-2"><input class="form-check-input" type="checkbox" name="enabled" value="1" id="mr-en"<?= $cfg['enabled'] ? ' checked' : '' ?>>
      <label class="form-check-label" for="mr-en">Make a sealed off-host copy every day (cron/manager_offhost_copy.php)</label></div>
    <div class="col-md-6"><label class="form-label small mb-1" for="mr-dir">Destination directory</label>
      <input class="form-control form-control-sm" name="dir" id="mr-dir" value="<?= $h($cfg['dir']) ?>" placeholder="/mnt/opnmgr-offhost" maxlength="255"></div>
    <div class="col-md-2"><label class="form-label small mb-1" for="mr-ret">Copies to keep</label>
      <input class="form-control form-control-sm" type="number" min="1" max="365" name="retention" id="mr-ret" value="<?= (int)$cfg['retention'] ?>"></div>
    <div class="col-12"><label class="form-label small mb-1" for="mr-pk">Recipient public key</label>
      <input class="form-control form-control-sm text-mono" name="public_key" id="mr-pk" value="<?= $h($cfg['public_key']) ?>" placeholder="OPNMGR-OFFHOST-PUBLIC-KEY-1:..." maxlength="200"></div>
    <div class="col-12"><button class="btn btn-sm btn-primary">Save</button></div>
  </form>
  <form method="post" class="mt-2"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="offhost_copy">
    <button class="btn btn-sm btn-outline-secondary"<?= $cfg['enabled'] ? '' : ' disabled' ?>>Copy now</button></form>
</div></section>

<section class="card mb-3" aria-labelledby="mr-instance"><div class="card-body">
  <h2 class="h5" id="mr-instance">Pause and resume</h2>
  <p class="small text-muted">Only one OPNManager may act on the fleet. A restored copy starts paused. Before resuming, check the command queue
    (<a href="/admin_queue.php">Command queue</a>) for stale commands and make sure the installation the backup came from is stopped.</p>
  <?php if ($paused['paused']): ?>
  <form method="post" class="row g-2"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="resume">
    <div class="col-12 form-check ms-2"><input class="form-check-input" type="checkbox" name="reconciled" value="1" id="mr-rec" required>
      <label class="form-check-label" for="mr-rec">I have reconciled the queue and the other installation is stopped</label></div>
    <div class="col-12 form-check ms-2"><input class="form-check-input" type="checkbox" name="takeover" value="1" id="mr-take">
      <label class="form-check-label" for="mr-take">Take over the dispatch lease now, even if another instance renewed it recently</label></div>
    <div class="col-12"><button class="btn btn-sm btn-warning">Resume this instance</button></div></form>
  <?php else: ?>
  <form method="post" class="row g-2"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="pause">
    <div class="col-md-8"><label class="form-label small mb-1" for="mr-why">Reason</label>
      <input class="form-control form-control-sm" name="reason" id="mr-why" required minlength="5" maxlength="300"></div>
    <div class="col-12"><button class="btn btn-sm btn-outline-danger">Pause this instance</button></div></form>
  <?php endif; ?>
</div></section>
<?php include __DIR__ . '/inc/footer.php'; ?>
