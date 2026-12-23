<?php
/**
 * Security Center > Security profiles (3.97.0): the profiles, a comparison of what each one enables, and the deployment
 * wizard (choose customer or firewalls, choose a profile, review the plan, approve and apply in the policy pipeline).
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/security/profiles.php';
require_permission('security.view');

$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$can = can('security.profiles');
$notice = null;
$noticeType = 'info';
security_profiles_ensure_builtin();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        [$notice, $noticeType] = ['Invalid CSRF token.', 'danger'];
    } elseif (!$can) {
        [$notice, $noticeType] = ['Your role does not permit changing security profiles.', 'danger'];
    } else {
        switch ((string)($_POST['action'] ?? '')) {
            case 'create':
                $from = (int)($_POST['from'] ?? 0);
                $r = $from ? security_profile_clone($from, (string)($_POST['name'] ?? '')) : security_profile_create((string)($_POST['name'] ?? ''), '', []);
                if ($r['ok']) { header('Location: /security_profile.php?id=' . $r['id']); exit; }
                [$notice, $noticeType] = [$r['error'], 'danger'];
                break;
            case 'import':
                $json = (string)($_POST['json'] ?? '');
                if (!empty($_FILES['file']['tmp_name']) && is_uploaded_file($_FILES['file']['tmp_name']) && $_FILES['file']['size'] < 65536) {
                    $json = (string)file_get_contents($_FILES['file']['tmp_name']);
                }
                $r = security_profile_import($json, trim((string)($_POST['name'] ?? '')) ?: null);
                if ($r['ok']) { header('Location: /security_profile.php?id=' . $r['id']); exit; }
                [$notice, $noticeType] = [$r['error'], 'danger'];
                break;
            case 'publish_recommended':
                // 3.101.3: Protect from the overview needs a published profile; built-in profiles ship as drafts. One click
                // publishes the recommended one (Enhanced), exactly as Publish on its page would.
                $enh = array_values(array_filter(security_profile_list(), fn($p) => $p['builtin'] === 'enhanced'))[0] ?? null;
                $r = $enh ? security_profile_publish((int)$enh['id']) : ['ok' => false, 'errors' => ['The Enhanced profile is missing']];
                [$notice, $noticeType] = $r['ok'] ? ['Enhanced is published. Choose where to deploy it below.', 'success']
                                                  : [implode(' ', (array)($r['errors'] ?? [$r['error'] ?? 'Not published'])), 'danger'];
                break;
            case 'push_firewall':
                // 3.144.0: Push from wherever a firewall's profile is shown; back to that page, which shows the progress.
                $pfw = (int)($_POST['firewall_id'] ?? 0);
                if (!scope_can_firewall($pfw)) { [$notice, $noticeType] = ['Firewall not found', 'danger']; break; }
                if (!security_profile_can_push()) { [$notice, $noticeType] = ['Your role does not permit approving and pushing changes.', 'danger']; break; }
                $pr = security_profile_push_firewall($pfw);
                $ret = (string)($_POST['return'] ?? '');
                $ret = preg_match('~^/(?!/)[A-Za-z0-9_./?=&#%-]*$~', $ret) ? $ret : '/firewall_details.php?id=' . $pfw . '#security';
                if ($pr['ok']) { header('Location: ' . $ret); exit; }
                if ($pr['deployment_id']) { header('Location: /policy_deploy.php?id=' . $pr['deployment_id']); exit; }
                [$notice, $noticeType] = [$pr['error'], 'danger'];
                break;
            case 'remove_firewall':
                // 3.134.0: from the firewall's Security tab. Stops the profile applying there and plans its removal.
                $rfw = (int)($_POST['firewall_id'] ?? 0);
                if (!scope_can_firewall($rfw)) { [$notice, $noticeType] = ['Firewall not found', 'danger']; break; }
                $r = security_profile_remove_from_firewall((int)($_POST['profile_id'] ?? 0), $rfw, policy_actor());
                if ($r['ok'] && $r['deployment_id'] && $r['changes'] > 0) { policy_deployment_request_fresh_backups((int)$r['deployment_id']); header('Location: /policy_deploy.php?id=' . $r['deployment_id']); exit; }
                if ($r['ok']) { header('Location: /firewall_details.php?id=' . $rfw . '&profile_removed=1#security'); exit; }
                [$notice, $noticeType] = [$r['error'], 'danger'];
                break;
            case 'deploy':
                // Wizard: assign (customer or each firewall) and plan one deployment for the affected firewalls.
                $pid = (int)($_POST['profile_id'] ?? 0);
                $cust = (int)($_POST['customer_id'] ?? 0);
                $fws = array_values(array_filter(array_map('intval', (array)($_POST['firewall_ids'] ?? []))));
                $errors = [];
                if ($cust > 0) {
                    if (!scope_can_customer($cust)) { $errors[] = 'Customer not found'; }
                    else {
                        $a = security_profile_assign($pid, 'customer', $cust);
                        if (!$a['ok']) { $errors[] = $a['error']; }
                        [$sw, $sp] = scope_sql('customer_id');
                        $q = db()->prepare("SELECT id FROM firewalls WHERE customer_id = ? AND {$sw}");
                        $q->execute(array_merge([$cust], $sp));
                        $fws = array_map('intval', $q->fetchAll(PDO::FETCH_COLUMN));
                    }
                } else {
                    foreach ($fws as $f) {
                        if (!scope_can_firewall($f)) { $errors[] = "Firewall #{$f} is outside your scope"; continue; }
                        $a = security_profile_assign($pid, 'firewall', $f);
                        if (!$a['ok']) { $errors[] = $a['error']; }
                    }
                }
                if (!$errors && !$fws) { $errors[] = 'Choose a customer with firewalls, or firewalls'; }
                if (!$errors) {
                    $d = security_profile_deploy($pid, $fws);
                    if ($d['ok'] && ($_POST['then'] ?? '') === 'push' && security_profile_can_push()) {
                        // 3.143.0: "Push profile" on the firewall page: push as soon as the plan is ready, and stay on the firewall.
                        // 3.144.0: also from this wizard, for any number of firewalls (the plan page shows the progress).
                        $pr = policy_push_when_ready_request((int)$d['id']);
                        if ($pr['ok'] && count($fws) === 1 && empty($_POST['from_wizard'])) { header('Location: /firewall_details.php?id=' . $fws[0] . '#security'); exit; }
                        header('Location: /policy_deploy.php?id=' . $d['id'] . ($pr['ok'] ? '' : '&push_refused=1')); exit;   // two-person, scope: the plan page explains
                    }
                    if ($d['ok']) { policy_deployment_request_fresh_backups((int)$d['id']); header('Location: /policy_deploy.php?id=' . $d['id']); exit; }
                    $errors[] = $d['error'];
                }
                [$notice, $noticeType] = [implode(' ', $errors), 'danger'];
                break;
        }
    }
}

$profiles = security_profile_list();
$catalog = security_protection_catalog();
$settingsOf = [];
$pendingOf = [];   // 3.131.1: drafts with unpublished changes, shown beside the published settings
foreach ($profiles as $p) {
    $r = security_profile_published((int)$p['id']) ?? security_profile_draft((int)$p['id']);
    $settingsOf[(int)$p['id']] = $r['settings_decoded'] ?? [];
    $pendingOf[(int)$p['id']] = security_profile_pending_changes((int)$p['id']);
}
$feedOk = false;
try {
    require_once __DIR__ . '/inc/security/reputation.php';
    foreach (db()->query("SELECT * FROM security_feed_providers WHERE customer_id IS NULL AND category NOT IN ('anonymity','geo')")->fetchAll(PDO::FETCH_ASSOC) as $f) {
        if (security_rep_delivery_allowed($f)['ok']) { $feedOk = true; break; }
    }
} catch (Throwable $e) {}
[$sw, $sp] = scope_sql('c.id');
$cq = db()->prepare("SELECT c.id, c.name FROM customers c WHERE {$sw} ORDER BY c.name");
$cq->execute($sp);
$customers = $cq->fetchAll(PDO::FETCH_ASSOC);
[$fw_w, $fw_p] = scope_sql('f.customer_id');
$fq = db()->prepare("SELECT f.id, f.hostname, c.name AS customer_name FROM firewalls f LEFT JOIN customers c ON c.id = f.customer_id WHERE {$fw_w} ORDER BY c.name, f.hostname");
$fq->execute($fw_p);
$firewalls = $fq->fetchAll(PDO::FETCH_ASSOC);
$modeBadge = fn(array $s) => match ($s['mode'] ?? 'off') {
    'enforce' => '<span class="status-badge tone-success">On' . (!empty($s['mandatory']) ? ', mandatory' : '') . '</span>',
    'monitor' => '<span class="status-badge tone-info">Monitor</span>',
    default   => '<span class="text-muted">Off</span>',
};
$csrf = csrf_token();
$page_title = 'Security profiles';
include __DIR__ . '/inc/header.php';
?>
<div class="page-header">
  <h1>Security profiles</h1>
  <p class="page-description">Ready-made sets of protections for a customer or firewall. Each change is planned against the firewall's configuration,
    approved, and applied with a backup and automatic rollback. Enhanced is the recommended starting point for typical business customers.</p>
</div>
<?php require __DIR__ . '/inc/security_subnav.php'; ?>
<?php if ($notice !== null): ?><div class="alert alert-<?= $h($noticeType) ?>" role="alert"><?= $h($notice) ?></div><?php endif; ?>
<?php if (!$feedOk): ?>
<div class="alert alert-warning" role="alert">No threat-intelligence feed can be delivered to firewalls yet, so profiles that use IP reputation cannot be published.
  Turn one on under <a href="/security_feeds.php">Threat feeds</a> (Feodo Tracker is a good first choice).</div>
<?php endif; ?>

<div class="card mb-3" id="compare">
  <div class="card-header"><h2 class="section-title mb-0">Compare profiles</h2></div>
  <div class="table-responsive" role="region" aria-label="Profile comparison" tabindex="0">
    <table class="table mb-0">
      <thead><tr><th scope="col">Protection</th>
        <?php foreach ($profiles as $p): ?><th scope="col"><a href="/security_profile.php?id=<?= (int)$p['id'] ?>"><?= $h($p['name']) ?></a>
          <?= $p['builtin'] === 'enhanced' ? '<div><span class="status-badge tone-info">Recommended</span></div>' : '' ?>
          <div class="small text-muted fw-normal"><?= $p['published_revision'] ? 'rev ' . (int)$p['published_revision'] : 'not published (draft shown)' ?></div>
          <?php if ($pendingOf[(int)$p['id']] ?? null): ?><div><a class="status-badge tone-warning text-decoration-none" href="/security_profile.php?id=<?= (int)$p['id'] ?>#unpublished"
             title="Draft revision <?= (int)$pendingOf[(int)$p['id']]['draft_revision'] ?> is saved but not published">Unpublished changes</a></div><?php endif; ?></th><?php endforeach; ?></tr></thead>
      <tbody>
      <?php foreach ($catalog as $key => $c): ?>
        <tr><th scope="row" class="fw-medium"><?= $h($c['label']) ?><div class="small text-muted fw-normal"><?= $h($c['category']) ?> · risk <?= $h($c['risk']) ?></div></th>
          <?php foreach ($profiles as $p): $s = $settingsOf[(int)$p['id']][$key] ?? []; ?>
            <td><?= $modeBadge($s) ?><?php if (($s['options']['direction'] ?? '') === 'both' && ($s['mode'] ?? 'off') !== 'off'): ?><div class="small text-muted">in and out</div><?php endif; ?>
              <?php if (isset($pendingOf[(int)$p['id']]['changed'][$key])): ?><div class="small text-warning">draft: <?= $h(security_profile_mode_label($pendingOf[(int)$p['id']]['changed'][$key]['to'])) ?></div><?php endif; ?></td>
          <?php endforeach; ?></tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  </div>
  <div class="card-body small text-muted">Each protection is described, with its expected impact and dependencies, on the profile's page.</div>
</div>

<?php if ($can): ?>
<div class="row g-3">
  <div class="col-lg-7">
    <form method="post" class="card card-body vstack gap-3" aria-labelledby="wiz-title" id="deploy">
      <h2 class="section-title mb-0" id="wiz-title">Deploy a profile</h2>
      <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="deploy"><input type="hidden" name="from_wizard" value="1">
      <?php if (!array_filter($profiles, fn($p) => $p['published_revision'])): ?>
      <p class="mb-2 small">No profile is published yet. Publish the recommended one (Enhanced) to deploy it now, or open any profile, review it and publish it.</p>
      </form>
      <form method="post" class="mt-n2 mb-2 px-3"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="publish_recommended">
        <button class="btn btn-primary"><i class="fas fa-check" aria-hidden="true"></i>Publish Enhanced</button>
        <a class="btn btn-link" href="#compare">Compare profiles first</a>
      <?php else: ?>
      <div><label class="form-label" for="wiz-profile">1. Profile</label>
        <select class="form-select" id="wiz-profile" name="profile_id" required>
          <?php foreach ($profiles as $p): if (!$p['published_revision']) { continue; } ?>
            <option value="<?= (int)$p['id'] ?>" <?= $p['builtin'] === 'enhanced' ? 'selected' : '' ?>><?= $h($p['name']) ?> (rev <?= (int)$p['published_revision'] ?>)</option>
          <?php endforeach; ?></select>
        <div class="form-text">Only published profiles can be deployed.</div></div>
      <div class="row g-2">
        <div class="col-md-6"><label class="form-label" for="wiz-cust">2. A customer (all its firewalls)</label>
          <select class="form-select" id="wiz-cust" name="customer_id"><option value="0">-</option>
            <?php foreach ($customers as $c): ?><option value="<?= (int)$c['id'] ?>"><?= $h($c['name']) ?></option><?php endforeach; ?></select></div>
        <div class="col-md-6"><label class="form-label" for="wiz-fws">or firewalls</label>
          <select class="form-select" id="wiz-fws" name="firewall_ids[]" multiple size="4">
            <?php $pre = (int)($_GET['firewall'] ?? 0); foreach ($firewalls as $f): ?><option value="<?= (int)$f['id'] ?>" <?= $pre === (int)$f['id'] ? 'selected' : '' ?>><?= $h(($f['customer_name'] ? $f['customer_name'] . ' / ' : '') . $f['hostname']) ?></option><?php endforeach; ?></select></div>
      </div>
      <div class="d-flex flex-wrap align-items-center gap-2">
        <?php if (security_profile_can_push()): ?>
        <button class="btn btn-primary" name="then" value="push" data-confirm="Assign the profile and push it? OPNManager gets a fresh backup of each firewall, builds the plans and pushes them as soon as they are ready, one firewall at a time. A plan with a blocker is not pushed. Each firewall takes a backup first and rolls back on its own if it stops checking in." data-confirm-label="Push"><i class="fas fa-paper-plane" aria-hidden="true"></i>3. Push</button>
        <button class="btn btn-outline-secondary"><i class="fas fa-eye" aria-hidden="true"></i>View plan first</button>
        <span class="small text-muted">Push assigns the profile and pushes it as soon as a fresh backup has arrived (usually a few minutes). View plan first shows every change before anything is pushed.</span>
        <?php else: ?>
        <button class="btn btn-primary"><i class="fas fa-eye" aria-hidden="true"></i>3. View plan</button>
        <span class="small text-muted">Assigns the profile and shows the plan: every change, with the safety checks. Nothing changes until it is pushed.</span>
        <?php endif; ?></div>
      <?php endif; ?>
    </form>
  </div>
  <div class="col-lg-5 vstack gap-3">
    <form method="post" class="card card-body vstack gap-2" aria-labelledby="new-title">
      <h2 class="section-title mb-0" id="new-title">New profile</h2>
      <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="create">
      <label class="form-label" for="new-name">Name</label><input class="form-control" id="new-name" name="name" maxlength="64" required>
      <label class="form-label" for="new-from">Start from</label>
      <select class="form-select" id="new-from" name="from"><option value="0">Nothing (all protections off)</option>
        <?php foreach ($profiles as $p): ?><option value="<?= (int)$p['id'] ?>"><?= $h($p['name']) ?></option><?php endforeach; ?></select>
      <div><button class="btn btn-secondary">Create</button></div>
    </form>
    <form method="post" enctype="multipart/form-data" class="card card-body vstack gap-2" aria-labelledby="imp-title">
      <h2 class="section-title mb-0" id="imp-title">Import</h2>
      <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="import">
      <label class="form-label" for="imp-file">Profile file (.json exported from OPNManager)</label><input class="form-control" type="file" id="imp-file" name="file" accept=".json,application/json">
      <label class="form-label" for="imp-name">Name (optional)</label><input class="form-control" id="imp-name" name="name" maxlength="64">
      <div><button class="btn btn-secondary">Import</button></div>
    </form>
  </div>
</div>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
