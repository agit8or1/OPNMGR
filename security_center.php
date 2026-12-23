<?php
/**
 * Security Center > Overview (simplified in 3.101.3).
 *
 * One question per firewall: is it protected, and what is the most important thing to fix? Three numbers, then one
 * table: risk (from the latest exposure assessment), the security profile that applies, the top issue, and the next
 * action beside it (Protect: deploy a profile; Details: every finding). Specialist tools (IP reputation, geographic
 * restrictions, threat feeds, scans, IP lookup) are one click away on "More security tools".
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/policy/policy.php';
require_once __DIR__ . '/inc/security/exposure.php';
require_once __DIR__ . '/inc/security/profiles.php';
require_permission('security.view');

$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$bandTone = ['low' => 'success', 'guarded' => 'info', 'elevated' => 'warning', 'high' => 'danger', 'critical' => 'danger'];

// Firewalls in scope with their latest assessment (exposure_fleet()) and the profile that applies.
$secRows = [];
try {
    $secRows = exposure_fleet();
} catch (Throwable $e) {
    $secRows = [];
}
// The profile of every listed firewall in a fixed number of statements (it was five per firewall). Only the firewalls
// exposure_fleet() returned (already limited to the user's customer scope) are looked up.
$profiles = [];
try {
    $fwRows = [];
    foreach (array_chunk(array_map(fn($r) => (int)$r['id'], $secRows), 1000) as $chunk) {
        $fwq = db()->prepare('SELECT id, customer_id, site_id FROM firewalls WHERE id IN (' . implode(',', array_fill(0, count($chunk), '?')) . ')');
        $fwq->execute($chunk);
        $fwRows = array_merge($fwRows, $fwq->fetchAll(PDO::FETCH_ASSOC));
    }
    $profiles = security_profiles_for_firewalls($fwRows);
} catch (Throwable $e) {}
foreach ($secRows as &$r) {
    $r['profile'] = $profiles[(int)$r['id']] ?? null;
    $top = null;
    foreach ((json_decode((string)($r['findings'] ?? ''), true)['findings'] ?? []) as $f) {
        if ($top === null || $f['points'] > $top['points']) { $top = $f; }
    }
    $r['top'] = $top;
    $r['band'] = strtolower((string)($r['band'] ?? ''));   // stored as "High", "Critical" ...
}
unset($r);
$total = count($secRows);
$atRisk = count(array_filter($secRows, fn($r) => in_array($r['band'], ['high', 'critical'], true)));
$withProfile = count(array_filter($secRows, fn($r) => $r['profile'] !== null));
$blocks = 0;
try {
    // Scoped like the emergency blocking page: blocks with a target on a firewall the user may see.
    require_once __DIR__ . '/inc/security/emergency.php';
    $blocks = emergency_active_count();
} catch (Throwable $e) {}
$feedTrouble = 0;
try {
    require_once __DIR__ . '/inc/security/feeds.php';
    foreach (db()->query('SELECT p.*, v.entry_count FROM security_feed_providers p LEFT JOIN security_feed_versions v ON v.provider_id = p.id AND v.status = "active" WHERE p.enabled = 1')
                 ->fetchAll(PDO::FETCH_ASSOC) as $p) {
        $st = security_feed_health($p, $p['entry_count'] !== null ? ['x' => 1] : null)['state'];
        $feedTrouble += in_array($st, ['failing', 'stale', 'failed', 'held'], true) ? 1 : 0;
    }
} catch (Throwable $e) {}
// Blocked traffic (agent 1.9.0 telemetry), last 7 days, firewalls in view.
$blockedT = ['reporting' => 0, 'packets' => 0, 'top' => []];
try {
    require_once __DIR__ . '/inc/security/telemetry.php';
    $blockedT = security_block_dashboard(array_map(fn($r) => (int)$r['id'], $secRows), 7);
} catch (Throwable $e) {}
// Do the firewalls still match what was applied? (3.112.0) The worst compliance state across each firewall's templates,
// from policy_firewall_state (evaluated by cron/policy_compliance.php). No row: OPNManager manages nothing there.
$compliance = [];
try {
    $ids = array_map(fn($r) => (int)$r['id'], $secRows);
    if ($ids) {
        $rank = ['conflict' => 0, 'invalid' => 0, 'drifted' => 1, 'pending' => 2, 'unknown' => 3, 'exception' => 4, 'compliant' => 5];
        foreach (db()->query('SELECT firewall_id, compliance FROM policy_firewall_state WHERE firewall_id IN (' . implode(',', $ids) . ')')->fetchAll(PDO::FETCH_ASSOC) as $c) {
            $fid = (int)$c['firewall_id'];
            if (!isset($compliance[$fid]) || ($rank[$c['compliance']] ?? 3) < ($rank[$compliance[$fid]] ?? 3)) { $compliance[$fid] = $c['compliance']; }
        }
    }
} catch (Throwable $e) {}
// Installed packages with a published advisory (agent 1.9.4 pkg audit, secmon.firewall_cve). Two queries for the view.
$vulns = [];
try {
    require_once __DIR__ . '/inc/firewall_vulns.php';
    $vulns = vulns_summary(array_map(fn($r) => (int)$r['id'], $secRows));
} catch (Throwable $e) {}
// Push (3.144.0): the profile's own state per firewall, and any push in progress.
$profileState = [];
$pushStates = [];
try {
    // One query for the fleet (perf_fleet_test: the statement count must not grow with the number of firewalls).
    $stateBy = [];
    if ($secRows) {
        foreach (db()->query('SELECT firewall_id, template_id, compliance FROM policy_firewall_state WHERE firewall_id IN (' . implode(',', array_map(fn($r) => (int)$r['id'], $secRows)) . ')')
                     ->fetchAll(PDO::FETCH_ASSOC) as $c) { $stateBy[(int)$c['firewall_id']][(int)$c['template_id']] = $c['compliance']; }
    }
    foreach ($secRows as $r) {
        if ($r['profile']) { $profileState[(int)$r['id']] = $stateBy[(int)$r['id']][(int)$r['profile']['template_id']] ?? null; }
    }
    $tplOf = [];
    foreach ($secRows as $r) { if ($r['profile']) { $tplOf[(int)$r['id']] = [(int)$r['profile']['template_id']]; } }
    $pushStates = security_profile_push_states(array_keys($tplOf), $tplOf);
} catch (Throwable $e) {}
$drifted = count(array_filter($compliance, fn($c) => in_array($c, ['drifted', 'conflict', 'invalid'], true)));
require_once __DIR__ . '/inc/security/compliance_label.php';
$complianceLabel = array_combine($complianceStates = ['compliant', 'exception', 'drifted', 'pending', 'conflict', 'invalid', 'unknown'], array_map('security_compliance_label', $complianceStates));
$canProtect = can('security.profiles');
// Worst first: at risk, then without a profile, then by score.
usort($secRows, fn($a, $b) => [-(int)in_array($a['band'], ['high', 'critical'], true), $a['profile'] !== null, -(int)$a['score'], $a['hostname']]
                         <=> [-(int)in_array($b['band'], ['high', 'critical'], true), $b['profile'] !== null, -(int)$b['score'], $b['hostname']]);

$page_title = 'Security overview';
include __DIR__ . '/inc/header.php';
?>
<div class="page-header"><h1>Security</h1>
  <div class="page-actions">
    <?php if (can('security.emergency_block')): ?><a class="btn btn-outline-danger" href="/security_emergency.php"><i class="fas fa-ban" aria-hidden="true"></i>Emergency block</a><?php endif; ?>
    <?php if ($canProtect): ?><a class="btn btn-primary" href="/security_profiles.php#deploy"><i class="fas fa-shield-halved" aria-hidden="true"></i>Protect firewalls</a><?php endif; ?>
  </div>
  <p class="page-description">Is each firewall protected, and what should be fixed first. Protection comes from a <a href="/security_profiles.php">security profile</a>;
    every change is reviewed and approved before it reaches a firewall.</p></div>
<?php require __DIR__ . '/inc/security_subnav.php'; ?>

<?php if ($feedTrouble): ?><div class="alert alert-warning py-2" role="alert"><?= $feedTrouble ?> threat feed<?= $feedTrouble === 1 ? ' needs' : 's need' ?> attention.
  <a href="/security_tools.php">See feed health</a></div><?php endif; ?>

<div class="row g-3 mb-3">
  <div class="col-md-6 col-xl-3"><div class="kpi-tile<?= $atRisk ? ' tone-danger' : ' tone-success' ?>"><div class="kpi-label">At high or critical risk</div>
    <div class="kpi-value"><?= $atRisk ?></div><div class="kpi-meta">of <?= $total ?> firewall<?= $total === 1 ? '' : 's' ?></div></div></div>
  <div class="col-md-6 col-xl-3"><div class="kpi-tile<?= $withProfile < $total ? ' tone-warning' : ' tone-success' ?>"><div class="kpi-label">Protected by a profile</div>
    <div class="kpi-value"><?= $withProfile ?> / <?= $total ?></div><div class="kpi-meta"><?= $total - $withProfile ?> without one<?= $drifted ? ' · ' . $drifted . ' drifted' : '' ?></div></div></div>
  <div class="col-md-6 col-xl-3"><a class="kpi-tile d-block text-reset text-decoration-none" href="/security_emergency.php"><div class="kpi-label">Emergency blocks in force</div>
    <div class="kpi-value"><?= $blocks ?></div><div class="kpi-meta">expire on the firewalls themselves</div></a></div>
  <div class="col-md-6 col-xl-3"><div class="kpi-tile"><div class="kpi-label">Blocked in the last 7 days</div>
    <?php if ($blockedT['reporting']): ?>
    <div class="kpi-value"><?= number_format($blockedT['packets']) ?></div><div class="kpi-meta">packets on managed block rules<?= $blockedT['reporting'] < $total ? ' · ' . $blockedT['reporting'] . ' of ' . $total . ' firewalls report' : '' ?></div>
    <?php else: ?>
    <div class="kpi-value text-muted">Not measured</div><div class="kpi-meta">needs agent 1.9.0 on the firewalls</div>
    <?php endif; ?></div></div>
</div>

<section class="card" aria-labelledby="fw-title">
  <div class="card-header d-flex align-items-center"><h2 class="section-title mb-0" id="fw-title">Firewalls</h2>
    <a class="small ms-auto" href="/security_tools.php">More security tools</a></div>
  <?php if (!$secRows): ?><div class="card-body text-muted">No firewall in your view.</div><?php else: ?>
  <div class="table-responsive" role="region" aria-label="Protection by firewall" tabindex="0"><table class="table mb-0">
    <thead><tr><th scope="col">Firewall</th><th scope="col">Risk</th><th scope="col">Security profile</th><th scope="col">Settings</th><th scope="col">Vulnerable packages</th><th scope="col">Fix first</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
    <tbody>
    <?php foreach ($secRows as $r): ?>
      <tr>
        <td><span class="fw-medium"><?= $h($r['hostname']) ?></span><?php if ($r['customer_name']): ?><div class="small text-muted"><?= $h($r['customer_name']) ?></div><?php endif; ?></td>
        <td class="text-nowrap"><?php if ($r['score'] !== null): ?><span class="status-badge tone-<?= $bandTone[$r['band']] ?? 'neutral' ?>"><?= $h(ucfirst((string)$r['band'])) ?></span>
          <span class="small text-muted"><?= (int)$r['score'] ?></span><?php else: ?><span class="text-muted small">Not assessed yet</span><?php endif; ?></td>
        <td><?= $r['profile'] ? $h($r['profile']['name']) : '<span class="status-badge tone-warning">None</span>' ?></td>
        <td class="text-nowrap"><?php $cs = $compliance[(int)$r['id']] ?? null; if ($cs !== null): [$cl, $ct] = $complianceLabel[$cs] ?? ['Unknown', 'neutral']; ?>
          <a class="status-badge tone-<?= $ct ?><?= security_compliance_pulse($cs) ?> text-decoration-none" href="/policy_compliance.php?firewall=<?= (int)$r['id'] ?>"
             title="Whether the firewall still has the settings OPNManager applied"><?= $h($cl) ?></a>
          <?php else: ?><span class="text-muted small" title="OPNManager does not manage settings on this firewall yet">Not managed</span><?php endif; ?></td>
        <td class="text-nowrap"><?php $vs = $vulns[(int)$r['id']] ?? null; if ($vs && $vs['reported'] && $vs['packages'] > 0): ?>
          <?php $fixN = count($vs['fixable']); // 3.144.0: red only when an update waiting would fix some; otherwise nothing to install yet ?>
          <a class="status-badge tone-<?= $fixN ? 'danger' : 'warning' ?> text-decoration-none" href="/firewall_details.php?id=<?= (int)$r['id'] ?>#vulnerable-packages"
             title="<?= $h(implode(', ', array_slice($vs['names'], 0, 8))) ?>"><?= (int)$vs['packages'] ?> package<?= $vs['packages'] === 1 ? '' : 's' ?></a>
          <div class="small <?= $fixN ? 'text-danger' : 'text-muted' ?>"><?= $fixN ? $fixN . ' fixable by an update waiting' : 'no fix released yet' ?></div>
          <?php if ($vs['kev'] > 0): ?><span class="status-badge tone-danger" title="CVEs in the CISA Known Exploited Vulnerabilities catalog (<?= $h(implode(', ', $vs['kev_packages'])) ?>)"><?= (int)$vs['kev'] ?> known exploited</span><?php endif; ?>
          <?php elseif ($vs && $vs['reported']): ?><span class="status-badge tone-success">None known</span>
          <?php else: ?><span class="text-muted small" title="<?= $h($vs['not_reported'] ?? '') ?>">Not reported</span><?php endif; ?></td>
        <td class="small"><?= $r['top'] ? $h($r['top']['title']) : '<span class="text-muted">-</span>' ?></td>
        <td class="text-end text-nowrap">
          <?php if (!$r['profile'] && $canProtect): ?><a class="btn btn-sm btn-primary" href="/security_profiles.php?firewall=<?= (int)$r['id'] ?>#deploy">Protect</a><?php endif; ?>
          <?= security_profile_push_cell_html((int)$r['id'], (bool)$r['profile'], $profileState[(int)$r['id']] ?? null, $pushStates[(int)$r['id']] ?? null, '/security_center.php') ?>
          <a class="btn btn-sm btn-secondary" href="/security_exposure.php?firewall=<?= (int)$r['id'] ?>">Details</a></td>
      </tr>
    <?php endforeach; ?>
    </tbody></table></div>
  <?php endif; ?>
</section>
<?php if (array_filter($pushStates, fn($p) => in_array($p['state'], ['waiting', 'pushing'], true))): ?>
<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">setTimeout(function () { if (document.visibilityState !== 'hidden') { location.reload(); } }, 20000);</script>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
