<?php
/**
 * Security Center > More security tools (3.101.3): one page for the specialist tools, so the Security Center menu
 * keeps to the everyday tasks (overview, profiles, emergency blocking). Each tool keeps its own permission.
 * Threat-feed health moved here from the overview; the blocked-traffic note explains agent 1.9.0 telemetry (3.107.0).
 */
require_once __DIR__ . '/inc/bootstrap.php';
requireLogin();

$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$may = fn(?string $cap) => $cap === null || can($cap);
$tools = [
    ['/security_reputation.php', 'fa-ban', 'IP reputation', 'Block known malicious addresses from threat feeds on chosen firewalls. Security profiles include it; use this page for a custom set-up.', 'security.view'],
    ['/security_dns.php', 'fa-filter', 'DNS filtering', 'Stop devices reaching malware, phishing and scam sites: the firewall\'s DNS resolver refuses to look up domains on threat lists.', 'security.view'],
    ['/security_geo.php', 'fa-earth-americas', 'Geographic restrictions', 'Allow or block traffic by country, for example to keep a service reachable only from where your staff are.', 'security.view'],
    ['/security_feeds.php', 'fa-rss', 'Threat feeds', 'The lists of malicious addresses behind IP reputation: turn them on, see their terms, add your own lists or manual entries.', 'security.view'],
    ['/security_exposure.php', 'fa-gauge', 'Exposure and risk', 'Every firewall\'s score with all findings, weights, accepted risks and a printable customer report.', 'security.view'],
    ['/security_scan.php', 'fa-shield-virus', 'Security scans', 'AI review of a firewall\'s configuration (opt-in; secrets are redacted before anything leaves the server).', null],
    ['/security_lookup.php', 'fa-magnifying-glass-location', 'IP lookup', 'Which feeds, manual entries and firewalls block or allow a given address.', 'security.view'],
    ['/security_exceptions.php', 'fa-scale-unbalanced', 'Exceptions', 'Every exception in one list: protections turned off, accepted risks and allowed addresses, with owners and expiry dates.', 'security.view'],
    ['/customer_reports.php?preset=security', 'fa-file-shield', 'Security reports', 'Exposure, protection coverage, changes and approvals, exceptions and feed health for a customer, site or firewall; schedule and email them.', 'report.view'],
];
$health = null;
if (can('security.view')) {
    try {
        require_once __DIR__ . '/inc/security/feeds.php';
        $held = array_map('intval', db()->query('SELECT DISTINCT provider_id FROM security_feed_versions WHERE status = "held"')->fetchAll(PDO::FETCH_COLUMN));
        $health = [];
        foreach (db()->query('SELECT p.*, v.entry_count FROM security_feed_providers p
                              LEFT JOIN security_feed_versions v ON v.provider_id = p.id AND v.status = "active"
                              WHERE p.enabled = 1 ORDER BY p.name')->fetchAll(PDO::FETCH_ASSOC) as $p) {
            $p['health'] = security_feed_health($p, $p['entry_count'] !== null ? ['x' => 1] : null, in_array((int)$p['id'], $held, true));
            $health[] = $p;
        }
    } catch (Throwable $e) {
        $health = null;
    }
}
$badge = ['ok' => 'success', 'failing' => 'warning', 'stale' => 'warning', 'failed' => 'danger', 'held' => 'info', 'never' => 'neutral', 'disabled' => 'neutral'];
$page_title = 'More security tools';
include __DIR__ . '/inc/header.php';
?>
<div class="page-header"><h1>More security tools</h1>
  <p class="page-description">Specialist tools. For everyday protection, use a <a href="/security_profiles.php">security profile</a>: it switches on the right
    protections for a customer or firewall in one step.</p></div>
<?php require __DIR__ . '/inc/security_subnav.php'; ?>

<div class="row g-3 mb-3">
  <?php foreach ($tools as [$href, $icon, $title, $desc, $cap]): if (!$may($cap)) { continue; } ?>
  <div class="col-md-6 col-xl-4"><a class="card card-body h-100 text-reset text-decoration-none" href="<?= $h($href) ?>">
    <div class="fw-semibold mb-1"><i class="fas <?= $h($icon) ?> me-2" aria-hidden="true"></i><?= $h($title) ?></div>
    <div class="small text-muted"><?= $h($desc) ?></div></a></div>
  <?php endforeach; ?>
</div>

<?php if ($health !== null): ?>
<section class="card mb-3" aria-labelledby="feed-title">
  <div class="card-header d-flex align-items-center"><h2 class="section-title mb-0" id="feed-title">Threat feed health</h2><a class="small ms-auto" href="/security_feeds.php">Manage feeds</a></div>
  <?php if (!$health): ?><div class="card-body small text-muted">No feed is enabled. Built-in feeds ship disabled: open Threat feedse, check each feed's terms and enable the ones you may use.</div>
  <?php else: ?>
  <div class="table-responsive" role="region" aria-label="Enabled threat feeds" tabindex="0"><table class="table mb-0">
    <thead><tr><th scope="col">Feed</th><th scope="col">Status</th><th scope="col" class="num text-end">Entries</th><th scope="col">Last success</th></tr></thead><tbody>
    <?php foreach ($health as $p): ?><tr><td><a href="/security_feeds.php#feed-<?= (int)$p['id'] ?>"><?= $h($p['name']) ?></a></td>
      <td><span class="status-badge tone-<?= $badge[$p['health']['state']] ?? 'neutral' ?>"><?= $h($p['health']['label']) ?></span></td>
      <td class="num text-end"><?= $p['entry_count'] !== null ? number_format((int)$p['entry_count']) : '<span class="text-muted">none</span>' ?></td>
      <td class="small"><?= $p['last_success_at'] ? $h($p['last_success_at']) : '<span class="text-muted">never</span>' ?></td></tr><?php endforeach; ?>
  </tbody></table></div>
  <?php endif; ?>
</section>
<?php endif; ?>

<section class="card" aria-labelledby="nm-title">
  <div class="card-header"><h2 class="section-title mb-0" id="nm-title">Blocked traffic</h2></div>
  <div class="card-body small">
    <p class="mb-2">Agent 1.9.0 and later report what the block rules OPNManager manages have blocked: packet counts from pf, and the addresses and ports from
      the firewall log (rules with logging on). Firewalls with an older agent show <em>Not measured</em>, never zero.</p>
    <ul class="mb-0">
      <li>Where it shows: the Security overview, the dashboard (blocked today, top countries and services) and security reports.</li>
      <li>Countries need the DB-IP dataset (Geographic restrictions).</li>
      <li>Rules you created yourself on the firewall, and passed traffic, are not reported.</li>
    </ul>
  </div>
</section>
<?php include __DIR__ . '/inc/footer.php'; ?>
