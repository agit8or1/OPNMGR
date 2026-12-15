<?php
/**
 * Legacy GeoIP blocking (roadmap policy.geoip), retired in 3.113.1.
 *
 * This page stored country rules in geoip_blocks but nothing ever applied them - not the manager, not the firewalls. The
 * enforced replacement is Security Center > Geographic restrictions (security_geo.php, 3.90.0): a country list served
 * to each firewall as a URL-table alias plus a block rule, through the reviewed policy pipeline. This page now sends
 * people there, and, where old rules exist, lists them with a link that opens the enforced form prefilled.
 */
require_once __DIR__ . '/inc/bootstrap.php';
requireLogin();
requireAdmin();

$legacy = [];
try {
    $legacy = db()->query('SELECT country_code, country_name, action, description, enabled FROM geoip_blocks ORDER BY action, country_code')->fetchAll(PDO::FETCH_ASSOC);
} catch (Throwable $e) {
    $legacy = [];
}
if (!$legacy) {
    header('Location: /security_geo.php', true, 302);
    exit;
}
$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$block = array_values(array_filter($legacy, fn($r) => $r['action'] !== 'allow'));
$allow = array_values(array_filter($legacy, fn($r) => $r['action'] === 'allow'));
$link = fn(string $preset, array $rows) => '/security_geo.php?' . http_build_query(['preset' => $preset, 'countries' => array_column($rows, 'country_code')]);

$page_title = 'GeoIP blocking (retired)';
include __DIR__ . '/inc/header.php';
?>
<div class="page-header"><h1>GeoIP blocking (retired)</h1>
  <div class="page-actions"><a class="btn btn-primary" href="/security_geo.php">Open Geographic restrictions</a></div>
  <p class="page-description">These country rules were stored here but never applied to any firewall. Geographic restrictions in the Security Center
    apply them, after review and approval. Use the buttons to open the new form with these countries filled in.</p></div>
<section class="card" aria-labelledby="lg-title"><div class="card-header"><h2 class="section-title mb-0" id="lg-title">Stored rules</h2></div>
  <div class="table-responsive"><table class="table table-sm mb-0">
    <thead><tr><th scope="col">Country</th><th scope="col">Rule</th><th scope="col">Description</th></tr></thead><tbody>
    <?php foreach ($legacy as $r): ?><tr><td><?= $h($r['country_name']) ?> (<?= $h($r['country_code']) ?>)</td>
      <td><?= $r['action'] === 'allow' ? 'Allow' : 'Block' ?><?= (int)$r['enabled'] ? '' : ' <span class="text-muted">(off)</span>' ?></td><td class="small"><?= $h($r['description']) ?></td></tr><?php endforeach; ?>
  </tbody></table></div>
  <div class="card-body d-flex gap-2 flex-wrap">
    <?php if ($block): ?><a class="btn btn-secondary btn-sm" href="<?= $h($link('custom', $block)) ?>">Convert the <?= count($block) ?> blocked countr<?= count($block) === 1 ? 'y' : 'ies' ?></a><?php endif; ?>
    <?php if ($allow): ?><a class="btn btn-secondary btn-sm" href="<?= $h($link('selected', $allow)) ?>">Convert the <?= count($allow) ?> allowed countr<?= count($allow) === 1 ? 'y' : 'ies' ?></a><?php endif; ?>
  </div></section>
<?php include __DIR__ . '/inc/footer.php'; ?>
