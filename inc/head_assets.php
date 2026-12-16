<?php
/**
 * Shared <head> assets for every page shell (application, sign-in, two-factor, standalone tools) (3.91.0).
 *
 * Everything is served from this installation: no CDN, no font host. The inline script runs before the stylesheets
 * so the theme, density and sidebar state are on <html> before the first paint (no flash):
 *   theme   localStorage "opnmgr-theme"   light | dark | system (default system; older "dark"/"light" values kept)
 *   density localStorage "opnmgr-density" compact (default) | comfortable
 *   sidebar localStorage "opnmgr-sidebar" expanded | collapsed (desktop only)
 * data-theme / data-bs-theme always carry the resolved light or dark (Bootstrap and the legacy stylesheet read
 * them); data-cs-theme carries the choice, so the token stylesheet can follow the OS for "system".
 */
$opnmgr_asset_v = defined('APP_VERSION') ? rawurlencode(APP_VERSION) : '1';
require_once __DIR__ . '/csp.php';   // csp_nonce() for the inline script below
?>
<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
(function () {
  var d = document.documentElement, t = 'system', dn = 'compact', sb = '';
  try {
    t = localStorage.getItem('opnmgr-theme') || 'system';
    dn = localStorage.getItem('opnmgr-density') || 'compact';
    sb = localStorage.getItem('opnmgr-sidebar') || '';
  } catch (e) {}
  if (t !== 'light' && t !== 'dark') { t = 'system'; }
  var dark = t === 'dark' || (t === 'system' && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
  d.setAttribute('data-cs-theme', t);
  d.setAttribute('data-theme', dark ? 'dark' : 'light');
  d.setAttribute('data-bs-theme', dark ? 'dark' : 'light');
  d.setAttribute('data-density', dn === 'comfortable' ? 'comfortable' : 'compact');
  if (sb === 'collapsed') { d.setAttribute('data-sidebar', 'collapsed'); }
})();
</script>
<link rel="icon" href="/assets/img/favicon.svg" type="image/svg+xml">
<link rel="preload" href="/assets/vendor/inter-4.1/InterVariable.woff2" as="font" type="font/woff2" crossorigin>
<link href="/assets/vendor/bootstrap-5.3.8/css/bootstrap.min.css" rel="stylesheet">
<link href="/assets/vendor/fontawesome-6.7.2/css/all.min.css" rel="stylesheet">
<link href="/assets/css/tokens.css?v=<?php echo $opnmgr_asset_v; ?>" rel="stylesheet">
<link href="/assets/css/app.css?v=<?php echo $opnmgr_asset_v; ?>" rel="stylesheet">
<link href="/assets/css/design-system.css?v=<?php echo $opnmgr_asset_v; ?>" rel="stylesheet">
<script src="/assets/js/theme.js?v=<?php echo $opnmgr_asset_v; ?>"></script>
<script src="/assets/js/refresh.js?v=<?php echo $opnmgr_asset_v; ?>"></script>
