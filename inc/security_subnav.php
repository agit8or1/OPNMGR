<?php
/**
 * Security Center sub-navigation (ui.page_sweep): the same row of tabs under the page header of every Security Center
 * page, so moving between the overview, profiles, blocking, exceptions and the specialist tools never needs the
 * sidebar. Entries follow the navigation model's gates: users without security.view see none of it (security_scan.php
 * is open to every signed-in user and simply shows no tabs for them).
 *
 * Usage, right after the page header:  <?php require __DIR__ . '/inc/security_subnav.php'; ?>
 * The current tab comes from the script name; a page may set $security_subnav_current to one of the keys below.
 */
if (!function_exists('can') || !can('security.view')) {
    return;
}
$opnmgrSecTabs = [
    'overview'   => ['Overview', '/security_center.php', ['security_center.php', 'security_exposure.php', 'security_exposure_report.php']],
    'profiles'   => ['Profiles', '/security_profiles.php', ['security_profiles.php', 'security_profile.php']],
    'emergency'  => ['Emergency blocking', '/security_emergency.php', ['security_emergency.php']],
    'exceptions' => ['Exceptions', '/security_exceptions.php', ['security_exceptions.php']],
    'installation' => ['Installation', '/security_installation.php', ['security_installation.php']],
    'tools'      => ['More tools', '/security_tools.php', ['security_tools.php', 'security_reputation.php', 'security_geo.php', 'security_feeds.php',
                     'security_scan.php', 'security_lookup.php', 'security_dns.php']],
];
// The Installation tab is this installation's host posture: administrators only (security.installation).
if (!can('security.installation')) {
    unset($opnmgrSecTabs['installation']);
}
$opnmgrSecCurrent = $security_subnav_current ?? null;
if ($opnmgrSecCurrent === null) {
    $opnmgrSecScript = basename((string)($_SERVER['SCRIPT_NAME'] ?? ''));
    foreach ($opnmgrSecTabs as $opnmgrSecKey => $opnmgrSecTab) {
        if (in_array($opnmgrSecScript, $opnmgrSecTab[2], true)) { $opnmgrSecCurrent = $opnmgrSecKey; break; }
    }
}
?>
<nav class="subnav d-print-none" aria-label="Security Center"><ul class="nav nav-tabs">
<?php foreach ($opnmgrSecTabs as $opnmgrSecKey => $opnmgrSecTab): $opnmgrSecOn = $opnmgrSecKey === $opnmgrSecCurrent; ?>
  <li class="nav-item"><a class="nav-link<?= $opnmgrSecOn ? ' active' : '' ?>" href="<?= $opnmgrSecTab[1] ?>"<?= $opnmgrSecOn ? ' aria-current="page"' : '' ?>><?= htmlspecialchars($opnmgrSecTab[0], ENT_QUOTES, 'UTF-8') ?></a></li>
<?php endforeach; ?>
</ul></nav>
<?php
unset($opnmgrSecTabs, $opnmgrSecCurrent, $opnmgrSecScript, $opnmgrSecKey, $opnmgrSecTab, $opnmgrSecOn);
