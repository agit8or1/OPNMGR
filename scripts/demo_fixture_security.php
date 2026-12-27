<?php
// Security profiles, plans and exploitation data (3.131.0 - 3.136.1). Profiles are published and assigned through
// the application's own functions; plan states are written directly, because a real push would queue commands and
// this fixture must issue none. Every CVE number is synthetic (CVE-2099-*), with fictitious vendors.
// ---------------------------------------------------------------------------
// Included by scripts/demo_fixture.php (3.137.0, split out to keep the fixture within its size baseline); it uses the
// fixture's $db, $ids, $customerIds and helpers and must likewise issue no firewall commands.
// ---------------------------------------------------------------------------

if (!isset($db, $ids, $customerIds, $ts) || PHP_SAPI !== 'cli') {   // only as part of scripts/demo_fixture.php
    fwrite(STDERR, "Run scripts/demo_fixture.php; this file is part of it.\n");
    exit(2);
}
require_once __DIR__ . '/../inc/audit.php';
require_once __DIR__ . '/../inc/security/profiles.php';
require_once __DIR__ . '/../inc/firewall_vulns.php';
require_once __DIR__ . '/../inc/policy/compliance.php';
$db->exec("UPDATE firewalls SET platform_family = 'opnsense', platform_os_version = opnsense_version, platform_detection_confidence = 'high',
           platform_verified_at = NOW(), platform_probe = '{\"opnsense_config_api\":true}'");
$db->exec("UPDATE settings SET value = '1' WHERE name = 'cve_intel_enabled'");
// An example manager address, so URLs in plans (the IP reputation feed) never show the host the demo runs on.
$setSetting = $db->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)');
$setSetting->execute(['server_url', 'https://opnmgr.example.net']);
// Documentation addresses the manager reaches firewalls from, so every plan shows the management guard rules.
$setSetting->execute(['policy_manager_source_ips', '203.0.113.10, 10.20.0.5']);
// IP reputation in a profile needs an enabled feed that may be re-served to firewalls. A fresh database has no feed
// rows until a Security Center page runs, so publishing failed silently on one and the demo had no published profile.
require_once __DIR__ . '/../inc/security/feeds.php';
security_feed_sync_builtins();
$db->exec("UPDATE security_feed_providers SET enabled = 1 WHERE slug = 'feodo-recommended' AND customer_id IS NULL");
security_profiles_ensure_builtin();
$profId = fn(string $b) => (int)$db->query("SELECT id FROM security_profiles WHERE builtin = " . $db->quote($b))->fetchColumn();
$enh = $profId('enhanced');
$publish = function (int $pid): void {
    $r = security_profile_publish($pid);
    if (!$r['ok']) { fwrite(STDERR, 'demo fixture: could not publish a profile: ' . implode('; ', $r['errors'] ?? []) . "\n"); exit(1); }
};
$publish($enh);
$std = security_profile_draft($profId('standard'))['settings_decoded'];
$custom = security_profile_create('Branch office', 'Standard, plus DNS filtering and forced DNS, for small branch sites.', $std);
$cs = security_profile_draft($custom['id'])['settings_decoded'];
$cs['dns_filtering']['mode'] = 'enforce';
$cs['force_dns']['mode'] = 'enforce';
security_profile_save_draft($custom['id'], $cs, 'Branch defaults');
$publish($custom['id']);
foreach ([$enh, $custom['id']] as $pid) {
    policy_variable_set('global', 0, (int)security_profile_get($pid)['template_id'], 'management_sources', 'list:network', ['192.0.2.0/24', '198.51.100.0/24']);
}
security_profile_assign($enh, 'customer', $customerIds['CHG']);
security_profile_assign($custom['id'], 'firewall', $ids[3]);
// A plan waiting for its fresh backup (fw-den-edge01), and a push being confirmed (fw-dal-edge01).
$wait = security_profile_deploy($enh, [$ids[4]]);
$db->prepare("INSERT INTO backups (firewall_id, backup_file, description, backup_type, created_at) VALUES (?, ?, 'Fresh backup for a policy plan (deployment #1)', 'automated', NOW() - INTERVAL 40 SECOND)")
   ->execute([$ids[4], 'policy-demo-fresh.xml']);
$db->prepare("UPDATE policy_deployment_targets SET status = 'blocked', approvable = 0,
              blockers = '[\"The base configuration is 186 minutes old (limit 60); a fresh backup is needed: Refresh plan gets one\"]' WHERE deployment_id = ?")->execute([$wait['id']]);
$push = security_profile_deploy($custom['id'], [$ids[3]]);
$db->prepare("UPDATE policy_deployments SET status = 'running', created_at = NOW() - INTERVAL 9 MINUTE, approved_by = 'r.okonkwo', approved_at = NOW() - INTERVAL 4 MINUTE WHERE id = ?")->execute([$push['id']]);
$db->prepare("UPDATE policy_deployment_targets SET status = 'confirming', approvable = 1, blockers = NULL, approved_by = 'r.okonkwo', approved_at = NOW() - INTERVAL 4 MINUTE,
              pre_backup_id = (SELECT MAX(id) FROM backups WHERE firewall_id = ? AND storage_path IS NOT NULL), applied_at = NOW() - INTERVAL 2 MINUTE,
              recovery_deadline = NOW() + INTERVAL 13 MINUTE WHERE deployment_id = ?")->execute([$ids[3], $push['id']]);
// Vulnerable packages, with CISA KEV and FIRST EPSS data for some of their (synthetic) CVEs.
$audit = fn(array $pk) => ['checked_at' => time() - 3600, 'source' => 'pkg-audit', 'packages' => $pk];
$adv = fn(string $id, string $d, array $cves) => ['id' => $id, 'description' => $d, 'cves' => $cves, 'url' => "https://vuxml.freebsd.org/freebsd/{$id}.html"];
health_ingest_vulns($ids[3], $audit([
    ['name' => 'curl', 'version' => '8.10.1', 'issues' => [$adv('0a1b2c3d-0000-4000-8000-000000000001', 'curl -- heap overflow in SOCKS5 proxy handshake', ['CVE-2099-41001', 'CVE-2099-41002'])]],
    ['name' => 'unbound', 'version' => '1.20.0', 'issues' => [$adv('0a1b2c3d-0000-4000-8000-000000000002', 'unbound -- cache poisoning', ['CVE-2099-41010'])]],
    ['name' => 'python311', 'version' => '3.11.9', 'issues' => [$adv('0a1b2c3d-0000-4000-8000-000000000003', 'python -- email header parsing', ['CVE-2099-41020'])]],
]));
health_ingest_vulns($ids[7], $audit([
    ['name' => 'openssl', 'version' => '3.0.14', 'issues' => [$adv('0a1b2c3d-0000-4000-8000-000000000004', 'OpenSSL -- certificate verification bypass', ['CVE-2099-41030'])]],
]));
health_ingest_vulns($ids[0], $audit([]));
$insKev = $db->prepare('INSERT INTO cve_kev (cve, vendor, product, name, date_added, due_date, ransomware) VALUES (?,?,?,?,?,?,?)');
$insKev->execute(['CVE-2099-41001', 'Example Project', 'curl', 'Example curl SOCKS5 Heap Overflow', $ts('-12 days'), $ts('+9 days'), 1]);
$insKev->execute(['CVE-2099-41030', 'Example Foundation', 'OpenSSL', 'Example OpenSSL Verification Bypass', $ts('-30 days'), $ts('-9 days'), 0]);
for ($i = 0; $i < 600; $i++) { $insKev->execute([sprintf('CVE-2098-%05d', $i), 'Filler', 'Filler', 'Filler entry', $ts('-400 days'), null, 0]); }
$insEpss = $db->prepare('INSERT INTO cve_epss (cve, epss, percentile, score_date) VALUES (?,?,?,CURDATE())');
foreach ([['CVE-2099-41001', 0.94210, 0.99950], ['CVE-2099-41002', 0.03120, 0.86000], ['CVE-2099-41010', 0.18700, 0.95100],
          ['CVE-2099-41020', 0.00420, 0.41000], ['CVE-2099-41030', 0.72300, 0.99100]] as $e) { $insEpss->execute($e); }
$db->exec("UPDATE cve_intel_sources SET version = IF(source = 'kev', '2099.01.02', DATE_FORMAT(CURDATE(), '%Y-%m-%d')), entries = IF(source = 'kev', 602, 430000),
           last_success_at = NOW() - INTERVAL 2 HOUR, last_attempt_at = NOW() - INTERVAL 2 HOUR, next_refresh_at = NOW() + INTERVAL 10 HOUR, consecutive_failures = 0, last_error = NULL");
foreach ([$ids[3], $ids[4], $ids[5]] as $f) { policy_evaluate_compliance($f); }
echo "  security profiles  Enhanced (customer), Branch office (custom, one firewall); 2 plans; vulnerable packages with KEV/EPSS\n";
