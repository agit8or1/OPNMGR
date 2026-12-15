<?php
/**
 * Security Center > DNS filtering (3.106.0, roadmap seccenter.dns_protection).
 *
 * One form: blocklists (OPNsense's own threat lists, downloaded by each firewall from their publishers, and OPNManager
 * domain feeds), domains to block or allow, which clients, and the firewalls or customer. "Plan protection" saves and
 * publishes the template, assigns it and opens the deployment plan to review and approve (inc/security/dns.php).
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/scope.php';
require_once __DIR__ . '/inc/policy/policy.php';
require_once __DIR__ . '/inc/security/dns.php';

$action = (string)($_POST['action'] ?? '');
require_permission($action === '' ? 'security.view' : 'template.manage');

$actor = (string)($_SESSION['username'] ?? 'unknown');
$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$notice = null;
$noticeType = 'info';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        [$notice, $noticeType] = ['Invalid CSRF token.', 'danger'];
    } elseif ($action === 'protect') {
        $r = security_dns_protect($_POST, $actor);
        if ($r['ok']) {
            header('Location: /policy_deploy.php?id=' . $r['deployment_id']);
            exit;
        }
        [$notice, $noticeType] = [$r['error'], 'danger'];
    }
}

$catalog = security_dns_list_catalog();
$groups = [];
foreach ($catalog as $k => $l) { $groups[$l[1]][$k] = $l; }
$feeds = security_dns_feeds();
$canPlan = can('template.manage');
$deployments = array_values(array_filter(security_rep_deployments('dns_blocklist'), fn($d) => scope_can_firewall($d['firewall_id'])));
[$sw, $sp] = scope_sql('c.id');
$cq = db()->prepare("SELECT c.id, c.name FROM customers c WHERE {$sw} ORDER BY c.name");
$cq->execute($sp);
$customers = $cq->fetchAll(PDO::FETCH_ASSOC);
[$fw_w, $fw_p] = scope_sql('f.customer_id');
$fq = db()->prepare("SELECT f.id, f.hostname, c.name AS customer_name FROM firewalls f LEFT JOIN customers c ON c.id = f.customer_id WHERE {$fw_w} ORDER BY c.name, f.hostname");
$fq->execute($fw_p);
$firewalls = $fq->fetchAll(PDO::FETCH_ASSOC);
$protectedFw = array_flip(array_map(fn($d) => (int)$d['firewall_id'], $deployments));
$pre = (int)($_GET['firewall'] ?? 0);
$recommended = security_dns_recommended_lists();
$csrf = csrf_token();

$page_title = 'DNS filtering';
include __DIR__ . '/inc/header.php';
?>
<div class="page-header"><h1>DNS filtering</h1>
  <div class="page-actions"><a class="btn btn-secondary" href="/security_feeds.php">Manage feeds</a></div>
  <p class="page-description">Stop devices from reaching malware, phishing and scam sites by refusing to look up their names. The firewall's DNS resolver
    (Unbound) checks every look-up against the lists you choose. OPNManager prepares a plan that you review and approve before anything changes.</p></div>
<?php require __DIR__ . '/inc/security_subnav.php'; ?>
<?php if ($notice !== null): ?><div class="alert alert-<?= $h($noticeType) ?>" role="alert"><?= $h($notice) ?></div><?php endif; ?>

<div class="row g-3">
  <div class="col-lg-7">
    <form method="post" class="card card-body vstack gap-3" aria-labelledby="dns-title">
      <h2 class="section-title mb-0" id="dns-title">Protect firewalls</h2>
      <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="protect">
      <fieldset <?= $canPlan ? '' : 'disabled' ?> class="vstack gap-3">
      <?php if (!$canPlan): ?><p class="small text-muted mb-0">Planning protection needs the template management permission.</p><?php endif; ?>

      <div><div class="form-label fw-semibold">1. Blocklists</div>
        <p class="small text-muted mb-1">Each firewall downloads these lists directly from their publishers and keeps them up to date.</p>
        <?php foreach ($groups as $g => $lists): ?>
        <div class="small fw-medium mt-2"><?= $h($g) ?></div>
        <div class="vstack gap-1">
          <?php foreach ($lists as $k => [$label, , $desc]): ?>
          <div class="form-check"><input class="form-check-input" type="checkbox" name="lists[]" value="<?= $h($k) ?>" id="l-<?= $h($k) ?>" <?= in_array($k, $recommended, true) ? 'checked' : '' ?>>
            <label class="form-check-label small" for="l-<?= $h($k) ?>"><span class="fw-medium"><?= $h($label) ?></span>
              <?= in_array($k, $recommended, true) ? '<span class="status-badge tone-info">recommended</span>' : '' ?>
              <span class="text-muted d-block"><?= $h($desc) ?></span></label></div>
          <?php endforeach; ?>
        </div>
        <?php endforeach; ?>
        <?php if ($feeds): ?>
        <div class="small fw-medium mt-2">Your domain feeds (served by OPNManager)</div>
        <div class="vstack gap-1">
          <?php foreach ($feeds as $p): ?>
          <div class="form-check"><input class="form-check-input" type="checkbox" name="feeds[]" value="<?= $h($p['slug']) ?>" id="df-<?= (int)$p['id'] ?>" <?= $p['delivery']['ok'] ? '' : 'disabled' ?>>
            <label class="form-check-label small" for="df-<?= (int)$p['id'] ?>"><span class="fw-medium"><?= $h($p['name']) ?></span>
              <?php if (!$p['delivery']['ok']): ?><span class="text-muted">· <?= $h($p['delivery']['reason']) ?></span><?php endif; ?></label></div>
          <?php endforeach; ?>
        </div>
        <?php else: ?>
        <p class="small text-muted mt-2 mb-0">You can also add your own domain list as a custom feed under <a href="/security_feeds.php#manual">Threat feeds</a> (format: one domain per line).</p>
        <?php endif; ?>
      </div>

      <div><div class="form-label fw-semibold">2. Firewalls</div>
        <div class="row g-2">
          <div class="col-md-6"><label class="form-label small mb-1" for="dn-fws">Firewalls</label>
            <select class="form-select form-select-sm" id="dn-fws" name="firewall_ids[]" multiple size="5">
              <?php foreach ($firewalls as $f): ?><option value="<?= (int)$f['id'] ?>" <?= $pre === (int)$f['id'] ? 'selected' : '' ?>><?= $h(($f['customer_name'] ? $f['customer_name'] . ' / ' : '') . $f['hostname']) ?><?= isset($protectedFw[(int)$f['id']]) ? ' (filtered)' : '' ?></option><?php endforeach; ?>
            </select><div class="form-text">Ctrl/Cmd-click for several.</div></div>
          <div class="col-md-6"><label class="form-label small mb-1" for="dn-cust">or every firewall of a customer</label>
            <select class="form-select form-select-sm" id="dn-cust" name="customer_id"><option value="0">-</option>
              <?php foreach ($customers as $c): ?><option value="<?= (int)$c['id'] ?>"><?= $h($c['name']) ?></option><?php endforeach; ?></select></div>
        </div></div>

      <details class="small"><summary>Your own domains, which clients, and how to answer</summary>
        <div class="row g-2 mt-1">
          <div class="col-md-6"><label class="form-label mb-0" for="bd">Also block these domains</label>
            <textarea class="form-control form-control-sm" id="bd" name="block_domains" rows="3" placeholder="bad.example.net"></textarea>
            <div class="text-muted">One per line, at most 64. Longer lists: add a custom feed.</div></div>
          <div class="col-md-6"><label class="form-label mb-0" for="ad">Never block these domains</label>
            <textarea class="form-control form-control-sm" id="ad" name="allow_domains" rows="3" placeholder="partner.example.com"></textarea>
            <div class="text-muted">The OPNManager server's name is always allowed.</div></div>
          <div class="col-md-6"><label class="form-label mb-0" for="sn">Only for these client networks</label>
            <input class="form-control form-control-sm" id="sn" name="source_nets" placeholder="all clients">
            <div class="text-muted">Networks, comma separated (for example 192.168.10.0/24). Empty: every client.</div></div>
          <div class="col-md-6 pt-3"><div class="form-check"><input class="form-check-input" type="checkbox" name="nxdomain" value="1" id="nx">
            <label class="form-check-label" for="nx">Answer "no such domain" instead of 0.0.0.0</label></div></div>
          <div class="col-md-6"><label class="form-label mb-0" for="tn">Template</label>
            <input class="form-control form-control-sm" id="tn" name="template_name" value="Security Center: DNS filtering" maxlength="128"></div>
        </div>
      </details>

      <div><button class="btn btn-primary"><i class="fas fa-shield-halved" aria-hidden="true"></i> Plan protection</button>
        <span class="small text-muted ms-2">Opens the plan: the exact changes for each firewall, then approve and apply.</span></div>
      </fieldset>
    </form>
  </div>

  <div class="col-lg-5 vstack gap-3">
    <section class="card card-body" aria-labelledby="fdep-title">
      <h2 class="section-title" id="fdep-title">Filtered firewalls</h2>
      <?php if (!$deployments): ?><p class="small text-muted mb-0">None yet.</p><?php else: ?>
      <table class="table table-sm small mb-0">
        <thead><tr><th scope="col">Firewall</th><th scope="col">Lists</th><th scope="col">State</th></tr></thead>
        <tbody>
        <?php foreach ($deployments as $d): $c = $d['component']; ?>
          <tr><td><a href="/firewall_details.php?id=<?= (int)$d['firewall_id'] ?>"><?= $h($d['hostname']) ?></a></td>
              <td><?= $h(implode(', ', array_map(fn($k) => $catalog[$k][0] ?? $k, (array)($c['lists'] ?? []))) ?: 'custom') ?><?= !empty($c['feeds']) ? '<div class="text-muted">+ ' . count($c['feeds']) . ' feed(s)</div>' : '' ?></td>
              <td><?= $h($d['target_status']) ?></td></tr>
        <?php endforeach; ?>
        </tbody>
      </table>
      <?php endif; ?>
    </section>
    <section class="card card-body small" aria-labelledby="dhow-title">
      <h2 class="section-title" id="dhow-title">What gets put on the firewall</h2>
      <p class="mb-2">One blocklist policy in Unbound DNS (Services &gt; Unbound DNS &gt; Blocklist) with the chosen lists, your domains and, when you
        pick feeds, an address the firewall downloads the feed domains from. Other blocklist policies on the firewall are not changed.</p>
      <ul class="mb-2 ps-3">
        <li>Unbound must be the firewall's DNS resolver; the plan refuses a firewall where it is off.</li>
        <li>Only devices that ask this firewall for DNS are filtered. Add the <a href="/security_profiles.php">"Force DNS through the firewall"</a> protection so they cannot bypass it.</li>
        <li>Large lists need memory: prefer the Mini or Medium threat list on small firewalls.</li>
      </ul>
      <p class="mb-0 text-muted">Lists from OPNsense's catalogue are downloaded by each firewall from their publishers (Hagezi lists: GPL-3.0). OPNManager does not
        redistribute them.</p>
    </section>
  </div>
</div>
<?php include __DIR__ . '/inc/footer.php'; ?>
