<?php
/**
 * Quick Connect authorisation page (qc_authorize; QUICK_CONNECT_SPECIFICATION.md §5.2-§5.4). Another application's
 * administrator started Quick Connect there; their browser arrives here with a signed invitation and a state. An
 * OPNManager administrator (connect.manage, normal sign-in and second factor) reviews who is asking, from which
 * addresses and for what, and approves or denies. Approving issues a one-time code and a temporary source rule
 * (inc/connect/qc_responder.php) and sends the browser back to the other application; nothing is granted yet:
 * the connection then waits on Connected Applications for the SAS comparison and the normal approval.
 *
 * Refusals of the invitation itself are shown here and never redirected (open-redirect protection). The
 * conventional entry point /agit8or-connect/qc-authorize is a 303 to this page (deploy/nginx-agit8or-connect.conf).
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/connect/qc_responder.php';

use Agit8or\Connect\ConnectError;

if (!connect_enabled()) {
    http_response_code(404);
    echo 'Not found';
    exit;
}
require_permission('connect.manage');

$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$uid = (int)($_SESSION['user_id'] ?? 0);
$actor = (string)($_SESSION['username'] ?? 'unknown');
$sessionToken = (string)csrf_token();
$error = null;
$view = null;

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    if (!csrf_verify((string)($_POST['csrf'] ?? ''))) {
        http_response_code(400);
        $error = 'Invalid CSRF token. Nothing was approved; open the link from the other application again.';
    } else {
        try {
            connect_qc_expire_stale();
            $egress = preg_split('/[\s,]+/', (string)($_POST['egress'] ?? ''), -1, PREG_SPLIT_NO_EMPTY) ?: [];
            $url = connect_qc_review_decide((string)($_POST['review'] ?? ''), $uid, $sessionToken, ($_POST['decision'] ?? '') === 'approve', $egress, $actor);
            header('Location: ' . $url, true, 303);
            echo '<!doctype html><title>Continue</title><p><a href="' . $h($url) . '" id="qc-continue">Continue to the other application</a></p>';
            exit;
        } catch (ConnectError $e) {
            http_response_code($e->status >= 400 && $e->status < 600 ? $e->status : 400);
            $error = $e->errorCode === ConnectError::INVALID_EGRESS
                ? 'This server\'s outbound address is not valid (' . $e->safeMessage . '). Go back, correct it and approve again.'
                : $e->safeMessage . " ({$e->errorCode})";
        } catch (Throwable $e) {
            error_log('OPNMGR connect: Quick Connect decision failed: ' . $e->getMessage());
            http_response_code(500);
            $error = 'Quick Connect could not be completed. Nothing was granted.';
        }
    }
} else {
    $query = (string)($_SERVER['QUERY_STRING'] ?? '');
    if ($query === '' && str_contains((string)($_SERVER['REQUEST_URI'] ?? ''), '?')) {
        $query = explode('?', (string)$_SERVER['REQUEST_URI'], 2)[1];
    }
    try {
        connect_qc_expire_stale();
        $view = connect_qc_review_open($query, $uid, $sessionToken);
    } catch (ConnectError $e) {
        http_response_code($e->status >= 400 && $e->status < 600 ? $e->status : 400);
        $error = $e->safeMessage . " ({$e->errorCode})";
    } catch (Throwable $e) {
        error_log('OPNMGR connect: Quick Connect review failed: ' . $e->getMessage());
        http_response_code(500);
        $error = 'The invitation could not be checked.';
    }
}

include __DIR__ . '/inc/header.php';
?>
<div class="page-header"><h1>Quick Connect request</h1>
  <p class="page-description">Another application asks to connect to OPNManager. Preview: the Agit8or Connect protocol has not been independently security-reviewed.</p>
</div>
<?php if ($error !== null): ?>
  <div class="alert alert-danger" id="qc-error">Quick Connect refused: <?= $h($error) ?></div>
  <p class="small"><a href="/connected_applications.php">Connected Applications</a></p>
<?php elseif ($view !== null): $i = $view['initiator']; ?>
  <div class="row"><div class="col-lg-8"><div class="card p-3">
    <p class="mb-2"><strong><?= $h($i['display_name'] ?: $i['type']) ?></strong> asks to connect to this OPNManager.
      Approve only if you, or someone you trust, just started this from that application.</p>
    <table class="table table-sm table-dark small mb-2"><tbody>
      <tr><th scope="row">Application</th><td><?= $h($i['type']) ?> <?= $h($i['version']) ?></td></tr>
      <tr><th scope="row">Address</th><td><code><?= $h($i['origin']) ?></code> (returns to <code><?= $h($i['callback_origin']) ?></code>)</td></tr>
      <tr><th scope="row">Installation id (claimed)</th><td><code><?= $h($i['installation_id']) ?></code><br><span class="text-muted">Checked against its discovery document when you approve the connection.</span></td></tr>
      <tr><th scope="row">Its outbound addresses</th><td>
        <?php foreach ($view['egress'] as $e): ?>
          <code><?= $h($e['net']) ?></code><?= $e['note'] !== '' ? ' ' . $h($e['note']) : '' ?><?= $e['private'] ? ' <span class="status-badge tone-warning">private range</span>' : '' ?><br>
        <?php endforeach; ?>
        <span class="text-muted">Only these may complete the pairing, for at most <?= intdiv(\Agit8or\Connect\QuickConnect::TEMPORARY_RULE_TTL, 60) ?> minutes.</span></td></tr>
      <tr><th scope="row">Permissions requested</th><td>
        <?php foreach ($view['scopes'] as $sc): ?>
          <code><?= $h($sc['scope']) ?></code> <?= $sc['grantable'] ? $h($sc['description']) : '<span class="status-badge tone-neutral">will not be granted</span>' ?><br>
        <?php endforeach; ?>
        <?= $view['scopes'] ? '' : '<span class="text-muted">none</span>' ?></td></tr>
      <tr><th scope="row">Expires</th><td><?= $h(date('Y-m-d H:i:s', $view['expires_at'])) ?></td></tr>
    </tbody></table>
    <?php foreach ($view['blockers'] as $b): ?><div class="alert alert-warning py-1 small mb-1"><?= $h($b) ?></div><?php endforeach; ?>
    <form method="post" action="<?= $h(CONNECT_QC_AUTHORIZE_PATH) ?>" class="small">
      <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>">
      <input type="hidden" name="review" value="<?= $h($view['review_id']) ?>">
      <label class="form-label mb-1" for="qc-egress">This server's outbound address as <?= $h($i['display_name'] ?: 'the other application') ?> sees it (signed into the answer)</label>
      <input id="qc-egress" name="egress" class="form-control form-control-sm font-monospace mb-2" value="<?= $h($view['egress_default']) ?>" placeholder="e.g. 203.0.113.10/32">
      <p class="text-muted mb-2">Nothing is granted by this step. After approval both applications show the same 8-digit code (SAS) on
        their Connected Applications pages; compare it, then approve the permissions and customers there.</p>
      <button class="btn btn-success btn-sm" name="decision" value="approve" <?= $view['blockers'] ? 'disabled' : '' ?>>Approve</button>
      <button class="btn btn-outline-danger btn-sm" name="decision" value="deny">Deny</button>
    </form>
  </div></div></div>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
