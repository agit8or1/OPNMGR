<?php
// Settings > AI Configuration
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/secrets.php';
require_once __DIR__ . '/inc/ai_redaction.php';
require_once __DIR__ . '/inc/ai_ollama.php';

// Authorise before any output. inc/header.php was included first, so the page
// shell was already on the wire by the time a redirect could be sent.
require_permission('ai.manage');

$page_title = "AI Configuration";

$message = '';
$message_type = '';

// Handle form submissions
// Every action below sits behind the token check. Only "add provider" used to:
// toggling AI, replacing a key, deleting a provider and choosing the default ran
// on any POST, token or not - and the add form carried no token, so it always failed.
$csrfOk = $_SERVER['REQUEST_METHOD'] === 'POST' && csrf_verify($_POST['csrf'] ?? '');
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!$csrfOk) {
        $message = 'CSRF validation failed. Please try again.';
        $message_type = 'danger';
    } elseif (isset($_POST['save_ai_provider']) && trim((string)($_POST['api_key'] ?? '')) === '') {
        // An empty key would have replaced a stored one with encrypted nothing.
        $message = 'Enter the API key for the provider. Nothing was saved.';
        $message_type = 'warning';
    } elseif (isset($_POST['save_ai_provider']) && !opnmgr_crypto_available()) {
        // API keys are only ever stored encrypted.
        $message = opnmgr_crypto_status()['message'];
        $message_type = 'danger';
    } elseif (isset($_POST['save_ai_provider']) && ($_POST['provider'] ?? '') === 'ollama'
              && ai_ollama_base_url((string)$_POST['api_key'])[0] === null) {
        // For Ollama the "API key" is the server's URL; it is checked here and again on every request.
        $message = 'Ollama endpoint not saved: ' . ai_ollama_base_url((string)$_POST['api_key'])[1] . '.';
        $message_type = 'warning';
    } elseif (isset($_POST['save_ai_provider'])) {
        $provider = $_POST['provider'];
        $api_key = trim((string) ($_POST['api_key'] ?? ''));
        $model = $_POST['model'];
        
        // Check if provider already exists
        $stmt = db()->prepare("SELECT id FROM ai_settings WHERE provider = ?");
        $stmt->execute([$provider]);
        $existing = $stmt->fetch();
        
        if ($existing) {
            // Update existing
            $stmt = db()->prepare("UPDATE ai_settings SET api_key = ?, model = ?, is_active = TRUE, updated_at = NOW() WHERE provider = ?");
            $stmt->execute([opnmgr_encrypt($api_key), $model, $provider]);
            $message = "AI provider updated successfully!";
        } else {
            // is_active defaults to 1 in the schema and this insert did not
            // override it, so adding a second provider quietly made it active
            // alongside the first. The scan then took `WHERE is_active = TRUE
            // LIMIT 1` with no ordering, and which LLM actually ran was whatever
            // the database happened to return first.
            //
            // The first provider configured becomes the active one because
            // otherwise nothing would be; any later one is added inactive and
            // has to be chosen deliberately.
            $existing = (int) db()->query('SELECT COUNT(*) FROM ai_settings')->fetchColumn();
            $stmt = db()->prepare(
                'INSERT INTO ai_settings (provider, api_key, model, is_active) VALUES (?, ?, ?, ?)'
            );
            $stmt->execute([$provider, opnmgr_encrypt($api_key), $model, $existing === 0 ? 1 : 0]);
            $message = $existing === 0
                ? 'AI provider added and selected for analysis.'
                : 'AI provider added. Select it above to use it for analysis.';
        }
        $message_type = 'success';
    }
    
    if ($csrfOk && isset($_POST['toggle_ai'])) {
        // Enabling AI means customer configuration leaves the building, so it
        // is an explicit acknowledgement rather than a bare toggle.
        $enable = !empty($_POST['ai_enabled']) ? '1' : '0';
        if ($enable === '1' && empty($_POST['ack_disclosure'])) {
            $message = 'Confirm you have read what is transmitted before enabling AI.';
            $message_type = 'warning';
        } else {
            db()->prepare('INSERT INTO settings (`name`,`value`) VALUES ("ai_enabled", ?)
                           ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)')->execute([$enable]);
            audit_log('ai.toggle', [
                'message'  => $enable === '1' ? 'AI analysis enabled' : 'AI analysis disabled',
                'metadata' => ['enabled' => $enable],
            ]);
            $message = $enable === '1'
                ? 'AI analysis enabled. Configurations are redacted before transmission.'
                : 'AI analysis disabled. Nothing is sent to any external provider.';
            $message_type = 'success';
        }
    }

    if ($csrfOk && isset($_POST['save_ollama_network'])) {
        // Off by default: the Ollama endpoint goes through the integrations SSRF guard, which refuses loopback,
        // private and other internal addresses unless this is on (link-local and cloud metadata stay refused).
        $allow = !empty($_POST['ai_ollama_allow_private']) ? '1' : '0';
        save_setting('ai_ollama_allow_private', $allow);
        $message = $allow === '1'
            ? 'A private-network Ollama endpoint is allowed (loopback, LAN and other internal addresses, plain http included).'
            : 'Only a public https Ollama endpoint is allowed.';
        $message_type = 'success';
    }

    if ($csrfOk && isset($_POST['edit_provider'])) {
        // Editing a provider means replacing its key. The model is chosen in the
        // list at the top of the page, which spans every configured provider, so
        // carrying a model field here as well gave two places to set one value -
        // and the modal's copy silently won.
        $provider_id = (int) ($_POST['provider_id'] ?? 0);
        $api_key = trim((string) ($_POST['api_key'] ?? ''));

        if ($api_key === '') {
            $message = "No new key entered - the stored key is unchanged.";
            $message_type = 'info';
        } elseif (!opnmgr_crypto_available()) {
            $message = opnmgr_crypto_status()['message'];
            $message_type = 'danger';
        } else {
            $stmt = db()->prepare("UPDATE ai_settings SET api_key = ?, updated_at = NOW() WHERE id = ?");
            $stmt->execute([opnmgr_encrypt($api_key), $provider_id]);
            $message = "API key updated successfully!";
            $message_type = 'success';
        }
    }

    if ($csrfOk && isset($_POST['delete_provider'])) {
        $stmt = db()->prepare("DELETE FROM ai_settings WHERE id = ?");
        $stmt->execute([$_POST['provider_id']]);
        $message = "Provider deleted successfully!";
        $message_type = 'success';
    }
    

    if ($csrfOk && isset($_POST['set_default_provider'])) {
        // "<provider row id>::<model id>" - the list spans providers, so the one
        // control carries both decisions. A model id may itself contain colons,
        // so split on the first separator only.
        $choice = (string) ($_POST['llm'] ?? '');
        [$chosen_id, $chosen_model] = array_pad(explode('::', $choice, 2), 2, '');
        $provider_id = (int) ($chosen_id !== '' ? $chosen_id : ($_POST['provider_id'] ?? 0));
        // Deactivate all providers
        db()->query("UPDATE ai_settings SET is_active = FALSE");
        // Activate only the selected one
        $stmt = db()->prepare("UPDATE ai_settings SET is_active = TRUE WHERE id = ?");
        $stmt->execute([$provider_id]);

        // The model is chosen by the second dropdown beside the provider. Picking
        // a provider and picking which of its models to run are two decisions,
        // and making the second one reachable only through the Edit modal meant
        // the page appeared to offer one choice where it holds two.
        $model = trim($chosen_model !== '' ? $chosen_model : (string) ($_POST['model'] ?? ''));
        if ($model !== '') {
            $stmt = db()->prepare("UPDATE ai_settings SET model = ? WHERE id = ?");
            $stmt->execute([$model, $provider_id]);
        }
        $message = "AI provider and model updated successfully!";
        $message_type = 'success';
    }
}

// Get all configured providers
$providers = db()->query("SELECT * FROM ai_settings ORDER BY created_at DESC")->fetchAll();

// What each model has actually consumed here. The provider reports its usage on
// every response; until v3.69.7 it was decoded and discarded, so scans that ran
// before then have no figures and are shown as having none rather than as zero.
$measured = [];
try {
    $rows = db()->query(
        'SELECT model, COUNT(*) AS scans, AVG(total_tokens) AS avg_tokens,
                AVG(scan_duration) AS avg_seconds
         FROM ai_scan_reports
         WHERE total_tokens IS NOT NULL
         GROUP BY model'
    )->fetchAll();
    foreach ($rows as $row) {
        $measured[$row['model']] = [
            'scans'       => (int) $row['scans'],
            'avg_tokens'  => (int) round((float) $row['avg_tokens']),
            'avg_seconds' => (int) round((float) $row['avg_seconds']),
        ];
    }
} catch (Throwable $e) {
    $measured = [];
}

// Available AI providers, their suggested models, and how to discover the rest.
//
// This was a flat list of model ids that went stale where it stood: it still
// offered gpt-4, claude-3-opus-20240229 and gemini-pro long after those stopped
// being the ones anybody would choose, and offered no way to pick anything else.
// A hardcoded catalogue in a self-hosted product is guaranteed to be wrong
// eventually, so there are three ways to choose a model now:
//
//   1. suggestions  - a short curated list with a note on why you would pick it,
//                     a quality rating out of five for firewall config review, and
//                     a relative cost band
//   2. discovery    - "Fetch from provider" asks the provider's own API what it
//                     currently serves, which is always more current than this file
//   3. free text    - any model id can be typed, so a release on the provider's
//                     side never needs a release here
//
// 'suggested' marks the default choice for a firewall configuration review:
// enough reasoning to reason about a rule set, without paying for the top tier.
//
// 'stars' rates a model for this specific job - reasoning over a rule set - and
// not in general: a fast cheap model can be excellent at other work and still
// miss the interaction between two rules. 'cost' is a relative band, not a price.
//
// It is deliberately a band. Per-token prices differ by account and change
// without this file changing, so a dollar figure written here would be wrong for
// somebody and would go stale for everybody - the same trap the model list fell
// into twice. Every scan now records the tokens the provider reported, so the
// figure shown under "measured on this installation" is the real one, and it
// comes from your own scans rather than from this table.
//
// A model with no rating is listed as unrated rather than guessed at.
$available_providers = [
    'openai' => [
        'name' => 'OpenAI',
        'icon' => 'fa-brain',
        'discoverable' => true,
        'models' => [
            ['id' => 'gpt-5.5',      'stars' => 5, 'cost' => '$$$',  'note' => 'strong reasoning for rule-set review', 'suggested' => true],
            ['id' => 'gpt-6-astra',  'stars' => null, 'cost' => null, 'note' => 'newest family - not yet rated here, try it and compare'],
            ['id' => 'gpt-5.5-pro',  'stars' => 5, 'cost' => '$$$$', 'note' => 'top tier, slowest and dearest'],
            ['id' => 'gpt-5.4',      'stars' => 4, 'cost' => '$$$',  'note' => 'previous generation, still strong'],
            ['id' => 'gpt-5.4-mini', 'stars' => 3, 'cost' => '$$',   'note' => 'cheaper, for frequent scans'],
            ['id' => 'gpt-4o',       'stars' => 2, 'cost' => '$$',   'note' => 'older generation'],
            ['id' => 'gpt-4-turbo',  'stars' => 2, 'cost' => '$$',   'note' => 'older, 4096 output tokens'],
        ],
        'hint' => 'This list is a snapshot and your account may serve newer or fewer '
                . 'models than it names - "Fetch from provider" is always authoritative.',
    ],
    'anthropic' => [
        'name' => 'Anthropic (Claude)',
        'icon' => 'fa-robot',
        'discoverable' => true,
        'models' => [
            ['id' => 'claude-opus-5',    'stars' => 5, 'cost' => '$$$$', 'note' => '1M context - strongest reasoning for config review', 'suggested' => true],
            ['id' => 'claude-sonnet-5',  'stars' => 4, 'cost' => '$$$',  'note' => '1M context - cheaper, still strong'],
            ['id' => 'claude-haiku-4-5', 'stars' => 3, 'cost' => '$',    'note' => '200K context - cheapest, for frequent scans'],
            ['id' => 'claude-opus-4-8',  'stars' => 4, 'cost' => '$$$$', 'note' => 'previous generation'],
            ['id' => 'claude-sonnet-4-6','stars' => 3, 'cost' => '$$',   'note' => 'previous generation'],
        ],
        'hint' => 'Model ids carry no date suffix.',
    ],
    'google' => [
        'name' => 'Google (Gemini)',
        'icon' => 'fa-google',
        'discoverable' => false,
        'models' => [
            ['id' => 'gemini-2.5-pro',   'stars' => 4, 'cost' => '$$$', 'note' => 'strongest reasoning', 'suggested' => true],
            ['id' => 'gemini-2.0-flash', 'stars' => 3, 'cost' => '$',   'note' => 'cheaper, for frequent scans'],
            ['id' => 'gemini-pro',       'stars' => 2, 'cost' => '$$',  'note' => 'older generation'],
        ],
        'hint' => 'Check ai.google.dev for the current model ids and enter one below.',
    ],
    'azure' => [
        'name' => 'Azure OpenAI',
        'icon' => 'fa-cloud',
        'discoverable' => false,
        'models' => [
            ['id' => 'gpt-4', 'note' => 'deployment name, not model name'],
            ['id' => 'gpt-35-turbo', 'note' => 'deployment name, not model name'],
        ],
        'hint' => 'Azure uses your deployment name, which is whatever you called it '
                . 'in the portal - type it below rather than picking from this list.',
    ],
    'ollama' => [
        'name' => 'Ollama (Local)',
        'icon' => 'fa-server',
        'discoverable' => true,
        'models' => [
            ['id' => 'llama3', 'note' => 'general purpose'],
            ['id' => 'mistral', 'note' => 'smaller, faster'],
        ],
        'hint' => 'Nothing leaves your network with Ollama. "Fetch from provider" '
                . 'lists what you have actually pulled.',
    ],
];
?>
<?php include __DIR__ . '/inc/header.php'; ?>

<link rel="stylesheet" href="/assets/css/pages/ai_settings.css?v=<?= rawurlencode(APP_VERSION) ?>">
<?php $disclosure = ai_disclosure(); $aiOn = ai_enabled(); ?>
<div class="ai-container">
<div class="page-header">
  <h1>AI settings</h1>
  <div class="page-actions">
    <button type="button" class="btn btn-primary" id="addProviderBtn">
      <i class="fa fa-plus me-2"></i> Add AI Provider
    </button>
  </div>
  <p class="page-description">Optional AI review of firewall configurations and logs: what is sent, which provider and model run it, and the keys they use.</p>
</div>
<div class="card mb-3 ai-disclosure<?php echo $aiOn ? ' is-on' : ''; ?>">
    <div class="card-header py-2 d-flex justify-content-between align-items-center">
        <strong class="small"><i class="fa fa-shield-halved me-1"></i>What is transmitted externally</strong>
        <span class="status-badge tone-<?php echo $aiOn ? 'warning' : 'secondary'; ?>">
            AI is <?php echo $aiOn ? 'ENABLED' : 'disabled'; ?></span>
    </div>
    <div class="card-body">
        <p class="small mb-3">
            AI features are optional. Configuration search, security checks, health monitoring,
            update management, drift detection, alerting and backups all work with AI switched off.
            <?php if ($disclosure['provider']): ?>
                Analysis currently goes to <strong><?php echo htmlspecialchars($disclosure['provider']); ?></strong><?php
                if ($disclosure['model']): ?> (<?php echo htmlspecialchars($disclosure['model']); ?>)<?php endif; ?>.
            <?php endif; ?>
        </p>
        <div class="row">
            <div class="col-md-6">
                <div class="small fw-bold text-warning">Sent to the provider</div>
                <ul class="small mb-0">
                    <?php foreach ($disclosure['sent'] as $item): ?>
                        <li><?php echo htmlspecialchars($item); ?></li>
                    <?php endforeach; ?>
                </ul>
            </div>
            <div class="col-md-6">
                <div class="small fw-bold text-success">Never sent &mdash; removed before transmission</div>
                <ul class="small mb-0">
                    <?php foreach ($disclosure['never_sent'] as $item): ?>
                        <li><?php echo htmlspecialchars($item); ?></li>
                    <?php endforeach; ?>
                </ul>
            </div>
        </div>
        <form method="post" class="mt-3 d-flex align-items-center gap-3 flex-wrap">
            <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">
            <div class="form-check">
                <input class="form-check-input" type="checkbox" name="ai_enabled" id="aiEnabled"
                       value="1" <?php echo $aiOn ? 'checked' : ''; ?>>
                <label class="form-check-label small" for="aiEnabled">Enable AI analysis</label>
            </div>
            <div class="form-check">
                <input class="form-check-input" type="checkbox" name="ack_disclosure" id="ackDisc" value="1">
                <label class="form-check-label small" for="ackDisc">I have read what is transmitted</label>
            </div>
            <button class="btn btn-sm btn-primary" name="toggle_ai">Save</button>
        </form>
        <div class="small text-muted mt-2">
            Redaction is applied to every configuration regardless of this setting and cannot be turned off.
        </div>
    </div>
</div>

    <?php if ($message): ?>
        <div class="alert alert-<?= $message_type ?>">
            <i class="fa fa-check-circle me-2"></i> <?= htmlspecialchars($message) ?>
        </div>
    <?php endif; ?>
    
    <div class="ai-card">
        <h2 class="section-title"><i class="fa fa-brain me-2"></i> AI Provider Configuration</h2>
        
        <div class="info-box">
            <strong><i class="fa fa-info-circle me-2"></i> About AI Scanning</strong>
            <p class="mt-2 mb-0">
                Configure AI providers to automatically analyze firewall configurations, identify security concerns,
                and provide recommendations. AI scanning can help detect misconfigurations, suggest improvements,
                and generate comprehensive security reports.
            </p>
            <?php
            $active_provider = null;
            foreach ($providers as $p) {
                if ($p['is_active']) {
                    $active_provider = $p;
                    break;
                }
            }
            ?>
            <?php
            // Which LLM actually runs was decided by a "Set as Default" button on
            // whichever provider card you scrolled to, and with more than one
            // configured it was not obvious - or, before the insert was fixed,
            // reliable - which one that was. It is one control, stated plainly,
            // at the top of the page.
            ?>
            <?php
            // One list, every configured provider.
            //
            // The control was two dropdowns, provider then model, which made the
            // provider a decision you had to make before you could see what it
            // offered. With an OpenAI key and a Claude key configured, the thing
            // actually being chosen is a model - the provider follows from it.
            // So the models of every configured provider are in one list, grouped
            // by provider, and picking one selects both. With a single provider
            // configured the list is simply that provider's models.
            $selectable = [];
            foreach ($providers as $p) {
                $catalogue = $available_providers[$p['provider']]['models'] ?? [];
                $ids = [];
                foreach ($catalogue as $m) { $ids[$m['id']] = $m; }
                // The model in use is always offered, even if the catalogue has
                // never heard of it.
                if (!isset($ids[$p['model']])) {
                    $ids[$p['model']] = ['id' => $p['model'], 'stars' => null, 'cost' => null, 'note' => ''];
                }
                $selectable[] = [
                    'row'    => $p,
                    'label'  => $available_providers[$p['provider']]['name'] ?? ucfirst($p['provider']),
                    'models' => array_values($ids),
                ];
            }
            ?>
            <?php if ($active_provider): ?>
                <div class="llm-picker">
                    <form method="POST">
                        <input type="hidden" name="csrf" value="<?= htmlspecialchars(csrf_token()) ?>">
                        <div class="d-flex gap-2 align-items-center flex-wrap">
                            <label for="active_llm" class="m-0 fw-semibold text-nowrap">
                                <i class="fa fa-wand-magic-sparkles me-1 text-success"></i>
                                LLM used for analysis:
                            </label>
                            <select name="llm" id="active_llm" class="form-select llm-select">
                                <?php foreach ($selectable as $group): ?>
                                    <optgroup label="<?= htmlspecialchars($group['label']) ?>">
                                        <?php foreach ($group['models'] as $m): ?>
                                            <?php
                                            $value = $group['row']['id'] . '::' . $m['id'];
                                            $current = $group['row']['is_active'] && $group['row']['model'] === $m['id'];
                                            $stars = !empty($m['stars'])
                                                ? str_repeat('*', (int) $m['stars']) . str_repeat('.', 5 - (int) $m['stars'])
                                                : 'unrated';
                                            ?>
                                            <option value="<?= htmlspecialchars($value) ?>" <?= $current ? 'selected' : '' ?>>
                                                <?= htmlspecialchars($m['id']) ?>
                                                &nbsp;<?= htmlspecialchars($stars) ?>
                                                <?= !empty($m['cost']) ? '&nbsp;' . htmlspecialchars($m['cost']) : '' ?>
                                                <?= !empty($m['suggested']) ? ' - recommended' : '' ?>
                                            </option>
                                        <?php endforeach; ?>
                                    </optgroup>
                                <?php endforeach; ?>
                            </select>
                            <button type="button" id="active_fetch_btn" class="btn btn-secondary btn-sm"
                                    title="Ask every configured provider which models it currently serves">
                                <i class="fa fa-rotate me-1"></i> Fetch from provider
                            </button>
                            <button type="submit" name="set_default_provider" class="btn btn-success btn-sm">
                                <i class="fa fa-check-circle me-1"></i> Use this
                            </button>
                            <span id="active_model_hint" class="text-muted text-sm w-100" role="status"></span>
                        </div>

                        <?php // The ratings sit with the control they inform. ?>
                        <table class="table table-sm llm-table">
                            <thead>
                                <tr>
                                    <th scope="col" class="w-4"><span class="visually-hidden">Use</span></th>
                                    <?php if (count($selectable) > 1): ?>
                                        <th scope="col" class="w-12">Provider</th>
                                    <?php endif; ?>
                                    <th scope="col" class="w-22">Model</th>
                                    <th scope="col" class="w-14" title="Rated for reasoning over a firewall rule set, not in general">For config review</th>
                                    <th scope="col" class="w-8" title="Relative band, not a price - see the note below">Cost</th>
                                    <th scope="col" class="w-20">Measured here</th>
                                    <th scope="col">Why you would pick it</th>
                                </tr>
                            </thead>
                            <tbody>
                            <?php foreach ($selectable as $group): ?>
                                <?php foreach ($group['models'] as $m): ?>
                                    <?php
                                    $value = $group['row']['id'] . '::' . $m['id'];
                                    $is_current = $group['row']['is_active'] && $group['row']['model'] === $m['id'];
                                    $seen = $measured[$m['id']] ?? null;
                                    ?>
                                    <tr<?= $is_current ? ' class="is-current"' : '' ?>>
                                        <td>
                                            <?php // Same name as the dropdown: the table is the selector too. ?>
                                            <input type="radio" name="llm" value="<?= htmlspecialchars($value) ?>"
                                                   <?= $is_current ? 'checked' : '' ?>
                                                   aria-label="Use <?= htmlspecialchars($m['id']) ?>">
                                        </td>
                                        <?php if (count($selectable) > 1): ?>
                                            <td class="text-muted"><?= htmlspecialchars($group['label']) ?></td>
                                        <?php endif; ?>
                                        <td>
                                            <strong><?= htmlspecialchars($m['id']) ?></strong>
                                            <?php if ($is_current): ?>
                                                <span class="text-success text-xs"> &mdash; in use</span>
                                            <?php elseif (!empty($m['suggested'])): ?>
                                                <span class="text-info text-xs"> &mdash; recommended</span>
                                            <?php endif; ?>
                                        </td>
                                        <td>
                                            <?php if (!empty($m['stars'])): ?>
                                                <span class="llm-stars"
                                                      title="<?= (int)$m['stars'] ?> out of 5 for firewall config review">
                                                    <?= str_repeat('&#9733;', (int) $m['stars']) ?><span class="text-muted"><?= str_repeat('&#9734;', 5 - (int) $m['stars']) ?></span>
                                                </span>
                                            <?php else: ?>
                                                <span class="text-muted" title="Not rated here - run it and compare">unrated</span>
                                            <?php endif; ?>
                                        </td>
                                        <td><?= !empty($m['cost']) ? htmlspecialchars($m['cost']) : '<span class="text-muted">&mdash;</span>' ?></td>
                                        <td>
                                            <?php if ($seen): ?>
                                                <?= number_format($seen['avg_tokens']) ?> tokens/scan
                                                <span class="text-muted">(<?= $seen['scans'] ?> scan<?= $seen['scans'] === 1 ? '' : 's' ?>, <?= $seen['avg_seconds'] ?>s)</span>
                                            <?php else: ?>
                                                <span class="text-muted">not run here yet</span>
                                            <?php endif; ?>
                                        </td>
                                        <td class="text-muted"><?= htmlspecialchars($m['note'] ?? '') ?></td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endforeach; ?>
                            </tbody>
                        </table>
                    </form>
                    <small class="text-muted d-block mt-2">
                        Stars rate a model for reasoning over a rule set, not in general, and are
                        this project's judgement rather than a benchmark. Cost is a relative band:
                        per-token prices differ by account and change without this page changing,
                        so no figure is quoted. &ldquo;Measured here&rdquo; is your own scan history
                        and is the only number on this row that is not an opinion.
                    </small>
                    <?php if (count($selectable) === 1): ?>
                        <small class="text-muted d-block mt-1">
                            Add another provider and its models appear in this list too.
                        </small>
                    <?php endif; ?>
                </div>
            <?php else: ?>
                <p class="mt-2 mb-0 pt-2 border-top-subtle text-warning">
                    <i class="fa fa-exclamation-triangle"></i>
                    <strong>No default provider set.</strong> Click "Set as Default" on a provider below.
                </p>
            <?php endif; ?>
        </div>
        
        <h3>Configured Providers</h3>
        <div class="providers-grid">
            <?php foreach ($providers as $provider): ?>
                <div class="provider-card <?= $provider['is_active'] ? 'active' : 'inactive' ?>">
                    <div class="provider-header">
                        <i class="fa <?= $available_providers[$provider['provider']]['icon'] ?? 'fa-brain' ?> provider-icon"></i>
                        <div>
                            <div class="provider-name"><?= htmlspecialchars($available_providers[$provider['provider']]['name'] ?? ucfirst($provider['provider'])) ?></div>
                            <div class="provider-model">Model: <?= htmlspecialchars($provider['model']) ?></div>
                        </div>
                    </div>
                    <div class="api-key-display">
                        <?php // Masked: the stored key is never sent to the browser. ?>
                        <?= htmlspecialchars(opnmgr_mask_secret(opnmgr_decrypt($provider['api_key']) ?? '')) ?>
                    </div>
                    <span class="provider-status status-<?= $provider['is_active'] ? 'active' : 'inactive' ?>">
                        <?= $provider['is_active'] ? 'DEFAULT PROVIDER' : 'INACTIVE' ?>
                    </span>
                    <div class="provider-actions">
                        <?php if (!$provider['is_active']): ?>
                            <form method="POST" class="d-inline">
                                <input type="hidden" name="csrf" value="<?= htmlspecialchars(csrf_token()) ?>">
                                <input type="hidden" name="provider_id" value="<?= $provider['id'] ?>">
                                <button type="submit" name="set_default_provider" class="btn btn-success">
                                    <i class="fa fa-check-circle me-1"></i> Set as Default
                                </button>
                            </form>
                        <?php else: ?>
                            <button class="btn btn-success" disabled>
                                <i class="fa fa-check-circle me-1"></i> Currently Active
                            </button>
                        <?php endif; ?>
                        <?php
                        // The row minus its secret. json_encode($provider) put the
                        // stored ciphertext in the page source of every render, and
                        // showEditModal() then loaded it into the API key field: a
                        // save that only meant to change the model re-encrypted the
                        // ciphertext, leaving a double-wrapped key that decrypts to
                        // an enc:v1: blob and authenticates as nothing.
                        $provider_js = $provider;
                        unset($provider_js['api_key']);
                        ?>
                        <button type="button" data-edit-provider="<?= htmlspecialchars(json_encode($provider_js, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT), ENT_QUOTES) ?>" class="btn btn-primary">
                            <i class="fa fa-edit me-1"></i> Edit
                        </button>
                        <form method="POST" class="d-inline" data-confirm="Delete this provider?">
                            <input type="hidden" name="csrf" value="<?= htmlspecialchars(csrf_token()) ?>">
                            <input type="hidden" name="provider_id" value="<?= $provider['id'] ?>">
                            <button type="submit" name="delete_provider" class="btn btn-danger">
                                <i class="fa fa-trash me-1"></i> Delete
                            </button>
                        </form>
                    </div>
                </div>
            <?php endforeach; ?>
            
            <?php if (empty($providers)): ?>
                <div class="providers-empty">
                    <i class="fa fa-brain icon-xl mb-3"></i>
                    <p>No AI providers configured yet.</p>
                    <p>Click "Add AI Provider" to get started with AI-powered config scanning.</p>
                </div>
            <?php endif; ?>
        </div>
    </div>
    
    <div class="ai-card">
        <h2 class="section-title"><i class="fa fa-book me-2"></i> Provider Documentation</h2>
        <div class="provider-docs">
            <div class="provider-doc">
                <h3>OpenAI</h3>
                <p class="text-sm text-muted">Get API key: <a href="https://platform.openai.com/api-keys" target="_blank">platform.openai.com</a></p>
            </div>
            <div class="provider-doc">
                <h3>Anthropic Claude</h3>
                <p class="text-sm text-muted">Get API key: <a href="https://console.anthropic.com/" target="_blank">console.anthropic.com</a></p>
            </div>
            <div class="provider-doc">
                <h3>Google Gemini</h3>
                <p class="text-sm text-muted">Get API key: <a href="https://makersuite.google.com/app/apikey" target="_blank">makersuite.google.com</a></p>
            </div>
            <div class="provider-doc">
                <h3>Ollama (Local)</h3>
                <p class="text-sm text-muted">Self-hosted: <a href="https://ollama.ai/" target="_blank" rel="noopener noreferrer">ollama.ai</a>.
                    Enter the server's URL (for example <code>http://ollama.lan:11434</code>) in the API key field.</p>
                <form method="post" class="d-flex align-items-center gap-2 flex-wrap">
                    <input type="hidden" name="csrf" value="<?= htmlspecialchars(csrf_token()) ?>">
                    <div class="form-check">
                        <input class="form-check-input" type="checkbox" name="ai_ollama_allow_private" id="ollamaPrivate" value="1"<?= ai_ollama_allow_private() ? ' checked' : '' ?>>
                        <label class="form-check-label small" for="ollamaPrivate">Allow a private-network Ollama endpoint</label>
                    </div>
                    <button class="btn btn-sm btn-secondary" name="save_ollama_network" value="1">Save</button>
                </form>
                <p class="text-sm text-muted mb-0">Off: only a public https server. On: this machine, the LAN and other internal addresses, plain http included. Link-local and cloud metadata addresses are always refused.</p>
            </div>
        </div>
    </div>
</div>

<!-- Add Provider Modal -->
<div id="addModal" class="modal ai-modal" role="dialog" aria-modal="true" aria-labelledby="addModal-title">
    <div class="modal-content">
        <div class="modal-header">
            <button type="button" class="close-modal" data-close-modal="addModal" aria-label="Close">&times;</button>
            <h3 id="addModal-title">Add AI Provider</h3>
        </div>
        <form method="POST">
            <input type="hidden" name="csrf" value="<?= htmlspecialchars(csrf_token()) ?>">
            <div class="form-group">
                <label>Provider *</label>
                <select aria-label="Provider" name="provider" id="add_provider_select" class="form-control" required>
                    <option value="">Select Provider</option>
                    <?php foreach ($available_providers as $key => $provider): ?>
                        <option value="<?= $key ?>"><?= htmlspecialchars($provider['name']) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="form-group">
                <label for="model_select">Model *</label>
                <select id="model_select" class="form-control">
                    <option value="">Select provider first</option>
                </select>
                <div class="d-flex gap-2 align-items-center mt-2">
                    <button type="button" class="btn btn-secondary btn-sm" id="fetch_models_btn" disabled>
                        <i class="fa fa-rotate me-1"></i> Fetch from provider
                    </button>
                    <small id="model_hint" class="text-muted" role="status"></small>
                </div>
                <?php // Free text so a model released tomorrow needs no code change. ?>
                <input type="text" name="model" id="model_input" class="form-control mt-2"
                       required
                       placeholder="Model id - pick above, fetch, or type one">
                <small class="text-muted d-block mt-1">
                    The list is a starting point. Any model id the provider accepts will work.
                </small>
            </div>
            <div class="form-group">
                <label>API Key *</label>
                <input type="password" name="api_key" aria-label="API Key" class="form-control" required
                       autocomplete="new-password" spellcheck="false" placeholder="sk-...">
                <small class="text-muted d-block mt-1">
                    Your API key is stored securely and never shared.
                </small>
            </div>
            <button type="submit" name="save_ai_provider" class="btn btn-primary">
                <i class="fa fa-save me-2"></i> Save Provider
            </button>
        </form>
    </div>
</div>

<!-- Edit Provider Modal -->
<div id="editModal" class="modal ai-modal" role="dialog" aria-modal="true" aria-labelledby="editModal-title">
    <div class="modal-content">
        <div class="modal-header">
            <button type="button" class="close-modal" data-close-modal="editModal" aria-label="Close">&times;</button>
            <h3 id="editModal-title">Edit AI Provider</h3>
        </div>
        <form method="POST">
            <input type="hidden" name="csrf" value="<?= htmlspecialchars(csrf_token()) ?>">
            <input type="hidden" name="provider_id" id="edit_provider_id">
            <div class="form-group">
                <label for="edit_provider_name">Provider</label>
                <input type="text" id="edit_provider_name" class="form-control" readonly>
            </div>
            <?php
            // The key, and nothing else. The model is chosen in the list at the
            // top of the page, which spans every configured provider; a second
            // model field here meant two controls for one value.
            ?>
            <div class="form-group">
                <label for="edit_api_key">API Key</label>
                <input type="password" name="api_key" id="edit_api_key" class="form-control"
                       autocomplete="new-password" spellcheck="false"
                       placeholder="Paste a new key to replace the stored one">
                <small class="text-muted d-block mt-1">
                    Stored encrypted. Leave blank to close without changing it.
                    The model is chosen in &ldquo;LLM used for analysis&rdquo; above.
                </small>
            </div>
            <button type="submit" name="edit_provider" class="btn btn-primary">
                <i class="fa fa-save me-2"></i> Replace key
            </button>
        </form>
    </div>
</div>

<script nonce="<?= csp_nonce() ?>">
const providerModels = <?= json_encode($available_providers, JSON_UNESCAPED_SLASHES) ?>;
// The rows that exist, so the model dropdown beside the provider can be filled
// from the catalogue for whichever provider is selected.
const configuredProviders = <?= json_encode(array_map(static function (array $row): array {
    return ['id' => (int)$row['id'], 'provider' => $row['provider'], 'model' => $row['model']];
}, $providers), JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP) ?>;
const csrfToken = '<?= htmlspecialchars(csrf_token(), ENT_QUOTES) ?>';

// The list is rendered server side now - one group per configured provider, with
// each model's rating already in its label - so there is no client-side builder
// to keep in step with it. Selecting a row's radio mirrors into the dropdown so
// the two controls cannot disagree about what is about to be submitted.
document.addEventListener('DOMContentLoaded', () => {
    const select = document.getElementById('active_llm');
    if (!select) { return; }
    select.addEventListener('change', () => {
        const radio = document.querySelector('input[type=radio][name="llm"][value="'
            + CSS.escape(select.value) + '"]');
        if (radio) { radio.checked = true; }
    });
});

// The two provider dialogs: focus moves into the dialog on open and back to the opener on close; Escape closes.
let aiModalOpener = null;
function openAiModal(modalId) {
    aiModalOpener = document.activeElement;
    const modal = document.getElementById(modalId);
    modal.style.display = 'block';
    const first = modal.querySelector('input:not([type="hidden"]), select, textarea');
    if (first) { first.focus(); }
}

function showAddModal() {
    openAiModal('addModal');
}

function closeModal(modalId) {
    document.getElementById(modalId).style.display = 'none';
    if (aiModalOpener && document.contains(aiModalOpener)) { aiModalOpener.focus(); }
    aiModalOpener = null;
}

document.addEventListener('keydown', function (e) {
    if (e.key !== 'Escape') { return; }
    ['addModal', 'editModal'].forEach(function (id) {
        if (document.getElementById(id).style.display === 'block') { closeModal(id); }
    });
});

// The catalogue is a suggestion, not a constraint: the select fills the free-text
// field, "Fetch from provider" replaces the suggestions with what the provider
// actually serves, and either can be overtyped.
function updateModels(select) {
    const provider = select.value;
    const modelSelect = document.getElementById('model_select');
    const hint = document.getElementById('model_hint');
    const fetchBtn = document.getElementById('fetch_models_btn');

    modelSelect.innerHTML = '<option value="">Select a model</option>';
    hint.textContent = '';
    fetchBtn.disabled = true;

    if (!provider || !providerModels[provider]) {
        return;
    }

    const entry = providerModels[provider];
    const group = document.createElement('optgroup');
    group.label = 'Suggested';

    (entry.models || []).forEach(model => {
        const option = document.createElement('option');
        option.value = model.id;
        option.textContent = model.id
            + (model.suggested ? '  - recommended' : '')
            + (model.note ? '  (' + model.note + ')' : '');
        if (model.suggested) {
            option.selected = true;
            document.getElementById('model_input').value = model.id;
        }
        group.appendChild(option);
    });
    modelSelect.appendChild(group);

    hint.textContent = entry.hint || '';
    fetchBtn.disabled = !entry.discoverable;
    if (!entry.discoverable) {
        fetchBtn.title = 'This provider does not publish a model list';
    }
}

function onModelPicked(select) {
    if (select.value) {
        document.getElementById('model_input').value = select.value;
    }
}

function fetchModels() {
    const provider = document.querySelector('select[name="provider"]').value;
    const btn = document.getElementById('fetch_models_btn');
    const hint = document.getElementById('model_hint');
    if (!provider) { return; }

    const original = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<i class="fa fa-spinner fa-spin me-1" aria-hidden="true"></i> Fetching...';
    hint.textContent = '';

    fetch('/api/ai_models.php', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Accept': 'application/json',
                   'X-CSRF-Token': csrfToken },
        body: JSON.stringify({ provider: provider, csrf: csrfToken })
    })
    .then(r => r.status === 401
        ? Promise.reject(new Error('Your session has expired. Sign in again.'))
        : r.json())
    .then(data => {
        if (!data.success) {
            hint.textContent = data.error || 'Could not list models.';
            return;
        }
        const select = document.getElementById('model_select');
        const group = document.createElement('optgroup');
        group.label = 'Available from provider (' + data.count + ')';
        data.models.forEach(id => {
            const o = document.createElement('option');
            o.value = id; o.textContent = id;
            group.appendChild(o);
        });
        select.appendChild(group);
        hint.textContent = data.count + ' model(s) returned by the provider.';
    })
    .catch(err => { hint.textContent = err.message || 'Could not reach the provider.'; })
    .finally(() => { btn.disabled = false; btn.innerHTML = original; });
}

// The curated catalogue is a short hand-written list, so the dropdown beside the
// provider only ever offered what this file happened to know about - five OpenAI
// entries, all of them GPT-4 era. Discovery already existed, but only inside the
// Add and Edit modals, which is the one place you are not looking when you want
// to change the model of a provider that is already configured.
function fetchActiveModels() {
    const btn = document.getElementById('active_fetch_btn');
    const hint = document.getElementById('active_model_hint');
    const select = document.getElementById('active_llm');
    const original = btn.innerHTML;

    // The list spans providers, so discovery does too: every configured provider
    // is asked, and each one's results land in its own group. Asking only the
    // active provider would leave the others showing a hand-written catalogue
    // while the one you happened to be using showed the truth.
    const targets = configuredProviders.filter(r => {
        const entry = providerModels[r.provider];
        return !entry || entry.discoverable !== false;
    });
    if (!targets.length) {
        hint.textContent = 'No configured provider publishes a model list.';
        return;
    }

    btn.disabled = true;
    btn.innerHTML = '<i class="fa fa-spinner fa-spin me-1" aria-hidden="true"></i> Fetching...';
    hint.textContent = '';

    Promise.all(targets.map(row =>
        fetch('/api/ai_models.php', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Accept': 'application/json',
                       'X-CSRF-Token': csrfToken },
            body: JSON.stringify({ provider: row.provider, csrf: csrfToken })
        })
        .then(r => r.status === 401
            ? Promise.reject(new Error('Your session has expired. Sign in again.'))
            : r.json())
        .then(data => ({ row: row, data: data }))
        .catch(err => ({ row: row, data: { success: false, error: err.message } }))
    )).then(results => {
        const notes = [];
        results.forEach(({ row, data }) => {
            const name = (providerModels[row.provider] || {}).name || row.provider;
            if (!data.success) {
                notes.push(name + ': ' + (data.error || 'could not list models'));
                return;
            }
            const group = [...select.querySelectorAll('optgroup')]
                .find(g => g.label === name) || select.appendChild(
                    Object.assign(document.createElement('optgroup'), { label: name }));
            const known = new Set([...group.querySelectorAll('option')]
                .map(o => o.value.split('::').slice(1).join('::')));
            let added = 0;
            data.models.forEach(id => {
                if (known.has(id)) { return; }
                const o = document.createElement('option');
                o.value = row.id + '::' + id;
                o.textContent = id + '  unrated';
                group.appendChild(o);
                added++;
            });
            notes.push(name + ': ' + data.count + ' offered, ' + added + ' new');
        });
        hint.textContent = notes.join('  -  ') + '. Pick one and press "Use this".';
    })
    .finally(() => { btn.disabled = false; btn.innerHTML = original; });
}

function showEditModal(provider) {
    // Set provider ID
    document.getElementById('edit_provider_id').value = provider.id;

    // Set provider name (read-only)
    const providerInfo = providerModels[provider.provider];
    document.getElementById('edit_provider_name').value = providerInfo ? providerInfo.name : provider.provider;

    // No model controls here any more: the modal edits the key alone.

    // Left blank deliberately: the stored key is not sent to the browser, and a
    // blank field means "keep the key that is already stored".
    document.getElementById('edit_api_key').value = '';

    // Show modal
    openAiModal('editModal');
}

// Buttons and fields that used to carry inline handlers (the page runs under the strict CSP).
document.getElementById('addProviderBtn').addEventListener('click', () => showAddModal());
document.getElementById('active_fetch_btn')?.addEventListener('click', () => fetchActiveModels());
document.getElementById('add_provider_select').addEventListener('change', function () { updateModels(this); });
document.getElementById('model_select').addEventListener('change', function () { onModelPicked(this); });
document.getElementById('fetch_models_btn').addEventListener('click', () => fetchModels());
document.querySelectorAll('[data-close-modal]').forEach(b => {
    b.addEventListener('click', () => closeModal(b.dataset.closeModal));
});
// Each provider card's Edit button carries its row (without the key) as JSON in data-edit-provider.
document.querySelectorAll('[data-edit-provider]').forEach(b => {
    b.addEventListener('click', () => showEditModal(JSON.parse(b.dataset.editProvider)));
});
// A row's radio in the model table mirrors into the dropdown.
document.addEventListener('change', e => {
    if (e.target.matches('input[type=radio][name="llm"]')) {
        document.getElementById('active_llm').value = e.target.value;
    }
});

window.onclick = function(event) {
    if (event.target.classList.contains('modal')) {
        event.target.style.display = 'none';
    }
}
</script>

<?php include 'inc/footer.php'; ?>
