<?php
/**
 * Branding: product name, theme preset and logo.
 *
 * The logo is processed by inc/branding.php (decoded, checked, scaled and
 * re-encoded as PNG, stored in the database) and served by branding_logo.php.
 * Until 3.84.0 this page overwrote a file in the web root, which failed
 * silently on a correctly-permissioned install and was undone by the next
 * deploy, and it showed fields (login background, favicon, custom CSS) that
 * were never saved. Those are gone.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/branding.php';
require_permission('settings.manage'); // role check, not just login (3.80.1)

$errors = [];
$notice = '';

// Theme presets. The header maps every preset to its dark theme; light mode is
// the user's own toggle.
$themes = [
    'professional-dark' => 'Professional Dark',
    'ocean-blue'        => 'Ocean Blue',
];

function branding_save_setting(string $k, string $v): void {
    db()->prepare('INSERT INTO settings (`name`,`value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)')->execute([$k, $v]);
}

$rows  = db()->query("SELECT `name`,`value` FROM settings WHERE `name` IN ('brand_name', 'theme')")->fetchAll(PDO::FETCH_KEY_PAIR);
$brand = $rows['brand_name'] ?? 'OPNManager';
$theme = isset($themes[$rows['theme'] ?? '']) ? $rows['theme'] : 'professional-dark';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !empty($_POST['save_brand'])) {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $errors[] = 'The form expired. Reload the page and try again.';
    } else {
        $newBrand = trim((string)($_POST['brand'] ?? ''));
        $newTheme = (string)($_POST['theme'] ?? $theme);
        if ($newBrand === '' || mb_strlen($newBrand) > 64) $errors[] = 'The brand name must be 1 to 64 characters.';
        if (!isset($themes[$newTheme])) $errors[] = 'Unknown theme.';

        // Process the logo before saving anything, so a bad file leaves every
        // setting as it was.
        $png = null;
        $file = $_FILES['logo'] ?? null;
        if (!$errors && is_array($file) && (int)($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
            $uploadError = branding_logo_upload_error((int)$file['error']);
            if ($uploadError !== null) {
                $errors[] = $uploadError;
            } else {
                $size = (int)($file['size'] ?? 0);
                $bytes = $size > 0 && $size <= BRANDING_LOGO_MAX_UPLOAD ? @file_get_contents((string)$file['tmp_name']) : '';
                $result = $size > BRANDING_LOGO_MAX_UPLOAD
                    ? ['ok' => false, 'error' => 'The file is larger than 2 MB.']
                    : branding_logo_process($bytes === false ? '' : $bytes);
                if ($result['ok']) { $png = $result['png']; } else { $errors[] = 'Logo not saved: ' . $result['error']; }
            }
        }

        if (!$errors) {
            branding_save_setting('brand_name', $newBrand);
            branding_save_setting('theme', $newTheme);
            $brand = $newBrand;
            $theme = $newTheme;
            $what = [];
            if ($png !== null) {
                branding_logo_store($png);
                $what[] = 'new logo';
            } elseif (!empty($_POST['remove_logo'])) {
                branding_logo_clear();
                $what[] = 'logo removed';
            }
            audit_log('settings.branding', [
                'message'  => 'Branding saved' . ($what ? ' (' . implode(', ', $what) . ')' : ''),
                'metadata' => ['brand_name' => $newBrand, 'theme' => $newTheme, 'logo' => $what[0] ?? 'unchanged'],
            ]);
            header('Location: /branding.php?saved=1');
            exit;
        }
    }
}
if (!empty($_GET['saved'])) $notice = 'Branding saved.';

$logoUrl = branding_logo_url();

require_once __DIR__ . '/inc/header.php';
?>
<link rel="stylesheet" href="/assets/css/pages/branding.css?v=<?= rawurlencode(APP_VERSION) ?>">

<div class="container">
    <div class="page-header"><h1>Branding</h1>
        <p class="page-description">The name and logo shown in the top bar, on the sign-in page and in reports.</p></div>

    <?php if ($notice): ?>
        <div class="alert alert-success" id="branding-notice"><?php echo htmlspecialchars($notice); ?></div>
    <?php endif; ?>
    <?php foreach ($errors as $e): ?>
        <div class="alert alert-danger branding-error"><?php echo htmlspecialchars($e); ?></div>
    <?php endforeach; ?>

    <div class="row">
        <div class="col-md-6">
            <div class="card">
                <div class="card-header"><h2 class="h5 mb-0">Branding settings</h2></div>
                <div class="card-body">
                    <form method="post" enctype="multipart/form-data">
                        <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">
                        <input type="hidden" name="save_brand" value="1">
                        <input type="hidden" name="MAX_FILE_SIZE" value="<?php echo BRANDING_LOGO_MAX_UPLOAD; ?>">

                        <div class="mb-3">
                            <label for="brand" class="form-label">Brand name</label>
                            <input type="text" name="brand" id="brand" class="form-control" maxlength="64" required
                                   value="<?php echo htmlspecialchars($brand); ?>">
                            <small class="text-muted">Shown in the header and the browser tab.</small>
                        </div>

                        <div class="mb-3">
                            <label for="theme" class="form-label">Theme</label>
                            <select name="theme" id="theme" class="form-select">
                                <?php foreach ($themes as $key => $label): ?>
                                    <option value="<?php echo htmlspecialchars($key); ?>" <?php echo $theme === $key ? 'selected' : ''; ?>><?php echo htmlspecialchars($label); ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>

                        <div class="mb-3">
                            <label for="logo" class="form-label">Logo</label>
                            <input type="file" name="logo" id="logo" class="form-control" accept="image/png,image/jpeg,image/gif,image/webp">
                            <small class="text-muted">PNG, JPEG, GIF or WebP, up to 2 MB. It is scaled to fit
                                <?php echo BRANDING_LOGO_MAX_W; ?> &times; <?php echo BRANDING_LOGO_MAX_H; ?> pixels and stored as PNG.
                                SVG is not accepted.</small>
                        </div>

                        <?php if ($logoUrl !== null): ?>
                            <div class="form-check mb-3">
                                <input class="form-check-input" type="checkbox" name="remove_logo" value="1" id="remove_logo">
                                <label class="form-check-label" for="remove_logo">Remove the logo and show the default icon</label>
                            </div>
                        <?php endif; ?>

                        <button type="submit" class="btn btn-primary"><i class="fas fa-save me-2"></i>Save</button>
                    </form>
                </div>
            </div>
        </div>

        <div class="col-md-6">
            <div class="card">
                <div class="card-header"><h2 class="h5 mb-0">Current logo</h2></div>
                <div class="card-body text-center">
                    <?php if ($logoUrl !== null): ?>
                        <img src="<?php echo htmlspecialchars($logoUrl); ?>" alt="Current logo" id="branding-current-logo" class="branding-logo-preview mw-100">
                    <?php else: ?>
                        <p class="text-muted mb-0">No logo; the header shows the default icon.</p>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </div>
</div>

<?php require_once __DIR__ . '/inc/footer.php'; ?>
