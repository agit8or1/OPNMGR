<?php
/**
 * The branding logo upload stores a re-encoded PNG and refuses anything else.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/branding_logo_test.php
 *
 * Before 3.84.0 branding.php moved the upload over assets/img/logo.png in the
 * web root: it failed silently where the web server cannot write there, the
 * next deploy undid it, the browser's claimed type was trusted, SVG was
 * accepted, and success was reported either way. This suite drives the real
 * branding.php, branding_logo.php and header against the test database.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/branding.php';

$tmp = sys_get_temp_dir() . '/opnmgr-branding-test-' . getmypid();
@mkdir($tmp, 0700, true);
$made = [];
$saved = db()->query("SELECT `name`, `value` FROM settings WHERE `name` IN ('brand_name', 'theme', 'logo', '" . BRANDING_LOGO_SETTING . "')")->fetchAll(PDO::FETCH_KEY_PAIR);
$shipped = md5_file(TEST_ROOT . '/assets/img/logo.png');
register_shutdown_function(function () use (&$made, $saved, $tmp) {
    foreach ($made as $id) { try { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$id]); } catch (Throwable $e) {} }
    db()->exec("DELETE FROM settings WHERE `name` IN ('brand_name', 'theme', 'logo', '" . BRANDING_LOGO_SETTING . "')");
    foreach ($saved as $k => $v) db()->prepare('INSERT INTO settings (`name`, `value`) VALUES (?, ?)')->execute([$k, $v]);
    exec('rm -rf ' . escapeshellarg($tmp));
});

function img(string $type, int $w, int $h): string {
    $im = imagecreatetruecolor($w, $h);
    imagefill($im, 0, 0, imagecolorallocate($im, 30, 120, 200));
    ob_start();
    match ($type) { 'png' => imagepng($im), 'jpeg' => imagejpeg($im), 'gif' => imagegif($im), 'webp' => imagewebp($im) };
    imagedestroy($im);
    return (string)ob_get_clean();
}
function upfile(string $bytes, string $name, string $claimed): array {
    global $tmp;
    $p = $tmp . '/' . bin2hex(random_bytes(4));
    file_put_contents($p, $bytes);
    return ['name' => $name, 'type' => $claimed, 'tmp_name' => $p, 'error' => UPLOAD_ERR_OK, 'size' => strlen($bytes)];
}

T::group('Processing');
foreach (['png', 'jpeg', 'gif', 'webp'] as $t) {
    $r = branding_logo_process(img($t, 300, 80));
    T::ok($r['ok'] && str_starts_with($r['png'] ?? '', "\x89PNG"), "{$t} is accepted and re-encoded as PNG");
}
$r = branding_logo_process(img('png', 1600, 400));
T::eq([400, 100], [$r['width'] ?? 0, $r['height'] ?? 0], 'a large logo is scaled to fit the header box, keeping its proportions');
$r = branding_logo_process(img('png', 40, 20));
T::eq([40, 20], [$r['width'] ?? 0, $r['height'] ?? 0], 'a small logo is not enlarged');
$svg = '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>';
T::ok(!branding_logo_process($svg)['ok'], 'SVG is refused');
T::ok(!branding_logo_process("<?php system(\$_GET['c']);")['ok'], 'a PHP file is refused whatever it claims to be');
T::ok(!branding_logo_process('')['ok'], 'an empty file is refused');
T::ok(!branding_logo_process(str_repeat('A', BRANDING_LOGO_MAX_UPLOAD + 1))['ok'], 'more than 2 MB is refused');
$polyglot = img('gif', 50, 20) . '<script>alert(1)</script><?php echo 1; ?>';
$r = branding_logo_process($polyglot);
T::ok($r['ok'] && !str_contains($r['png'], '<script>') && !str_contains($r['png'], '<?php'), 'a payload appended to a real image is dropped by re-encoding');
// A PNG header announcing 30000 x 30000 pixels: refused before decoding.
$bomb = "\x89PNG\r\n\x1a\n" . pack('N', 13) . 'IHDR' . pack('NN', 30000, 30000) . "\x08\x02\x00\x00\x00";
$bomb .= pack('N', crc32(substr($bomb, 12, 17))) . substr(img('png', 1, 1), 33);
T::ok(!branding_logo_process($bomb)['ok'], 'a decompression bomb is refused from its header');
T::eq(null, branding_logo_upload_error(UPLOAD_ERR_OK), 'an OK upload has no error');
T::ok(branding_logo_upload_error(UPLOAD_ERR_INI_SIZE) !== null, 'an over-size upload is reported, not ignored');

T::group('Legacy setting');
T::eq('/assets/img/logo.png', branding_logo_url(['logo' => '/assets/img/logo.png']), 'a shipped image named by the older setting still shows');
T::eq(null, branding_logo_url(['logo' => '/assets/img/../../.env']), 'a path outside assets/img is ignored');
T::eq(null, branding_logo_url(['logo' => '/assets/img/logo.svg']), 'an SVG is ignored');
T::eq(null, branding_logo_url(['logo' => 'https://evil.example/x.png']), 'a remote URL is ignored');
T::eq(null, branding_logo_url([]), 'no setting: default icon');

// --- The real page ------------------------------------------------------------
$csrf = str_repeat('b', 64);
db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", "admin", 1, "JBSWY3DPEHPK3PXP")')
    ->execute(['__branding_' . bin2hex(random_bytes(3))]);
$uid = $made[] = (int)db()->lastInsertId();
$admin = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => 'admin', 'session_version' => 0, 'twofa_verified' => true,
          'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
db()->exec("DELETE FROM settings WHERE `name` IN ('logo', '" . BRANDING_LOGO_SETTING . "')");
$post = fn(array $p, array $files = []) => call_endpoint('branding.php', ['session' => $admin, 'post' => $p + ['csrf' => $csrf, 'save_brand' => 1, 'theme' => 'ocean-blue'], 'files' => $files]);

T::group('Uploading through branding.php');
$r = $post(['brand' => '__Acme MSP__'], ['logo' => upfile(img('png', 800, 200), 'logo.png', 'image/png')]);
T::eq(302, $r['status'], 'a valid logo is saved and the page redirects');
$png = branding_logo_png();
T::ok($png !== null && getimagesizefromstring($png)[0] === 400, 'the stored logo is the re-encoded, scaled PNG');
T::eq('__Acme MSP__', db()->query("SELECT `value` FROM settings WHERE `name` = 'brand_name'")->fetchColumn(), 'the brand name is saved with it');
T::eq($shipped, md5_file(TEST_ROOT . '/assets/img/logo.png'), 'no file in the web root is touched');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'settings.branding' AND user_id = {$uid}")->fetchColumn() >= 1, 'the change is audited');

$before = branding_logo_png();
$r = $post(['brand' => '__Other__'], ['logo' => upfile($svg, 'logo.png', 'image/png')]);
T::eq(200, $r['status'], 'an SVG claiming to be PNG is not saved');
T::ok(str_contains($r['body'], 'Logo not saved'), 'and the page says why instead of reporting success');
T::eq($before, branding_logo_png(), 'the previous logo is kept');
T::eq('__Acme MSP__', db()->query("SELECT `value` FROM settings WHERE `name` = 'brand_name'")->fetchColumn(), 'and nothing else changes');
$r = $post(['brand' => '__Acme MSP__'], ['logo' => ['name' => 'x.png', 'type' => 'image/png', 'tmp_name' => '', 'error' => UPLOAD_ERR_INI_SIZE, 'size' => 0]]);
T::ok(str_contains($r['body'], 'larger than the server accepts'), 'an upload the server cut off is reported');
$r = $post(['brand' => str_repeat('x', 65)]);
T::ok(str_contains($r['body'], '1 to 64 characters'), 'an over-long brand name is refused');
$r = $post(['brand' => '__Acme MSP__', 'theme' => 'nonsense']);
T::ok(str_contains($r['body'], 'Unknown theme'), 'an unknown theme is refused');

T::group('Serving and showing it');
$r = call_endpoint('branding_logo.php', ['method' => 'GET', 'session' => $admin]);
T::eq(200, $r['status'], 'branding_logo.php serves the logo');
T::eq($png, $r['body'], 'the exact stored PNG');
$p = call_endpoint('dashboard.php', ['method' => 'GET', 'session' => $admin]);
T::ok(str_contains($p['body'], '/branding_logo.php?v='), 'the header shows the uploaded logo');
T::ok(str_contains($p['body'], '__Acme MSP__'), 'with the brand name');
$p = call_endpoint('branding.php', ['method' => 'GET', 'session' => $admin]);
T::ok(str_contains($p['body'], 'id="branding-current-logo"') && str_contains($p['body'], 'name="remove_logo"'), 'the page shows the current logo and offers to remove it');
T::ok(!str_contains($p['body'], 'login_bg') && !str_contains($p['body'], 'custom_css') && !str_contains($p['body'], 'name="favicon"'), 'fields that were never saved are gone');
T::eq(1, substr_count($p['body'], '</html>'), 'the footer is rendered once');

T::group('Removing it');
$post(['brand' => '__Acme MSP__', 'remove_logo' => 1]);
T::eq(null, branding_logo_png(), 'the logo is removed');
T::eq(404, call_endpoint('branding_logo.php', ['method' => 'GET', 'session' => $admin])['status'], 'and no longer served');
$p = call_endpoint('dashboard.php', ['method' => 'GET', 'session' => $admin]);
T::ok(!str_contains($p['body'], '/branding_logo.php') && str_contains($p['body'], 'brand-icon'), 'the header falls back to the default icon');

exit(T::summary());
