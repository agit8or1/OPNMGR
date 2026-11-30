<?php
/**
 * Branding: the custom logo.
 *
 * Before 3.84.0 branding.php moved the upload over assets/img/logo.png inside
 * the web root. That failed silently wherever the web server cannot write the
 * application directory (the normal, safe ownership), the next deploy restored
 * the shipped file anyway, the type was whatever the browser claimed, SVG
 * (which can carry script) was accepted, and the page reported success either way.
 *
 * Now the image is decoded with GD, checked, scaled to header size and
 * re-encoded as PNG. Re-encoding drops anything that is not pixels: metadata,
 * appended payloads, polyglot tricks. The PNG is stored in the settings table
 * (so it survives deploys and is in OPNManager's own backups) and served by
 * branding_logo.php with a fixed image/png type.
 *
 * @since 3.84.0
 */

const BRANDING_LOGO_MAX_UPLOAD = 2 * 1024 * 1024;  // bytes accepted from the browser
const BRANDING_LOGO_MAX_SOURCE_PIXELS = 25000000;  // refuse decompression bombs before decoding
const BRANDING_LOGO_MAX_W = 400;                   // stored size: 4x the header's 100 x 28 box
const BRANDING_LOGO_MAX_H = 112;
const BRANDING_LOGO_SETTING = 'branding_logo_png';
const BRANDING_LOGO_MAX_STORED = 60000;            // base64 bytes; settings.value is TEXT (65535)

if (!function_exists('branding_logo_process')) {
    /**
     * Decode, check, scale and re-encode an uploaded image.
     *
     * @return array{ok:bool, png?:string, width?:int, height?:int, error?:string}
     */
    function branding_logo_process(string $bytes): array {
        if (!function_exists('imagecreatefromstring')) {
            return ['ok' => false, 'error' => 'The PHP GD extension is not installed, so logos cannot be processed.'];
        }
        if ($bytes === '') return ['ok' => false, 'error' => 'The file is empty.'];
        if (strlen($bytes) > BRANDING_LOGO_MAX_UPLOAD) return ['ok' => false, 'error' => 'The file is larger than 2 MB.'];

        $info = @getimagesizefromstring($bytes);
        $allowed = [IMAGETYPE_PNG => 'PNG', IMAGETYPE_JPEG => 'JPEG', IMAGETYPE_GIF => 'GIF', IMAGETYPE_WEBP => 'WebP'];
        if ($info === false || !isset($allowed[$info[2]])) {
            return ['ok' => false, 'error' => 'The file is not a PNG, JPEG, GIF or WebP image. (SVG is not accepted: it can contain script.)'];
        }
        [$w, $h] = $info;
        if ($w < 1 || $h < 1 || $w * $h > BRANDING_LOGO_MAX_SOURCE_PIXELS) {
            return ['ok' => false, 'error' => 'The image dimensions are out of range (at most 25 megapixels).'];
        }

        $src = @imagecreatefromstring($bytes);
        if ($src === false) return ['ok' => false, 'error' => 'The image could not be decoded.'];

        $scale = min(1, BRANDING_LOGO_MAX_W / $w, BRANDING_LOGO_MAX_H / $h);
        $nw = max(1, (int)round($w * $scale));
        $nh = max(1, (int)round($h * $scale));
        $dst = imagecreatetruecolor($nw, $nh);
        imagealphablending($dst, false);
        imagesavealpha($dst, true);
        imagefill($dst, 0, 0, imagecolorallocatealpha($dst, 0, 0, 0, 127));
        imagecopyresampled($dst, $src, 0, 0, 0, 0, $nw, $nh, $w, $h);
        imagedestroy($src);

        ob_start();
        $ok = imagepng($dst, null, 9);
        $png = (string)ob_get_clean();
        imagedestroy($dst);
        if (!$ok || $png === '') return ['ok' => false, 'error' => 'The image could not be re-encoded.'];
        if (strlen(base64_encode($png)) > BRANDING_LOGO_MAX_STORED) {
            return ['ok' => false, 'error' => 'The image is too detailed to store at header size; use a simpler logo.'];
        }
        return ['ok' => true, 'png' => $png, 'width' => $nw, 'height' => $nh];
    }
}

if (!function_exists('branding_logo_upload_error')) {
    /** A readable message for a PHP upload error code, or null for UPLOAD_ERR_OK. */
    function branding_logo_upload_error(int $code): ?string {
        return match ($code) {
            UPLOAD_ERR_OK => null,
            UPLOAD_ERR_INI_SIZE, UPLOAD_ERR_FORM_SIZE => 'The file is larger than the server accepts.',
            UPLOAD_ERR_PARTIAL => 'The upload was interrupted; try again.',
            UPLOAD_ERR_NO_FILE => 'No file was chosen.',
            default => 'The server could not receive the file (upload error ' . $code . ').',
        };
    }
}

if (!function_exists('branding_logo_store')) {
    function branding_logo_store(string $png): void {
        db()->prepare('INSERT INTO settings (`name`, `value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)')
            ->execute([BRANDING_LOGO_SETTING, base64_encode($png)]);
    }
}

if (!function_exists('branding_logo_clear')) {
    /** Remove the custom logo; the header falls back to the default icon. */
    function branding_logo_clear(): void {
        db()->prepare('DELETE FROM settings WHERE `name` IN (?, ?)')->execute([BRANDING_LOGO_SETTING, 'logo']);
    }
}

if (!function_exists('branding_logo_png')) {
    /** The stored PNG, or null. */
    function branding_logo_png(): ?string {
        $s = db()->prepare('SELECT `value` FROM settings WHERE `name` = ?');
        $s->execute([BRANDING_LOGO_SETTING]);
        $v = $s->fetchColumn();
        if (!is_string($v) || $v === '') return null;
        $png = base64_decode($v, true);
        return ($png !== false && str_starts_with($png, "\x89PNG\r\n\x1a\n")) ? $png : null;
    }
}

if (!function_exists('branding_logo_url')) {
    /**
     * The URL the header shows, or null for the default icon.
     *
     * An uploaded logo is served by branding_logo.php, versioned by content so
     * browsers can cache it. Installs that still point the older `logo` setting
     * at an image shipped in assets/img/ keep it; any other value is ignored.
     */
    function branding_logo_url(?array $settings = null): ?string {
        $settings ??= db()->query("SELECT `name`, `value` FROM settings WHERE `name` IN ('" . BRANDING_LOGO_SETTING . "', 'logo')")->fetchAll(PDO::FETCH_KEY_PAIR);
        $stored = (string)($settings[BRANDING_LOGO_SETTING] ?? '');
        if ($stored !== '') return '/branding_logo.php?v=' . substr(hash('sha256', $stored), 0, 12);
        $legacy = (string)($settings['logo'] ?? '');
        if (preg_match('#^/assets/img/[A-Za-z0-9_-]+\.(png|jpe?g|gif|webp)$#', $legacy) && is_file(dirname(__DIR__) . $legacy)) {
            return $legacy;
        }
        return null;
    }
}
