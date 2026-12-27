<?php
/**
 * Two-factor enrolment helpers (TOTP), shared by twofactor_setup.php (staff) and portal/account.php (customer
 * accounts, msp.tenant_logins). Moved here unchanged from twofactor_setup.php.
 */
require_once __DIR__ . '/../vendor/autoload.php';

use BaconQrCode\Renderer\ImageRenderer;
use BaconQrCode\Renderer\Image\SvgImageBackEnd;
use BaconQrCode\Renderer\RendererStyle\RendererStyle;
use BaconQrCode\Writer;

function generate2FASecret() {
    return bin2hex(random_bytes(16));
}

/**
 * Base32 (RFC 4648, no padding) - the encoding otpauth:// URIs require.
 *
 * The secret is generated and stored as hex. It used to be placed into the URI
 * as hex too, which cannot work: hex contains 0, 1, 8 and 9, none of which are
 * in the Base32 alphabet, and the letters a-f decode to entirely different
 * values. An authenticator therefore derived a different key from the one this
 * server verifies against, so a scanned code never matched and two-factor could
 * not be enabled at all.
 *
 * Encoding the same bytes correctly fixes that without changing what is stored,
 * so any existing row keeps verifying through the unchanged hex path.
 */
function base32Encode(string $bytes): string
{
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $out = '';
    $buffer = 0;
    $bitsLeft = 0;

    for ($i = 0, $len = strlen($bytes); $i < $len; $i++) {
        $buffer = ($buffer << 8) | ord($bytes[$i]);
        $bitsLeft += 8;
        while ($bitsLeft >= 5) {
            $bitsLeft -= 5;
            $out .= $alphabet[($buffer >> $bitsLeft) & 31];
        }
    }
    if ($bitsLeft > 0) {
        $out .= $alphabet[($buffer << (5 - $bitsLeft)) & 31];
    }
    return $out;
}

/** The stored hex secret, in the form an authenticator app expects. */
function totpSecretForApp(string $hexSecret): string
{
    $raw = hex2bin($hexSecret);
    return $raw === false ? '' : base32Encode($raw);
}

function generateQRCodeUrl($secret, $username) {
    $issuer = 'OPNsense';
    return sprintf(
        'otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30',
        rawurlencode($issuer),
        rawurlencode($username),
        totpSecretForApp($secret),
        rawurlencode($issuer)
    );
}

/**
 * Render the enrolment QR as an inline SVG.
 *
 * SVG rather than PNG so no image extension is required, and inline so the
 * secret never becomes a URL - not to a third party, and not to this server
 * either, where it would land in the access log.
 */
function render2FAQrSvg(string $uri): string
{
    try {
        $writer = new Writer(new ImageRenderer(
            new RendererStyle(220, 1),
            new SvgImageBackEnd()
        ));
        $svg = $writer->writeString($uri);

        // Strip the XML declaration so the fragment can be embedded directly.
        $svg = preg_replace('/<\?xml[^>]*\?>\s*/', '', $svg);

        return '<div class="d-inline-block bg-white p-3 rounded" role="img" '
             . 'aria-label="Two-factor enrolment QR code">' . $svg . '</div>';
    } catch (Throwable $e) {
        error_log('twofactor_setup.php could not render the QR code: ' . $e->getMessage());
        return '<div class="alert alert-warning">The QR code could not be rendered. '
             . 'Enter the key below into your authenticator app manually.</div>';
    }
}

function verify2FACode($secret, $code) {
    // Convert hex secret to binary
    $secret = hex2bin($secret);
    
    // Get current timestamp
    $time = time();
    
    // Check current 30-second window and adjacent windows (±1)
    for ($i = -1; $i <= 1; $i++) {
        $timeWindow = floor(($time + ($i * 30)) / 30);
        $timeBytes = pack('N*', 0) . pack('N*', $timeWindow);
        
        $hash = hash_hmac('sha1', $timeBytes, $secret, true);
        $offset = ord($hash[19]) & 0x0F;
        $truncatedHash = substr($hash, $offset, 4);
        $codeInt = unpack('N', $truncatedHash)[1] & 0x7FFFFFFF;
        $generatedCode = str_pad($codeInt % 1000000, 6, '0', STR_PAD_LEFT);
        
        if ($generatedCode === $code) {
            return true;
        }
    }
    
    return false;
}

function enable2FA($userId, $secret, ?int $usedStep = null) {
    // Stored encrypted, not hashed: TOTP verification needs the secret back. The step of the code used to enrol is
    // recorded (3.109.2), so that code cannot then be replayed to log in.
    $stmt = db()->prepare("UPDATE users SET totp_secret = ?, totp_last_counter = ? WHERE id = ?");
    $stmt->execute([opnmgr_encrypt($secret), $usedStep, $userId]);
    // Sessions that never passed the new second factor end; this one goes on.
    auth_revoke_sessions((int) $userId, 'two-factor authentication enabled', true);
}

function disable2FA($userId) {
    $stmt = db()->prepare("UPDATE users SET totp_secret = NULL, totp_last_counter = NULL WHERE id = ?");
    $stmt->execute([$userId]);
    auth_revoke_sessions((int) $userId, 'two-factor authentication disabled', true);
}
