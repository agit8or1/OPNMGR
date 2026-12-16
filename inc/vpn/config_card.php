<?php
/**
 * The one-time WireGuard client configuration card: QR code, the file, Download and Copy, and the client apps.
 * Shared by vpn_remote_access.php (clients of OPNManager's server) and vpn_hand_made_client.php (clients of an
 * instance made by hand on the firewall). The configuration holds the client's private key: the page that shows it
 * sends no-store and keeps no copy.
 */
require_once __DIR__ . '/client_apps.php';

if (!function_exists('vpn_wg_config_card')) {
    function vpn_wg_config_card(string $config, string $clientName, string $lostHint = "if it is lost, rotate the client's keys"): string
    {
        $h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
        $qr = '<div class="alert alert-secondary small">The QR code could not be drawn; use the file.</div>';
        try {
            $writer = new BaconQrCode\Writer(new BaconQrCode\Renderer\ImageRenderer(new BaconQrCode\Renderer\RendererStyle\RendererStyle(260, 1),
                                                                                   new BaconQrCode\Renderer\Image\SvgImageBackEnd()));
            $qr = '<div class="d-inline-block bg-white p-3 rounded" role="img" aria-label="QR code of the client configuration for the WireGuard app">'
                . preg_replace('/<\?xml[^>]*\?>\s*/', '', $writer->writeString($config)) . '</div>';
        } catch (Throwable $e) {
            // The file is enough.
        }
        $file = preg_replace('/[^A-Za-z0-9._-]+/', '-', $clientName ?: 'client') . '.conf';
        return '<div class="card mb-3">'
            . '<div class="card-header"><h2 class="section-title mb-0">Configuration for ' . $h($clientName) . '</h2></div>'
            . '<div class="card-body">'
            . '<div class="alert alert-warning" role="alert"><strong>Save it now.</strong> This configuration contains the client\'s private key. '
            . 'OPNManager does not keep it and cannot show it again; ' . $h($lostHint) . '.</div>'
            . '<div class="row g-3 align-items-start"><div class="col-md-auto">' . $qr
            . '<div class="small text-muted mt-1">Scan with the WireGuard app (phones).</div></div>'
            . '<div class="col"><label class="form-label" for="ra-config">Configuration file</label>'
            . '<textarea class="form-control font-monospace small" id="ra-config" rows="12" readonly spellcheck="false">' . $h($config) . '</textarea>'
            . '<div class="d-flex gap-2 mt-2">'
            . '<button type="button" class="btn btn-primary" id="ra-download"><i class="fas fa-download" aria-hidden="true"></i>Download .conf</button>'
            . '<button type="button" class="btn btn-secondary" id="ra-copy"><i class="fas fa-copy" aria-hidden="true"></i>Copy</button>'
            . '</div></div></div><hr>' . vpn_client_apps_html('wireguard') . '</div></div>'
            . '<script nonce="' . $h(csp_nonce()) . '">(function () {'
            . 'var text = document.getElementById(\'ra-config\').value;'
            . 'var file = ' . json_encode($file) . ';'
            . 'document.getElementById(\'ra-download\').addEventListener(\'click\', function () {'
            . 'var a = document.createElement(\'a\'); a.href = URL.createObjectURL(new Blob([text], { type: \'text/plain\' })); a.download = file;'
            . 'document.body.appendChild(a); a.click(); a.remove(); setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000); });'
            . 'document.getElementById(\'ra-copy\').addEventListener(\'click\', function () { navigator.clipboard && navigator.clipboard.writeText(text); });'
            . '})();</script>';
    }
}
