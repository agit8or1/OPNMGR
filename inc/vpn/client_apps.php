<?php
/**
 * Where people get the VPN app for each remote-access type: official sources only. Shared by the VPN client setup
 * wizard (vpn_clients.php) and the one-time result pages of vpn_remote_access.php, vpn_openvpn.php and
 * vpn_ipsec_ra.php, so the list lives in one place.
 */

/** Remote-access types the wizard knows, in display order. */
const VPN_CLIENT_TYPES = [
    'wireguard' => 'WireGuard',
    'openvpn'   => 'OpenVPN',
    'ipsec'     => 'IPsec IKEv2',
];

if (!function_exists('vpn_client_apps')) {
    /**
     * The client apps for one type: ['intro' => string, 'links' => [['label', 'url', 'platforms']], 'note' => string].
     * Unknown types return an empty list.
     */
    function vpn_client_apps(string $type): array
    {
        $apps = [
            'wireguard' => [
                'intro' => 'Install the official WireGuard app, then import the .conf file or scan the QR code.',
                'links' => [['label' => 'WireGuard', 'url' => 'https://www.wireguard.com/install/', 'platforms' => 'Windows, macOS, iOS, Android, Linux']],
                'note'  => '',
            ],
            'openvpn' => [
                'intro' => 'Install OpenVPN Connect, then import the .ovpn profile.',
                'links' => [['label' => 'OpenVPN Connect', 'url' => 'https://openvpn.net/client/', 'platforms' => 'Windows, macOS, iOS, Android, Linux']],
                'note'  => 'The profile also works in other OpenVPN clients.',
            ],
            'ipsec' => [
                'intro' => 'Windows, macOS and iOS have an IKEv2 client built in: no app is needed.',
                'links' => [['label' => 'strongSwan VPN Client', 'url' => 'https://play.google.com/store/apps/details?id=org.strongswan.android', 'platforms' => 'Android']],
                'note'  => 'Linux: strongSwan, or NetworkManager-strongswan from the distribution\'s packages.',
            ],
        ];
        return $apps[$type] ?? [];
    }

    /** The "Client apps" block for one type, as HTML. Links open in a new tab. */
    function vpn_client_apps_html(string $type, string $headingTag = 'h3'): string
    {
        $a = vpn_client_apps($type);
        if (!$a) {
            return '';
        }
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $tag = in_array($headingTag, ['h2', 'h3', 'h4'], true) ? $headingTag : 'h3';
        $out = '<div class="vpn-client-apps" data-client-apps="' . $h($type) . '">'
             . "<{$tag} class=\"section-title\">Client apps · " . $h(VPN_CLIENT_TYPES[$type]) . "</{$tag}>"
             . '<p class="small mb-2">' . $h($a['intro']) . '</p><ul class="small mb-2">';
        foreach ($a['links'] as $l) {
            $out .= '<li><a href="' . $h($l['url']) . '" target="_blank" rel="noopener noreferrer">' . $h($l['label'])
                  . ' <i class="fas fa-arrow-up-right-from-square" aria-hidden="true"></i><span class="visually-hidden"> (opens in a new tab)</span></a>'
                  . ' <span class="text-muted">· ' . $h($l['platforms']) . '</span></li>';
        }
        $out .= '</ul>';
        if ($a['note'] !== '') {
            $out .= '<p class="small text-muted mb-0">' . $h($a['note']) . '</p>';
        }
        return $out . '</div>';
    }
}
