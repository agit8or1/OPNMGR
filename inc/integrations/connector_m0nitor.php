<?php
/**
 * Connector: m0nitor (self-hosted traffic and security monitoring, github.com/agit8or1/m0nitor).
 *
 * m0nitor is a source, not a receiver: it has no endpoint that accepts OPNManager events. Its findings arrive at
 * api/m0nitor_inbound.php (see inc/integrations/m0nitor.php); this destination type holds that webhook's HMAC secret,
 * the m0nitor URL used for links, and which firewalls it reports on (integration_m0nitor.php).
 *
 * deliver():
 *   integration.test -> GET <m0nitor>/netmon/healthz (unauthenticated, read-only) through integration_http_request()
 *   anything else    -> not sent (success with a note), because m0nitor has nothing to receive it
 *
 * @since roadmap integ.m0nitor
 */

require_once __DIR__ . '/connector_base.php';
require_once __DIR__ . '/m0nitor.php';

if (!class_exists('OpnmgrConnectorM0nitor')) {
    final class OpnmgrConnectorM0nitor implements OpnmgrIntegrationConnector
    {
        public static function type(): string
        {
            return 'm0nitor';
        }

        public static function label(): string
        {
            return 'm0nitor (findings in, links out)';
        }

        public static function validate(array $config, array $secrets, bool $allowInternal): array
        {
            $e = [];
            $url = rtrim(trim((string)($config['base_url'] ?? '')), '/');
            if ($url === '') {
                $e[] = 'm0nitor URL is required, e.g. https://m0nitor.example.net';
            } else {
                [$p, $err] = integration_validate_url($url, $allowInternal);
                if (!$p) {
                    $e[] = 'm0nitor URL: ' . $err;
                } elseif (isset($p['query']) || isset($p['fragment'])) {
                    $e[] = 'm0nitor URL: no query string or fragment';
                }
            }
            if (strlen((string)($secrets['inbound_secret'] ?? '')) < 16) {
                $e[] = 'An HMAC secret of at least 16 characters is required (paste the same value into the m0nitor webhook channel)';
            }
            $auth = (string)($secrets['auth_header'] ?? '');
            if ($auth !== '' && (strlen($auth) > 512 || preg_match('/[\x00-\x1F\x7F]/', $auth))) {
                $e[] = 'Authorization header value: at most 512 printable characters';
            }
            return $e;
        }

        public function deliver(array $dest, array $delivery, array $envelope): array
        {
            if (($envelope['type'] ?? '') !== 'integration.test') {
                return integration_result('success', ['error' => 'm0nitor does not accept events from OPNManager; not sent']);
            }
            $r = m0nitor_health_check($dest);
            unset($r['version']);
            return $r;
        }
    }
}

integration_register_connector(OpnmgrConnectorM0nitor::class);
