<?php
/**
 * Recognising secret values in a firewall configuration.
 *
 * Configuration search and the drift view show configuration values to every
 * staff role. Password hashes, pre-shared keys, private keys, API secrets,
 * SNMP communities and the like must never be among them: not shown, and not
 * matched by a search either, because a search that answers "which firewall
 * has a value containing $2y$10$abc" leaks the hash one guess at a time.
 *
 * A value is secret when any element on its path names a secret (password,
 * psk, privkey, ...) or when the value itself looks like key material (a crypt
 * hash, a PEM private key, base64 of one). The tag patterns follow
 * scripts/sanitize_config_fixture.php, minus the tags that are not secret
 * (certificate bodies, descriptions) and plus the MVC spellings OPNsense uses.
 */

if (!defined('CONFIG_SECRET_MASK')) {
    define('CONFIG_SECRET_MASK', '••• (secret)');
}

if (!function_exists('config_secret_tag')) {
    /**
     * Whether one element name holds a secret.
     */
    function config_secret_tag(string $tag): bool {
        $t = strtolower($tag);
        if ($t === '' || ctype_digit($t)) {
            return false;
        }
        // Settings that are about passwords but are not one (booleans, policies).
        if (preg_match('/^(passwordauth|disablepasswordauth|password_?auth.*|passwordpolicy.*|password_?(min)?length|'
            . 'password_?expir.*|password_?complexity|pass_?through|passthrough.*|bypass.*|tokenlifetime|secret_?type|'
            . 'keytype|key_?type|keylen|key_?length|keysize|keyexchange|pubkey|publickey|public_key|key_?id)$/', $t)) {
            return false;
        }
        if (preg_match('/^(password|passwd|pass|pwd|privkey|privatekey|private_key|prv|psk|presharedkey|pre-shared-key|'
            . 'sha512-hash|bcrypt-hash|md5-hash|nt-hash|authorizedkeys|apikeys|apikey|api_key|api_secret|key|secret|'
            . 'secret_key|shared_key|sharedkey|tls|tlsauth|tls_?key|tlscrypt|static_?key|community|rocommunity|rwcommunity|'
            . 'ldap_bindpw|bindpw|radius_secret|otp_seed|otpseed|totp|totp_?secret|auth_pass|auth_key|authkey|token|'
            . 'ipsec_psk|keydata|mschapv2|hmac_?key|tsig_?key|ddns_?key|dyndns_?password|encryption_?key)$/', $t)) {
            return true;
        }
        // ACME client plugin (os-acme-client): DNS provider credentials (dns_<provider>_token/_key/_secret/_id...) and the
        // account's external-binding HMAC.
        if (preg_match('/^dns_[a-z0-9]+_[a-z0-9_]*(key|secret|token|pass|password|hmac|id)$/', $t) || $t === 'eab_hmac') {
            return true;
        }
        // Compound names: ldap_bindpw, radius_secret, vpn_psk, admin_password, wg privkey variants...
        return (bool)preg_match('/(password|passwd|passphrase|secret|privkey|privatekey|private_key|presharedkey|'
            . 'pre-shared-key|preshared|psk$|^psk|bindpw|community|apikey|api_key|apitoken|api_token|_token$|^token_|'
            . 'otp_seed|totp|_pass$|^pass_|_pwd$|hash$)/', $t);
    }
}

if (!function_exists('config_secret_path')) {
    /**
     * Whether a slash-separated configuration path leads into a secret.
     * Any element on the path counts, so everything under <apikeys> is secret.
     */
    function config_secret_path(string $path): bool {
        foreach (explode('/', $path) as $seg) {
            if ($seg !== '' && config_secret_tag($seg)) {
                return true;
            }
        }
        return false;
    }
}

if (!function_exists('config_secret_value')) {
    /**
     * Whether a value looks like key material whatever its element is called.
     */
    function config_secret_value(string $value): bool {
        $v = trim($value);
        if ($v === '') {
            return false;
        }
        // crypt(3) hashes: $1$, $2a$/$2b$/$2y$, $5$, $6$, $argon2id$, $y$ (yescrypt).
        if (preg_match('/\$(1|2[abxy]?|5|6|y|gy|7|argon2(id|i|d)?|pbkdf2[a-z0-9-]*|scrypt)\$/i', $v)) {
            return true;
        }
        if (preg_match('/-----BEGIN [A-Z0-9 ]*(PRIVATE KEY|OpenVPN Static key)/i', $v)) {
            return true;
        }
        // Base64 of a PEM private key, as OPNsense stores <prv>.
        if (strlen($v) >= 24 && preg_match('/^[A-Za-z0-9+\/=\s]+$/', $v)) {
            $head = base64_decode(substr(preg_replace('/\s+/', '', $v), 0, 96), false);
            if (is_string($head) && preg_match('/-----BEGIN [A-Z0-9 ]*(PRIVATE KEY|OpenVPN Static key)/i', $head)) {
                return true;
            }
        }
        return false;
    }
}

if (!function_exists('config_is_secret')) {
    /** Whether the value at this path must be masked. */
    function config_is_secret(string $path, $value = null): bool {
        return config_secret_path($path) || (is_string($value) && config_secret_value($value));
    }
}

if (!function_exists('config_mask_value')) {
    /**
     * The value to display: the value itself, or the mask when it is secret.
     * Null stays null (nothing to show on that side of a diff).
     */
    function config_mask_value(string $path, ?string $value): ?string {
        if ($value === null) {
            return null;
        }
        return config_is_secret($path, $value) ? CONFIG_SECRET_MASK : $value;
    }
}
