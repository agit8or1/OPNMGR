<?php
/**
 * Encrypted, versioned off-host copies of OPNManager's own backup (docs/MANAGER_RECOVERY.md).
 *
 * The copy is the System backup archive (database.sql, env/.env, keys/, metadata.json) sealed to a recipient
 * PUBLIC key with libsodium; the manager never holds the private key, so a copy taken from the destination, or
 * the manager itself, cannot be opened without the key the operator keeps elsewhere.
 *
 * File format opnmgr-offhost/1 (name opnmanager_offhost_<Y-m-d_H-i-s>[_xxxxxx].opnmgr-sealed):
 *
 *   "OPNMOH01"                       8 bytes magic
 *   uint32 big-endian N              header length
 *   N bytes JSON header              format, created_at, app_version, schema_latest, schema_count, source_name,
 *                                    plaintext_bytes, plaintext_sha256, recipient (key fingerprint), instance
 *   80 bytes                         crypto_box_seal(stream key, recipient public key)
 *   24 bytes                         crypto_secretstream_xchacha20poly1305 header
 *   repeated: uint32 BE L, L bytes   secretstream messages of up to 64 KiB plaintext; the last carries TAG_FINAL
 *
 * Every message carries sha256(magic || header JSON) as additional data, so the header cannot be changed without
 * the decryption failing; the plaintext SHA-256 is checked again after decryption, and bytes after the final
 * message are refused.
 *
 * Off by default: nothing runs until an administrator saves a destination directory and a recipient public key
 * (settings offhost_enabled, offhost_dir, offhost_public_key, offhost_retention). The destination is a directory
 * (an NFS/SMB/sshfs mount, a USB disk); no cloud SDK is used. A destination on the same filesystem as the
 * application is reported as not off-host.
 *
 * Decryption never overwrites an existing file. Covered by tests/manager_recovery_test.php.
 *
 * @since 3.150.0
 */

declare(strict_types=1);

const OFFHOST_MAGIC = 'OPNMOH01';
const OFFHOST_FORMAT = 'opnmgr-offhost/1';
const OFFHOST_PREFIX = 'opnmanager_offhost_';
const OFFHOST_SUFFIX = '.opnmgr-sealed';
const OFFHOST_CHUNK = 65536;
const OFFHOST_SECRET_PREFIX = 'OPNMGR-OFFHOST-SECRET-KEY-1:';
const OFFHOST_PUBLIC_PREFIX = 'OPNMGR-OFFHOST-PUBLIC-KEY-1:';
const OFFHOST_MAX_HEADER = 65536;

if (!function_exists('offhost_keypair_generate')) {
    /** @return array{secret:string, public:string} the armoured secret key (keep off the host) and public key */
    function offhost_keypair_generate(): array
    {
        $kp = sodium_crypto_box_keypair();
        $out = ['secret' => OFFHOST_SECRET_PREFIX . base64_encode($kp), 'public' => OFFHOST_PUBLIC_PREFIX . base64_encode(sodium_crypto_box_publickey($kp))];
        sodium_memzero($kp);
        return $out;
    }
}

if (!function_exists('offhost_parse_public_key')) {
    /** Raw 32-byte public key from the armoured form or bare base64, or null. */
    function offhost_parse_public_key(string $text): ?string
    {
        $t = trim($text);
        if (str_starts_with($t, OFFHOST_SECRET_PREFIX)) {
            return null;   // never accept a secret key where a public key belongs
        }
        if (str_starts_with($t, OFFHOST_PUBLIC_PREFIX)) {
            $t = substr($t, strlen(OFFHOST_PUBLIC_PREFIX));
        }
        $raw = base64_decode($t, true);
        return ($raw !== false && strlen($raw) === SODIUM_CRYPTO_BOX_PUBLICKEYBYTES) ? $raw : null;
    }
}

if (!function_exists('offhost_parse_secret_key')) {
    /** Raw 64-byte box keypair from the armoured secret key, or null. */
    function offhost_parse_secret_key(string $text): ?string
    {
        $t = trim($text);
        if (!str_starts_with($t, OFFHOST_SECRET_PREFIX)) {
            return null;
        }
        $raw = base64_decode(substr($t, strlen(OFFHOST_SECRET_PREFIX)), true);
        return ($raw !== false && strlen($raw) === SODIUM_CRYPTO_BOX_KEYPAIRBYTES) ? $raw : null;
    }
}

if (!function_exists('offhost_fingerprint')) {
    /** Public identifier of a recipient key: the first 16 hex of SHA-256 over the raw public key. */
    function offhost_fingerprint(string $rawPublic): string
    {
        return substr(hash('sha256', $rawPublic), 0, 16);
    }
}

if (!function_exists('offhost_valid_name')) {
    function offhost_valid_name(string $name): bool
    {
        return (bool)preg_match('/^' . OFFHOST_PREFIX . '\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(?:_[a-f0-9]{6})?' . preg_quote(OFFHOST_SUFFIX, '/') . '$/D', $name);
    }
}

if (!function_exists('offhost_remove_copy')) {
    /** Only remove a regular, single-link copy still matching its observed identity. */
    function offhost_remove_copy(string $path, array $expected, bool $partial = false): bool
    {
        $name = basename($path);
        if ($partial ? !preg_match('/\.part-[a-f0-9]{16}$/D', $name) : !offhost_valid_name($name)) {
            return false;
        }
        clearstatcache(true, $path);
        $current = @lstat($path);
        if (!$current || ($current['mode'] & 0170000) !== 0100000 || $current['nlink'] !== 1
            || $current['dev'] !== ($expected['dev'] ?? null) || $current['ino'] !== ($expected['ino'] ?? null)) {
            return false;
        }
        if (!$partial && ($current['size'] !== ($expected['size'] ?? null) || $current['mtime'] !== ($expected['mtime'] ?? null))) {
            return false;
        }
        return @unlink($path);
    }
}

if (!function_exists('offhost_encrypt_file')) {
    /**
     * Seal $src to $rawPublic into $dst (which must not exist). $meta is merged into the header.
     * @return array{ok:bool, error?:string, header?:array}
     */
    function offhost_encrypt_file(string $src, string $dst, string $rawPublic, array $meta = []): array
    {
        if (!is_file($src) || !is_readable($src)) {
            return ['ok' => false, 'error' => 'the source archive cannot be read'];
        }
        if (file_exists($dst) || is_link($dst)) {
            return ['ok' => false, 'error' => 'refusing to overwrite an existing file'];
        }
        if (strlen($rawPublic) !== SODIUM_CRYPTO_BOX_PUBLICKEYBYTES) {
            return ['ok' => false, 'error' => 'the recipient public key is not valid'];
        }
        $header = array_merge($meta, [
            'format' => OFFHOST_FORMAT,
            'created_at' => gmdate('c'),
            'source_name' => basename($src),
            'plaintext_bytes' => (int)filesize($src),
            'plaintext_sha256' => (string)hash_file('sha256', $src),
            'recipient' => offhost_fingerprint($rawPublic),
        ]);
        $json = (string)json_encode($header, JSON_UNESCAPED_SLASHES);
        $ad = hash('sha256', OFFHOST_MAGIC . $json, true);
        $key = sodium_crypto_secretstream_xchacha20poly1305_keygen();
        [$state, $ssHeader] = sodium_crypto_secretstream_xchacha20poly1305_init_push($key);
        $sealed = sodium_crypto_box_seal($key, $rawPublic);
        sodium_memzero($key);

        $tmp = $dst . '.part-' . bin2hex(random_bytes(8));
        $in = @fopen($src, 'rb');
        if ($in === false) {
            return ['ok' => false, 'error' => 'cannot read the source archive'];
        }
        $old = umask(0077);
        $out = @fopen($tmp, 'xb');
        umask($old);
        if ($out === false) {
            fclose($in);
            return ['ok' => false, 'error' => 'cannot open the source or the destination for writing'];
        }
        $identity = fstat($out);
        try {
            $prefix = OFFHOST_MAGIC . pack('N', strlen($json)) . $json . $sealed . $ssHeader;
            if (fwrite($out, $prefix) !== strlen($prefix)) {
                throw new RuntimeException('header write failed');
            }
            $chunk = fread($in, OFFHOST_CHUNK);
            if ($chunk === false) { throw new RuntimeException('archive read failed'); }
            while (true) {
                $next = feof($in) ? '' : fread($in, OFFHOST_CHUNK);
                if ($next === false) { throw new RuntimeException('archive read failed'); }
                $last = $next === '' && feof($in);
                $tag = $last ? SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL : SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE;
                $c = sodium_crypto_secretstream_xchacha20poly1305_push($state, $chunk, $ad, $tag);
                if (fwrite($out, pack('N', strlen($c)) . $c) !== 4 + strlen($c)) {
                    throw new RuntimeException('write failed');
                }
                if ($last) {
                    break;
                }
                $chunk = $next;
            }
            if (!fflush($out)) {
                throw new RuntimeException('archive flush failed');
            }
            fclose($out);
            $out = null;
            chmod($tmp, 0600);
            clearstatcache(true, $dst);
            if (file_exists($dst) || is_link($dst) || !rename($tmp, $dst)) {
                throw new RuntimeException('cannot move the copy into place');
            }
            $identity = false;
            return ['ok' => true, 'header' => $header];
        } catch (Throwable $e) {
            return ['ok' => false, 'error' => 'encryption failed: ' . $e->getMessage()];
        } finally {
            fclose($in);
            if (is_resource($out)) {
                fclose($out);
            }
            if ($identity !== false) {
                offhost_remove_copy($tmp, $identity, true);
            }
        }
    }
}

if (!function_exists('offhost_read_header')) {
    /**
     * Read and validate the clear header of a sealed copy (no key needed).
     * @return array{ok:bool, error?:string, header?:array, json?:string, offset?:int}
     */
    function offhost_read_header(string $path): array
    {
        $fh = @fopen($path, 'rb');
        if ($fh === false) {
            return ['ok' => false, 'error' => 'the copy cannot be read'];
        }
        try {
            $magic = (string)fread($fh, 8);
            $lenRaw = (string)fread($fh, 4);
            if ($magic !== OFFHOST_MAGIC || strlen($lenRaw) !== 4) {
                return ['ok' => false, 'error' => 'not an OPNManager off-host copy'];
            }
            $len = (int)unpack('N', $lenRaw)[1];
            if ($len < 2 || $len > OFFHOST_MAX_HEADER) {
                return ['ok' => false, 'error' => 'corrupt header'];
            }
            $json = (string)fread($fh, $len);
            $header = json_decode($json, true);
            if (strlen($json) !== $len || !is_array($header)) {
                return ['ok' => false, 'error' => 'corrupt header'];
            }
            if (($header['format'] ?? '') !== OFFHOST_FORMAT) {
                return ['ok' => false, 'error' => 'unsupported copy format ' . (string)($header['format'] ?? '?')];
            }
            return ['ok' => true, 'header' => $header, 'json' => $json, 'offset' => 12 + $len];
        } finally {
            fclose($fh);
        }
    }
}

if (!function_exists('offhost_decrypt_file')) {
    /**
     * Open a sealed copy with the recipient's keypair into $dst (which must not exist).
     * @return array{ok:bool, error?:string, header?:array}
     */
    function offhost_decrypt_file(string $src, string $dst, ?string $rawKeypair): array
    {
        if ($rawKeypair === null || strlen($rawKeypair) !== SODIUM_CRYPTO_BOX_KEYPAIRBYTES) {
            return ['ok' => false, 'error' => 'a recipient private key is required to open an off-host copy'];
        }
        if (file_exists($dst) || is_link($dst)) {
            return ['ok' => false, 'error' => 'refusing to overwrite an existing file'];
        }
        $h = offhost_read_header($src);
        if (!$h['ok']) {
            return $h;
        }
        $header = $h['header'];
        if (($header['recipient'] ?? '') !== offhost_fingerprint(sodium_crypto_box_publickey($rawKeypair))) {
            return ['ok' => false, 'error' => 'this copy was sealed to a different key (recipient ' . (string)($header['recipient'] ?? '?') . ')'];
        }
        $ad = hash('sha256', OFFHOST_MAGIC . $h['json'], true);
        $fh = fopen($src, 'rb');
        fseek($fh, (int)$h['offset']);
        $tmp = $dst . '.part-' . bin2hex(random_bytes(8));
        $old = umask(0077);
        $out = @fopen($tmp, 'xb');
        umask($old);
        if ($out === false) {
            fclose($fh);
            return ['ok' => false, 'error' => 'cannot write the decrypted archive'];
        }
        $identity = fstat($out);
        try {
            offhost_decrypt_stream($fh, $out, $rawKeypair, $ad);
            if (!fflush($out)) {
                throw new RuntimeException('archive flush failed');
            }
            fclose($out);
            $out = null;
            if (hash_file('sha256', $tmp) !== ($header['plaintext_sha256'] ?? '')) {
                throw new RuntimeException('the decrypted archive does not match its recorded SHA-256');
            }
            chmod($tmp, 0600);
            clearstatcache(true, $dst);
            if (file_exists($dst) || is_link($dst) || !rename($tmp, $dst)) {
                throw new RuntimeException('cannot move the archive into place');
            }
            $identity = false;
            return ['ok' => true, 'header' => $header];
        } catch (Throwable $e) {
            return ['ok' => false, 'error' => $e->getMessage()];
        } finally {
            fclose($fh);
            if (is_resource($out)) {
                fclose($out);
            }
            if ($identity !== false) {
                offhost_remove_copy($tmp, $identity, true);
            }
        }
    }
}

if (!function_exists('offhost_decrypt_stream')) {
    /** Decrypt the body after the header; throws on any authentication or framing failure. @param resource $in @param resource $out */
    function offhost_decrypt_stream($in, $out, string $rawKeypair, string $ad): void
    {
        $sealed = (string)fread($in, SODIUM_CRYPTO_BOX_SEALBYTES + SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_KEYBYTES);
        $key = strlen($sealed) === 80 ? sodium_crypto_box_seal_open($sealed, $rawKeypair) : false;
        if ($key === false) {
            throw new RuntimeException('the stream key could not be opened with this private key (wrong key or corrupt copy)');
        }
        $ssHeader = (string)fread($in, SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_HEADERBYTES);
        if (strlen($ssHeader) !== SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_HEADERBYTES) {
            throw new RuntimeException('corrupt copy: truncated stream header');
        }
        $state = sodium_crypto_secretstream_xchacha20poly1305_init_pull($ssHeader, $key);
        sodium_memzero($key);
        $final = false;
        while (!$final) {
            $lenRaw = (string)fread($in, 4);
            if (strlen($lenRaw) !== 4) {
                throw new RuntimeException('corrupt copy: truncated before the final block');
            }
            $len = (int)unpack('N', $lenRaw)[1];
            if ($len < SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES || $len > OFFHOST_CHUNK + SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES) {
                throw new RuntimeException('corrupt copy: bad block length');
            }
            $c = (string)fread($in, $len);
            if (strlen($c) !== $len) {
                throw new RuntimeException('corrupt copy: truncated inside a block');
            }
            $r = sodium_crypto_secretstream_xchacha20poly1305_pull($state, $c, $ad);
            if ($r === false) {
                throw new RuntimeException('corrupt copy: a block failed authentication');
            }
            [$plain, $tag] = $r;
            if (fwrite($out, $plain) !== strlen($plain)) {
                throw new RuntimeException('archive write failed');
            }
            $final = $tag === SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL;
        }
        if (fread($in, 1) !== '') {
            throw new RuntimeException('corrupt copy: data after the final block');
        }
    }
}

if (!function_exists('offhost_code_migrations')) {
    /** Numbered migration files this code ships (NNNN_*.sql), sorted. @return string[] */
    function offhost_code_migrations(?string $root = null): array
    {
        $root ??= dirname(__DIR__);
        $out = [];
        foreach (glob($root . '/database/migrations/[0-9][0-9][0-9][0-9]_*.sql') ?: [] as $f) {
            $out[] = basename($f);
        }
        sort($out, SORT_STRING);
        return $out;
    }
}

if (!function_exists('offhost_compatibility')) {
    /**
     * Can this code restore an archive with $header? Null when it can, otherwise the reason. An archive whose
     * newest migration this code does not ship comes from a newer OPNManager: restoring it with older code would
     * run a schema the code does not understand.
     */
    function offhost_compatibility(array $header, ?array $codeMigrations = null): ?string
    {
        $codeMigrations ??= offhost_code_migrations();
        $latest = (string)($header['schema_latest'] ?? '');
        if ($latest === '') {
            return null;   // older archives do not record it; the restored database is checked instead
        }
        if (!in_array($latest, $codeMigrations, true)) {
            $have = $codeMigrations ? end($codeMigrations) : 'none';
            return "version mismatch: the archive's schema ends at {$latest} (OPNManager " . (string)($header['app_version'] ?? '?')
                . "), which this code ({$have}) does not include; install that version or newer first";
        }
        return null;
    }
}

if (!function_exists('offhost_settings')) {
    /** @return array{enabled:bool, dir:string, public_key:string, retention:int, last:array} */
    function offhost_settings(): array
    {
        $rows = [];
        try {
            $rows = db()->query("SELECT name, value FROM settings WHERE name IN ('offhost_enabled','offhost_dir','offhost_public_key','offhost_retention','offhost_last')")
                ->fetchAll(PDO::FETCH_KEY_PAIR);
        } catch (Throwable $e) {
            error_log('OPNMGR: could not read off-host settings: ' . $e->getMessage());
        }
        $last = json_decode((string)($rows['offhost_last'] ?? ''), true);
        return [
            'enabled' => ($rows['offhost_enabled'] ?? '0') === '1',
            'dir' => (string)($rows['offhost_dir'] ?? ''),
            'public_key' => (string)($rows['offhost_public_key'] ?? ''),
            'retention' => max(1, min(365, (int)($rows['offhost_retention'] ?? 7))),
            'last' => is_array($last) ? $last : [],
        ];
    }
}

if (!function_exists('offhost_validate_destination')) {
    /** Null when $dir can take copies, otherwise the reason. */
    function offhost_validate_destination(string $dir, string $appRoot): ?string
    {
        if ($dir === '' || $dir[0] !== '/' || str_contains($dir, '..') || preg_match('/[\x00-\x1f]/', $dir)) {
            return 'the destination must be an absolute directory path';
        }
        if (!is_dir($dir)) {
            return 'the destination directory does not exist (mount it first)';
        }
        if (!is_writable($dir)) {
            return 'the destination directory is not writable by ' . (function_exists('sysbackup_process_user') ? sysbackup_process_user() : 'this process');
        }
        $real = (string)realpath($dir);
        $root = (string)realpath($appRoot);
        if ($root !== '' && ($real === $root || str_starts_with($real . '/', $root . '/'))) {
            return 'the destination must not be inside the application directory';
        }
        return null;
    }
}

if (!function_exists('offhost_same_filesystem')) {
    /** Whether $dir is on the same filesystem as the application (then it is not off-host). Null when unknown. */
    function offhost_same_filesystem(string $dir, string $appRoot): ?bool
    {
        $a = @stat($dir);
        $b = @stat($appRoot);
        return ($a === false || $b === false) ? null : $a['dev'] === $b['dev'];
    }
}

if (!function_exists('offhost_save_settings')) {
    /**
     * Save the off-host configuration (administrator action). Enabling needs a valid destination and public key.
     * @return array{ok:bool, error?:string}
     */
    function offhost_save_settings(bool $enabled, string $dir, string $publicKey, int $retention, string $appRoot): array
    {
        $dir = rtrim(trim($dir), '/');
        $raw = offhost_parse_public_key($publicKey);
        if (trim($publicKey) !== '' && $raw === null) {
            return ['ok' => false, 'error' => 'the recipient key is not an off-host PUBLIC key (never paste the private key here)'];
        }
        if ($enabled) {
            if ($raw === null) {
                return ['ok' => false, 'error' => 'a recipient public key is required to enable off-host copies'];
            }
            $why = offhost_validate_destination($dir, $appRoot);
            if ($why !== null) {
                return ['ok' => false, 'error' => $why];
            }
        }
        $retention = max(1, min(365, $retention));
        $upsert = db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)');
        $upsert->execute(['offhost_enabled', $enabled ? '1' : '0']);
        $upsert->execute(['offhost_dir', $dir]);
        $upsert->execute(['offhost_public_key', $raw !== null ? OFFHOST_PUBLIC_PREFIX . base64_encode($raw) : '']);
        $upsert->execute(['offhost_retention', (string)$retention]);
        return ['ok' => true];
    }
}

if (!function_exists('offhost_inventory')) {
    /** @return array<int,array{name:string,size:int,mtime:int,dev:int,ino:int}> */
    function offhost_inventory(string $dir): array
    {
        $out = [];
        if ($dir === '' || !is_dir($dir)) { return []; }
        foreach (@scandir($dir) ?: [] as $name) {
            if (!offhost_valid_name($name)) { continue; }
            $path = rtrim($dir, '/') . '/' . $name;
            clearstatcache(true, $path);
            $stat = @lstat($path);
            if ($stat && ($stat['mode'] & 0170000) === 0100000 && $stat['nlink'] === 1) {
                $out[] = ['name' => $name, 'size' => $stat['size'], 'mtime' => $stat['mtime'],
                    'dev' => $stat['dev'], 'ino' => $stat['ino']];
            }
        }
        usort($out, fn($a, $b) => $b['mtime'] <=> $a['mtime'] ?: strcmp($b['name'], $a['name']));
        return $out;
    }
}

if (!function_exists('offhost_list')) {
    /** Sealed copies in $dir, newest first. @return array<int,array{name:string,size:int,mtime:int}> */
    function offhost_list(string $dir): array
    {
        return array_map(static fn($f) => ['name' => $f['name'], 'size' => $f['size'], 'mtime' => $f['mtime']], offhost_inventory($dir));
    }
}

if (!function_exists('offhost_prune')) {
    /** Keep the newest $keep copies in $dir. @return string[] removed names */
    function offhost_prune(string $dir, int $keep): array
    {
        $gone = [];
        foreach (array_slice(offhost_inventory($dir), max(1, $keep)) as $f) {
            $path = rtrim($dir, '/') . '/' . $f['name'];
            if (offhost_remove_copy($path, $f)) {
                $gone[] = $f['name'];
            }
        }
        return $gone;
    }
}

if (!function_exists('offhost_copy_archive')) {
    /**
     * Seal an existing System backup archive into the configured destination and apply retention.
     * @return array{ok:bool, error?:string, name?:string, bytes?:int, pruned?:string[]}
     */
    function offhost_copy_archive(string $archive, array $cfg, array $meta): array
    {
        $raw = offhost_parse_public_key($cfg['public_key']);
        if ($raw === null) {
            return ['ok' => false, 'error' => 'no valid recipient public key is configured'];
        }
        $stamp = gmdate('Y-m-d_H-i-s');
        $name = OFFHOST_PREFIX . $stamp . OFFHOST_SUFFIX;
        if (file_exists($cfg['dir'] . '/' . $name)) {
            $name = OFFHOST_PREFIX . $stamp . '_' . bin2hex(random_bytes(3)) . OFFHOST_SUFFIX;
        }
        $r = offhost_encrypt_file($archive, $cfg['dir'] . '/' . $name, $raw, $meta);
        if (!$r['ok']) {
            return $r;
        }
        return ['ok' => true, 'name' => $name, 'bytes' => (int)filesize($cfg['dir'] . '/' . $name), 'pruned' => offhost_prune($cfg['dir'], (int)$cfg['retention'])];
    }
}

if (!function_exists('offhost_record_last')) {
    function offhost_record_last(array $r): void
    {
        $v = ['at' => date('c'), 'ok' => (bool)$r['ok'], 'name' => (string)($r['name'] ?? ''), 'bytes' => (int)($r['bytes'] ?? 0), 'error' => (string)($r['error'] ?? '')];
        db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)')
            ->execute(['offhost_last', json_encode($v)]);
    }
}

if (!function_exists('offhost_run')) {
    /**
     * Create a fresh System backup and seal it to the destination (the scheduled job and the "Copy now" button).
     * @param array{host:string,user:string,pass:string,name:string} $db
     * @return array{ok:bool, error?:string, name?:string, bytes?:int, skipped?:bool}
     */
    function offhost_run(string $appRoot, array $db, string $version): array
    {
        require_once __DIR__ . '/system_backup.php';
        $cfg = offhost_settings();
        if (!$cfg['enabled']) {
            return ['ok' => true, 'skipped' => true, 'error' => 'off-host copies are not enabled'];
        }
        $why = offhost_validate_destination($cfg['dir'], $appRoot);
        if ($why !== null) {
            $r = ['ok' => false, 'error' => $why];
            offhost_record_last($r);
            return $r;
        }
        $b = sysbackup_create($appRoot, $db, $version);
        if (!$b['ok']) {
            $r = ['ok' => false, 'error' => 'backup failed: ' . ($b['error'] ?? '')];
            offhost_record_last($r);
            return $r;
        }
        $schema = sysbackup_schema_state();
        $r = offhost_copy_archive(sysbackup_dir() . '/' . $b['name'], $cfg, [
            'app_version' => $version, 'schema_latest' => $schema['latest'], 'schema_count' => $schema['count'],
            'instance' => function_exists('instance_id') ? instance_id() : '',
        ]);
        offhost_record_last($r);
        if (function_exists('audit_log')) {
            audit_log('system_backup.offhost_copy', ['object_type' => 'system_backup', 'success' => $r['ok'],
                'metadata' => ['file' => $r['name'] ?? '', 'error' => $r['error'] ?? '']]);
        }
        return $r;
    }
}
