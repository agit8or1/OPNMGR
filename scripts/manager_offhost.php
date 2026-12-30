<?php
/**
 * Off-host copies of OPNManager's own backup, from the command line (inc/manager_offhost.php,
 * docs/MANAGER_RECOVERY.md).
 *
 * keygen, inspect and decrypt need only PHP with sodium and this repository: no database, no .env, no running
 * installation. They are meant to run on the machine that keeps the private key, or on a clean recovery host.
 *
 *   php scripts/manager_offhost.php keygen --out <secret-key-file>
 *       Create a recipient key pair. The secret key is written 0600 to the file (never over an existing one); the
 *       public key is printed for System backup > Recovery. Keep the secret key OFF the OPNManager host.
 *   php scripts/manager_offhost.php inspect <copy.opnmgr-sealed>
 *       Print the clear header (version, schema, date, recipient fingerprint) and whether this code can restore it.
 *   php scripts/manager_offhost.php decrypt <copy.opnmgr-sealed> --key <secret-key-file> --out <archive.tar.gz>
 *       Open a copy into the System backup archive it holds. Refuses an existing --out file, a wrong key, a
 *       corrupt or truncated copy, and a copy from a newer OPNManager than this code.
 *   php scripts/manager_offhost.php copy-now
 *       Make a sealed copy now with the installation's configuration (needs the installation; same as the job).
 *
 * Exit codes: 0 ok, 1 refused or failed, 2 usage.
 *
 * @since 3.150.0
 */

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("manager_offhost.php may only be run from the command line\n");
}
if (!extension_loaded('sodium')) {
    fwrite(STDERR, "the PHP sodium extension is required\n");
    exit(1);
}
require_once __DIR__ . '/../inc/manager_offhost.php';

/** Value of --name <v> or --name=<v>. */
function moh_opt(array $argv, string $name): ?string
{
    foreach ($argv as $i => $a) {
        if ($a === "--{$name}") {
            return $argv[$i + 1] ?? null;
        }
        if (str_starts_with($a, "--{$name}=")) {
            return substr($a, strlen($name) + 3);
        }
    }
    return null;
}

function moh_fail(string $msg, int $code = 1): never
{
    fwrite(STDERR, $msg . "\n");
    exit($code);
}

function moh_keygen(?string $out): never
{
    if ($out === null || $out === '') {
        moh_fail('usage: manager_offhost.php keygen --out <secret-key-file>', 2);
    }
    if (file_exists($out)) {
        moh_fail("refusing to overwrite {$out}");
    }
    $kp = offhost_keypair_generate();
    $old = umask(0077);
    $ok = @file_put_contents($out, $kp['secret'] . "\n", LOCK_EX);
    umask($old);
    if ($ok === false) {
        moh_fail("cannot write {$out}");
    }
    chmod($out, 0600);
    $raw = offhost_parse_public_key($kp['public']);
    echo "Secret key written to {$out} (0600). Keep it OFF the OPNManager host and back it up.\n";
    echo 'Recipient fingerprint: ' . offhost_fingerprint((string)$raw) . "\n";
    echo "Public key (paste into System backup > Recovery):\n{$kp['public']}\n";
    exit(0);
}

function moh_inspect(?string $file): never
{
    if ($file === null) {
        moh_fail('usage: manager_offhost.php inspect <copy>', 2);
    }
    $h = offhost_read_header($file);
    if (!$h['ok']) {
        moh_fail($h['error']);
    }
    echo json_encode($h['header'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    $why = offhost_compatibility($h['header']);
    echo $why === null ? "This code can restore it.\n" : "NOT restorable with this code: {$why}\n";
    exit($why === null ? 0 : 1);
}

function moh_decrypt(?string $file, ?string $keyFile, ?string $out): never
{
    if ($file === null || $keyFile === null || $out === null) {
        moh_fail('usage: manager_offhost.php decrypt <copy> --key <secret-key-file> --out <archive.tar.gz>', 2);
    }
    $h = offhost_read_header($file);
    if (!$h['ok']) {
        moh_fail($h['error']);
    }
    $why = offhost_compatibility($h['header']);
    if ($why !== null) {
        moh_fail($why);
    }
    $raw = is_readable($keyFile) ? offhost_parse_secret_key((string)file_get_contents($keyFile)) : null;
    if ($raw === null) {
        moh_fail("{$keyFile} is not a readable off-host secret key");
    }
    $r = offhost_decrypt_file($file, $out, $raw);
    sodium_memzero($raw);
    if (!$r['ok']) {
        moh_fail('decrypt refused: ' . $r['error']);
    }
    echo "Archive written to {$out} (0600): OPNManager {$r['header']['app_version']}, schema {$r['header']['schema_latest']}, taken {$r['header']['created_at']}.\n";
    exit(0);
}

$cmd = $argv[1] ?? '';
$rest = array_slice($argv, 2);
$positional = array_values(array_filter($rest, fn($a) => !str_starts_with($a, '--')));
switch ($cmd) {
    case 'keygen':
        moh_keygen(moh_opt($rest, 'out'));
    case 'inspect':
        moh_inspect($positional[0] ?? null);
    case 'decrypt':
        moh_decrypt($positional[0] ?? null, moh_opt($rest, 'key'), moh_opt($rest, 'out'));
    case 'copy-now':
        require_once __DIR__ . '/../inc/bootstrap_agent.php';
        require_once __DIR__ . '/../inc/audit.php';
        $r = offhost_run(dirname(__DIR__), ['host' => DB_HOST, 'user' => DB_USER, 'pass' => DB_PASS, 'name' => DB_NAME], defined('APP_VERSION') ? APP_VERSION : 'unknown');
        echo !empty($r['skipped']) ? "off-host copies are not enabled\n" : ($r['ok'] ? "sealed copy {$r['name']}\n" : "failed: {$r['error']}\n");
        exit($r['ok'] ? 0 : 1);
    default:
        moh_fail("usage: manager_offhost.php keygen|inspect|decrypt|copy-now (see the header of this file)", 2);
}
