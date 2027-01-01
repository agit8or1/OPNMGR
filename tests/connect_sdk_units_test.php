<?php
/**
 * Parts of the vendored Agit8or Connect PHP SDK (lib/agit8or-connect) that OPNManager ships but no other suite runs:
 * hash-chained audit records and signed audit exports (Audit), negotiated extensions and actor attribution
 * (Extensions), stateless DPoP nonces (NonceIssuer, DpopNonceRequired), the key rotation state machine (Rotation),
 * the approved-destination policy (Destinations), Quick Connect's PKCE, egress, URL, authorisation-response and probe
 * checks (QuickConnect, the parts the responder suite does not reach), and the application catalog's schema
 * validator, event-data checks,
 * release verification and capability review (Catalog), the last on tampered copies of the bundled catalog in a
 * temporary directory, and the msp-* contract helpers (Msp) on the upstream test vectors.
 *
 * Pure library behaviour with fixed clocks and fixed times: no database, network or wall-clock boundary is used.
 * The suite still refuses a non-test DB_NAME like every other suite.
 *
 *   DB_NAME=opnsense_fw_test php tests/connect_sdk_units_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/lib/agit8or-connect/autoload.php';

use Agit8or\Connect\{Audit, Bytes, Catalog, ConnectError, Destinations, DpopNonceRequired, Extensions, Json, Keys, Msp, NonceIssuer, QuickConnect, Rotation};

/** 'valid' when $fn returns, else the ConnectError code (or the exception class for other errors). */
function csdk_code(callable $fn): string
{
    try {
        $fn();
        return 'valid';
    } catch (ConnectError $e) {
        return $e->errorCode;
    } catch (\Throwable $e) {
        return get_class($e);
    }
}

/** The message of the ConnectError $fn throws, or ''. */
function csdk_message(callable $fn): string
{
    try {
        $fn();
        return '';
    } catch (ConnectError $e) {
        return $e->safeMessage;
    }
}

/** A hash chain of $n records starting at $prev and seq $seq0, in export-entry form. */
function csdk_chain(int $n, string $prev = Audit::GENESIS, int $seq0 = 1): array
{
    $out = [];
    for ($i = 0; $i < $n; $i++) {
        $record = ['action' => 'connection.approved', 'n' => $seq0 + $i, 'by' => 'admin'];
        $hash = Audit::entryHash($prev, $record);
        $out[] = ['seq' => $seq0 + $i, 'record' => $record, 'prev_hash' => $prev, 'hash' => $hash];
        $prev = $hash;
    }
    return $out;
}

const CSDK_NOW = 1765000000;
const CSDK_ISS = 'https://opnmgr.example.test';

// ---------------------------------------------------------------------------------------------------------------
T::group('Audit: hash chain');
$entries = csdk_chain(4);
$tuples = array_map(fn($e) => [$e['record'], $e['prev_hash'], $e['hash']], $entries);
T::ok(Audit::verifyChain($tuples) === null, 'an intact chain verifies');
T::eq(64, strlen($entries[0]['hash']), 'entry hashes are SHA-256 hex');
T::eq(Audit::entryHash(Audit::GENESIS, (object)['by' => 'admin', 'n' => 1, 'action' => 'connection.approved']), $entries[0]['hash'],
    'the hash is over canonical JSON: key order and object/array form do not matter');
$tampered = $tuples;
$tampered[2][0]['by'] = 'mallory';
T::eq(2, Audit::verifyChain($tampered), 'an edited record is found at its index');
$relinked = $tuples;
$relinked[1][1] = str_repeat('a', 64);
T::eq(1, Audit::verifyChain($relinked), 'a wrong stored prev hash is found');
T::eq(0, Audit::verifyChain($tuples, str_repeat('b', 64)), 'a chain checked from the wrong start fails at once');
T::ok(Audit::verifyChain([]) === null, 'an empty chain is intact');

T::group('Audit: signed checkpoints');
$key = Keys::fromSeed(str_repeat("\x01", 32));
$other = Keys::fromSeed(str_repeat("\x02", 32));
$last = $entries[3];
$cp = Audit::signCheckpoint($key, CSDK_ISS, 4, $last['hash'], CSDK_NOW);
$claims = Audit::verifyCheckpoint($cp, $key->publicKey(), CSDK_ISS);
T::eq([CSDK_ISS, 4, $last['hash'], CSDK_NOW], [$claims['iss'], $claims['seq'], $claims['hash'], $claims['iat']], 'checkpoint claims round-trip');
T::eq('InvalidArgumentException', csdk_code(fn() => Audit::signCheckpoint($key, CSDK_ISS, 0, $last['hash'], CSDK_NOW)), 'seq 0 refused when signing');
T::eq('InvalidArgumentException', csdk_code(fn() => Audit::signCheckpoint($key, CSDK_ISS, 1, 'ABC', CSDK_NOW)), 'a non-hex hash refused when signing');
T::eq(ConnectError::INVALID_SIGNATURE, csdk_code(fn() => Audit::verifyCheckpoint($cp, $other->publicKey(), CSDK_ISS)), 'another key does not verify');
T::eq(ConnectError::INVALID_SIGNATURE, csdk_code(fn() => Audit::verifyCheckpoint($cp, $key->publicKey(), 'https://other.test')), 'another issuer is refused');
// A correctly signed checkpoint whose claims are malformed (made with the generic signer).
$badClaims = \Agit8or\Connect\Jws::sign($key, ['alg' => 'EdDSA', 'typ' => Audit::TYP_CHECKPOINT, 'kid' => Keys::thumbprint($key)],
    ['iss' => CSDK_ISS, 'seq' => '4', 'hash' => $last['hash'], 'iat' => CSDK_NOW]);
T::eq(ConnectError::INVALID_REQUEST, csdk_code(fn() => Audit::verifyCheckpoint($badClaims, $key->publicKey(), CSDK_ISS)), 'a string seq is malformed');

T::group('Audit: export bundles');
$bundle = Audit::exportBundle($entries, $cp, CSDK_ISS);
T::eq(Audit::EXPORT_FORMAT, $bundle['format'], 'export format marker');
T::eq(['seq' => 4, 'hash' => $last['hash'], 'count' => 4], Audit::verifyExport($bundle, $key->publicKey(), CSDK_ISS), 'a full export verifies');
T::eq(['seq' => 4, 'hash' => $last['hash'], 'count' => 4],
    Audit::verifyExport(json_decode(json_encode($bundle), true), $key->publicKey(), CSDK_ISS), 'and verifies after a JSON round trip (decoded as arrays)');
T::ok(Audit::verifyExport($bundle, $key->publicKey(), CSDK_ISS, [['seq' => 2, 'hash' => $entries[1]['hash']], ['seq' => 99, 'hash' => 'x']])['count'] === 4,
    'matching and out-of-range published checkpoints are accepted');

$vx = fn(mixed $b, array $known = []) => csdk_message(fn() => Audit::verifyExport($b, $key->publicKey(), CSDK_ISS, $known));
T::eq('not an audit export', $vx(['format' => 'other']), 'wrong format');
T::eq('not an audit export', $vx('a string'), 'not an object');
T::eq('export from another installation', $vx(['issuer' => 'https://x.test'] + $bundle), 'another issuer');
T::eq('empty export', $vx(['entries' => []] + $bundle), 'no entries');
T::eq('start_seq malformed', $vx(['start_seq' => 0] + $bundle), 'start_seq 0');
T::eq('an export from the start must begin at the genesis hash', $vx(['start_prev' => str_repeat('c', 64)] + $bundle), 'seq 1 not at genesis');
$gap = $entries;
$gap[2]['seq'] = 7;
T::eq('entry 2 out of sequence', $vx(['entries' => $gap] + $bundle), 'a gap in seq');
$edit = $entries;
$edit[1]['record']['by'] = 'mallory';
T::eq('chain broken at seq 2', $vx(['entries' => $edit] + $bundle), 'an edited record');
T::eq('checkpoint does not verify', $vx(['checkpoint' => Audit::signCheckpoint($other, CSDK_ISS, 4, $last['hash'], CSDK_NOW)] + $bundle), 'checkpoint by another key');
T::eq('export does not end at its signed checkpoint', $vx(['checkpoint' => Audit::signCheckpoint($key, CSDK_ISS, 3, $entries[2]['hash'], CSDK_NOW)] + $bundle),
    'a checkpoint for an earlier entry (truncation hidden behind it is not accepted)');
T::eq('history differs from the published checkpoint at seq 2', $vx($bundle, [['seq' => 2, 'hash' => str_repeat('d', 64)]]), 'rewritten history');

// A continuation export (seq 5..6) chained on the published checkpoint at seq 4.
$cont = csdk_chain(2, $last['hash'], 5);
$cp6 = Audit::signCheckpoint($key, CSDK_ISS, 6, $cont[1]['hash'], CSDK_NOW);
$contBundle = Audit::exportBundle($cont, $cp6, CSDK_ISS, $last['hash'], 5);
T::eq(['seq' => 6, 'hash' => $cont[1]['hash'], 'count' => 2],
    Audit::verifyExport($contBundle, $key->publicKey(), CSDK_ISS, [['seq' => 4, 'hash' => $last['hash']]]), 'a continuation verifies from the published checkpoint');
T::eq('export does not continue from the published checkpoint', $vx($contBundle, [['seq' => 4, 'hash' => str_repeat('e', 64)]]),
    'a continuation that does not start at the published checkpoint');

// ---------------------------------------------------------------------------------------------------------------
T::group('Extensions: discovery and actors');
T::eq(['dpop-nonce' => 1, 'actor' => 1, 'action-approval' => 1], Extensions::discoveryExtensions(), 'advertised extensions are the highest version of each');
T::eq(['x' => 3], Extensions::discoveryExtensions(['x' => [1, 3, 2]]), 'highest of several versions');
T::eq('user:42', Extensions::validateActor('user:42'), 'opaque actor id accepted');
T::eq(str_repeat('a', 128), Extensions::validateActor(str_repeat('a', 128)), '128 characters accepted');
foreach (['too long' => str_repeat('a', 129), 'empty' => '', 'leading dot' => '.x', 'space' => 'a b', 'not a string' => 42] as $why => $v) {
    T::eq(Extensions::INVALID_ACTOR, csdk_code(fn() => Extensions::validateActor($v)), "actor refused: {$why}");
}
T::eq(['act' => ['sub' => 'alice']], Extensions::actorClaim('alice'), 'actor claim shape');
$neg = [Extensions::ACTOR => 1];
T::ok(Extensions::actorOf([], $neg) === null && Extensions::actorOf(['act' => null], []) === null, 'no act claim: no actor (negotiated or not)');
T::eq('alice', Extensions::actorOf(['act' => ['sub' => 'alice']], $neg), 'actor of a token on a connection that negotiated actor/1');
T::eq('alice', Extensions::actorOf(['act' => (object)['sub' => 'alice']], $neg), 'decoded JSON object form');
T::eq(ConnectError::INVALID_TOKEN, csdk_code(fn() => Extensions::actorOf(['act' => ['sub' => 'alice']], [])), 'actor tokens refused when not negotiated');
T::eq(ConnectError::INVALID_TOKEN, csdk_code(fn() => Extensions::actorOf(['act' => ['sub' => 'alice']], [Extensions::ACTOR => 2])), 'only version 1 is understood');
T::eq(ConnectError::INVALID_TOKEN, csdk_code(fn() => Extensions::actorOf(['act' => ['sub' => 'a', 'act' => ['sub' => 'b']]], $neg)), 'nested delegation refused');
T::eq(ConnectError::INVALID_TOKEN, csdk_code(fn() => Extensions::actorOf(['act' => 'alice'], $neg)), 'a string act claim refused');
T::eq(ConnectError::INVALID_TOKEN, csdk_code(fn() => Extensions::actorOf(['act' => ['sub' => 'bad actor']], $neg)), 'a malformed actor id is an invalid token, not invalid_actor');
T::eq('actor:conn-1:alice', Extensions::operatorFor('conn-1', 'alice'), 'operator label with an actor');
T::eq('connection:conn-1', Extensions::operatorFor('conn-1', null), 'operator label without one');
T::eq(32, strlen(Extensions::newNonceSecret()), 'nonce secrets are 32 random bytes');
T::ok(Extensions::nonceIssuer(str_repeat('k', 32)) instanceof NonceIssuer, 'nonce issuer factory');

T::group('NonceIssuer: stateless DPoP nonces with a fixed clock');
$t = 1765000200;  // window index 5883334 (300 s windows), 200 s into it
$clock = function () use (&$t) { return $t; };
$ni = new NonceIssuer(str_repeat('s', 32), 300, $clock);
$n = $ni->issue('token-endpoint');
T::ok(preg_match('/^[A-Za-z0-9_-]{32}$/', $n) === 1, 'nonce is 24 bytes base64url (32 characters)');
T::ok($ni->valid($n, 'token-endpoint'), 'valid in its window');
T::ok(!$ni->valid($n, 'resource'), 'bound to its context');
T::ok(!(new NonceIssuer(str_repeat('z', 32), 300, $clock))->valid($n, 'token-endpoint'), 'bound to the secret');
$t += 300;
T::ok($ni->valid($n, 'token-endpoint'), 'still valid in the next window');
$t += 300;
T::ok(!$ni->valid($n, 'token-endpoint'), 'expired two windows later');
$t = 1765000200 - 300;
T::ok(!$ni->valid($n, 'token-endpoint'), 'a nonce from the future is refused');
$t = 1765000200;
T::ok(!$ni->valid(42, 'token-endpoint') && !$ni->valid('short', 'token-endpoint') && !$ni->valid(str_repeat('A', 40), 'token-endpoint'),
    'non-strings, short values and wrong lengths are refused');
T::ok(!$ni->valid(str_repeat('A', 33), 'token-endpoint'), 'undecodable base64url is refused');
T::eq('InvalidArgumentException', csdk_code(fn() => new NonceIssuer('short')), 'a secret under 32 bytes is refused');
$ni->check($n, 'token-endpoint');
T::ok(true, 'check() accepts a valid nonce');
try {
    $ni->check('nope', 'token-endpoint');
    T::ok(false, 'check() refuses an invalid nonce');
} catch (DpopNonceRequired $e) {
    T::ok($e->errorCode === Extensions::USE_DPOP_NONCE && $e->status === 401 && $ni->valid($e->nonce, 'token-endpoint'),
        'check() throws use_dpop_nonce (401) carrying a fresh valid nonce');
}
$real = new NonceIssuer(str_repeat('s', 32));
T::ok($real->valid($real->issue('x'), 'x'), 'the default clock issues nonces it accepts');

// ---------------------------------------------------------------------------------------------------------------
T::group('Rotation: key state machine');
T::eq(Rotation::ACTIVE, Rotation::transition(Rotation::STAGED, 'validated'), 'staged -> active');
T::eq(Rotation::FAILED, Rotation::transition(Rotation::STAGED, 'validation_failed'), 'staged -> failed');
T::eq(Rotation::RETIRING, Rotation::transition(Rotation::ACTIVE, 'superseded'), 'active -> retiring');
T::eq(Rotation::RETIRED, Rotation::transition(Rotation::RETIRING, 'overlap_over'), 'retiring -> retired');
foreach ([Rotation::STAGED, Rotation::ACTIVE, Rotation::RETIRING] as $s) {
    T::eq(Rotation::RETIRED, Rotation::transition($s, 'revoke'), "{$s} -> retired on revoke");
}
T::eq('DomainException', csdk_code(fn() => Rotation::transition(Rotation::RETIRED, 'validated')), 'a retired key cannot come back');
T::eq('DomainException', csdk_code(fn() => Rotation::transition(Rotation::ACTIVE, 'validated')), 'an active key cannot be validated again');
$keys = [['kid' => 'old', 'state' => Rotation::RETIRING, 'retire_after' => CSDK_NOW - 1],
         ['kid' => 'cur', 'state' => Rotation::ACTIVE, 'activated_at' => CSDK_NOW - 1000],
         ['kid' => 'later', 'state' => Rotation::RETIRING, 'retire_after' => CSDK_NOW + 50],
         ['kid' => 'nodate', 'state' => Rotation::RETIRING]];
T::ok(Rotation::dueForRotation($keys, CSDK_NOW, 1000), 'due when the interval has passed (boundary inclusive)');
T::ok(!Rotation::dueForRotation($keys, CSDK_NOW, 1001), 'not due one second earlier');
T::ok(!Rotation::dueForRotation(array_merge($keys, [['kid' => 'new', 'state' => Rotation::STAGED]]), CSDK_NOW, 10), 'not due while a key is staged');
T::ok(!Rotation::dueForRotation([['kid' => 'x', 'state' => Rotation::RETIRED]], CSDK_NOW, 10), 'not due without an active key');
T::eq(['old'], Rotation::toRetire($keys, CSDK_NOW), 'only retiring keys whose overlap is over are retired');
T::eq(['old', 'later'], Rotation::toRetire($keys, CSDK_NOW + 50), 'overlap end is inclusive');

// ---------------------------------------------------------------------------------------------------------------
T::group('Destinations: approved network policy');
$dst = fn(array $a) => csdk_code(fn() => Destinations::checkAddress($a));
T::eq('valid', $dst(['net' => '1.1.1.0/24']), 'public /24');
T::eq('valid', $dst(['net' => '8.8.8.8/32']), 'public host');
T::eq('valid', $dst(['net' => '10.20.0.0/24', 'private' => true]), 'private range approved explicitly as private');
T::eq('valid', $dst(['net' => '2606:4700::/48']), 'public IPv6 /48');
T::eq('valid', $dst(['net' => '1.1.1.1/32', 'not_before' => 100, 'not_after' => 200]), 'validity window');
$dmsg = fn(array $a) => csdk_message(fn() => Destinations::checkAddress($a));
T::eq('approved address malformed', $dmsg(['net' => 'not-an-ip']), 'malformed');
T::eq('approved address malformed', $dmsg([]), 'missing');
T::eq('approved address is not canonical', $dmsg(['net' => '2606:4700:0::/48']), 'non-canonical IPv6');
T::eq('approved range too broad (at most /24)', $dmsg(['net' => '1.1.0.0/16']), 'IPv4 range broader than /24');
T::eq('approved range too broad (at most /48)', $dmsg(['net' => '2606::/32']), 'IPv6 range broader than /48');
T::ok(str_contains($dmsg(['net' => '127.0.0.1/32']), 'loopback address and can never be a destination'), 'loopback never');
T::ok(str_contains($dmsg(['net' => '169.254.169.254/32']), 'metadata address'), 'cloud metadata never');
T::ok(str_contains($dmsg(['net' => '192.168.1.0/24']), 'must be approved explicitly as a private address'), 'private needs the explicit flag');
T::ok(str_contains($dmsg(['net' => '1.1.1.1/32', 'private' => true]), 'not private but is marked private'), 'inconsistent private flag');
T::eq('address validity times must be integers', $dmsg(['net' => '1.1.1.1/32', 'not_before' => '100']), 'string time');
T::eq('address validity times must be integers', $dmsg(['net' => '1.1.1.1/32', 'not_after' => -1]), 'negative time');
T::eq('address validity window is empty', $dmsg(['net' => '1.1.1.1/32', 'not_before' => 200, 'not_after' => 200]), 'empty window');
T::eq(Destinations::INVALID_DESTINATION, $dst(['net' => '0.0.0.0/8']), 'error code is invalid_destination');

// ---------------------------------------------------------------------------------------------------------------
T::group('QuickConnect: PKCE, egress addresses and source binding');
$v = QuickConnect::generatePkceVerifier();
T::eq(Bytes::sha256B64url($v), QuickConnect::pkceChallenge($v), 'S256 challenge of a generated verifier');
T::eq(ConnectError::INVALID_REQUEST, csdk_code(fn() => QuickConnect::pkceChallenge('short')), 'a short verifier is refused');
T::eq(ConnectError::INVALID_REQUEST, csdk_code(fn() => QuickConnect::pkceChallenge(42)), 'a non-string verifier is refused');
T::eq('198.51.100.7/32', QuickConnect::normalizeNet('198.51.100.7'), 'a bare address becomes a host route');
T::eq(ConnectError::INVALID_EGRESS, csdk_code(fn() => QuickConnect::normalizeNet('198.51.100.7/24')), 'host bits set under the prefix are malformed');
T::eq('2001:db8::/48', QuickConnect::normalizeNet('2001:DB8:0::/48'), 'IPv6 is lower-cased and compressed');
foreach (['not an address' => 'nope', 'non-string' => 7, 'bad prefix' => '10.0.0.0/33'] as $why => $bad) {
    T::eq(ConnectError::INVALID_EGRESS, csdk_code(fn() => QuickConnect::normalizeNet($bad)), "malformed: {$why}");
}
T::eq('IPv4-mapped IPv6 addresses are not accepted', csdk_message(fn() => QuickConnect::normalizeNet('::ffff:198.51.100.7')), 'IPv4-mapped IPv6 refused');
T::ok(QuickConnect::isPrivateNet('10.1.2.0/24') && QuickConnect::isPrivateNet('fd00::/64') && !QuickConnect::isPrivateNet('198.51.100.0/24'),
    'private ranges recognised, public ones not');
T::eq('198.51.100.0/24', QuickConnect::checkNet('198.51.100.0/24'), 'a canonical public /24 is accepted');
T::eq('address is not in canonical form', csdk_message(fn() => QuickConnect::checkNet('2001:DB8::/48')), 'non-canonical refused by checkNet');
T::eq('address range too broad', csdk_message(fn() => QuickConnect::checkNet('10.0.0.0/8')), 'a range broader than /16 refused');
T::ok(str_starts_with(csdk_message(fn() => QuickConnect::checkNet('127.0.0.1/32')), 'loopback, link-local'), 'loopback refused');
$eg = QuickConnect::egressEntries(['198.51.100.7', ['net' => '203.0.113.0/24', 'note' => 'office']], ['198.51.100.7/32' => 'gateway']);
T::eq([['net' => '198.51.100.7/32', 'note' => 'gateway'], ['net' => '203.0.113.0/24', 'note' => 'office']], $eg, 'egress entries built in order with notes');
T::eq(['198.51.100.7/32', '203.0.113.0/24'], QuickConnect::egressNets($eg), 'egress nets');
T::ok(QuickConnect::sourceInEgress('203.0.113.9', $eg) && QuickConnect::sourceInEgress('::ffff:198.51.100.7', $eg), 'a source inside an entry (also IPv4-mapped) is bound');
T::ok(!QuickConnect::sourceInEgress('192.0.2.1', $eg) && !QuickConnect::sourceInEgress('garbage', $eg), 'outside or malformed sources are not');
foreach (['none' => [], 'not a list' => ['a' => 1], 'nine' => array_fill(0, 9, ['net' => '198.51.100.1/32'])] as $why => $bad) {
    T::eq('egress must list 1 to 8 addresses', csdk_message(fn() => QuickConnect::validateEgress($bad)), "egress count refused: {$why}");
}
T::eq('egress entry malformed', csdk_message(fn() => QuickConnect::validateEgress([['note' => 'x']])), 'an entry without a net');
T::eq('egress note malformed', csdk_message(fn() => QuickConnect::validateEgress([['net' => '198.51.100.1/32', 'note' => str_repeat('n', 500)]])), 'an over-long note');
T::eq('egress address listed twice', csdk_message(fn() => QuickConnect::validateEgress([['net' => '198.51.100.1/32'], ['net' => '198.51.100.1/32']])), 'a duplicate');

T::group('QuickConnect: URLs and bases');
T::eq(['peer.example.net', 8443, '/qc/cb'], QuickConnect::parseHttpsUrl('https://peer.example.net:8443/qc/cb'), 'host, port and path');
T::eq('https://[2001:db8::1]', QuickConnect::originOf('https://[2001:db8::1]/x'), 'IPv6 origin');
T::eq(['2001:db8::1', 443], QuickConnect::originHostPort('https://[2001:db8::1]'), 'origin host without brackets');
$urlCases = [
    'http://peer.example.net'               => 'URL is not in canonical form',
    'https://peer.example.net/a/../b'       => 'URL path malformed',
    'https://peer.example.net:443'          => 'URL port malformed',
    'https://peer.example.net:70000'        => 'URL port malformed',
    'https://[1.2.3.4]'                     => 'URL host malformed',
    'https://[2001:DB8::1]'                 => 'URL is not in canonical form',
    'https://[2001:db8:0::1]'               => 'URL host is not canonical',
    'https://[::ffff:1.2.3.4]'              => 'URL host is not canonical',
    'https://1.2.3.999'                     => 'URL host malformed',
    'https://01.2.3.4'                      => 'URL host malformed',
    "https://peer\x01"                      => 'URL malformed',
];
foreach ($urlCases as $url => $msg) {
    T::eq($msg, csdk_message(fn() => QuickConnect::parseHttpsUrl($url)), "refused: {$url}");
}
T::eq('URL host too long', csdk_message(fn() => QuickConnect::parseHttpsUrl('https://' . implode('.', array_fill(0, 5, str_repeat('a', 60))))), 'a host over 253 characters');
T::eq('https://peer.example.net', QuickConnect::checkBase('https://peer.example.net'), 'a public base on 443');
T::eq('base port not allowed', csdk_message(fn() => QuickConnect::checkBase('https://peer.example.net:8443')), 'another port only when allowed');
T::eq('https://peer.example.net:8443', QuickConnect::checkBase('https://peer.example.net:8443', [8443]), 'allowed port');
T::eq('base host not allowed', csdk_message(fn() => QuickConnect::checkBase('https://app.localhost')), 'localhost names refused');
T::eq('base host not allowed', csdk_message(fn() => QuickConnect::checkBase('https://127.0.0.1')), 'loopback addresses refused');
T::eq('https://peer.example.net/cb', QuickConnect::checkRedirectUri('https://peer.example.net/cb', 'https://peer.example.net'), 'redirect on the initiator origin');
T::eq('redirect_uri needs a path', csdk_message(fn() => QuickConnect::checkRedirectUri('https://peer.example.net', 'https://peer.example.net')), 'redirect without a path');
T::eq('redirect_uri is not on the initiator origin', csdk_message(fn() => QuickConnect::checkRedirectUri('https://evil.example/cb', 'https://peer.example.net')), 'redirect elsewhere');

T::group('QuickConnect: authorisation round trip and probes');
$state = QuickConnect::generateState();
$cb = QuickConnect::authorizationResponseUrl('https://peer.example.net/cb', $state, str_repeat('c', 43), 'acc.jws.sig');
T::eq(['code' => str_repeat('c', 43), 'accept' => 'acc.jws.sig', 'state' => $state], QuickConnect::parseAuthorizationResponse($cb, $state), 'response parsed');
T::eq(ConnectError::STATE_MISMATCH, csdk_code(fn() => QuickConnect::parseAuthorizationResponse($cb, QuickConnect::generateState())), 'another attempt\'s state');
$errUrl = QuickConnect::authorizationResponseUrl('https://peer.example.net/cb', $state, error: 'access_denied');
T::eq('access_denied', csdk_code(fn() => QuickConnect::parseAuthorizationResponse($errUrl, $state)), 'a refusal carries its error code');
T::eq(ConnectError::INVALID_REQUEST, csdk_code(fn() => QuickConnect::parseAuthorizationResponse("https://x/cb?state={$state}&error=Bad%20Thing", $state)), 'a malformed error code becomes invalid_request');
T::eq(ConnectError::INVALID_REQUEST, csdk_code(fn() => QuickConnect::parseAuthorizationResponse("https://x/cb?state={$state}&code=short", $state)), 'an incomplete response');
T::eq(ConnectError::INVALID_REQUEST, csdk_code(fn() => QuickConnect::parseQuery('a=1&a=2')), 'a repeated parameter is refused');
T::eq(['a' => '1', 'b' => ''], QuickConnect::parseQuery('https://x/?a=1&&b#frag'), 'empty pairs skipped, fragment ignored');
T::eq('InvalidArgumentException', csdk_code(fn() => QuickConnect::authorizationResponseUrl('https://x/cb', $state)), 'success needs code and accept');
T::eq(ConnectError::INVALID_REQUEST, csdk_code(fn() => QuickConnect::authorizationUrl('https://x/authorize', 'inv', 'short')), 'a malformed state is refused');
T::ok(str_starts_with(QuickConnect::authorizationUrl('https://x/authorize?v=1', 'inv', $state), 'https://x/authorize?v=1&invitation=inv&state='), 'authorize URL appends to an existing query');
T::ok(QuickConnect::probeRequestBody() instanceof \stdClass && QuickConnect::probeRequestBody('n1') === ['nonce' => 'n1'], 'probe request bodies');
$pr = QuickConnect::buildProbeResponse('2001:DB8::5', CSDK_NOW, 'active', 'ok', 'ok', CSDK_NOW - 5, 'n1');
T::eq('2001:db8::5', $pr['observed_source'], 'probe response with a canonical source');
T::eq($pr, QuickConnect::validateProbeResponse($pr, 'n1'), 'and it validates');
T::eq(ConnectError::INVALID_REQUEST, csdk_code(fn() => QuickConnect::buildProbeResponse('nope', CSDK_NOW, 'active', 'ok')), 'a malformed observed source');
$probeCases = [
    'probe response must be an object' => 'text',
    'observed_source malformed'         => ['observed_source' => 'x'],
    'observed_source not canonical'     => ['observed_source' => '2001:DB8::5'],
    'server_time malformed'             => ['observed_source' => '198.51.100.7', 'server_time' => '1'],
    'checks malformed'                  => ['observed_source' => '198.51.100.7', 'server_time' => 1, 'checks' => ['source' => 'ok', 'token' => 'bad']],
    'connection_state malformed'        => ['observed_source' => '198.51.100.7', 'server_time' => 1, 'checks' => ['source' => 'not_enforced', 'token' => 'ok']],
    'peer_reached_at malformed'         => ['observed_source' => '198.51.100.7', 'server_time' => 1, 'checks' => ['source' => 'ok', 'token' => 'ok'],
                                            'connection_state' => 'active', 'peer_reached_at' => 'soon'],
    'probe nonce not echoed'            => ['observed_source' => '198.51.100.7', 'server_time' => 1, 'checks' => ['source' => 'ok', 'token' => 'ok'],
                                            'connection_state' => 'active'],
];
foreach ($probeCases as $msg => $obj) {
    T::eq($msg, csdk_message(fn() => QuickConnect::validateProbeResponse($obj, 'n1')), "probe refused: {$msg}");
}

// ---------------------------------------------------------------------------------------------------------------
T::group('Catalog: schema keywords');
$sch = ['type' => 'object', 'required' => ['id', 'tags'], 'additionalProperties' => false, 'maxProperties' => 4, 'properties' => [
    'id'    => ['type' => 'string', 'pattern' => '^[a-z]+/x$', 'minLength' => 3, 'maxLength' => 8],
    'n'     => ['type' => ['integer', 'null'], 'minimum' => 1, 'maximum' => 10],
    'tags'  => ['type' => 'array', 'items' => ['enum' => ['a', 'b', 'c']], 'minItems' => 1, 'maxItems' => 2, 'uniqueItems' => true],
    'kind'  => ['anyOf' => [['const' => 'x'], ['$ref' => 'Num']]],
]];
$schemas = ['Num' => ['type' => 'number']];
T::eq([], Catalog::schemaErrors($sch, ['id' => 'ab/x', 'n' => null, 'tags' => ['a'], 'kind' => 2.5], $schemas), 'a valid document has no errors');
T::eq([], Catalog::schemaErrors($sch, ['id' => 'ab/x', 'tags' => ['a', 'b'], 'kind' => 'x'], $schemas), 'anyOf: the const branch');
$errs = Catalog::schemaErrors($sch, ['id' => 'A/x', 'n' => 11, 'tags' => ['a', 'a', 'z'], 'kind' => 'y', 'extra' => 1], $schemas);
foreach (['$.id: does not match ^[a-z]+/x$', '$.n: above maximum', '$.tags: 3 items out of range', '$.tags: items not unique',
          '$.tags[2]: not in enum', '$.kind: matches none of anyOf', '$: unexpected member extra', '$: too many members'] as $want) {
    T::ok(in_array($want, $errs, true), "reported: {$want}");
}
$errs = Catalog::schemaErrors($sch, ['id' => 'abcdefgh/x', 'n' => 0], $schemas);
T::ok(in_array('$: missing tags', $errs, true) && in_array('$.n: below minimum', $errs, true) && in_array('$.id: length 10 out of range', $errs, true),
    'missing member, below minimum, too long');
T::eq(['$: expected object'], Catalog::schemaErrors($sch, 'text', $schemas), 'wrong type stops at the type');
T::eq(['$: expected "x"'], Catalog::schemaErrors(['const' => 'x'], 'y', []), 'const');
T::eq(['$: schema uses unsupported keyword(s) format'], Catalog::schemaErrors(['format' => 'email'], 'x', []), 'unsupported keywords are refused, not ignored');
T::eq(['$: unknown schema reference Nope'], Catalog::schemaErrors(['$ref' => 'Nope'], 1, []), 'unknown $ref');
T::eq([], Catalog::schemaErrors(['additionalProperties' => ['type' => 'integer']], ['a' => 1], []), 'additionalProperties as a schema: valid');
T::eq(['$.b: expected integer'], Catalog::schemaErrors(['additionalProperties' => ['type' => 'integer']], ['a' => 1, 'b' => 'x'], []), 'and invalid');
T::eq([], Catalog::schemaErrors(['type' => 'object'], new \stdClass(), []), 'an empty JSON object is an object');
T::eq([], Catalog::schemaErrors(['type' => ['boolean', 'null']], true, []), 'boolean');

T::group('Catalog: receivers drop undeclared members');
$strip = Catalog::stripUnknown(['$ref' => 'Doc'], ['keep' => ['x' => 1, 'secret' => 's'], 'list' => [['x' => 2, 'y' => 3]], 'any' => ['k' => 'v'], 'drop' => 1],
    ['Doc' => ['additionalProperties' => false, 'properties' => [
        'keep' => ['additionalProperties' => false, 'properties' => ['x' => []]],
        'list' => ['items' => ['additionalProperties' => false, 'properties' => ['x' => []]]],
        'any'  => [],
    ]]]);
T::eq(['keep' => ['x' => 1], 'list' => [['x' => 2]], 'any' => ['k' => 'v']], $strip, 'undeclared members removed at every depth, declared ones kept');
T::ok(Catalog::stripUnknown(['additionalProperties' => false], ['a' => 1], []) instanceof \stdClass, 'an object with nothing declared becomes an empty object');
T::eq(['a' => ['n' => 1]], Catalog::stripUnknown(['additionalProperties' => ['additionalProperties' => false, 'properties' => ['n' => []]]], ['a' => ['n' => 1, 'z' => 2]], []),
    'additionalProperties schemas are applied to the extra members');
T::eq('scalar', Catalog::stripUnknown([], 'scalar', []), 'scalars pass through');

T::group('Catalog: bundled catalog and its examples');
$catRoot = TEST_ROOT . '/lib/agit8or-connect/catalog';
$manifest = Json::decode((string)file_get_contents("{$catRoot}/manifest.json"));
$digest = Catalog::manifestDigest($manifest);
$cat = Catalog::verifyRelease($catRoot, pinnedManifestSha256: strtoupper($digest), minVersion: '0.1.0');
T::eq($manifest['catalog_version'], $cat->version, 'the bundled release verifies against its pinned digest (case-insensitive)');
T::ok(($cat->application('CLIENTST0R')['id'] ?? null) === 'clientst0r', 'application lookup is case-insensitive');
T::ok(($cat->application(' Clientst0r ')['id'] ?? null) === 'clientst0r', 'and by alias');
T::ok($cat->application('nope') === null, 'unknown application: null');
$profile = 'opnmgr-clientst0r/1';
$exampleCount = ['valid' => 0, 'invalid' => 0];
foreach (glob("{$catRoot}/examples/opnmgr-clientst0r-1/*/*.json") ?: [] as $f) {
    $ex = Json::decode((string)file_get_contents($f));
    $env = $ex['envelope'];
    $kind = basename(dirname($f));
    $exampleCount[$kind]++;
    $sendErrs = $cat->validateEventData($profile, $env['type'], $env['data']);
    [$clean, $recvErrs] = $cat->receiveEventData($profile, $env['type'], $env['data']);
    if ($kind === 'valid') {
        T::ok($sendErrs === [] && $recvErrs === [], 'valid example accepted: ' . basename($f));
    } elseif (($ex['receiver_outcome'] ?? '') === 'refused') {
        T::ok($sendErrs !== [] && $recvErrs !== [], 'invalid example refused by sender and receiver: ' . basename($f));
    } else {
        T::ok($sendErrs !== [] && $recvErrs === [] && Json::canonical($clean) !== Json::canonical($env['data']),
            'invalid example: sender refuses, receiver accepts after dropping unknown members: ' . basename($f));
    }
}
T::ok($exampleCount['valid'] > 5 && $exampleCount['invalid'] > 5, 'examples were found');
T::eq(['nope.event is not an event type of opnmgr-clientst0r/1'], $cat->validateEventData($profile, 'nope.event', []), 'an unknown event type is refused (sender)');
T::eq([null, ['nope.event is not an event type of opnmgr-clientst0r/1']], $cat->receiveEventData($profile, 'nope.event', []), 'and by the receiver');

T::group('Catalog: release verification on tampered copies');
$catTmp = sys_get_temp_dir() . '/opnmgr-csdk-catalog-' . getmypid();
register_shutdown_function(function () use ($catTmp) {
    exec('rm -rf ' . escapeshellarg($catTmp));
});
$copy = function (string $name) use ($catRoot, $catTmp): string {
    $dst = "{$catTmp}/{$name}";
    @mkdir(dirname($dst), 0700, true);
    exec('cp -r ' . escapeshellarg($catRoot) . ' ' . escapeshellarg($dst));
    return $dst;
};
T::eq('catalog_untrusted', csdk_code(fn() => Catalog::verifyRelease($catRoot)), 'no trust anchor: refused');
T::eq('catalog_digest_mismatch', csdk_code(fn() => Catalog::verifyRelease($catRoot, pinnedManifestSha256: str_repeat('0', 64))), 'wrong pinned digest');
T::eq('catalog_rollback', csdk_code(fn() => Catalog::verifyRelease($catRoot, pinnedManifestSha256: $digest, minVersion: '99.0.0')), 'rollback below the minimum version');
T::eq('catalog_invalid', csdk_code(fn() => Catalog::verifyRelease($catRoot, pinnedManifestSha256: $digest, minVersion: 'latest')), 'a malformed minimum version');

$d = $copy('nomanifest');
unlink("{$d}/manifest.json");
T::eq('catalog_unsigned', csdk_code(fn() => Catalog::verifyRelease($d, pinnedManifestSha256: $digest)), 'manifest missing');
$d = $copy('changed');
file_put_contents("{$d}/reserved-identifiers.json", ' ' . (string)file_get_contents("{$d}/reserved-identifiers.json"));
T::eq('catalog_files_mismatch', csdk_code(fn() => Catalog::verifyRelease($d, pinnedManifestSha256: $digest)), 'a file changed after signing');
$d = $copy('extra');
file_put_contents("{$d}/applications/zz-extra.json", '{}');
T::eq('catalog_files_mismatch', csdk_code(fn() => Catalog::verifyRelease($d, pinnedManifestSha256: $digest)), 'an extra file not in the manifest');
$d = $copy('unsafe');
file_put_contents("{$d}/applications/evil.php", '<?php');
T::eq('catalog_unsafe_path', csdk_code(fn() => Catalog::verifyRelease($d, pinnedManifestSha256: $digest)), 'a non-JSON file');
$d = $copy('notjson');
file_put_contents("{$d}/manifest.json", '{nope');
T::eq('catalog_malformed', csdk_code(fn() => Catalog::verifyRelease($d, pinnedManifestSha256: $digest)), 'manifest not JSON');
$d = $copy('huge');
file_put_contents("{$d}/manifest.json", str_repeat(' ', Catalog::MAX_FILE_BYTES + 1));
T::eq('catalog_file_too_large', csdk_code(fn() => Catalog::verifyRelease($d, pinnedManifestSha256: $digest)), 'manifest over the size limit');
$d = $copy('badmanifest');
file_put_contents("{$d}/manifest.json", '{"schema":"agit8or-catalog/manifest/1"}');
T::eq('catalog_invalid', csdk_code(fn() => Catalog::verifyRelease($d, pinnedManifestSha256: Catalog::manifestDigest(['schema' => 'agit8or-catalog/manifest/1']))),
    'a pinned but schema-invalid manifest');

// Signature path: a release signed by a key this host trusts.
$relKey = Keys::fromSeed(str_repeat("\x07", 32));
$kid = Keys::thumbprint($relKey);
$trusted = [$kid => $relKey->publicKey()];
$sigDoc = ['schema' => Catalog::SIGNATURE_SCHEMA, 'alg' => 'EdDSA', 'kid' => $kid, 'manifest_sha256' => $digest,
           'signature' => Bytes::b64url($relKey->sign(Json::canonical($manifest)))];
$signedN = 0;
$signed = function (array $over) use ($copy, $sigDoc, &$signedN): string {
    $d = $copy('signed' . (++$signedN));
    file_put_contents("{$d}/manifest.sig.json", json_encode(array_merge($sigDoc, $over)));
    return $d;
};
T::eq($manifest['catalog_version'], Catalog::verifyRelease($signed([]), $trusted)->version, 'a release signed by a trusted key verifies');
T::eq('catalog_unsigned', csdk_code(fn() => Catalog::verifyRelease($catRoot, $trusted)), 'trusted keys but no signature document');
T::eq('catalog_bad_signature', csdk_code(fn() => Catalog::verifyRelease($signed(['alg' => 'RS256']), $trusted)), 'not EdDSA');
T::eq('catalog_bad_signature', csdk_code(fn() => Catalog::verifyRelease($signed(['kid' => 'someone-else']), $trusted)), 'signed by an untrusted key');
T::eq('catalog_bad_signature', csdk_code(fn() => Catalog::verifyRelease($signed(['manifest_sha256' => str_repeat('1', 64)]), $trusted)), 'names another manifest');
T::eq('catalog_bad_signature', csdk_code(fn() => Catalog::verifyRelease($signed(['signature' => '***']), $trusted)), 'undecodable signature');
T::eq('catalog_bad_signature', csdk_code(fn() => Catalog::verifyRelease($signed(['signature' => Bytes::b64url(str_repeat("\0", 64))]), $trusted)), 'signature does not verify');

T::group('Catalog: loading refuses inconsistent catalogs');
$mutate = function (string $name, string $rel, callable $fn) use ($copy): string {
    $d = $copy($name);
    $doc = json_decode((string)file_get_contents("{$d}/{$rel}"), true);
    file_put_contents("{$d}/{$rel}", json_encode($fn($doc), JSON_UNESCAPED_SLASHES));
    return $d;
};
$d = $copy('noschema');
unlink("{$d}/schemas/IntegrationProfile.schema.json");
T::eq('catalog_incomplete', csdk_code(fn() => Catalog::load($d)), 'a required schema missing');
$d = $copy('rename');
rename("{$d}/applications/st0r.json", "{$d}/applications/zz.json");
T::eq('catalog_invalid', csdk_code(fn() => Catalog::load($d)), 'an application file not named after its id');
$d = $mutate('badapp', 'applications/st0r.json', fn($a) => ['id' => $a['id']]);
T::eq('catalog_invalid', csdk_code(fn() => Catalog::load($d)), 'a schema-invalid application');
$d = $mutate('badprofile', 'integration-profiles/opnmgr-clientst0r-1.json', fn($p) => ['id' => $p['id']]);
T::eq('catalog_invalid', csdk_code(fn() => Catalog::load($d)), 'a schema-invalid profile');
$d = $mutate('dupalias', 'applications/st0r.json', fn($a) => array_merge($a, ['aliases' => ['Clientst0r']]));
T::ok(str_contains(csdk_message(fn() => Catalog::load($d)), 'used by'), 'an identifier claimed by two applications');
$d = $mutate('qcnoconnect', 'applications/st0r.json', fn($a) => array_merge($a, ['connect' => array_merge($a['connect'] ?? [], ['status' => 'planned', 'quick_connect' => 'available'])]));
T::eq('catalog_invalid', csdk_code(fn() => Catalog::load($d)), 'Quick Connect or usable items advertised while Connect itself is not usable');
$d = $mutate('profapp', 'integration-profiles/opnmgr-clientst0r-1.json', fn($p) => array_merge($p, ['applications' => ['opnmgr', 'nosuchapp']]));
T::eq('catalog_invalid', csdk_code(fn() => Catalog::load($d)), 'a profile naming an unknown application');
$d = $mutate('profschema', 'integration-profiles/opnmgr-clientst0r-1.json', function ($p) {
    $p['events'][0]['data_schema'] = 'opnmgr.nosuch-1';
    return $p;
});
T::eq('catalog_invalid', csdk_code(fn() => Catalog::load($d)), 'a profile event without its data schema');

T::group('Catalog: capability expansions between releases');
$old = Catalog::load($catRoot);
$d = $mutate('expand', 'applications/clientst0r.json', function ($a) {
    $a['connect']['status'] = 'available';
    $a['connect']['scopes'][] = ['scope' => 'assets:write', 'risk' => 'write', 'status' => 'preview'];
    foreach ($a['connect']['scopes'] as &$s) {
        if ($s['scope'] === 'assets:read') {
            $s['status'] = 'preview';
        }
    }
    return $a;
});
$exp = Catalog::capabilityExpansions($old, Catalog::load($d));
T::ok(in_array('clientst0r: connect.status preview -> available', $exp, true), 'a Connect status upgrade is shown');
T::ok(in_array('clientst0r: new scope assets:write (preview)', $exp, true), 'a new scope is shown');
T::ok(in_array('clientst0r: scope assets:read planned -> preview', $exp, true), 'a scope status upgrade is shown');
T::eq([], Catalog::capabilityExpansions($old, $old), 'the same release expands nothing');
$d = $copy('newapp');
unlink("{$d}/applications/depl0y.json");   // depl0y is in no integration profile (its profiles name st0r)
T::ok(in_array('depl0y: new application (' . $old->applications['depl0y']['status'] . ')', Catalog::capabilityExpansions(Catalog::load($d), $old), true),
    'an application missing from the old release is shown as new');

// ---------------------------------------------------------------------------------------------------
T::group('msp-* contracts (Msp) on the upstream vectors');
$vecFile = __DIR__ . '/fixtures/agit8or-connect-msp/msp-contracts.json';
$v = Json::decode((string)file_get_contents($vecFile));
T::eq(Json::canonical([$v['resources'], $v['sensitive_fields']]), Json::canonical([Msp::RESOURCES, Msp::SENSITIVE_FIELDS]), 'resources and sensitive fields match');
// Canonical JSON: the order of object members has no meaning.
$run = static function (callable $fn): string {
    try {
        return Json::canonical([null, $fn()]);
    } catch (ConnectError $e) {
        return Json::canonical([$e->errorCode, null]);
    }
};
$lookup = static function (mixed $links): callable {
    $m = Json::members($links) ?? [];
    return static fn(string $key): ?array => $m[$key] ?? null;
};
foreach ($v['select'] as $i => $k) {
    T::eq(Json::canonical([$k['error'], $k['expect']]), $run(fn() => Msp::selectFields($cat, $k['schema'], $k['data'], $k['approved'])), "select {$i}");
}
foreach ($v['export'] as $i => $k) {
    T::eq(Json::canonical([$k['error'], $k['expect']]), $run(fn() => Msp::export($cat, $k['kind'], $k['negotiated'], $k['scopes'], $k['approved'],
        $k['selection'], $k['rows'])), "export {$i}");
}
foreach ($v['preview'] as $k) {
    // The fixture leaves out key and parent_key (see its README); the review digest covers both.
    $preview = fn() => array_map(fn($row) => array_diff_key($row, ['key' => 1, 'parent_key' => 1]),
        Msp::preview($cat, $k['kind'], $k['binding'], $k['response'], $lookup($k['links'])));
    T::eq(Json::canonical([$k['error'], $k['expect']]), $run($preview), 'preview: ' . $k['name']);
}
foreach ($v['apply'] as $k) {
    $writes = [];
    $write = static function (string $action, array $row, ?string $target, array $fields) use (&$writes): void {
        $writes[] = [$action, $row['id'], $target, $fields];
    };
    T::eq(Json::canonical([$k['error'], $k['expect']]), $run(fn() => Msp::apply($cat, $k['kind'], $k['binding'], $k['response'], $lookup($k['links']),
        $k['decision'], $write)), 'apply: ' . $k['name']);
    T::eq($k['writes'], $writes, 'apply: ' . $k['name'] . ' (writes)');
}

exit(T::summary());
