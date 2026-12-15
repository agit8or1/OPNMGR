#!/usr/local/bin/python3
"""Verify an agent update against the manager's signed release manifest (agent 1.9.5).

Before 1.9.5 the agent ran whatever update command the check-in response carried. The manager verified the package
and put its SHA-256 into that command, so the integrity of an update rested entirely on the manager's web root and
the TLS connection. Now the agent checks the manager's Ed25519-signed release manifest (downloads/manifest.json,
written by scripts/sign_release.php or stage_agent_package.php) itself, against a public key pinned on the firewall,
before it runs anything:

  * the manifest signature verifies with the pinned key (the key the envelope names must be the pinned one too);
  * the offered version is strictly newer than the running one (no downgrade, no reinstall of the same version);
  * the manifest lists the package for exactly that version, and the downloaded package matches its SHA-256 and size;
  * the manifest lists the installer, the downloaded installer matches its SHA-256, and it installs that version.

Every failure is fatal: exit status 1 and one line on stderr naming the reason. On success the package's SHA-256 is
printed, for the installer's own check.

Ed25519 is implemented here (RFC 8032, section 5.1.7 verification) because neither the base system's openssl nor the
Python shipped with OPNsense can be relied on to verify Ed25519, and the agent must not install packages to do it.
Only verification is needed, and it handles public data only, so constant time is not a concern.

Usage:
  manifest_verify.py verify --manifest F --pubkey-file F --current V --offered V --package F --installer F
  manifest_verify.py key-id --pubkey-file F          prints the key id the manager shows (16 hex)
  manifest_verify.py check-key KEY                   exits 0 if KEY is a base64 Ed25519 public key
"""

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import sys

# --- Ed25519 (RFC 8032) -------------------------------------------------------------------------------------------

_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _inv(x):
    return pow(x, _P - 2, _P)


def _add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    pa = (y1 - x1) * (y2 - x2) % _P
    pb = (y1 + x1) * (y2 + x2) % _P
    pc = t1 * 2 * _D * t2 % _P
    pd = z1 * 2 * z2 % _P
    e, f, g, h = pb - pa, pd - pc, pd + pc, pb + pa
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s, pt):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _add(q, pt)
        pt = _add(pt, pt)
        s >>= 1
    return q


def _equal(a, b):
    x1, y1, z1, _ = a
    x2, y2, z2, _ = b
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def _recover_x(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * _inv(_D * y * y + 1) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _decompress(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


_GY = 4 * _inv(5) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def ed25519_verify(public, message, signature):
    """RFC 8032 Ed25519 verification. Returns True only for a valid signature."""
    if len(public) != 32 or len(signature) != 64:
        return False
    a = _decompress(public)
    if a is None:
        return False
    r_bytes = signature[:32]
    r = _decompress(r_bytes)
    if r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(r_bytes + public + message).digest(), "little") % _L
    return _equal(_mul(s, _G), _add(r, _mul(h, a)))


# --- manifest checks --------------------------------------------------------------------------------------------------

VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
INSTALLER = "plugins/install_opnmanager_agent.sh"


class Refused(Exception):
    pass


def package_name(version):
    return "plugins/os-opnmanager-agent-%s.tar.gz" % version


def version_tuple(v):
    if not VERSION_RE.match(v or ""):
        raise Refused("not a version: %r" % (v,))
    return tuple(int(p) for p in v.split("."))


def decode_key(text):
    text = (text or "").strip()
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise Refused("the pinned release key is not base64")
    if len(raw) != 32:
        raise Refused("the pinned release key is not an Ed25519 public key")
    return raw


def key_id(raw):
    return hashlib.sha256(raw).hexdigest()[:16]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def read_bytes(path, limit):
    with open(path, "rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise Refused("%s is larger than expected" % path)
    return data


def verify_manifest(envelope_bytes, pinned_raw):
    """Signature-checked manifest body (a dict), or Refused."""
    try:
        envelope = json.loads(envelope_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise Refused("the manifest is not JSON")
    if not isinstance(envelope, dict):
        raise Refused("the manifest is not a signed envelope")
    if envelope.get("algorithm", "Ed25519") != "Ed25519":
        raise Refused("the manifest uses an unsupported signature algorithm")
    body, sig_b64, named_key = envelope.get("manifest"), envelope.get("signature"), envelope.get("public_key")
    if not isinstance(body, str) or not isinstance(sig_b64, str) or not isinstance(named_key, str):
        raise Refused("the manifest envelope is incomplete")
    try:
        named_raw = base64.b64decode(named_key, validate=True)
        signature = base64.b64decode(sig_b64, validate=True)
    except (binascii.Error, ValueError):
        raise Refused("the manifest envelope is malformed")
    if named_raw != pinned_raw:
        raise Refused("the manifest is signed by key %s, not the pinned key %s"
                      % (key_id(named_raw), key_id(pinned_raw)))
    if not ed25519_verify(pinned_raw, body.encode("utf-8"), signature):
        raise Refused("the manifest signature does not verify")
    try:
        manifest = json.loads(body)
    except ValueError:
        raise Refused("the signed manifest body is not JSON")
    if not isinstance(manifest, dict) or manifest.get("manifest_version") != 1 \
            or not isinstance(manifest.get("artifacts"), dict):
        raise Refused("the signed manifest has an unknown format")
    return manifest


def entry_for(manifest, name):
    entry = manifest["artifacts"].get(name)
    if not isinstance(entry, dict) or not re.match(r"^[0-9a-f]{64}$", str(entry.get("sha256", ""))):
        raise Refused("the signed manifest does not list %s" % name)
    return entry


def verify_update(manifest, current, offered, package_path, installer_path):
    if version_tuple(offered) <= version_tuple(current):
        raise Refused("offered version %s is not newer than the running %s (downgrade refused)" % (offered, current))

    pkg = entry_for(manifest, package_name(offered))
    if pkg.get("version") != offered:
        raise Refused("the signed manifest lists %s as version %r" % (package_name(offered), pkg.get("version")))
    actual = sha256_file(package_path)
    if actual != pkg["sha256"]:
        raise Refused("package checksum mismatch: signed %s, downloaded %s" % (pkg["sha256"], actual))
    size = pkg.get("size")
    if isinstance(size, int) and size != os.path.getsize(package_path):
        raise Refused("package size differs from the signed manifest")

    inst = entry_for(manifest, INSTALLER)
    if sha256_file(installer_path) != inst["sha256"]:
        raise Refused("installer checksum differs from the signed manifest")
    text = read_bytes(installer_path, 1024 * 1024).decode("utf-8", "replace")
    m = re.search(r'^PLUGIN_VERSION="([0-9.]+)"', text, re.M)
    if not m or m.group(1) != offered:
        raise Refused("the signed installer installs %s, not %s" % (m.group(1) if m else "an unknown version", offered))
    return actual


def main(argv):
    ap = argparse.ArgumentParser(prog="manifest_verify.py")
    sub = ap.add_subparsers(dest="cmd")
    v = sub.add_parser("verify")
    for opt in ("--manifest", "--pubkey-file", "--current", "--offered", "--package", "--installer"):
        v.add_argument(opt, required=True)
    k = sub.add_parser("key-id")
    k.add_argument("--pubkey-file", required=True)
    c = sub.add_parser("check-key")
    c.add_argument("key")
    args = ap.parse_args(argv)

    try:
        if args.cmd == "check-key":
            decode_key(args.key)
            return 0
        if args.cmd == "key-id":
            print(key_id(decode_key(read_bytes(args.pubkey_file, 4096).decode("ascii", "replace"))))
            return 0
        if args.cmd == "verify":
            pinned = decode_key(read_bytes(args.pubkey_file, 4096).decode("ascii", "replace"))
            manifest = verify_manifest(read_bytes(args.manifest, 4 * 1024 * 1024), pinned)
            print(verify_update(manifest, args.current, args.offered, args.package, args.installer))
            return 0
        ap.print_usage(sys.stderr)
        return 2
    except Refused as e:
        sys.stderr.write("REFUSED: %s\n" % e)
        return 1
    except OSError as e:
        sys.stderr.write("REFUSED: cannot read %s\n" % (e.filename or e))
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
