#!/bin/sh
#
# OPNManager agent installer for pfSense CE and pfSense Plus.
#
# Copy the command from OPNManager (Add Firewall, pfSense tab). It looks like:
#
#   fetch -o - https://manager.example/downloads/pfsense/install_opnmgr_agent_pfsense.sh \
#     | env OPNMGR_BASE_URL=https://manager.example OPNMGR_AGENT_SHA256=<sha256> \
#           OPNMGR_ENROLL_KEY='<key from Add Firewall>' sh
#
# Environment:
#   OPNMGR_BASE_URL     the manager (required to install; also accepted as $1)
#   OPNMGR_AGENT_SHA256 SHA-256 of the package, pinned by the manager when it
#                       verified and staged it. The package is refused unless it
#                       matches. Without it the installer falls back to the
#                       .sha256 file beside the package, and says so.
#   OPNMGR_ENROLL_KEY   the enrollment key the OPNsense plugin takes (base64 JSON
#                       with server_url and a one-time token);
#                       OPNMGR_ENROLL_TOKEN (the bare token) is accepted too
#   OPNMGR_HARDWARE_ID  rejoin an existing firewall record; only ever seeds a
#                       firewall that has no identity, never replaces one
#   OPNMGR_VERIFY_SSL   0 to skip certificate checks (default 1)
#   OPNMGR_VERIFY_ONLY  1 to download and verify, then stop without changing anything
#
# Options:
#   --uninstall         stop the agent and remove everything this installer
#                       installed or the agent wrote (files, identity,
#                       credentials, state, logs). config.xml is not touched.
#                       Pipe form: ... | sh -s -- --uninstall
#   --verify-only       same as OPNMGR_VERIFY_ONLY=1
#
# What it does, and does not do:
#   - installs /usr/local/opnmgr/{opnmgr_agent.sh,opnmgr_collect.php}
#   - installs /usr/local/etc/rc.d/opnmgr_agent.sh (started at boot, supervised)
#   - installs the OPNManager Agent dashboard widget and Status page under /usr/local/www (1.0.5)
#   - writes /usr/local/etc/opnmgr_agent.conf
#   - does NOT edit config.xml, install packages, or touch firewall rules
#   - refuses to run on OPNsense, where the os-opnmanager-agent plugin is the
#     agent; installing both would give one firewall two identities, and the
#     uninstaller would remove credentials the plugin shares the names of
#
# Re-running is an upgrade: identity (/usr/local/etc/opnmanager_hardware_id),
# credentials (opnmanager_api_key/_secret) and operator settings in
# opnmgr_agent.conf are kept.
#
# Not yet run on a real pfSense device (roadmap testing.pfsense_lab).
#
# OPNMGR_PREFIX is for the test suite only: it roots every path under a
# scratch directory. Leave it unset on a firewall.

set -eu

AGENT_PKG_VERSION="1.0.8"

P="${OPNMGR_PREFIX:-}"
MODE=install
VERIFY_ONLY="${OPNMGR_VERIFY_ONLY:-0}"
ARG_BASE=""
for a in "$@"; do
    case "$a" in
        --uninstall)   MODE=uninstall ;;
        --verify-only) VERIFY_ONLY=1 ;;
        -*)            echo "ERROR: unknown option $a" >&2; exit 2 ;;
        *)             ARG_BASE="$a" ;;
    esac
done
[ "${OPNMGR_UNINSTALL:-0}" = "1" ] && MODE=uninstall

BASE="${OPNMGR_BASE_URL:-$ARG_BASE}"
BASE="${BASE%/}"
TOKEN="${OPNMGR_ENROLL_TOKEN:-}"
VERIFY_SSL="${OPNMGR_VERIFY_SSL:-1}"
PINNED_SHA="${OPNMGR_AGENT_SHA256:-}"
SEED_ID="${OPNMGR_HARDWARE_ID:-}"

PHP="$P/usr/local/bin/php"
AGENT_DIR="$P/usr/local/opnmgr"
RC="$P/usr/local/etc/rc.d/opnmgr_agent.sh"
CONF="$P/usr/local/etc/opnmgr_agent.conf"
HARDWARE_ID_FILE="$P/usr/local/etc/opnmanager_hardware_id"
API_KEY_FILE="$P/usr/local/etc/opnmanager_api_key"
API_SECRET_FILE="$P/usr/local/etc/opnmanager_api_secret"
STATE_DIR="$P/var/db/opnmgr_agent"
# The status page (1.0.5): a dashboard widget, its title file and Status > OPNManager Agent. Files only; config.xml is
# not changed (pfSense lists every widgets/widgets/*.widget.php under the dashboard's "+").
WWW="$P/usr/local/www"
GUI_FILES="widgets/widgets/opnmanager_agent.widget.php widgets/include/opnmanager_agent.inc status_opnmanager_agent.php"
LOG_FILE="$P/var/log/opnmgr_agent.log"

die() { echo "ERROR: $*" >&2; exit 1; }

sha256_of() {
    if command -v sha256 >/dev/null 2>&1; then
        sha256 -q "$1"
    else
        sha256sum "$1" | cut -d' ' -f1
    fi
}

# Product check from pfSense's own files, never from FreeBSD alone. Runs before
# anything else, uninstall included: on OPNsense the credential files below
# belong to the plugin.
if [ -x "$P/usr/local/sbin/opnsense-version" ] || [ -d "$P/usr/local/opnsense" ]; then
    die "this is OPNsense - use the os-opnmanager-agent plugin (Settings or Add Firewall, OPNsense tab) instead"
fi
grep -q "'xml_rootobj' => 'pfsense'" "$P/etc/inc/globals.inc" 2>/dev/null \
    || die "this does not look like pfSense ($P/etc/inc/globals.inc)"

# ---------------------------------------------------------------------------
if [ "$MODE" = "uninstall" ]; then
    [ "$(id -u)" -eq 0 ] || die "must be run as root"
    echo "Removing the OPNManager pfSense agent..."
    if [ -x "$RC" ]; then
        "$RC" stop >/dev/null 2>&1 || true
    fi
    for pidfile in "$P/var/run/opnmgr_agent.pid" "$P/var/run/opnmgr_agent.child.pid"; do
        if [ -f "$pidfile" ]; then
            kill "$(cat "$pidfile")" 2>/dev/null || true
            rm -f "$pidfile"
        fi
    done
    rm -f "$RC"
    for g in $GUI_FILES; do rm -f "$WWW/$g"; done
    rm -rf "$AGENT_DIR" "$STATE_DIR"
    rm -f "$CONF" "$HARDWARE_ID_FILE" "$API_KEY_FILE" "$API_SECRET_FILE"
    rm -f "$LOG_FILE" "$LOG_FILE.old" "$P/var/log/opnmgr_agent_update.log"
    echo "Removed: agent, rc.d script, status page and widget, configuration, identity, credentials, state and logs."
    echo "config.xml was not changed. Delete or archive the firewall's record in OPNManager;"
    echo "installing again enrolls it as a new firewall unless you use its reinstall command."
    exit 0
fi

# ---------------------------------------------------------------------------
[ -n "$BASE" ] || die "OPNMGR_BASE_URL is not set. Copy the install command from OPNManager (Add Firewall, pfSense tab)"
case "$BASE" in https://*|http://*) ;; *) die "OPNMGR_BASE_URL must start with https://" ;; esac
case "$BASE" in *[!A-Za-z0-9.:/_~%-]*) die "OPNMGR_BASE_URL contains characters a manager URL cannot have" ;; esac
[ "$VERIFY_ONLY" = "1" ] || [ "$(id -u)" -eq 0 ] || die "must be run as root"
[ -x "$PHP" ] || die "$PHP not found"
command -v openssl >/dev/null 2>&1 || die "openssl not found"

if [ -n "$PINNED_SHA" ]; then
    echo "$PINNED_SHA" | grep -Eq '^[0-9a-f]{64}$' || die "OPNMGR_AGENT_SHA256 is not a SHA-256 checksum"
fi
if [ -n "$SEED_ID" ]; then
    echo "$SEED_ID" | grep -Eq '^[0-9a-f]{32}$' || die "OPNMGR_HARDWARE_ID is not a 32 character hex id"
fi
if [ -n "${OPNMGR_ENROLL_KEY:-}" ]; then
    # Decoded with pfSense's PHP; the key is data, never evaluated as shell.
    TOKEN=$(printf '%s' "$OPNMGR_ENROLL_KEY" | "$PHP" -r '$d=json_decode((string)base64_decode(trim(stream_get_contents(STDIN)),true),true);
        $t=is_array($d)?(string)($d["token"]??""):""; echo preg_match("/^[a-f0-9]{64}$/",$t)?$t:"";')
    [ -n "$TOKEN" ] || die "OPNMGR_ENROLL_KEY is not a valid enrollment key (copy it again from Add Firewall)"
fi
case "$TOKEN" in ''|*[!a-f0-9]*) [ -z "$TOKEN" ] || die "enrollment token must be hex" ;; esac

EDITION="CE"
[ -f "$P/etc/inc/globals.plus.inc" ] && EDITION="Plus"
echo "pfSense ${EDITION} $(cat "$P/etc/version" 2>/dev/null || echo '(version unknown)') detected"

FETCH="fetch -q"
[ "$VERIFY_SSL" = "1" ] || FETCH="fetch -q --no-verify-peer"
TARBALL_URL="${BASE}/downloads/pfsense/opnmgr-agent-pfsense-${AGENT_PKG_VERSION}.tar.gz"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/opnmgr-install.XXXXXX") || die "could not create a temporary directory"
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

# Download and verify before anything on this firewall changes: a missing,
# truncated or substituted package leaves the box exactly as it was.
echo "Downloading agent ${AGENT_PKG_VERSION}..."
if ! $FETCH -o "$WORK/agent.tgz" "$TARBALL_URL" || [ ! -s "$WORK/agent.tgz" ]; then
    echo "ERROR: download failed: $TARBALL_URL" >&2
    echo "       The manager has not staged pfSense agent ${AGENT_PKG_VERSION}, or this firewall cannot reach it." >&2
    echo "       On the manager: php scripts/stage_agent_package.php --platform pfsense --status" >&2
    exit 1
fi
ACTUAL=$(sha256_of "$WORK/agent.tgz")
if [ -n "$PINNED_SHA" ]; then
    if [ "$ACTUAL" != "$PINNED_SHA" ]; then
        echo "ERROR: The downloaded package does not match the checksum the manager verified." >&2
        echo "       expected $PINNED_SHA" >&2
        echo "       got      $ACTUAL" >&2
        echo "       Nothing was installed. Copy the command from OPNManager again; if it" >&2
        echo "       repeats, something between this firewall and the manager altered it." >&2
        exit 1
    fi
    echo "Package checksum verified (pinned by the manager): $ACTUAL"
else
    echo "WARNING: no OPNMGR_AGENT_SHA256 supplied; checking against the .sha256 file served beside"
    echo "         the package, which proves only that the download is complete. Copy the command"
    echo "         from OPNManager, which pins the checksum."
    $FETCH -o "$WORK/agent.sha256" "${TARBALL_URL}.sha256" || die "checksum download failed"
    EXPECTED=$(awk '{print $1}' "$WORK/agent.sha256")
    [ "$EXPECTED" = "$ACTUAL" ] || die "checksum mismatch (expected $EXPECTED, got $ACTUAL); nothing was installed"
fi

mkdir "$WORK/pkg"
tar -xzf "$WORK/agent.tgz" -C "$WORK/pkg" || die "could not extract the package (corrupt or incomplete download)"
for f in opnmgr_agent.sh opnmgr_collect.php opnmgr_agent.rc opnmgr_status.php opnmanager_agent.widget.php opnmanager_agent.inc status_opnmanager_agent.php; do
    if [ ! -f "$WORK/pkg/$f" ] || [ -L "$WORK/pkg/$f" ]; then
        die "the package has no $f; nothing was installed"
    fi
done
PACKAGED=$(grep '^AGENT_VERSION=' "$WORK/pkg/opnmgr_agent.sh" | head -1 | cut -d'"' -f2)
[ "$PACKAGED" = "$AGENT_PKG_VERSION" ] \
    || die "the package contains agent '${PACKAGED:-unknown}', not ${AGENT_PKG_VERSION}; nothing was installed"

if [ "$VERIFY_ONLY" = "1" ]; then
    echo "Verified pfSense agent ${PACKAGED}. Verify only: nothing installed or changed."
    exit 0
fi

# Identity: seeded only when the firewall has none, never replaced.
if [ -n "$SEED_ID" ]; then
    if [ -s "$HARDWARE_ID_FILE" ]; then
        EXISTING_ID=$(cat "$HARDWARE_ID_FILE")
        if [ "$EXISTING_ID" = "$SEED_ID" ]; then
            echo "Identity: $EXISTING_ID (unchanged)"
        else
            echo "Identity: keeping the id already on this firewall: $EXISTING_ID"
            echo "          The command supplied $SEED_ID, which was NOT applied."
            echo "          Delete $HARDWARE_ID_FILE first if you intend to rebind this firewall."
        fi
    else
        mkdir -p "$(dirname "$HARDWARE_ID_FILE")"
        ( umask 077; printf '%s\n' "$SEED_ID" > "$HARDWARE_ID_FILE" )
        echo "Identity: seeded $SEED_ID (this firewall had none)"
    fi
fi

UPGRADE=0
if [ -x "$RC" ]; then
    UPGRADE=1
    echo "Stopping the running agent..."
    "$RC" stop >/dev/null 2>&1 || true
fi

# Each file is written beside its target and renamed over it.
install -d -m 0755 "$AGENT_DIR" "$(dirname "$RC")"
install -m 0755 "$WORK/pkg/opnmgr_agent.sh"    "$AGENT_DIR/.opnmgr_agent.sh.new"
install -m 0644 "$WORK/pkg/opnmgr_collect.php" "$AGENT_DIR/.opnmgr_collect.php.new"
install -m 0755 "$WORK/pkg/opnmgr_agent.rc"    "$RC.new"
mv -f "$AGENT_DIR/.opnmgr_agent.sh.new"    "$AGENT_DIR/opnmgr_agent.sh"
mv -f "$AGENT_DIR/.opnmgr_collect.php.new" "$AGENT_DIR/opnmgr_collect.php"
mv -f "$RC.new" "$RC"
install -m 0644 "$WORK/pkg/opnmgr_status.php" "$AGENT_DIR/.opnmgr_status.php.new"
mv -f "$AGENT_DIR/.opnmgr_status.php.new" "$AGENT_DIR/opnmgr_status.php"
for g in $GUI_FILES; do
    install -d -m 0755 "$(dirname "$WWW/$g")"
    install -m 0644 "$WORK/pkg/$(basename "$g")" "$WWW/$g.new"
    mv -f "$WWW/$g.new" "$WWW/$g"
done

if [ ! -f "$CONF" ]; then
    ( umask 077; : > "$CONF" )
fi
# Rewrite only our keys; keep anything else an operator added. A pending
# enrollment token is kept unless a new key replaces it.
TMPCONF="$WORK/conf"
if [ -n "$TOKEN" ]; then
    grep -v -E '^(SERVER_URL|VERIFY_SSL|ENROLL_TOKEN)=' "$CONF" > "$TMPCONF" || true
else
    grep -v -E '^(SERVER_URL|VERIFY_SSL)=' "$CONF" > "$TMPCONF" || true
fi
{
    echo "SERVER_URL=\"$BASE\""
    echo "VERIFY_SSL=$VERIFY_SSL"
    if [ -n "$TOKEN" ]; then echo "ENROLL_TOKEN=\"$TOKEN\""; fi
} >> "$TMPCONF"
install -m 0600 "$TMPCONF" "$CONF"

if [ "$UPGRADE" = "1" ]; then
    echo "Upgraded to ${AGENT_PKG_VERSION}; identity and credentials kept."
fi
echo "Starting agent..."
"$RC" restart
sleep 2
"$RC" status || die "agent did not start; see /var/log/opnmgr_agent.log"
echo "Installed pfSense agent ${AGENT_PKG_VERSION}. Log: /var/log/opnmgr_agent.log"
echo "It checks in within two minutes; the firewall then shows as online in OPNManager."
