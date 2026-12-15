#!/bin/sh
# OPNManager agent: verified self-update (agent 1.9.5).
#
#   self_update.sh <server_url> <offered_version> <running_version>
#
# Run by agent.sh, in the background, when the manager offers an agent update and a release key is pinned on this
# firewall. It replaces running the manager-supplied update command: nothing the check-in response says is executed.
# The manager's signed release manifest, the package and the installer are downloaded into a private directory,
# manifest_verify.py checks all three against the pinned key (signature, no downgrade, package and installer
# checksums, installer version), and only then is the verified installer run on the verified package
# (OPNMGR_AGENT_PACKAGE), with the signed checksum for its own check. Any failure stops before anything is changed.
#
# Environment (all optional; the defaults are what agent.sh uses):
#   OPNMGR_RELEASE_PUBKEY_FILE  pinned key      default /usr/local/etc/opnmanager_release_pubkey
#   OPNMGR_AGENT_STATE_DIR      private scratch default /var/db/opnmanager_agent
#   OPNMGR_CURL_INSECURE=1      the agent is configured not to verify the manager's certificate
#   OPNMGR_VERIFY_ONLY=1        passed to the installer: verify, change nothing (tests)

set -u

SERVER_URL="${1:-}"
OFFERED="${2:-}"
RUNNING="${3:-}"
PUBKEY_FILE="${OPNMGR_RELEASE_PUBKEY_FILE:-/usr/local/etc/opnmanager_release_pubkey}"
STATE_DIR="${OPNMGR_AGENT_STATE_DIR:-/var/db/opnmanager_agent}"
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

fail() {
    echo "AGENT UPDATE REFUSED: $1" >&2
    exit 1
}

# Everything runs inside main(), and main is called and the script exits on one line: the installer replaces this
# file while it runs, and sh reads a script as it goes, so it must have nothing left to read when the installer returns.
main() {
    echo "$OFFERED" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || fail "offered version '$OFFERED' is not a version"
    echo "$RUNNING" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || fail "running version '$RUNNING' is not a version"
    case "$SERVER_URL" in
        https://*|http://*) ;;
        # Local fixtures for the test suite; never a real update.
        file://*) [ "${OPNMGR_VERIFY_ONLY:-0}" = "1" ] || fail "file:// is only accepted with OPNMGR_VERIFY_ONLY=1" ;;
        *) fail "server URL is not a URL" ;;
    esac
    SERVER_URL="${SERVER_URL%/}"
    [ -s "$PUBKEY_FILE" ] || fail "no release key pinned at $PUBKEY_FILE"

    PY=/usr/local/bin/python3
    [ -x "$PY" ] || PY=$(command -v python3 2>/dev/null)
    [ -n "$PY" ] || fail "python3 is not available to verify the manifest"
    CURL=/usr/local/bin/curl
    [ -x "$CURL" ] || CURL=$(command -v curl 2>/dev/null)
    [ -n "$CURL" ] || fail "curl is not available"
    INSECURE=""
    [ "${OPNMGR_CURL_INSECURE:-0}" = "1" ] && INSECURE="-k"

    # One update at a time: the agent offers again on every check-in while an install is still running.
    mkdir -p "$STATE_DIR" 2>/dev/null && chmod 700 "$STATE_DIR" 2>/dev/null
    LOCK="$STATE_DIR/self_update.lock"
    if ! mkdir "$LOCK" 2>/dev/null; then
        # A lock older than 30 minutes belongs to a run that died.
        if [ -n "$(find "$LOCK" -maxdepth 0 -mmin +30 2>/dev/null)" ]; then
            rmdir "$LOCK" 2>/dev/null
            mkdir "$LOCK" 2>/dev/null || fail "another update is running"
        else
            echo "Another agent update is already running; not starting a second one."
            exit 0
        fi
    fi
    WORK=$(mktemp -d "$STATE_DIR/update.XXXXXXXX") || { rmdir "$LOCK"; fail "cannot create a work directory"; }
    trap 'rm -rf "$WORK"; rmdir "$LOCK" 2>/dev/null' EXIT

    get() {
        # shellcheck disable=SC2086  # INSECURE is empty or one flag
        "$CURL" -sSf $INSECURE -m 120 -o "$2" "$SERVER_URL/downloads/$1" || fail "could not download $1"
    }

    echo "Verified update to agent $OFFERED (running $RUNNING) from $SERVER_URL"
    get manifest.json "$WORK/manifest.json"
    get "plugins/os-opnmanager-agent-$OFFERED.tar.gz" "$WORK/package.tar.gz"
    get plugins/install_opnmanager_agent.sh "$WORK/install.sh"

    SHA=$("$PY" -I "$HERE/manifest_verify.py" verify --manifest "$WORK/manifest.json" --pubkey-file "$PUBKEY_FILE" \
            --current "$RUNNING" --offered "$OFFERED" --package "$WORK/package.tar.gz" --installer "$WORK/install.sh") \
        || fail "the signed release manifest does not vouch for this update (see the reason above)"
    echo "$SHA" | grep -Eq '^[0-9a-f]{64}$' || fail "manifest verification returned no checksum"
    echo "Manifest signature, version and checksums: VERIFIED ($SHA)"

    # The installer is the manifest-verified copy, so it is the one that runs, on the package that was verified.
    env OPNMGR_BASE_URL="$SERVER_URL" OPNMGR_AGENT_SHA256="$SHA" OPNMGR_AGENT_PACKAGE="$WORK/package.tar.gz" \
        OPNMGR_VERIFY_ONLY="${OPNMGR_VERIFY_ONLY:-}" sh "$WORK/install.sh"
}

main "$@"; exit $?
