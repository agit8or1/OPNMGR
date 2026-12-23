#!/bin/sh
# Build the pfSense agent package from agent/pfsense/.
#
# Output: downloads/pfsense/opnmgr-agent-pfsense-<version>.tar.gz, or
# $OUT_DIR/opnmgr-agent-pfsense-<version>.tar.gz when OUT_DIR is set (the
# release workflow and stage_agent_package.php --platform pfsense --build-local
# build outside downloads/). Building does not stage: run
# php scripts/stage_agent_package.php --platform pfsense, which verifies the
# package, records it and writes the .sha256 file beside it.
#
# The installer is not in the package. It is tracked source at
# downloads/pfsense/install_opnmgr_agent_pfsense.sh, served as is.
#
# Deterministic like build_agent_package.sh: sorted entries, fixed mtime,
# numeric owner, no group/other write bits, gzip -n, so the same source always
# produces the same bytes. The version is PFSENSE_AGENT_VERSION in
# inc/version.php and must match both the agent and the installer, or the build
# refuses.

set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
SRC="$ROOT/agent/pfsense"
INSTALLER="$ROOT/downloads/pfsense/install_opnmgr_agent_pfsense.sh"
OUT="${OUT_DIR:-$ROOT/downloads/pfsense}"

VERSION=$(php -r 'require "'"$ROOT"'/inc/version.php"; echo PFSENSE_AGENT_VERSION;')
AGENT_DECLARED=$(grep '^AGENT_VERSION=' "$SRC/opnmgr_agent.sh" | cut -d'"' -f2)
INSTALLER_DECLARED=$(grep '^AGENT_PKG_VERSION=' "$INSTALLER" | cut -d'"' -f2)

for v in "$AGENT_DECLARED" "$INSTALLER_DECLARED"; do
    if [ "$v" != "$VERSION" ]; then
        echo "ERROR: version mismatch: inc/version.php=$VERSION agent=$AGENT_DECLARED installer=$INSTALLER_DECLARED" >&2
        exit 1
    fi
done

sh -n "$SRC/opnmgr_agent.sh"
sh -n "$SRC/opnmgr_agent.rc"
sh -n "$INSTALLER"
for f in opnmgr_collect.php opnmgr_status.inc opnmanager_agent.widget.php opnmanager_agent.inc status_opnmanager_agent.php; do
    php -l "$SRC/$f" >/dev/null
done

TARBALL="$OUT/opnmgr-agent-pfsense-${VERSION}.tar.gz"
if [ -f "$TARBALL" ] && [ "${FORCE:-0}" != "1" ]; then
    echo "ERROR: $TARBALL exists; bump PFSENSE_AGENT_VERSION (or FORCE=1 if never distributed)" >&2
    exit 1
fi

mkdir -p "$OUT"
tar cf - -C "$SRC" --owner=0 --group=0 --numeric-owner --mode=go-w --mtime='@0' --format=gnu \
    opnmanager_agent.inc opnmanager_agent.widget.php opnmgr_agent.rc opnmgr_agent.sh opnmgr_collect.php opnmgr_status.inc \
    status_opnmanager_agent.php | gzip -n > "$TARBALL"

# Refuse to emit something the manager would refuse to stage.
if ! php -r '
    require "'"$ROOT"'/inc/pfsense_agent_package.php";
    $r = pfsense_package_inspect($argv[1]);
    if (!$r["ok"]) { fwrite(STDERR, "ERROR: built package is not installable: " . $r["error"] . "\n"); exit(1); }
' "$TARBALL"; then
    rm -f "$TARBALL"
    exit 1
fi

echo "Built $TARBALL"
echo "  sha256: $(sha256sum "$TARBALL" | cut -d' ' -f1)"
