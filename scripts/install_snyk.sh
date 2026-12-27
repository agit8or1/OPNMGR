#!/bin/bash
# Install the reviewed standalone Snyk build. Keep Node and npm for project analysis.
set -euo pipefail
umask 022
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
readonly version=1.1310.0
readonly bindir=/usr/local/bin

# Digests from the corresponding assets of https://github.com/snyk/cli/releases/tag/v1.1310.0
case "$(uname -m)" in
    x86_64|amd64)
        asset=snyk-linux
        digest=a7ce3733bf7f46264ba1981dc7985fb50d6cda5dfd37d35ed774f7924af4854d
        ;;
    aarch64|arm64)
        asset=snyk-linux-arm64
        digest=fd7f15ac4bd466e76378d0fdea4e10f05e70446c7f7781cec4abd2602108b09f
        ;;
    *) echo "No verified Snyk build for this architecture." >&2; exit 1 ;;
esac

# Keep the download private and the final rename on the same filesystem.
stage=$(mktemp -d "$bindir/.opnmgr-snyk.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
url="https://github.com/snyk/cli/releases/download/v$version/$asset"
curl -q --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --max-time 300 --output "$stage/snyk" "$url"
printf '%s  %s\n' "$digest" "$stage/snyk" | sha256sum --check --status || {
    echo "Snyk download did not match the pinned SHA-256." >&2
    exit 1
}

# Use the system's signed package sources. Never execute a remote setup script.
if ! command -v node >/dev/null || ! command -v npm >/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get install --no-install-recommends -y nodejs npm
    if ! command -v node >/dev/null || ! command -v npm >/dev/null; then
        echo "Node.js and npm are required." >&2
        exit 1
    fi
fi

chmod 0755 "$stage/snyk"
mv -fT -- "$stage/snyk" "$bindir/snyk"
echo "Installed Snyk $version."
