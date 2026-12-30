#!/bin/sh

# OPNManager Agent Plugin Installer
# Downloads and installs the OPNManager agent plugin for OPNsense

PLUGIN_VERSION="1.9.10"

# Base URL of the manager this firewall belongs to. It is passed in by whatever
# emitted the install command, because a script served as a static file cannot
# know which host fetched it. This used to be a hardcoded URL on the
# maintainer's own server, so every self-hosted deployment had its firewalls
# download the agent from a third party.
if [ -z "$OPNMGR_BASE_URL" ] && [ -n "$1" ]; then
    OPNMGR_BASE_URL="$1"
fi

if [ -z "$OPNMGR_BASE_URL" ]; then
    echo "ERROR: OPNMGR_BASE_URL is not set."
    echo "Install with the command shown in OPNManager under Settings, which sets it,"
    echo "or run: env OPNMGR_BASE_URL=https://your-manager.example sh install_opnmanager_agent.sh"
    exit 1
fi

OPNMGR_BASE_URL="${OPNMGR_BASE_URL%/}"

# One-step enrolment: OPNMGR_ENROLL_KEY is the key from Add Firewall. Checked
# here, before anything is downloaded or changed; used at the very end (see
# opnmgr_enroll_with_plugin). Without it the installer behaves as before.
if [ -n "$OPNMGR_ENROLL_KEY" ] && ! printf '%s' "$OPNMGR_ENROLL_KEY" | grep -Eq '^[A-Za-z0-9+/]+=*$'; then
    echo "ERROR: OPNMGR_ENROLL_KEY is not an enrollment key. Copy the command from Add Firewall again."
    exit 1
fi

PLUGIN_URL="${OPNMGR_BASE_URL}/downloads/plugins/os-opnmanager-agent-${PLUGIN_VERSION}.tar.gz"
# OPNMGR_ROOT prefixes every path this script writes (empty on a firewall; a scratch directory in tests).
ROOT="${OPNMGR_ROOT:-}"
INSTALL_DIR="${ROOT}/usr/local"

echo "=========================================="
echo "OPNManager Agent Plugin Installer v${PLUGIN_VERSION}"
echo "=========================================="
echo ""

# Download and verify first, before anything on this firewall is changed: a
# missing, truncated or substituted package must leave the box exactly as it
# was. OPNMGR_AGENT_SHA256 is supplied by the command the manager shows, which
# it only shows once it has verified and staged the package itself (3.81.0+).
# OPNMGR_VERIFY_ONLY=1 stops after this step and changes nothing at all.
sha256_of() {
    if command -v sha256 >/dev/null 2>&1; then
        sha256 -q "$1"
    else
        sha256sum "$1" | cut -d' ' -f1
    fi
}

WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/opnmanager-agent.XXXXXX") || {
    echo "ERROR: could not create a temporary directory"
    exit 1
}
trap 'rm -rf "$WORK_DIR"' EXIT
PACKAGE="$WORK_DIR/opnmanager-agent.tar.gz"

# OPNMGR_AGENT_PACKAGE (1.9.5): a package already downloaded and checked against the
# manager's signed release manifest by the agent's verified self-update
# (self_update.sh). It is still checked against OPNMGR_AGENT_SHA256 below.
if [ -n "$OPNMGR_AGENT_PACKAGE" ]; then
    if [ ! -s "$OPNMGR_AGENT_PACKAGE" ] || ! cp "$OPNMGR_AGENT_PACKAGE" "$PACKAGE"; then
        echo "ERROR: OPNMGR_AGENT_PACKAGE ($OPNMGR_AGENT_PACKAGE) is not a readable package"
        exit 1
    fi
    echo "Using the verified package from the agent's self-update"
else
    echo "Downloading plugin..."
    if ! fetch -q -o "$PACKAGE" "$PLUGIN_URL" || [ ! -s "$PACKAGE" ]; then
        echo "ERROR: Failed to download $PLUGIN_URL"
        echo "       The manager has not staged agent ${PLUGIN_VERSION}, or this firewall cannot reach it."
        echo "       On the manager: php scripts/stage_agent_package.php --status"
        exit 1
    fi
fi

if [ -n "$OPNMGR_AGENT_SHA256" ]; then
    if ! echo "$OPNMGR_AGENT_SHA256" | grep -Eq '^[0-9a-f]{64}$'; then
        echo "ERROR: OPNMGR_AGENT_SHA256 is not a SHA-256 checksum"
        exit 1
    fi
    ACTUAL_SHA256=$(sha256_of "$PACKAGE")
    if [ "$ACTUAL_SHA256" != "$OPNMGR_AGENT_SHA256" ]; then
        echo "ERROR: The downloaded package does not match the checksum the manager verified."
        echo "       expected $OPNMGR_AGENT_SHA256"
        echo "       got      $ACTUAL_SHA256"
        echo "       Nothing was installed. Re-copy the command from OPNManager; if it"
        echo "       repeats, something between this firewall and the manager altered it."
        exit 1
    fi
    echo "Package checksum verified: $ACTUAL_SHA256"
else
    echo "WARNING: no OPNMGR_AGENT_SHA256 supplied; the package is not checksum-verified."
    echo "         Copy the install command from OPNManager (3.81.0+), which includes it."
fi

echo "Extracting plugin..."
if ! tar -xzf "$PACKAGE" -C "$WORK_DIR"; then
    echo "ERROR: Failed to extract plugin (corrupt or incomplete download)"
    exit 1
fi

PACKAGED_VERSION=$(grep '^AGENT_VERSION=' "$WORK_DIR/opnsense/scripts/OPNsense/OPNManagerAgent/agent.sh" 2>/dev/null \
                   | head -1 | cut -d'"' -f2)
if [ "$PACKAGED_VERSION" != "$PLUGIN_VERSION" ]; then
    echo "ERROR: The package contains agent '${PACKAGED_VERSION:-unknown}', not ${PLUGIN_VERSION}. Nothing was installed."
    exit 1
fi

if [ "$OPNMGR_VERIFY_ONLY" = "1" ]; then
    echo "Verified agent ${PACKAGED_VERSION}. OPNMGR_VERIFY_ONLY=1: nothing installed or changed."
    exit 0
fi

# Check if running as root
if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: This script must be run as root"
    exit 1
fi

# Check if OPNsense
if [ ! -f "${INSTALL_DIR}/etc/inc/config.inc" ]; then
    echo "ERROR: This script must be run on OPNsense"
    exit 1
fi

# Identity.
#
# OPNMGR_HARDWARE_ID lets the manager hand a firewall a command that rejoins it
# to its own record rather than enrolling it as a new one. It is only ever used
# to seed a firewall that has no identity - a rebuilt box, or one whose
# /usr/local/etc files were lost. An id already on the firewall is never
# overwritten, so reinstalling on a working firewall cannot change what it
# reports or detach it from its history.
HARDWARE_ID_FILE="${INSTALL_DIR}/etc/opnmanager_hardware_id"
if [ -n "$OPNMGR_HARDWARE_ID" ]; then
    if ! echo "$OPNMGR_HARDWARE_ID" | grep -Eq '^[0-9a-f]{32}$'; then
        echo "ERROR: OPNMGR_HARDWARE_ID is not a 32 character hex id"
        exit 1
    fi

    if [ -f "$HARDWARE_ID_FILE" ]; then
        EXISTING_ID=$(cat "$HARDWARE_ID_FILE" 2>/dev/null)
        if [ "$EXISTING_ID" = "$OPNMGR_HARDWARE_ID" ]; then
            echo "Identity: $EXISTING_ID (unchanged)"
        else
            echo "Identity: keeping the id already on this firewall: $EXISTING_ID"
            echo "          The command supplied $OPNMGR_HARDWARE_ID, which was NOT applied."
            echo "          Delete $HARDWARE_ID_FILE first if you intend to rebind this firewall."
        fi
    else
        echo "$OPNMGR_HARDWARE_ID" > "$HARDWARE_ID_FILE"
        chmod 600 "$HARDWARE_ID_FILE"
        echo "Identity: seeded $OPNMGR_HARDWARE_ID (this firewall had none)"
    fi
fi

# Release key (1.9.5). OPNMGR_RELEASE_PUBKEY is the public half of the key this
# manager signs its release manifest (downloads/manifest.json) with. Agent 1.9.5
# and later verify every self-update against that manifest once a key is pinned
# here, and then refuse an update the manifest does not vouch for. Like the
# hardware id, a key already pinned is never replaced by a command: that would
# let whoever supplies the command choose which signatures this firewall trusts.
# Delete the file by hand to re-pin after the manager's key has been rotated.
RELEASE_KEY_FILE="${INSTALL_DIR}/etc/opnmanager_release_pubkey"
if [ -n "$OPNMGR_RELEASE_PUBKEY" ]; then
    if ! echo "$OPNMGR_RELEASE_PUBKEY" | grep -Eq '^[A-Za-z0-9+/]{43}=$'; then
        echo "ERROR: OPNMGR_RELEASE_PUBKEY is not a base64 Ed25519 public key"
        exit 1
    fi
    if [ -s "$RELEASE_KEY_FILE" ]; then
        if [ "$(cat "$RELEASE_KEY_FILE" 2>/dev/null)" != "$OPNMGR_RELEASE_PUBKEY" ]; then
            echo "Release key: keeping the key already pinned on this firewall; the one supplied was NOT applied."
            echo "             Delete $RELEASE_KEY_FILE first if the manager's signing key was rotated."
        fi
    else
        ( umask 022; printf '%s\n' "$OPNMGR_RELEASE_PUBKEY" > "$RELEASE_KEY_FILE" )
        echo "Release key: pinned (agent updates are verified against the manager's signed manifest)"
    fi
fi

cd "$WORK_DIR" || exit 1

# Upgrade of an installed agent (1.9.7): delegated to the package's update_apply.sh, which backs up the exact files
# it replaces, swaps each one atomically, restarts the agent detached and commits only once the new agent has
# started, rolling back otherwise. It also refuses a downgrade and an agent registered with pkg(8) (GitHub issue #77:
# the manager's update used pkg on files this installer copies). A first install, a reinstall of the same version,
# and a package without update_apply.sh keep the plain copy below, unless OPNMGR_REQUIRE_TRANSACTIONAL=1 (the
# manager's update command) asks for the transactional path only.
ENGINE="$WORK_DIR/opnsense/scripts/OPNsense/OPNManagerAgent/update_apply.sh"
INSTALLED_VERSION=$(grep '^AGENT_VERSION=' "${INSTALL_DIR}/opnsense/scripts/OPNsense/OPNManagerAgent/agent.sh" 2>/dev/null \
                    | head -1 | cut -d'"' -f2)
TRANSACTIONAL=0
if [ -n "$INSTALLED_VERSION" ] && [ -f "$ENGINE" ] && [ "$INSTALLED_VERSION" != "$PLUGIN_VERSION" ] \
   && [ "$(printf '%s\n%s\n' "$INSTALLED_VERSION" "$PLUGIN_VERSION" | sort -t. -k1,1n -k2,2n -k3,3n | tail -1)" = "$PLUGIN_VERSION" ]; then
    echo "Upgrading the installed agent ${INSTALLED_VERSION} to ${PLUGIN_VERSION} (transactional)..."
    if ! sh "$ENGINE" apply --tree "$WORK_DIR" --version "$PLUGIN_VERSION" --update-id "${OPNMGR_UPDATE_ID:-}"; then
        echo "ERROR: the agent update was refused or rolled back (reason above). The previous agent is in place."
        exit 1
    fi
    TRANSACTIONAL=1
elif [ "${OPNMGR_REQUIRE_TRANSACTIONAL:-0}" = "1" ]; then
    echo "ERROR: a transactional upgrade is not possible here (installed: ${INSTALLED_VERSION:-none}, package: ${PLUGIN_VERSION}). Nothing was changed."
    echo "OPNMGR_AGENT_UPDATE: FAILED id=${OPNMGR_UPDATE_ID:-} from=${INSTALLED_VERSION:-none} to=${PLUGIN_VERSION} format=tar reason=no_transactional_upgrade_from_${INSTALLED_VERSION:-none}"
    exit 1
fi

if [ "$TRANSACTIONAL" != "1" ]; then
    echo "Installing plugin files..."

    # Create directories if they don't exist
    mkdir -p ${INSTALL_DIR}/opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent/Api
    mkdir -p ${INSTALL_DIR}/opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent/forms
    mkdir -p ${INSTALL_DIR}/opnsense/mvc/app/models/OPNsense/OPNManagerAgent/Menu
    mkdir -p ${INSTALL_DIR}/opnsense/mvc/app/models/OPNsense/OPNManagerAgent/ACL
    mkdir -p ${INSTALL_DIR}/opnsense/mvc/app/views/OPNsense/OPNManagerAgent
    mkdir -p ${INSTALL_DIR}/opnsense/scripts/OPNsense/OPNManagerAgent
    mkdir -p ${INSTALL_DIR}/opnsense/service/conf/actions.d
    mkdir -p ${INSTALL_DIR}/etc/inc/plugins.inc.d
    mkdir -p ${INSTALL_DIR}/etc/rc.d

    # Install files - Controllers
    cp -f opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent/*.php ${INSTALL_DIR}/opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent/ 2>/dev/null
    cp -f opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent/Api/*.php ${INSTALL_DIR}/opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent/Api/ 2>/dev/null
    cp -f opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent/forms/*.xml ${INSTALL_DIR}/opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent/forms/ 2>/dev/null

    # Install files - Models (including Menu and ACL - critical for UI)
    cp -f opnsense/mvc/app/models/OPNsense/OPNManagerAgent/*.php ${INSTALL_DIR}/opnsense/mvc/app/models/OPNsense/OPNManagerAgent/ 2>/dev/null
    cp -f opnsense/mvc/app/models/OPNsense/OPNManagerAgent/*.xml ${INSTALL_DIR}/opnsense/mvc/app/models/OPNsense/OPNManagerAgent/ 2>/dev/null
    cp -f opnsense/mvc/app/models/OPNsense/OPNManagerAgent/Menu/*.xml ${INSTALL_DIR}/opnsense/mvc/app/models/OPNsense/OPNManagerAgent/Menu/
    cp -f opnsense/mvc/app/models/OPNsense/OPNManagerAgent/ACL/*.xml ${INSTALL_DIR}/opnsense/mvc/app/models/OPNsense/OPNManagerAgent/ACL/

    # Install files - Views
    cp -f opnsense/mvc/app/views/OPNsense/OPNManagerAgent/*.volt ${INSTALL_DIR}/opnsense/mvc/app/views/OPNsense/OPNManagerAgent/ 2>/dev/null

    # Install files - Scripts
    cp -f opnsense/scripts/OPNsense/OPNManagerAgent/*.sh ${INSTALL_DIR}/opnsense/scripts/OPNsense/OPNManagerAgent/
    # Health collector (agent 1.6.0+). Without it the agent sends no health section
    # and the firewall shows as "not reporting health" in the fleet view.
    cp -f opnsense/scripts/OPNsense/OPNManagerAgent/*.py ${INSTALL_DIR}/opnsense/scripts/OPNsense/OPNManagerAgent/ 2>/dev/null

    # Install files - Service config
    cp -f opnsense/service/conf/actions.d/actions_opnmanager_agent.conf ${INSTALL_DIR}/opnsense/service/conf/actions.d/

    # Install files - Plugin include and rc.d
    cp -f etc/inc/plugins.inc.d/opnmanageragent.inc ${INSTALL_DIR}/etc/inc/plugins.inc.d/
    cp -f etc/rc.d/opnmanager_agent ${INSTALL_DIR}/etc/rc.d/

    # Set permissions - CRITICAL: web server needs to read these files
    echo "Setting permissions..."
    chmod 755 ${INSTALL_DIR}/opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent
    chmod 755 ${INSTALL_DIR}/opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent/Api
    chmod 755 ${INSTALL_DIR}/opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent/forms
    chmod 755 ${INSTALL_DIR}/opnsense/mvc/app/models/OPNsense/OPNManagerAgent
    chmod 755 ${INSTALL_DIR}/opnsense/mvc/app/models/OPNsense/OPNManagerAgent/Menu
    chmod 755 ${INSTALL_DIR}/opnsense/mvc/app/models/OPNsense/OPNManagerAgent/ACL
    chmod 755 ${INSTALL_DIR}/opnsense/mvc/app/views/OPNsense/OPNManagerAgent
    chmod 755 ${INSTALL_DIR}/opnsense/scripts/OPNsense/OPNManagerAgent

    chmod 644 ${INSTALL_DIR}/opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent/*.php
    chmod 644 ${INSTALL_DIR}/opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent/Api/*.php
    chmod 644 ${INSTALL_DIR}/opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent/forms/*.xml
    chmod 644 ${INSTALL_DIR}/opnsense/mvc/app/models/OPNsense/OPNManagerAgent/*.php
    chmod 644 ${INSTALL_DIR}/opnsense/mvc/app/models/OPNsense/OPNManagerAgent/*.xml
    chmod 644 ${INSTALL_DIR}/opnsense/mvc/app/models/OPNsense/OPNManagerAgent/Menu/*.xml
    chmod 644 ${INSTALL_DIR}/opnsense/mvc/app/models/OPNsense/OPNManagerAgent/ACL/*.xml
    chmod 644 ${INSTALL_DIR}/opnsense/mvc/app/views/OPNsense/OPNManagerAgent/*.volt
    chmod 755 ${INSTALL_DIR}/opnsense/scripts/OPNsense/OPNManagerAgent/*.sh
    chmod 755 ${INSTALL_DIR}/opnsense/scripts/OPNsense/OPNManagerAgent/*.py 2>/dev/null
    chmod 644 ${INSTALL_DIR}/opnsense/service/conf/actions.d/actions_opnmanager_agent.conf
    chmod 644 ${INSTALL_DIR}/etc/inc/plugins.inc.d/opnmanageragent.inc
    chmod 755 ${INSTALL_DIR}/etc/rc.d/opnmanager_agent

    # Verify critical files
    echo "Verifying installation..."
    MISSING=""
    [ ! -f "${INSTALL_DIR}/opnsense/mvc/app/models/OPNsense/OPNManagerAgent/Menu/Menu.xml" ] && MISSING="${MISSING} Menu.xml"
    [ ! -f "${INSTALL_DIR}/opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent/IndexController.php" ] && MISSING="${MISSING} IndexController.php"
    [ ! -f "${INSTALL_DIR}/etc/inc/plugins.inc.d/opnmanageragent.inc" ] && MISSING="${MISSING} opnmanageragent.inc"
    [ ! -f "${INSTALL_DIR}/opnsense/scripts/OPNsense/OPNManagerAgent/health_collect.py" ] && MISSING="${MISSING} health_collect.py"

    if [ -n "$MISSING" ]; then
        echo "WARNING: Missing files:${MISSING}"
    fi
fi

# Enable service in rc.conf
sysrc opnmanager_agent_enable="YES"

# Schedule the watchdog. It has shipped in every package since it was written
# and never ran on a single firewall: the only thing that ever asked for the
# cron entry was a comment in its own header, addressed to a human who never
# read it. An agent that died therefore stayed dead until someone reached the
# console, which is how two firewalls went silent in the same week.
#
# root's crontab, not /etc/crontab: OPNsense regenerates /etc/crontab from
# config.xml whenever configuration is applied, and would drop the entry.
echo "Scheduling agent watchdog..."
WATCHDOG="/usr/local/opnsense/scripts/OPNsense/OPNManagerAgent/watchdog.sh"
CRON_LINE="*/5 * * * * ${WATCHDOG} >/dev/null 2>&1"
( crontab -l 2>/dev/null | grep -v "OPNManagerAgent/watchdog.sh"; echo "$CRON_LINE" ) \
    | crontab - && echo "  watchdog scheduled every 5 minutes" \
    || echo "  WARNING: could not install watchdog cron entry"

echo "Reloading services and flushing caches..."

# Clear OPNsense menu cache - THIS IS THE KEY
rm -f "${ROOT}/var/lib/php/tmp/opnsense_menu_cache.xml"
rm -rf "${ROOT}"/var/lib/php/cache/*

# Restart configd to pick up new actions
service configd restart

# Restart the agent unconditionally, so this installer also recovers a firewall
# whose agent is dead - previously it restarted only an agent that was already
# running, which is the one case that needed no help.
#
# Detached and delayed: this script usually runs as a command dispatched by the
# agent itself, and restarting the agent kills the process that has to report
# the result. Every install command queued to a live agent was recorded as
# failed for exactly this reason. nohup outlives the agent's own pkill, and the
# delay leaves time for the result to be posted first.
#
# A transactional upgrade has already handed the restart to update_apply.sh's detached finaliser, which verifies the
# new agent starts and rolls back if it does not; a second restart here would race it.
if [ "$TRANSACTIONAL" = "1" ]; then
    echo "Agent restart and start-up check are scheduled by the transactional update."
else
    echo "Scheduling agent restart..."
    nohup sh -c 'sleep 25; service opnmanager_agent restart' >/dev/null 2>&1 &
fi

# Restart web GUI to pick up new menu
echo "Restarting web GUI..."
"${INSTALL_DIR}/etc/rc.restart_webgui" >/dev/null 2>&1 || true

# One-step enrolment. Runs the plugin's own Quick Enrollment - the
# SettingsController::enrollAction() that Services > OPNManager Agent > Enroll
# posts to - in-process through OPNsense's MVC bootstrap, so the key is redeemed,
# config.xml saved and the agent started exactly as the GUI button does. The key
# reaches PHP on stdin, never on a command line.
opnmgr_enroll_with_plugin() {
    printf '%s' "$OPNMGR_ENROLL_KEY" | "${ENROLL_PHP:-/usr/local/bin/php}" -r '
        set_include_path("/usr/local/opnsense/mvc" . PATH_SEPARATOR . get_include_path());
        try {
            require_once "script/load_phalcon.php";
            $di = class_exists("Phalcon\\Di\\Di") ? \Phalcon\Di\Di::getDefault() : \Phalcon\Di::getDefault();
            if ($di === null) {
                $di = class_exists("Phalcon\\Di\\FactoryDefault") ? new \Phalcon\Di\FactoryDefault() : null;
            }
            if ($di !== null && !$di->has("request")) {
                $di->setShared("request", "Phalcon\\Http\\Request");
            }
            $_SERVER["REQUEST_METHOD"] = "POST";
            $_POST = ["enrollment_key" => trim((string)stream_get_contents(STDIN))];
            $c = new \OPNsense\OPNManagerAgent\Api\SettingsController();
            if ($di !== null) { $c->setDI($di); }
            $r = $c->enrollAction();
        } catch (\Throwable $e) {
            $r = ["status" => "error", "message" => "the plugin could not be loaded from the shell (" . $e->getMessage() . ")"];
        }
        $ok = ($r["status"] ?? "") === "success";
        echo ($ok ? "OK " : "ERROR ") . preg_replace("/[\\r\\n]+/", " ", (string)($r["message"] ?? "no answer")), "\n";
        exit($ok ? 0 : 1);'
}

ENROLLED=0
if [ -n "$OPNMGR_ENROLL_KEY" ]; then
    echo "Enrolling with the manager (the plugin's Quick Enrollment)..."
    if ENROLL_OUT=$(opnmgr_enroll_with_plugin 2>&1); then
        ENROLLED=1
        echo "  ${ENROLL_OUT#OK }"
    else
        echo "  Enrollment did not complete: ${ENROLL_OUT#ERROR }"
        echo "  The plugin IS installed. Finish in the GUI: Services > OPNManager Agent >"
        echo "  Quick Enrollment, paste the key and click Enroll. If the key was used or is"
        echo "  older than 24 hours, generate a new one on the firewall's page in OPNManager."
        exit 3
    fi
fi

echo ""
echo "=========================================="
echo "Installation complete!"
echo "=========================================="
echo ""
if [ "$ENROLLED" = "1" ]; then
    echo "Enrolled: the firewall checks in to ${OPNMGR_BASE_URL} within about two minutes."
    echo "Log: /var/log/opnmanager_agent.log"
    exit 0
fi
echo "IMPORTANT: Clear browser cache (Ctrl+Shift+R) or log out/in"
echo ""
echo "Then go to: Services > OPNManager Agent"
echo ""
echo "Quick Setup (Recommended):"
echo "  1. Get enrollment key from OPNManager dashboard"
echo "  2. Paste into 'Quick Enrollment' field and click Enroll"
echo "  3. Done! Agent will auto-configure and start."
echo ""
echo "Manual Setup (Alternative):"
echo "  1. Enter Server URL and configure settings"
echo "  2. Click Save, then copy the Hardware ID"
echo "  3. Add firewall in OPNManager using Hardware ID"
echo ""

# Cleanup: the EXIT trap removes $WORK_DIR.
exit 0
