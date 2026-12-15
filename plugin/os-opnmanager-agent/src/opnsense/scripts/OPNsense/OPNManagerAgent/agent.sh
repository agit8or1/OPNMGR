#!/bin/sh

# Copyright (C) 2024 OPNManager
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice,
#    this list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
# INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
# AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
# AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
# OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
# SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
# CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
# ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.

# OPNManager Agent - Centralized firewall management agent for OPNsense
AGENT_VERSION="1.9.7"

# Private state and scratch directory (1.9.2). Everything the agent writes lives here, root-only, instead of under
# /tmp with fixed names: the agent runs as root, so a predictable /tmp path is one another local user can pre-create
# as a symlink to make the agent overwrite a file of their choosing.
AGENT_STATE_DIR="/var/db/opnmanager_agent"
mkdir -p "$AGENT_STATE_DIR" 2>/dev/null && chmod 700 "$AGENT_STATE_DIR" 2>/dev/null
agent_tmp() { mktemp "$AGENT_STATE_DIR/tmp.XXXXXXXX"; }
CONFIG_FILE="/conf/config.xml"
LOG_FILE="/var/log/opnmanager_agent.log"
# Update transcripts get their own file. The installer's output used to be
# appended straight into LOG_FILE, which buried the agent's own entries under a
# hundred lines of install chatter at exactly the moment they mattered most.
UPDATE_LOG_FILE="/var/log/opnmanager_agent_update.log"
PID_FILE="/var/run/opnmanager_agent.pid"
HARDWARE_ID_FILE="/usr/local/etc/opnmanager_hardware_id"
MAX_LOG_SIZE=10485760  # 10MB

# Set PATH for daemon environment
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH

# Log rotation
rotate_one_log() {
    if [ -f "$1" ]; then
        local size; size=$(stat -f%z "$1" 2>/dev/null || echo 0)
        if [ "$size" -gt "$MAX_LOG_SIZE" ]; then
            mv "$1" "$1.old" 2>/dev/null
            touch "$1"
            chmod 600 "$1"
        fi
    fi
}

rotate_log() {
    rotate_one_log "$LOG_FILE"
    rotate_one_log "$UPDATE_LOG_FILE"
}

# Logging with timestamp
log_message() {
    rotate_log
    # Collapse newlines, carriage returns and tabs: one call must produce exactly
    # one line. Multi-line values were written in raw, so the body of a scripted
    # command became dozens of unprefixed lines that read like log entries and
    # were not - which made `tail` useless and, worse, made the log unsafe to
    # grep. The watchdog decides whether the agent is healthy by grepping this
    # file, so a command body could push real entries out of its window or
    # supply a matching line of its own.
    printf '%s [%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$AGENT_VERSION" \
        "$(printf '%s' "$1" | tr '\n\r\t' '   ')" >> "$LOG_FILE"
}

# A one-line, bounded description of a command for the log. The full body is
# deliberately not logged: it can be arbitrarily long and can carry credentials,
# and the result is reported to the manager anyway, which is where it belongs.
command_summary() {
    local body="$1"
    local bytes; bytes=$(printf '%s' "$body" | wc -c | tr -d ' ')
    local lines; lines=$(printf '%s\n' "$body" | wc -l | tr -d ' ')
    local excerpt; excerpt=$(printf '%s' "$body" | tr '\n\r\t' '   ' | cut -c1-100)
    if [ "$bytes" -gt 100 ]; then
        excerpt="${excerpt}..."
    fi
    printf '%s line(s), %s byte(s): %s' "$lines" "$bytes" "$excerpt"
}

# ---------------------------------------------------------------------------
# Verified self-update and enrolment proof (1.9.5)
# ---------------------------------------------------------------------------
#
# Release key: the public half of the key the manager signs its release manifest
# with. Pinned once - by the installer (OPNMGR_RELEASE_PUBKEY) or, failing that,
# from the first check-in response that carries it - and never replaced by the
# manager afterwards. While a key is pinned, an offered agent update is installed
# only through self_update.sh, which verifies the signed manifest, refuses a
# downgrade and checks the package and installer against it; the update command
# in the response is no longer run. With no key pinned (a manager without a
# release signing key) the agent falls back to that command, as 1.9.4 did.
#
# Enrolment proof: a random secret the plugin's enrolment created and whose
# SHA-256 it registered with the enrolment token. It is sent with check-ins until
# the agent holds its API key, so credentials are issued only to the device that
# redeemed the token, not to anyone who knows its hardware id.
RELEASE_KEY_FILE="/usr/local/etc/opnmanager_release_pubkey"
ENROLMENT_PROOF_FILE="$AGENT_STATE_DIR/enrolment_proof"
AGENT_SCRIPT_DIR="/usr/local/opnsense/scripts/OPNsense/OPNManagerAgent"
UPDATE_REFUSED_FILE="$AGENT_STATE_DIR/update_refused"

agent_python() {
    if [ -x /usr/local/bin/python3 ]; then
        echo /usr/local/bin/python3
    else
        command -v python3 2>/dev/null
    fi
}

# One string field of a JSON response, or nothing.
response_field() {
    _rf_py=$(agent_python)
    [ -n "$_rf_py" ] || return 0
    printf '%s' "$1" | "$_rf_py" -I -c 'import json, sys
try:
    v = json.load(sys.stdin).get(sys.argv[1], "")
except Exception:
    v = ""
print(v if isinstance(v, str) else "")' "$2" 2>/dev/null
}

# Key id of the pinned release key (as the manager shows it), or nothing.
release_key_id() {
    [ -s "$RELEASE_KEY_FILE" ] || return 0
    _rk_py=$(agent_python)
    [ -n "$_rk_py" ] || return 0
    "$_rk_py" -I "$AGENT_SCRIPT_DIR/manifest_verify.py" key-id --pubkey-file "$RELEASE_KEY_FILE" 2>/dev/null
}

# Pin the manager's release key from a check-in response, if none is pinned yet.
pin_release_key() {
    [ -s "$RELEASE_KEY_FILE" ] && return 0
    _pk=$(response_field "$1" release_public_key)
    [ -n "$_pk" ] || return 0
    _pk_py=$(agent_python)
    [ -n "$_pk_py" ] || return 0
    if ! "$_pk_py" -I "$AGENT_SCRIPT_DIR/manifest_verify.py" check-key "$_pk" >/dev/null 2>&1; then
        log_message "Ignored a malformed release key in the check-in response"
        return 0
    fi
    if ( umask 022; printf '%s\n' "$_pk" > "$RELEASE_KEY_FILE" ) 2>/dev/null; then
        log_message "Pinned the manager's release key $(release_key_id): agent updates are now verified against its signed manifest"
    fi
}

# The enrolment proof, if this agent still holds one, as a JSON fragment.
enrolment_proof_field() {
    [ -s "$ENROLMENT_PROOF_FILE" ] || return 0
    _proof=$(head -c 64 "$ENROLMENT_PROOF_FILE" 2>/dev/null)
    echo "$_proof" | grep -Eq '^[0-9a-f]{64}$' || return 0
    printf ',"enrolment_proof":"%s"' "$_proof"
}

# The last transactional update's result line (update_apply.sh), as a JSON fragment. update_apply.sh writes it from
# a restricted character set; anything else is not sent.
update_result_field() {
    [ -s "$AGENT_STATE_DIR/update_result" ] || return 0
    _ur=$(head -c 600 "$AGENT_STATE_DIR/update_result" 2>/dev/null | head -1)
    echo "$_ur" | grep -Eq '^result=[a-z_]+ [A-Za-z0-9._:,/+= -]*$' || return 0
    printf ',"agent_update_result":"%s"' "$_ur"
}

# Start a verified self-update in the background (self_update.sh).
start_verified_update() {
    _version="$1"
    if ! echo "$_version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
        log_message "Agent update NOT started: the offered version '$_version' is not a version"
        return 0
    fi
    # A refused update is retried hourly, not on every check-in.
    if [ "$(cat "$UPDATE_REFUSED_FILE" 2>/dev/null)" = "$_version" ] \
       && [ -n "$(find "$UPDATE_REFUSED_FILE" -mmin -60 2>/dev/null)" ]; then
        return 0
    fi
    _insecure=0
    [ "$VERIFY_SSL" != "1" ] && _insecure=1
    log_message "Agent update available: v$_version (current: $AGENT_VERSION); verifying it against the signed release manifest"
    log_message "Update transcript: $UPDATE_LOG_FILE"
    (
        echo "=== $(date '+%Y-%m-%d %H:%M:%S') verified self-update to v$_version ==="
        if ! env OPNMGR_CURL_INSECURE="$_insecure" sh "$AGENT_SCRIPT_DIR/self_update.sh" \
                "$SERVER_URL" "$_version" "$AGENT_VERSION"; then
            ( umask 077; printf '%s' "$_version" > "$UPDATE_REFUSED_FILE" )
        fi
    ) >> "$UPDATE_LOG_FILE" 2>&1 < /dev/null &
}

# Generate hardware ID based on system identifiers
generate_hardware_id() {
    local hw_id=""

    # Try to get DMI system UUID (most reliable)
    if [ -f /etc/hostid ]; then
        hw_id=$(cat /etc/hostid 2>/dev/null)
    fi

    # Fallback: use smbios UUID
    if [ -z "$hw_id" ] || [ "$hw_id" = "00000000" ]; then
        hw_id=$(kenv -q smbios.system.uuid 2>/dev/null)
    fi

    # Fallback: use MAC address of first interface
    if [ -z "$hw_id" ] || [ "$hw_id" = "Not Settable" ] || [ "$hw_id" = "Not Present" ]; then
        hw_id=$(ifconfig | grep -o 'ether [0-9a-f:]*' | head -1 | awk '{print $2}' | tr -d ':')
    fi

    # Last resort: generate random ID
    if [ -z "$hw_id" ]; then
        hw_id=$(head -c 16 /dev/urandom | md5)
    fi

    # Create a consistent hash
    echo "$hw_id" | md5 | cut -c1-32
}

# Get or create hardware ID
get_hardware_id() {
    # Check if hardware ID exists in file
    if [ -f "$HARDWARE_ID_FILE" ]; then
        cat "$HARDWARE_ID_FILE"
        return
    fi

    # Check config.xml
    local config_hw_id; config_hw_id=$(get_config "//OPNsense/opnmanageragent/general/hardwareId")
    if [ -n "$config_hw_id" ]; then
        echo "$config_hw_id" > "$HARDWARE_ID_FILE"
        echo "$config_hw_id"
        return
    fi

    # Generate new hardware ID
    local new_id; new_id=$(generate_hardware_id)
    echo "$new_id" > "$HARDWARE_ID_FILE"
    chmod 600 "$HARDWARE_ID_FILE"

    log_message "Generated new hardware ID: $new_id"
    echo "$new_id"
}


# Collect OPNsense health telemetry (gateways, VPN, CARP, services, certificates).
#
# Delegated to health_collect.py: assembling this much JSON in shell is fragile,
# and the collector needs to parse configctl output, ifconfig and X.509 dates.
# Any failure yields an empty object so a health problem never blocks check-in.
get_health_json() {
    local script="/usr/local/opnsense/scripts/OPNsense/OPNManagerAgent/health_collect.py"
    local python="/usr/local/bin/python3"

    if [ ! -x "$python" ] || [ ! -f "$script" ]; then
        echo "{}"
        return
    fi

    local out
    out=$("$python" "$script" 2>/dev/null)

    # Must look like a JSON object before it goes anywhere near the payload.
    case "$out" in
        \{*\}) echo "$out" ;;
        *)      echo "{}" ;;
    esac
}

# Platform probe (agent 1.8.0).
#
# Tells the manager what this box is and what it can do, from evidence on the
# box rather than from what the agent assumes about itself: the manager treats
# a platform it cannot verify as read-only, and never infers the product from
# FreeBSD alone. Booleans only, plus version strings and package names - no
# configuration content.
json_bool() { if eval "$1" >/dev/null 2>&1; then printf true; else printf false; fi; }

get_platform_json() {
    local pver bver cver pkgs
    pver=$(opnsense-version 2>/dev/null | awk '{print $2}' | head -1)
    bver=$(freebsd-version -u 2>/dev/null)
    cver=$(get_config "/opnsense/version")
    # Relevant packages only, as a JSON string list.
    pkgs=$(pkg query '%n-%v' 2>/dev/null \
        | grep -E '^(opnsense|os-|wireguard|strongswan|openvpn|frr|haproxy)' \
        | head -60 | sed 's/["\\]//g; s/.*/"&"/' | paste -sd, -)

    printf '{"family":"opnsense","agent_flavor":"opnsense-plugin","product_version":"%s","base_version":"%s","config_version":"%s",' \
        "$pver" "$bver" "$cver"
    printf '"markers":{"opnsense_version_bin":%s,"pfsense_globals":%s},' \
        "$(json_bool 'command -v opnsense-version')" \
        "$(json_bool 'grep -q xml_rootobj.*pfsense /etc/inc/globals.inc')"
    printf '"packages":[%s],' "$pkgs"
    printf '"probes":{"configctl":%s,"python3":%s,"php":%s,"wg":%s,"swanctl":%s,"openssl":%s,"daemon":%s,"opnsense_config_api":%s}}' \
        "$(json_bool 'test -x /usr/local/sbin/configctl')" \
        "$(json_bool 'test -x /usr/local/bin/python3')" \
        "$(json_bool 'test -x /usr/local/bin/php')" \
        "$(json_bool 'command -v wg')" \
        "$(json_bool 'command -v swanctl')" \
        "$(json_bool 'command -v openssl')" \
        "$(json_bool 'test -x /usr/sbin/daemon')" \
        "$(json_bool 'grep -q "function restoreBackup" /usr/local/opnsense/mvc/app/library/OPNsense/Core/Config.php')"
}

# Read configuration from OPNsense config.xml using xmllint
get_config() {
    local xpath="$1"
    local value=""

    # Try xml command first (OPNsense includes this)
    if command -v xml >/dev/null 2>&1; then
        value=$(xml sel -t -v "$xpath" "$CONFIG_FILE" 2>/dev/null)
    # Fallback to xmllint
    elif command -v xmllint >/dev/null 2>&1; then
        value=$(xmllint --xpath "string($xpath)" "$CONFIG_FILE" 2>/dev/null)
    # Last resort: grep-based extraction
    else
        local tag; tag=$(echo "$xpath" | sed 's|.*/||')
        value=$(grep -o "<$tag>[^<]*</$tag>" "$CONFIG_FILE" 2>/dev/null | sed "s/<$tag>//;s/<\/$tag>//" | head -1)
    fi

    echo "$value"
}

# Load configuration
load_config() {
    ENABLED=$(get_config "//OPNsense/opnmanageragent/general/enabled")
    SERVER_URL=$(get_config "//OPNsense/opnmanageragent/general/serverUrl")
    CHECKIN_INTERVAL=$(get_config "//OPNsense/opnmanageragent/general/checkinInterval")
    SSH_KEY_MGMT=$(get_config "//OPNsense/opnmanageragent/general/sshKeyManagement")
    VERIFY_SSL=$(get_config "//OPNsense/opnmanageragent/general/verifySSL")

    # Get hardware ID (auto-generated if not set)
    HARDWARE_ID=$(get_hardware_id)

    # Apply defaults
    CHECKIN_INTERVAL=${CHECKIN_INTERVAL:-120}
    SSH_KEY_MGMT=${SSH_KEY_MGMT:-1}
    VERIFY_SSL=${VERIFY_SSL:-1}
}

# Get OPNsense version
get_opnsense_version() {
    if command -v opnsense-version >/dev/null 2>&1; then
        opnsense-version 2>/dev/null | awk '{print $2}' | head -1
    else
        echo "unknown"
    fi
}

# Get system statistics (CPU, memory, disk) for dashboard graphs
get_system_stats() {
    # CPU load averages
    local load_avg; load_avg=$(sysctl -n vm.loadavg 2>/dev/null)
    local cpu_1min; cpu_1min=$(echo "$load_avg" | awk '{print $2}')
    local cpu_5min; cpu_5min=$(echo "$load_avg" | awk '{print $3}')
    local cpu_15min; cpu_15min=$(echo "$load_avg" | awk '{print $4}')

    # Memory stats - use sysctl for accurate FreeBSD memory info
    local mem_total; mem_total=$(sysctl -n hw.physmem 2>/dev/null)
    local mem_total_mb; mem_total_mb=$((mem_total / 1024 / 1024))

    # Get memory page counts from sysctl
    # Try: Active + Inactive + Laundry (user-space memory, excluding kernel wired and buffers/cache)
    local mem_active; mem_active=$(sysctl -n vm.stats.vm.v_active_count 2>/dev/null)
    local mem_inactive; mem_inactive=$(sysctl -n vm.stats.vm.v_inactive_count 2>/dev/null)
    local mem_laundry; mem_laundry=$(sysctl -n vm.stats.vm.v_laundry_count 2>/dev/null)
    local page_size; page_size=$(sysctl -n hw.pagesize 2>/dev/null)
    [ -z "$page_size" ] && page_size=4096
    [ -z "$mem_active" ] && mem_active=0
    [ -z "$mem_inactive" ] && mem_inactive=0
    [ -z "$mem_laundry" ] && mem_laundry=0

    # Calculate used memory: active + inactive + laundry
    local mem_used_pages; mem_used_pages=$((mem_active + mem_inactive + mem_laundry))
    local mem_used_mb; mem_used_mb=$(( (mem_used_pages * page_size) / 1024 / 1024 ))
    [ -z "$mem_used_mb" ] && mem_used_mb=0
    [ $mem_used_mb -lt 0 ] && mem_used_mb=0

    local mem_percent=0
    [ "$mem_total_mb" -gt 0 ] && mem_percent=$((mem_used_mb * 100 / mem_total_mb))

    # Disk stats (root filesystem)
    local disk_info; disk_info=$(df -k / 2>/dev/null | tail -1)
    local disk_total_gb; disk_total_gb=$(echo "$disk_info" | awk '{print int($2/1024/1024)}')
    local disk_used_gb; disk_used_gb=$(echo "$disk_info" | awk '{print int($3/1024/1024)}')
    local disk_percent; disk_percent=$(echo "$disk_info" | awk '{gsub(/%/,""); print int($5)}')

    cat <<EOF
{"cpu_load_1min":$cpu_1min,"cpu_load_5min":$cpu_5min,"cpu_load_15min":$cpu_15min,"memory_total_mb":$mem_total_mb,"memory_used_mb":$mem_used_mb,"memory_percent":$mem_percent,"disk_total_gb":$disk_total_gb,"disk_used_gb":$disk_used_gb,"disk_percent":$disk_percent}
EOF
}

# Get traffic statistics for WAN interface
get_traffic_stats() {
    # Find WAN interface (usually first non-loopback with gateway)
    local wan_iface; wan_iface=$(netstat -rn 2>/dev/null | grep default | head -1 | awk '{print $NF}')
    [ -z "$wan_iface" ] && wan_iface="em0"

    local link_counter_file="$AGENT_STATE_DIR/link_counter_${wan_iface}"

    # Get Link layer and IP layer counters
    local link_line; link_line=$(netstat -ibn 2>/dev/null | grep "^${wan_iface}" | grep '<Link' | head -1)
    local ip_line; ip_line=$(netstat -ibn 2>/dev/null | grep "^${wan_iface}" | grep -v '<Link' | grep -v '^\s' | head -1)

    local link_bytes_in=0 link_bytes_out=0
    local ip_bytes_in=0 ip_bytes_out=0

    if [ -n "$link_line" ]; then
        link_bytes_in=$(echo "$link_line" | awk '{print $8}')
        link_bytes_out=$(echo "$link_line" | awk '{print $11}')
        [ -z "$link_bytes_in" ] && link_bytes_in=0
        [ -z "$link_bytes_out" ] && link_bytes_out=0
    fi

    if [ -n "$ip_line" ]; then
        ip_bytes_in=$(echo "$ip_line" | awk '{print $8}')
        ip_bytes_out=$(echo "$ip_line" | awk '{print $11}')
        [ -z "$ip_bytes_in" ] && ip_bytes_in=0
        [ -z "$ip_bytes_out" ] && ip_bytes_out=0
    fi

    # Detect frozen/broken Link layer counters (common with virtio_net)
    # Compare current Link counter with previous reading
    local link_broken=0
    if [ -f "$link_counter_file" ]; then
        local prev_link; prev_link=$(cat "$link_counter_file" 2>/dev/null)
        if [ "$link_bytes_in" = "$prev_link" ] && [ "$ip_bytes_in" -gt "$link_bytes_in" ] 2>/dev/null; then
            link_broken=1
            if [ ! -f "$AGENT_STATE_DIR/link_broken_${wan_iface}" ]; then
                log_message "Link layer counter frozen on $wan_iface (stuck at $link_bytes_in), using pf counters"
                touch "$AGENT_STATE_DIR/link_broken_${wan_iface}"
            fi
        fi
    fi
    echo "$link_bytes_in" > "$link_counter_file"

    local bytes_in=0 bytes_out=0 packets_in=0 packets_out=0

    if [ "$link_broken" -eq 1 ]; then
        # Link counters frozen (virtio_net bug) - use pf interface counters
        # pfctl -vvsI tracks all traffic through the packet filter (including forwarded/NAT)
        local pf_stats; pf_stats=$(pfctl -vvsI -i "$wan_iface" 2>/dev/null)
        local pf_in4_pass; pf_in4_pass=$(echo "$pf_stats" | grep 'In4/Pass' | awk -F'Bytes:' '{print $2}' | awk '{print $1}')
        local pf_out4_pass; pf_out4_pass=$(echo "$pf_stats" | grep 'Out4/Pass' | awk -F'Bytes:' '{print $2}' | awk '{print $1}')
        local pf_in4_block; pf_in4_block=$(echo "$pf_stats" | grep 'In4/Block' | awk -F'Bytes:' '{print $2}' | awk '{print $1}')
        local pf_out4_block; pf_out4_block=$(echo "$pf_stats" | grep 'Out4/Block' | awk -F'Bytes:' '{print $2}' | awk '{print $1}')

        # Ensure numeric
        case "$pf_in4_pass" in ''|*[!0-9]*) pf_in4_pass=0 ;; esac
        case "$pf_out4_pass" in ''|*[!0-9]*) pf_out4_pass=0 ;; esac
        case "$pf_in4_block" in ''|*[!0-9]*) pf_in4_block=0 ;; esac
        case "$pf_out4_block" in ''|*[!0-9]*) pf_out4_block=0 ;; esac

        # Total bytes = pass + block (all traffic seen by pf on this interface)
        bytes_in=$((pf_in4_pass + pf_in4_block))
        bytes_out=$((pf_out4_pass + pf_out4_block))

        # Get packet counts too
        local pf_pkts_in; pf_pkts_in=$(echo "$pf_stats" | grep 'In4/Pass' | awk -F'Packets:' '{print $2}' | awk '{print $1}')
        local pf_pkts_out; pf_pkts_out=$(echo "$pf_stats" | grep 'Out4/Pass' | awk -F'Packets:' '{print $2}' | awk '{print $1}')
        case "$pf_pkts_in" in ''|*[!0-9]*) pf_pkts_in=0 ;; esac
        case "$pf_pkts_out" in ''|*[!0-9]*) pf_pkts_out=0 ;; esac
        packets_in=$pf_pkts_in
        packets_out=$pf_pkts_out

        # If pf counters are zero or unavailable, fall back to IP layer
        if [ "$bytes_in" -eq 0 ] 2>/dev/null && [ "$ip_bytes_in" -gt 0 ] 2>/dev/null; then
            bytes_in=$ip_bytes_in
            bytes_out=$ip_bytes_out
            packets_in=$((bytes_in / 500))
            packets_out=$((bytes_out / 500))
            log_message "pf counters unavailable, falling back to IP layer"
        fi
    else
        # Link layer working - use whichever counter is higher
        if [ "$link_bytes_in" -ge "$ip_bytes_in" ] 2>/dev/null; then
            # Use Link layer (includes forwarded/NAT traffic)
            bytes_in=$link_bytes_in
            bytes_out=$link_bytes_out
            local link_pkts_in; link_pkts_in=$(echo "$link_line" | awk '{print $5}')
            local link_pkts_out; link_pkts_out=$(echo "$link_line" | awk '{print $9}')
            packets_in=${link_pkts_in:-0}
            packets_out=${link_pkts_out:-0}
        else
            # Link layer seems low - use IP layer
            bytes_in=$ip_bytes_in
            bytes_out=$ip_bytes_out
            local ip_pkts_in; ip_pkts_in=$(echo "$ip_line" | awk '{print $5}')
            local ip_pkts_out; ip_pkts_out=$(echo "$ip_line" | awk '{print $9}')
            packets_in=${ip_pkts_in:-0}
            packets_out=${ip_pkts_out:-0}
        fi

    fi

    # Convert dashes and empty values to zero
    [ -z "$bytes_in" ] || [ "$bytes_in" = "-" ] && bytes_in=0
    [ -z "$bytes_out" ] || [ "$bytes_out" = "-" ] && bytes_out=0
    [ -z "$packets_in" ] || [ "$packets_in" = "-" ] && packets_in=0
    [ -z "$packets_out" ] || [ "$packets_out" = "-" ] && packets_out=0

    cat <<EOF
{"interface":"$wan_iface","bytes_in":$bytes_in,"bytes_out":$bytes_out,"packets_in":$packets_in,"packets_out":$packets_out}
EOF
}

# Get latency statistics by pinging multiple targets
get_latency_stats() {
    local target1="8.8.8.8"      # Google DNS
    local target2="1.1.1.1"      # Cloudflare DNS
    local target3="${SERVER_URL}" # OPNManager server

    # Extract hostname from SERVER_URL
    local server_host; server_host=$(echo "$SERVER_URL" | sed 's|https\?://||' | sed 's|/.*||' | sed 's|:.*||')
    [ -n "$server_host" ] && target3="$server_host"

    # Ping each target (3 packets, 2 second timeout)
    local ping1; ping1=$(ping -c 3 -W 2000 "$target1" 2>/dev/null | grep 'round-trip' | awk -F'/' '{print $5}')
    local ping2; ping2=$(ping -c 3 -W 2000 "$target2" 2>/dev/null | grep 'round-trip' | awk -F'/' '{print $5}')
    local ping3; ping3=$(ping -c 3 -W 2000 "$target3" 2>/dev/null | grep 'round-trip' | awk -F'/' '{print $5}')

    # Default to 0 if ping failed
    [ -z "$ping1" ] && ping1="0"
    [ -z "$ping2" ] && ping2="0"
    [ -z "$ping3" ] && ping3="0"

    # Use only server latency (target3) for management purposes
    # Internet pings (8.8.8.8, 1.1.1.1) are logged but not used for avg
    local avg_latency="$ping3"

    # Fallback to average if server ping failed
    if [ "$avg_latency" = "0" ] || [ -z "$avg_latency" ]; then
        local count=0
        avg_latency=0
        for lat in $ping1 $ping2; do
            if [ "$lat" != "0" ]; then
                avg_latency=$(echo "$avg_latency + $lat" | bc 2>/dev/null || echo 0)
                count=$((count + 1))
            fi
        done
        if [ $count -gt 0 ] && command -v bc >/dev/null 2>&1; then
            avg_latency=$(echo "scale=2; $avg_latency / $count" | bc)
        else
            avg_latency=0
        fi
    fi

    cat <<EOF
{"target1":"$target1","latency1":$ping1,"target2":"$target2","latency2":$ping2,"target3":"$target3","latency3":$ping3,"average_latency":$avg_latency}
EOF
}

# Run iperf3 bandwidth test to public server (WAN test)
# Tries multiple servers with retry logic for reliability
run_iperf3_test() {
    # Arguments (agent 1.8.1), all validated here because they arrive in a
    # queued command:
    #   $1 servers  comma-separated host[:port] list, tried in order
    #   $2 streams  parallel TCP streams (1-128)
    #   $3 duration seconds measured (5-60), after a 2 s omitted ramp-up
    #
    # The old test ran 4 streams for 8 s against one distant public server.
    # Each TCP stream is bounded by window/RTT, so it plateaued near 1.6 Gbps
    # on a 10 Gbps link no matter what the link could do; and a failed upload
    # leg was reported as 0 Mbps, latency was hardcoded to 0.
    local servers="${1:-iperf.he.net,bouygues.iperf.fr,speedtest.wtnet.de,iperf.par2.as49434.net}"
    local streams="${2:-16}"
    local duration="${3:-10}"
    case "$streams" in ''|*[!0-9]*) streams=16 ;; esac
    case "$duration" in ''|*[!0-9]*) duration=10 ;; esac
    [ "$streams" -lt 1 ] && streams=1;   [ "$streams" -gt 128 ] && streams=128
    [ "$duration" -lt 5 ] && duration=5; [ "$duration" -gt 60 ] && duration=60
    local tmo; tmo=$((duration + 20))

    log_message "Running iperf3 WAN bandwidth test (${streams} streams, ${duration}s)..."

    if ! command -v iperf3 >/dev/null 2>&1; then
        log_message "iperf3 not installed, attempting to install..."
        command -v pkg >/dev/null 2>&1 && pkg install -y iperf3 >/dev/null 2>&1
    fi
    if ! command -v iperf3 >/dev/null 2>&1; then
        echo '{"error":"iperf3 not available"}'
        return 1
    fi
    local iperf_version; iperf_version=$(iperf3 --version 2>/dev/null | head -1 | awk '{print $2}' | tr -cd '0-9.')

    # Receiver-side throughput for both directions (sum_received), which is
    # what actually crossed the link; plus CPU use on both ends so a result
    # limited by a CPU rather than the path can be flagged.
    local parse='import json,sys
try:
    d=json.load(sys.stdin)
except Exception:
    print("x x x"); sys.exit()
e=d.get("end",{}); r=e.get("sum_received",{}).get("bits_per_second")
c=e.get("cpu_utilization_percent",{})
print("%s %s %s" % (int(r/1e6) if r else "x", int(c.get("host_total",0)) if c else "x", int(c.get("remote_total",0)) if c else "x"))'

    local entry host port
    for entry in $(echo "$servers" | tr ',' ' '); do
        host="${entry%%:*}"; port="5201"
        [ "$entry" != "$host" ] && port="${entry##*:}"
        # Hostnames/IPv4 only; anything else is not passed to iperf3 at all.
        if ! echo "$host" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$'; then continue; fi
        case "$port" in ''|*[!0-9]*) continue ;; esac

        log_message "Trying iperf3 server: $host:$port"
        local dl_json; dl_json=$(timeout $tmo iperf3 -c "$host" -p "$port" -R -P "$streams" -t "$duration" -O 2 -J --connect-timeout 3000 2>&1)
        if echo "$dl_json" | grep -q "server is busy"; then
            log_message "Server $host is busy, trying next..."; sleep 1; continue
        fi
        # shellcheck disable=SC2046  # the parser prints space-separated numbers; splitting them into $1..$n is the point
        set -- $(echo "$dl_json" | /usr/local/bin/python3 -c "$parse" 2>/dev/null)
        local download="${1:-x}" dl_cpu="${2:-x}" dl_rcpu="${3:-x}"
        if [ "$download" = "x" ] || [ "$download" -le 0 ] 2>/dev/null; then
            log_message "Download test failed on $host, trying next..."; continue
        fi

        sleep 2
        local ul_json; ul_json=$(timeout $tmo iperf3 -c "$host" -p "$port" -P "$streams" -t "$duration" -O 2 -J --connect-timeout 3000 2>&1)
        # shellcheck disable=SC2046  # the parser prints space-separated numbers; splitting them into $1..$n is the point
        set -- $(echo "$ul_json" | /usr/local/bin/python3 -c "$parse" 2>/dev/null)
        local upload="${1:-x}" ul_cpu="${2:-x}"

        local ping_ms; ping_ms=$(ping -c 3 -t 5 "$host" 2>/dev/null | awk -F'/' '/round-trip/ {print $5}')
        case "$ping_ms" in ''|*[!0-9.]*) ping_ms="null" ;; esac

        # null, never 0, for a leg that did not produce a measurement.
        local up_json="null" up_err="null"
        if [ "$upload" != "x" ] && [ "$upload" -gt 0 ] 2>/dev/null; then
            up_json="$upload"
        else
            up_err='"upload leg did not complete"'
        fi
        local cpu_json="null"; [ "$dl_cpu" != "x" ] && cpu_json="$dl_cpu"
        [ "$ul_cpu" != "x" ] && [ "$cpu_json" != "null" ] && [ "$ul_cpu" -gt "$cpu_json" ] 2>/dev/null && cpu_json="$ul_cpu"
        local rcpu_json="null"; [ "$dl_rcpu" != "x" ] && rcpu_json="$dl_rcpu"

        log_message "iperf3 test complete: Down=${download}Mbps, Up=${up_json}Mbps (to $host:$port, ${streams} streams)"
        printf '{"download_mbps":%s,"upload_mbps":%s,"ping_ms":%s,"server":"WAN-%s","server_port":%s,"streams":%s,"duration_s":%s,"iperf_version":"%s","local_cpu_percent":%s,"remote_cpu_percent":%s,"upload_error":%s,"timestamp":"%s","test_type":"iperf3"}\n' \
            "$download" "$up_json" "$ping_ms" "$host" "$port" "$streams" "$duration" "$iperf_version" \
            "$cpu_json" "$rcpu_json" "$up_err" "$(date '+%Y-%m-%d %H:%M:%S')"
        return 0
    done

    log_message "All iperf3 servers failed or busy"
    echo '{"error":"iperf3 test failed - all servers busy or unreachable"}'
    return 1
}

# Ookla Speedtest CLI engine (agent 1.8.2). Opt-in only: the manager sends
# engine=ookla solely for firewalls an administrator enabled after recording
# acceptance of Ookla's terms, which license the CLI for personal,
# non-commercial use. The binary is Ookla's own FreeBSD package, fetched from
# Ookla, checksum-pinned, and unpacked to /usr/local/opnmgr/bin - never
# installed through pkg, so OPNsense's package database is untouched.
OOKLA_PKG_URL="https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-freebsd13-x86_64.pkg"
OOKLA_PKG_SHA256="${OPNMGR_OOKLA_PKG_SHA256:-23b20119066df5b08c4f3a8920334ccaab0783780f9b2494629394d1ef33e6f8}"
OOKLA_BIN_SHA256="${OPNMGR_OOKLA_BIN_SHA256:-a3a65ac2a40ab28061af3fa803afabe8f3a3d58bf3fc58041c2c1be84dd43997}"
OOKLA_BIN="${OPNMGR_OOKLA_BIN:-/usr/local/opnmgr/bin/speedtest}"

sha256_of() { sha256 -q "$1" 2>/dev/null || sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }

ensure_ookla() {
    if [ -x "$OOKLA_BIN" ] && [ "$(sha256_of "$OOKLA_BIN")" = "$OOKLA_BIN_SHA256" ]; then
        return 0
    fi
    log_message "Fetching Ookla Speedtest CLI (checksum-pinned)"
    local tmp; tmp=$(mktemp -d /tmp/opnmgr-ookla.XXXXXX) || return 1
    if ! fetch -q -o "$tmp/ookla.pkg" "$OOKLA_PKG_URL" 2>/dev/null \
        && ! curl -sSf -o "$tmp/ookla.pkg" "$OOKLA_PKG_URL" 2>/dev/null; then
        rm -rf "$tmp"; echo "download failed"; return 1
    fi
    if [ "$(sha256_of "$tmp/ookla.pkg")" != "$OOKLA_PKG_SHA256" ]; then
        rm -rf "$tmp"; echo "package checksum mismatch"; return 1
    fi
    # The package is a tar archive; take only the binary out of it.
    tar -xf "$tmp/ookla.pkg" -C "$tmp" /usr/local/bin/speedtest 2>/dev/null \
        || tar -xf "$tmp/ookla.pkg" -C "$tmp" usr/local/bin/speedtest 2>/dev/null
    if [ "$(sha256_of "$tmp/usr/local/bin/speedtest")" != "$OOKLA_BIN_SHA256" ]; then
        rm -rf "$tmp"; echo "binary checksum mismatch"; return 1
    fi
    mkdir -p "$(dirname "$OOKLA_BIN")" && install -m 0755 "$tmp/usr/local/bin/speedtest" "$OOKLA_BIN"
    rm -rf "$tmp"
    [ -x "$OOKLA_BIN" ]
}

run_ookla_test() {
    local server_id="$1"
    case "$server_id" in *[!0-9]*) server_id="" ;; esac
    local why
    why=$(ensure_ookla) || { printf '{"error":"Ookla CLI unavailable: %s","engine":"ookla"}\n' "${why:-install failed}"; return 1; }

    # HOME is where the CLI records licence acceptance; keep it out of /root.
    local home=/var/db/opnmgr-ookla
    mkdir -p "$home" && chmod 700 "$home"
    local out
    out=$(HOME="$home" timeout 150 "$OOKLA_BIN" --accept-license --accept-gdpr -f json -p no \
          ${server_id:+-s "$server_id"} 2>&1)

    # Ookla JSON reports bandwidth in bytes per second.
    printf '%s' "$out" | /usr/local/bin/python3 -c '
import json, sys
raw = sys.stdin.read()
d = None
for line in raw.splitlines():
    line = line.strip()
    if line.startswith("{"):
        try:
            j = json.loads(line)
        except Exception:
            continue
        if j.get("type") == "result" or "download" in j:
            d = j
if d is None:
    msg = raw.strip().splitlines()[-1] if raw.strip() else "no output"
    print(json.dumps({"error": "Ookla test failed: " + msg[:200], "engine": "ookla"})); sys.exit(1)
def mbps(leg):
    b = (d.get(leg) or {}).get("bandwidth")
    return int(b * 8 / 1e6) if isinstance(b, (int, float)) and b > 0 else None
srv = d.get("server") or {}
r = {"download_mbps": mbps("download"), "upload_mbps": mbps("upload"),
     "ping_ms": (d.get("ping") or {}).get("latency"), "jitter_ms": (d.get("ping") or {}).get("jitter"),
     "packet_loss": d.get("packetLoss"), "engine": "ookla",
     "server": "OOKLA-%s (%s) #%s" % (srv.get("name", "?"), srv.get("location", "?"), srv.get("id", "?")),
     "result_url": (d.get("result") or {}).get("url"), "test_type": "ookla"}
if r["download_mbps"] is None:
    r = {"error": "Ookla test returned no download measurement", "engine": "ookla"}
elif r["upload_mbps"] is None:
    r["upload_error"] = "upload leg did not complete"
print(json.dumps(r))
'
}

# Run speedtest (only when requested by server). Optional key=value
# arguments from the manager: servers=, streams=, duration=.
run_speedtest() {
    log_message "Running bandwidth test..."
    local servers="" streams="" duration="" engine="iperf3" ookla_server="" kv
    for kv in "$@"; do
        case "$kv" in
            servers=*)      servers="${kv#servers=}" ;;
            streams=*)      streams="${kv#streams=}" ;;
            duration=*)     duration="${kv#duration=}" ;;
            engine=ookla)   engine="ookla" ;;
            ookla_server=*) ookla_server="${kv#ookla_server=}" ;;
        esac
    done
    if [ "$engine" = "ookla" ]; then
        run_ookla_test "$ookla_server"
        return $?
    fi
    local iperf_result; iperf_result=$(run_iperf3_test "$servers" "$streams" "$duration")
    if echo "$iperf_result" | grep -q '"download_mbps"'; then
        echo "$iperf_result"
        return 0
    fi
    log_message "Bandwidth test failed"
    echo "$iperf_result" | grep -q '"error"' && echo "$iperf_result" \
        || echo '{"error":"Bandwidth test failed - all iperf3 servers unavailable"}'
    return 1
}

# Detect WAN interfaces from config.xml
detect_wan_interfaces() {
    local wan_interfaces=""

    if [ ! -f "$CONFIG_FILE" ]; then
        echo ""
        return
    fi

    # Try xml command first
    if command -v xml >/dev/null 2>&1; then
        # Get interfaces configured as WAN (type='wan' or descr contains 'WAN')
        wan_interfaces=$(xml sel -t -m "//interfaces/*[enable='1']" -v "if" -n "$CONFIG_FILE" 2>/dev/null | while read iface; do
            # Check if interface has a real physical device assigned
            local ifname; ifname=$(xml sel -t -v "//interfaces/$iface/if" "$CONFIG_FILE" 2>/dev/null)
            [ -n "$ifname" ] && echo "$ifname"
        done | head -5 | tr '\n' ',' | sed 's/,$//')
    elif command -v xmllint >/dev/null 2>&1; then
        # Fallback to xmllint
        wan_interfaces=$(xmllint --xpath "//interfaces/*/if/text()" "$CONFIG_FILE" 2>/dev/null | head -5 | tr '\n' ',' | sed 's/,$//')
    fi

    # Fallback: detect from routing table
    if [ -z "$wan_interfaces" ]; then
        wan_interfaces=$(netstat -rn 2>/dev/null | grep default | awk '{print $NF}' | sort -u | head -3 | tr '\n' ',' | sed 's/,$//')
    fi

    echo "$wan_interfaces"
}

# Detect WAN gateway groups
detect_wan_groups() {
    local wan_groups=""

    if [ ! -f "$CONFIG_FILE" ]; then
        echo ""
        return
    fi

    # Try to get gateway groups from config
    if command -v xml >/dev/null 2>&1; then
        wan_groups=$(xml sel -t -m "//gateways/gateway_group" -v "name" -o "," "$CONFIG_FILE" 2>/dev/null | sed 's/,$//')
    elif command -v xmllint >/dev/null 2>&1; then
        wan_groups=$(xmllint --xpath "//gateways/gateway_group/name/text()" "$CONFIG_FILE" 2>/dev/null | tr '\n' ',' | sed 's/,$//')
    fi

    echo "$wan_groups"
}

# Get WAN interface statistics
get_wan_interface_stats() {
    local wan_interfaces="$1"

    if [ -z "$wan_interfaces" ]; then
        echo "[]"
        return
    fi

    # Use a temp file to avoid subshell issues with while loops in pipes
    local stats_json="["
    local first=1

    # Process each interface
    local IFS=','
    for iface in $wan_interfaces; do
        # Skip empty
        [ -z "$iface" ] && continue

        # Skip loopback and wireguard virtual interfaces for now
        echo "$iface" | grep -qE '^(lo[0-9]|wg[0-9]|wireguard)' && continue

        # Get interface status from ifconfig
        local iface_info; iface_info=$(ifconfig "$iface" 2>/dev/null)
        if [ -z "$iface_info" ]; then
            continue
        fi

        # Parse status
        local status="down"
        echo "$iface_info" | grep -q "status: active" && status="active"
        echo "$iface_info" | grep -q "status: no carrier" && status="no carrier"

        # Parse IP address and netmask
        local ip_line; ip_line=$(echo "$iface_info" | grep 'inet ' | head -1)
        local ip_address; ip_address=$(echo "$ip_line" | awk '{print $2}')
        local netmask; netmask=$(echo "$ip_line" | awk '{print $4}')

        # Get gateway from routing table
        local gateway; gateway=$(netstat -rn 2>/dev/null | grep "^default" | grep "$iface" | head -1 | awk '{print $2}')

        # Get media information
        local media; media=$(echo "$iface_info" | grep "media:" | sed 's/.*media: //' | sed 's/ .*//')

        # Get statistics from netstat (Link layer)
        local stats; stats=$(netstat -ibn 2>/dev/null | grep "^${iface}" | grep '<Link' | head -1)
        local rx_packets=0
        local rx_bytes=0
        local rx_errors=0
        local tx_packets=0
        local tx_bytes=0
        local tx_errors=0

        if [ -n "$stats" ]; then
            rx_packets=$(echo "$stats" | awk '{print $5}')
            rx_bytes=$(echo "$stats" | awk '{print $8}')
            rx_errors=$(echo "$stats" | awk '{print $6}')
            tx_packets=$(echo "$stats" | awk '{print $9}')
            tx_bytes=$(echo "$stats" | awk '{print $11}')
            tx_errors=$(echo "$stats" | awk '{print $10}')
        fi

        # Check if Link counters are frozen (virtio_net bug) - use pf counters instead
        local link_check_file="$AGENT_STATE_DIR/link_counter_${iface}"
        if [ -f "$link_check_file" ]; then
            local prev_link_val; prev_link_val=$(cat "$link_check_file" 2>/dev/null)
            local ip_stats_line; ip_stats_line=$(netstat -ibn 2>/dev/null | grep "^${iface}" | grep -v '<Link' | grep -v '^\s' | head -1)
            local ip_rx; ip_rx=$(echo "$ip_stats_line" | awk '{print $8}')
            case "$ip_rx" in ''|*[!0-9]*) ip_rx=0 ;; esac
            if [ "$rx_bytes" = "$prev_link_val" ] && [ "$ip_rx" -gt "$rx_bytes" ] 2>/dev/null; then
                # Link frozen - use pf interface counters
                local pf_data; pf_data=$(pfctl -vvsI -i "$iface" 2>/dev/null)
                local pf_rx; pf_rx=$(echo "$pf_data" | grep 'In4/Pass' | awk -F'Bytes:' '{print $2}' | awk '{print $1}')
                local pf_tx; pf_tx=$(echo "$pf_data" | grep 'Out4/Pass' | awk -F'Bytes:' '{print $2}' | awk '{print $1}')
                local pf_rx_blk; pf_rx_blk=$(echo "$pf_data" | grep 'In4/Block' | awk -F'Bytes:' '{print $2}' | awk '{print $1}')
                local pf_tx_blk; pf_tx_blk=$(echo "$pf_data" | grep 'Out4/Block' | awk -F'Bytes:' '{print $2}' | awk '{print $1}')
                local pf_rx_pkts; pf_rx_pkts=$(echo "$pf_data" | grep 'In4/Pass' | awk -F'Packets:' '{print $2}' | awk '{print $1}')
                local pf_tx_pkts; pf_tx_pkts=$(echo "$pf_data" | grep 'Out4/Pass' | awk -F'Packets:' '{print $2}' | awk '{print $1}')
                case "$pf_rx" in ''|*[!0-9]*) pf_rx=0 ;; esac
                case "$pf_tx" in ''|*[!0-9]*) pf_tx=0 ;; esac
                case "$pf_rx_blk" in ''|*[!0-9]*) pf_rx_blk=0 ;; esac
                case "$pf_tx_blk" in ''|*[!0-9]*) pf_tx_blk=0 ;; esac
                case "$pf_rx_pkts" in ''|*[!0-9]*) pf_rx_pkts=0 ;; esac
                case "$pf_tx_pkts" in ''|*[!0-9]*) pf_tx_pkts=0 ;; esac
                if [ "$pf_rx" -gt 0 ] 2>/dev/null; then
                    rx_bytes=$((pf_rx + pf_rx_blk))
                    tx_bytes=$((pf_tx + pf_tx_blk))
                    rx_packets=$pf_rx_pkts
                    tx_packets=$pf_tx_pkts
                fi
            fi
        fi

        # Build JSON for this interface
        [ "$first" -eq 0 ] && stats_json="${stats_json},"
        first=0

        stats_json="${stats_json}{\"interface\":\"$iface\",\"status\":\"$status\",\"ip_address\":\"$ip_address\",\"netmask\":\"$netmask\",\"gateway\":\"$gateway\",\"media\":\"$media\",\"rx_packets\":${rx_packets:-0},\"rx_bytes\":${rx_bytes:-0},\"rx_errors\":${rx_errors:-0},\"tx_packets\":${tx_packets:-0},\"tx_bytes\":${tx_bytes:-0},\"tx_errors\":${tx_errors:-0}}"
    done

    stats_json="${stats_json}]"
    echo "$stats_json"
}

# Get system information
get_system_info() {
    # The WAN address is the address on the interface holding the default route,
    # not whichever address ifconfig prints first. ifconfig lists interfaces in
    # kernel order, so on a box whose LAN interface sorts ahead of its WAN one
    # this reported the LAN address and the fleet view showed an RFC1918 address
    # in a column headed WAN IP.
    local wan_if; wan_if=$(route -n get default 2>/dev/null | awk '/interface:/ {print $2}')
    local wan_ip=""
    if [ -n "$wan_if" ]; then
        wan_ip=$(ifconfig "$wan_if" 2>/dev/null | awk '/inet /{print $2; exit}')
    fi
    # No default route (or an unexpected ifconfig): the old behaviour is still a
    # better answer than none.
    if [ -z "$wan_ip" ]; then
        wan_ip=$(ifconfig | grep 'inet ' | grep -v '127.0.0.1' | head -1 | awk '{print $2}')
    fi
    local lan_ip=""
    local version; version=$(get_opnsense_version)
    local uptime_info; uptime_info=$(uptime | sed 's/.*up //' | sed 's/,.*//')
    local hostname; hostname=$(hostname)

    # Get IPv6 address (prefer global unicast over link-local)
    local ipv6_address=""
    # First try to get global unicast IPv6 (2000::/3)
    ipv6_address=$(ifconfig | grep 'inet6 ' | grep -v 'fe80:' | grep -v '::1' | head -1 | awk '{print $2}' | sed 's/%.*//')
    # If no global IPv6, fall back to link-local
    if [ -z "$ipv6_address" ]; then
        ipv6_address=$(ifconfig | grep 'inet6 fe80:' | head -1 | awk '{print $2}' | sed 's/%.*//')
    fi

    # Get LAN IP (first RFC1918 private IP: 10.x, 172.16-31.x, 192.168.x)
    lan_ip=$(ifconfig | grep 'inet ' | awk '{print $2}' | grep -E '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)' | head -1)

    # Detect WAN interfaces and groups (v1.5.0 feature)
    local wan_interfaces; wan_interfaces=$(detect_wan_interfaces)
    local wan_groups; wan_groups=$(detect_wan_groups)

    # Network config details (v1.5.4 feature)
    local wan_iface; wan_iface=$(netstat -rn 2>/dev/null | grep '^default' | head -1 | awk '{print $NF}')
    [ -z "$wan_iface" ] && wan_iface="em0"

    local wan_netmask; wan_netmask=$(ifconfig "$wan_iface" 2>/dev/null | grep 'inet ' | head -1 | awk '{print $4}')
    # Convert hex netmask to dotted decimal
    if echo "$wan_netmask" | grep -q '^0x'; then
        wan_netmask=$(printf "%d.%d.%d.%d" \
            $(( $(printf '%d' "$wan_netmask") >> 24 & 255 )) \
            $(( $(printf '%d' "$wan_netmask") >> 16 & 255 )) \
            $(( $(printf '%d' "$wan_netmask") >> 8 & 255 )) \
            $(( $(printf '%d' "$wan_netmask") & 255 )))
    fi

    local wan_gateway; wan_gateway=$(netstat -rn 2>/dev/null | grep '^default' | head -1 | awk '{print $2}')
    local wan_dns_primary; wan_dns_primary=$(awk '/^nameserver/{print $2; exit}' /etc/resolv.conf 2>/dev/null)
    local wan_dns_secondary; wan_dns_secondary=$(awk '/^nameserver/{n++; if(n==2) print $2}' /etc/resolv.conf 2>/dev/null)

    # LAN network config
    local lan_netmask=""
    local lan_network=""
    if [ -n "$lan_ip" ]; then
        local lan_iface; lan_iface=$(ifconfig | grep -B5 "inet $lan_ip " | grep '^[a-z]' | awk -F: '{print $1}' | tail -1)
        if [ -n "$lan_iface" ]; then
            lan_netmask=$(ifconfig "$lan_iface" 2>/dev/null | grep "inet $lan_ip " | awk '{print $4}')
            if echo "$lan_netmask" | grep -q '^0x'; then
                lan_netmask=$(printf "%d.%d.%d.%d" \
                    $(( $(printf '%d' "$lan_netmask") >> 24 & 255 )) \
                    $(( $(printf '%d' "$lan_netmask") >> 16 & 255 )) \
                    $(( $(printf '%d' "$lan_netmask") >> 8 & 255 )) \
                    $(( $(printf '%d' "$lan_netmask") & 255 )))
            fi
            # Calculate network address
            if [ -n "$lan_netmask" ] && [ -n "$lan_ip" ]; then
                local oIFS="$IFS"; IFS='.'
                set -- $lan_ip; local ip1=$1 ip2=$2 ip3=$3 ip4=$4
                set -- $lan_netmask; local nm1=$1 nm2=$2 nm3=$3 nm4=$4
                IFS="$oIFS"
                lan_network="$((ip1 & nm1)).$((ip2 & nm2)).$((ip3 & nm3)).$((ip4 & nm4))"
            fi
        fi
    fi

    cat <<EOF
{"hardware_id":"$HARDWARE_ID","agent_version":"$AGENT_VERSION","wan_ip":"$wan_ip","lan_ip":"$lan_ip","ipv6_address":"$ipv6_address","opnsense_version":"$version","uptime":"$uptime_info","hostname":"$hostname","wan_interfaces":"$wan_interfaces","wan_groups":"$wan_groups","wan_netmask":"${wan_netmask:-}","wan_gateway":"${wan_gateway:-}","wan_dns_primary":"${wan_dns_primary:-}","wan_dns_secondary":"${wan_dns_secondary:-}","lan_netmask":"${lan_netmask:-}","lan_network":"${lan_network:-}"}
EOF
}

# Check for available updates
check_updates() {
    local updates_available="false"
    local new_version=""

    # Method 1: opnsense-update -c (most reliable for OPNsense updates)
    if command -v opnsense-update >/dev/null 2>&1; then
        local update_output; update_output=$(opnsense-update -c 2>&1)
        local update_exit=$?
        # Exit code 0 means updates available
        if [ $update_exit -eq 0 ] && [ -n "$update_output" ]; then
            updates_available="true"
            new_version=$(echo "$update_output" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+[_0-9]*' | tail -1)
        fi
    fi

    # Method 2: Fallback to pkg upgrade check
    if [ "$updates_available" = "false" ] && command -v pkg >/dev/null 2>&1; then
        local pkg_output; pkg_output=$(pkg upgrade -n 2>&1)
        if echo "$pkg_output" | grep -q "opnsense.*->"; then
            updates_available="true"
            new_version=$(echo "$pkg_output" | grep "opnsense:" | sed -n 's/.*-> \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*[_0-9]*\).*/\1/p' | head -1)
        fi
    fi

    echo "{\"updates_available\":$updates_available,\"new_version\":\"$new_version\"}"
}

# Process commands from server response
process_response() {
    local response="$1"

    # Check for OPNsense update request
    local update_requested; update_requested=$(echo "$response" | /usr/local/bin/python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
    print('true' if data.get('opnsense_update_requested', False) else 'false')
except:
    print('false')
" 2>/dev/null)

    if [ "$update_requested" = "true" ]; then
        log_message "Update requested by server"
        local update_cmd; update_cmd=$(echo "$response" | /usr/local/bin/python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
    print(data.get('opnsense_update_command', '/usr/local/sbin/opnsense-update -bkpf'))
except:
    print('/usr/local/sbin/opnsense-update -bkpf')
" 2>/dev/null)

        log_message "Executing update command ($(command_summary "$update_cmd"))"
        log_message "Update transcript: $UPDATE_LOG_FILE"
        nohup sh -c "echo \"=== $(date '+%Y-%m-%d %H:%M:%S') update command ===\" >> $UPDATE_LOG_FILE; $update_cmd >> $UPDATE_LOG_FILE 2>&1" > /dev/null 2>&1 &
    fi

    # Check for agent update notification
    local agent_update_available; agent_update_available=$(echo "$response" | /usr/local/bin/python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
    print('true' if data.get('agent_update_available', False) else 'false')
except:
    print('false')
" 2>/dev/null)

    if [ "$agent_update_available" = "true" ]; then
        local new_version; new_version=$(echo "$response" | /usr/local/bin/python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
    print(data.get('latest_version', ''))
except:
    print('')
" 2>/dev/null)

        local update_cmd; update_cmd=$(echo "$response" | /usr/local/bin/python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
    print(data.get('update_command', ''))
except:
    print('')
" 2>/dev/null)

        pin_release_key "$response"
        if [ -s "$RELEASE_KEY_FILE" ]; then
            # A key is pinned: only a manifest-verified update is installed, and
            # the response's update command is never run.
            if [ "$(response_field "$response" agent_update_verify)" = "manifest-v1" ]; then
                start_verified_update "$new_version"
            else
                log_message "Agent update to v$new_version NOT started: a release key is pinned but the manager offered no signed manifest (on the manager: php scripts/sign_release.php --publish)"
            fi
        elif [ -n "$update_cmd" ]; then
            log_message "Agent update available: v$new_version (current: $AGENT_VERSION)"
            log_message "No release key pinned: using the manager's checksum-pinned update command"
            log_message "Executing agent update ($(command_summary "$update_cmd"))"
            log_message "Update transcript: $UPDATE_LOG_FILE"
            # This is the path that actually performs a fleet agent upgrade, and
            # it discarded all of its output. When 1.6.6 installed itself there
            # was no transcript of it anywhere - the only evidence the upgrade
            # had happened was the version changing in a later check-in.
            nohup sh -c "echo \"=== $(date '+%Y-%m-%d %H:%M:%S') self-update to v$new_version ===\" >> $UPDATE_LOG_FILE; $update_cmd >> $UPDATE_LOG_FILE 2>&1" > /dev/null 2>&1 &
        fi
    fi

    # Check for SSH key deployment
    if [ "$SSH_KEY_MGMT" = "1" ]; then
        local ssh_key; ssh_key=$(echo "$response" | /usr/local/bin/python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
    print(data.get('deploy_ssh_key', ''))
except:
    print('')
" 2>/dev/null)

        if [ -n "$ssh_key" ]; then
            log_message "Deploying SSH key from server"
            mkdir -p /root/.ssh
            chmod 700 /root/.ssh
            # Only append if key not already present
            if ! grep -qF "$ssh_key" /root/.ssh/authorized_keys 2>/dev/null; then
                echo "$ssh_key" >> /root/.ssh/authorized_keys
                chmod 600 /root/.ssh/authorized_keys
                log_message "SSH key deployed successfully"
            else
                log_message "SSH key already present"
            fi
        fi
    fi

    # Check for agent restart/update command
    local restart_agent; restart_agent=$(echo "$response" | /usr/local/bin/python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
    print('true' if data.get('restart_agent', False) else 'false')
except:
    print('false')
" 2>/dev/null)

    if [ "$restart_agent" = "true" ]; then
        log_message "Agent restart requested by server"
        /usr/sbin/service opnmanager_agent restart >/dev/null 2>&1 &
        exit 0
    fi

    # Process queued commands
    echo "$response" | /usr/local/bin/python3 -c "
import json, sys, base64
try:
    data = json.load(sys.stdin)
    if 'queued_commands' in data:
        for cmd in data['queued_commands']:
            cmd_b64 = base64.b64encode(str(cmd['command']).encode()).decode()
            print(f\"{cmd['id']}|{cmd_b64}\")
except:
    pass
" 2>/dev/null | while IFS='|' read -r cmd_id cmd_data_b64; do
        if [ -n "$cmd_id" ] && [ -n "$cmd_data_b64" ]; then
            cmd_data=$(echo "$cmd_data_b64" | base64 -d 2>/dev/null)
            if [ -n "$cmd_data" ]; then
                log_message "Executing command $cmd_id ($(command_summary "$cmd_data"))"

                # Check for special commands
                # Execute command with error handling and timeout
                result=""
                cmd_status="completed"

                # A private, unpredictable result file (1.9.2) instead of a fixed name in /tmp.
                result_file=$(agent_tmp) || result_file=""
                # Use a subshell with timeout to prevent agent crashes
                (
                    if [ "$cmd_data" = "run_speedtest" ] || [ "${cmd_data#run_speedtest }" != "$cmd_data" ]; then
                        log_message "Running speedtest as requested"
                        # shellcheck disable=SC2086 # word splitting the key=value list is intended
                        result=$(set -f; run_speedtest ${cmd_data#run_speedtest} 2>&1)
                        echo "$result" > "$result_file"

                        # Send speedtest results to server
                        post_to_manager "/agent_checkin.php" \
                            "{\"hardware_id\":\"$HARDWARE_ID\",\"agent_version\":\"$AGENT_VERSION\",\"speedtest_result\":$result}" \
                            > /dev/null 2>&1
                    else
                        # Execute regular shell command with timeout
                        # Limit output and execution time to prevent hangs.
                        # --foreground (1.9.1): without it FreeBSD timeout(1) becomes a reaper, waits for
                        # every descendant and kills them all at the limit. A policy apply starts a 15-minute
                        # recovery timer and a background reload on purpose; the reaper held the command for
                        # the full 300 s and then killed the timer, so an unconfirmed apply was never reverted.
                        timeout --foreground 300 sh -c "$cmd_data" 2>&1 | head -1000 > "$result_file" || echo "Command timed out or failed" >> "$result_file"
                    fi
                ) &

                cmd_pid=$!

                # Wait up to 310 seconds for command to complete
                wait_count=0
                while kill -0 $cmd_pid 2>/dev/null && [ $wait_count -lt 310 ]; do
                    sleep 1
                    wait_count=$((wait_count + 1))
                done

                # If still running, kill it
                if kill -0 $cmd_pid 2>/dev/null; then
                    log_message "Command $cmd_id exceeded timeout, killing..."
                    kill -9 $cmd_pid 2>/dev/null
                    result="Command execution timeout exceeded (310s)"
                    cmd_status="failed"
                else
                    # Read result from temp file
                    if [ -n "$result_file" ] && [ -f "$result_file" ]; then
                        result=$(cat "$result_file")
                        rm -f "$result_file"
                    fi
                fi

                # Base64 encode result and remove newlines to prevent JSON breakage
                result_b64=$(echo "$result" | base64 2>/dev/null | tr -d '\n')

                # Report result back to server
                post_to_manager "/agent_checkin.php" \
                    "{\"hardware_id\":\"$HARDWARE_ID\",\"command_id\":$cmd_id,\"status\":\"$cmd_status\",\"result\":\"$result_b64\"}" \
                    > /dev/null 2>&1

                log_message "Command $cmd_id $cmd_status"
            fi
        fi
    done
}

# Configure alternate hostname for HTTP_REFERER check (one-time configuration)
configure_alternate_hostnames() {
    local config_marker="$AGENT_STATE_DIR/althostnames_configured"

    # Skip if already configured
    if [ -f "$config_marker" ]; then
        return 0
    fi

    # Extract server hostname from SERVER_URL
    local server_hostname; server_hostname=$(echo "$SERVER_URL" | sed 's|https\?://||' | sed 's|/.*||')

    if [ -z "$server_hostname" ]; then
        log_message "WARNING: Could not extract server hostname from $SERVER_URL"
        return 1
    fi

    log_message "Configuring alternate hostname: $server_hostname"

    # Check if already configured
    if grep -q "<althostnames>.*$server_hostname" /conf/config.xml 2>/dev/null; then
        log_message "Alternate hostname already configured"
        touch "$config_marker"
        return 0
    fi

    # Backup config
    cp /conf/config.xml /conf/config.xml.bak_althost 2>/dev/null

    # Add or update alternate hostnames
    if grep -q "<webgui>" /conf/config.xml; then
        if grep -q "<althostnames>" /conf/config.xml; then
            # Append to existing
            sed -i '' "s|<althostnames>\(.*\)</althostnames>|<althostnames>\1 $server_hostname</althostnames>|" /conf/config.xml
        else
            # Add new tag
            sed -i '' "s|<webgui>|<webgui><althostnames>$server_hostname</althostnames>|" /conf/config.xml
        fi

        # Restart webgui to apply
        /usr/local/etc/rc.restart_webgui >/dev/null 2>&1 &

        log_message "Alternate hostname configured: $server_hostname"
        touch "$config_marker"
        return 0
    else
        log_message "WARNING: Could not find <webgui> section in config.xml"
        return 1
    fi
}

# Main entry point
main() {
    # Write PID file
    echo $$ > "$PID_FILE"

    # Agent 1.9.7: announce which version this process runs, for update_apply.sh's start-up check (it commits an
    # update only once the pid file names a live process that wrote the new version here), and finish or roll back an
    # update that was interrupted (power loss, kill) - detached, because a rollback restarts the agent.
    ( umask 077; echo "$$ $AGENT_VERSION" > "$AGENT_STATE_DIR/agent.running" ) 2>/dev/null
    if [ -f "$AGENT_STATE_DIR/update/journal" ] && [ -f "$AGENT_STATE_DIR/update/txn/update_apply.sh" ]; then
        log_message "An agent update journal is present; running update recovery (transcript: $UPDATE_LOG_FILE)"
        nohup sh "$AGENT_STATE_DIR/update/txn/update_apply.sh" recover < /dev/null >> "$UPDATE_LOG_FILE" 2>&1 &
    fi

    # Load configuration
    load_config

    # Wait for configuration rather than exiting. The agent is supervised now
    # (see etc/rc.d/opnmanager_agent), so exiting here would mean being
    # restarted every 15 seconds forever; and on the old unsupervised setup it
    # meant that enabling the agent in the GUI still needed a manual service
    # start, because the process that would have noticed had already exited.
    WAIT_REASON=""
    while [ "$ENABLED" != "1" ] || [ -z "$SERVER_URL" ]; do
        if [ "$ENABLED" != "1" ]; then
            reason="Agent is disabled in configuration"
        else
            reason="Server URL not configured"
        fi

        # Log the reason once per change, not once a minute forever.
        if [ "$reason" != "$WAIT_REASON" ]; then
            log_message "$reason - waiting for configuration"
            WAIT_REASON="$reason"
        fi

        sleep 60
        rotate_log
        load_config
    done

    if [ -n "$WAIT_REASON" ]; then
        log_message "Configuration now valid, starting check-ins"
    fi

    # Set up curl command with SSL options
    CURL_CMD="/usr/local/bin/curl"
    if [ "$VERIFY_SSL" != "1" ]; then
        CURL_CMD="$CURL_CMD -k"
        log_message "WARNING: SSL certificate verification disabled"
    fi

    CHECKIN_URL="${SERVER_URL}/agent_checkin.php"

# ---------------------------------------------------------------------------
# Request credentials and signing
# ---------------------------------------------------------------------------
#
# The server has been issuing each agent an api_key and an api_secret in the
# check-in response since 3.12.0, with the note "Store these values and send
# api_key with every request. Sign requests once supported." No agent release
# ever did either: this agent authenticated with hardware_id alone - a value
# derived from the hardware, not a secret - and the server's whole signature
# verification path had no client.
#
# Credentials are adopted first and used afterwards. On the first check-in after
# an upgrade nothing is sent that was not sent before; the response is stored,
# and every check-in after that is signed. That ordering is what makes the
# upgrade safe: an agent never sends a signature it cannot yet compute.

API_KEY_FILE="/usr/local/etc/opnmanager_api_key"
API_SECRET_FILE="/usr/local/etc/opnmanager_api_secret"

# Persist a credential with permissions that keep it off the rest of the box.
store_credential() {
    _file="$1"
    _value="$2"
    [ -z "$_value" ] && return 0
    [ "$(cat "$_file" 2>/dev/null)" = "$_value" ] && return 0
    ( umask 077; printf '%s' "$_value" > "$_file" ) 2>/dev/null || return 1
    chmod 600 "$_file" 2>/dev/null
    log_message "Stored updated credential in $_file"
}

# Pull api_key / api_secret out of a check-in response, if it carried them.
adopt_credentials() {
    _response="$1"
    echo "$_response" | grep -q '"agent_credentials"' || return 0

    _key=$(echo "$_response" | sed -n 's/.*"api_key"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
    _sec=$(echo "$_response" | sed -n 's/.*"api_secret"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)

    [ -n "$_key" ] && store_credential "$API_KEY_FILE" "$_key"
    [ -n "$_sec" ] && store_credential "$API_SECRET_FILE" "$_sec"

    # The enrolment proof has done its job once the credentials are held.
    if [ -f "$ENROLMENT_PROOF_FILE" ] && [ -s "$API_KEY_FILE" ] && [ -s "$API_SECRET_FILE" ]; then
        rm -f "$ENROLMENT_PROOF_FILE" && log_message "Credentials held; enrolment proof discarded"
    fi
}

# Signing headers for one request, or nothing if we cannot sign yet.
#
# Canonical string, exactly as inc/agent_auth.php builds it:
#     METHOD \n PATH \n TIMESTAMP \n NONCE \n SHA256HEX(BODY)
# HMAC-SHA256 with the api_secret, lowercase hex. No trailing newline - printf,
# never echo.
signing_headers() {
    _method="$1"
    _path="$2"
    _body="$3"

    [ -s "$API_SECRET_FILE" ] || return 0
    _py=/usr/local/bin/python3
    [ -x "$_py" ] || _py=$(command -v python3 2>/dev/null)
    [ -n "$_py" ] || return 0
    command -v openssl >/dev/null 2>&1 || return 0

    _ts=$(date +%s)
    _nonce=$(head -c 12 /dev/urandom 2>/dev/null | od -An -tx1 | tr -d ' \n')
    [ -z "$_nonce" ] && return 0

    _bodyhash=$(printf '%s' "$_body" | openssl dgst -sha256 -r 2>/dev/null | cut -d' ' -f1)
    [ -z "$_bodyhash" ] && return 0

    # The key is read from its file by Python (1.9.2): "openssl dgst -hmac <secret>" put the api_secret on the command
    # line, where any local user could read it with ps while a request was being signed.
    _sig=$(printf '%s\n%s\n%s\n%s\n%s' "$_method" "$_path" "$_ts" "$_nonce" "$_bodyhash" \
           | "$_py" -I -c 'import hmac,hashlib,sys
k=open(sys.argv[1],"rb").read().strip()
print(hmac.new(k,sys.stdin.buffer.read(),hashlib.sha256).hexdigest())' "$API_SECRET_FILE" 2>/dev/null)
    [ -z "$_sig" ] && return 0

    printf -- '-H\nX-OPNMGR-Timestamp: %s\n-H\nX-OPNMGR-Nonce: %s\n-H\nX-OPNMGR-Signature: %s\n' \
        "$_ts" "$_nonce" "$_sig"
}

# Every POST to the manager goes through here.
#
# Presenting the api_key ratchets it: from the first request that carries it,
# the server requires it on *every* endpoint for this firewall. The check-in was
# converted first and the other two POSTs were not, so command results and
# speedtest results were rejected as api_key_missing the moment the ratchet
# engaged - the queue filled with commands stuck at "sent". One function now, so
# a future endpoint cannot be added without credentials by omission.
post_to_manager() {
    _path="$1"
    _body="$2"
    _timeout="${3:-10}"

    _url="${SERVER_URL}${_path}"
    _key=$(cat "$API_KEY_FILE" 2>/dev/null)

    _sig=$(signing_headers "POST" "$_path" "$_body")

    # Headers come from a private file and the body from stdin (1.9.2): on the command line the api_key, the
    # signature and every report body were visible to any local user in the process list.
    _hdr=$(agent_tmp) || return 1
    {
        printf 'Content-Type: application/json\n'
        [ -n "$_key" ] && printf 'X-OPNMGR-API-Key: %s\n' "$_key"
        printf '%s\n' "$_sig" | sed -n 's/^\(X-OPNMGR-[A-Za-z]*: .*\)$/\1/p'
    } > "$_hdr"

    printf '%s' "$_body" | $CURL_CMD -s -m "$_timeout" -X POST -H "@$_hdr" --data-binary @- "$_url" 2>&1
    _rc=$?
    rm -f "$_hdr"
    return $_rc
}



    log_message "Starting OPNManager Agent v$AGENT_VERSION"
    log_message "Server: $SERVER_URL"
    log_message "Hardware ID: $HARDWARE_ID"
    log_message "Check-in interval: ${CHECKIN_INTERVAL}s"

    # One-time configuration: Add alternate hostname for HTTP_REFERER check
    configure_alternate_hostnames

    # Main loop
    ERROR_COUNT=0
    MAX_ERRORS=10

    while true; do
        rotate_log

        # Check if a newer version of the agent script exists (self-update detection)
        if [ -f "/usr/local/opnsense/scripts/OPNsense/OPNManagerAgent/agent.sh" ]; then
            INSTALLED_VERSION=$(grep '^AGENT_VERSION=' /usr/local/opnsense/scripts/OPNsense/OPNManagerAgent/agent.sh | head -1 | cut -d'"' -f2)
            if [ -n "$INSTALLED_VERSION" ] && [ "$INSTALLED_VERSION" != "$AGENT_VERSION" ]; then
                log_message "New agent version detected: $INSTALLED_VERSION (current: $AGENT_VERSION)"
                log_message "Restarting to use new version..."
                # Clean up PID file and exit - let rc.d restart us
                rm -f "$PID_FILE"
                # Kill this process and all children
                kill -TERM $$ 2>/dev/null
                exit 0
            fi
        fi

        # Reload config periodically to pick up changes
        load_config

        # Calculate sleep time with exponential backoff on errors
        if [ $ERROR_COUNT -eq 0 ]; then
            SLEEP_TIME=$CHECKIN_INTERVAL
        else
            BACKOFF=$((ERROR_COUNT * 30))
            [ $BACKOFF -gt 300 ] && BACKOFF=300
            SLEEP_TIME=$((CHECKIN_INTERVAL + BACKOFF))
            log_message "Error backoff: sleeping ${SLEEP_TIME}s (errors: $ERROR_COUNT)"
        fi

        # Build check-in payload
        PAYLOAD=$(get_system_info)

        # Add system stats for dashboard graphs (CPU, memory, disk)
        SYSTEM_STATS=$(get_system_stats)
        PAYLOAD=$(echo "$PAYLOAD" | sed 's/}$//')
        PAYLOAD="${PAYLOAD},\"system_stats\":$SYSTEM_STATS}"

        # Add traffic stats for bandwidth graphs
        TRAFFIC_STATS=$(get_traffic_stats)
        PAYLOAD=$(echo "$PAYLOAD" | sed 's/}$//')
        PAYLOAD="${PAYLOAD},\"traffic_stats\":$TRAFFIC_STATS}"

        # Add latency statistics
        LATENCY_STATS=$(get_latency_stats)
        PAYLOAD=$(echo "$PAYLOAD" | sed 's/}$//')
        PAYLOAD="${PAYLOAD},\"latency_stats\":$LATENCY_STATS}"

        # Add update status
        UPDATE_INFO=$(check_updates)
        # Extract values from UPDATE_INFO and add as flat fields for backend compatibility
        UPDATES_AVAIL=$(echo "$UPDATE_INFO" | grep -o '"updates_available":[^,}]*' | sed 's/"updates_available"://' | sed 's/"//g')
        NEW_VERSION=$(echo "$UPDATE_INFO" | grep -o '"new_version":"[^"]*"' | sed 's/"new_version":"//' | sed 's/"$//')

        # Convert true/false to 1/0 for updates_available
        if [ "$UPDATES_AVAIL" = "true" ]; then
            UPDATES_AVAIL=1
        else
            UPDATES_AVAIL=0
        fi

        PAYLOAD=$(echo "$PAYLOAD" | sed 's/}$//')
        PAYLOAD="${PAYLOAD},\"updates_available\":$UPDATES_AVAIL,\"available_version\":\"$NEW_VERSION\"}"

        # Add WAN interface statistics (v1.5.0 feature)
        # Extract wan_interfaces from PAYLOAD to pass to stats function
        WAN_IFACES=$(echo "$PAYLOAD" | grep -o '"wan_interfaces":"[^"]*"' | sed 's/"wan_interfaces":"//' | sed 's/"$//')
        if [ -n "$WAN_IFACES" ]; then
            WAN_STATS=$(get_wan_interface_stats "$WAN_IFACES")
            PAYLOAD=$(echo "$PAYLOAD" | sed 's/}$//')
            PAYLOAD="${PAYLOAD},\"wan_interface_stats\":$WAN_STATS}"
        fi

        # Add OPNsense health telemetry (agent 1.6.0+); empty object when unavailable
        HEALTH_JSON=$(get_health_json)
        if [ "$HEALTH_JSON" != "{}" ]; then
            PAYLOAD=$(echo "$PAYLOAD" | sed 's/}$//')
            PAYLOAD="${PAYLOAD},\"health\":$HEALTH_JSON}"
        fi

        # Platform probe (agent 1.8.0+)
        PLATFORM_JSON=$(get_platform_json)
        case "$PLATFORM_JSON" in
            \{*\}) PAYLOAD=$(echo "$PAYLOAD" | sed 's/}$//'); PAYLOAD="${PAYLOAD},\"platform\":$PLATFORM_JSON}" ;;
        esac

        # Verified self-update capability, pinned release key and, until the
        # credentials are held, the enrolment proof (agent 1.9.5+)
        PAYLOAD=$(echo "$PAYLOAD" | sed 's/}$//')
        PAYLOAD="${PAYLOAD},\"update_verify\":\"manifest-v1\",\"release_key_id\":\"$(release_key_id)\"$(enrolment_proof_field)}"

        # Outcome of the last transactional agent update (1.9.7+, update_apply.sh): the manager records an agent
        # update command as completed only when this says the new agent started (committed), and as failed when it
        # was rolled back.
        PAYLOAD=$(echo "$PAYLOAD" | sed 's/}$//')
        PAYLOAD="${PAYLOAD}$(update_result_field)}"

        # Perform check-in
        # The path is what the signature covers, not the full URL - the server
        # signs over PATH so a rewriting proxy in front of it does not break
        # verification.
        CHECKIN_PATH=$(echo "$CHECKIN_URL" | sed -e 's|^[a-z]*://[^/]*||')
        [ -z "$CHECKIN_PATH" ] && CHECKIN_PATH="/agent_checkin.php"

        RESPONSE=$(post_to_manager "$CHECKIN_PATH" "$PAYLOAD" 30)
        CURL_EXIT=$?

        if [ $CURL_EXIT -ne 0 ]; then
            ERROR_COUNT=$((ERROR_COUNT + 1))
            [ $ERROR_COUNT -gt $MAX_ERRORS ] && ERROR_COUNT=$MAX_ERRORS
            log_message "Check-in failed (exit code: $CURL_EXIT)"
        else
            if echo "$RESPONSE" | grep -q '"success"'; then
                ERROR_COUNT=0
                log_message "Check-in successful"
                # Adopt before using: credentials offered in this response are
                # stored now and signed with from the next check-in onward.
                adopt_credentials "$RESPONSE"
                # Pin the release key as early as possible, not only when an
                # update happens to be offered (no-op once a key is pinned).
                pin_release_key "$RESPONSE"
                process_response "$RESPONSE"
            else
                ERROR_COUNT=$((ERROR_COUNT + 1))
                log_message "Check-in failed: invalid response"
            fi
        fi

        sleep $SLEEP_TIME
    done
}

# Run main function
main "$@"
