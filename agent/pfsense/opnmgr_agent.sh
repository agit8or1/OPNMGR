#!/bin/sh
#
# OPNManager agent for pfSense (CE and Plus).
#
# A separate agent, not the OPNsense plugin: pfSense has no configd, no MVC
# framework and no Python in base, so none of the plugin's mechanisms apply.
# What is shared is the protocol - the same /agent_checkin.php payload, the
# same api_key adoption and HMAC request signing, the same queued-command
# loop - and the same credential file names, so manager-side commands that
# read /usr/local/etc/opnmanager_* work unchanged on either product.
#
# Supervised by daemon(8) from /usr/local/etc/rc.d/opnmgr_agent.sh.
# Configuration: /usr/local/etc/opnmgr_agent.conf (shell KEY=value), written by
# the installer. config.xml is never edited by this agent.
# Status (1.0.5): each check-in's outcome goes to /var/db/opnmgr_agent/status, shown by the dashboard widget and
# Status > OPNManager Agent page (/usr/local/www/status_opnmanager_agent.php) that the installer adds.
# Speed test and latency (1.0.6): the manager's "run_speedtest ..." word (Ookla or iperf3, as the OPNsense agent) and
# the round trip to the manager in every check-in (latency_stats). Until 1.0.6 the word ran as a shell command and failed.
# Emergency blocks (1.0.7): pfSense empties the OPNMGR_EMERGENCY table on every filter reload (the table is an empty
# host alias), so each check-in sets it to the unexpired entries of /var/db/opnmgr/emergency.list and drops expired ones.

AGENT_VERSION="1.0.8"

# Private scratch directory (1.0.2): command output and request headers live here, root-only, not under /tmp with
# fixed names (a local user could pre-create those as symlinks and have root overwrite a file of their choosing).
AGENT_STATE_DIR="/var/db/opnmgr_agent"
mkdir -p "$AGENT_STATE_DIR" 2>/dev/null && chmod 700 "$AGENT_STATE_DIR" 2>/dev/null
agent_tmp() { mktemp "$AGENT_STATE_DIR/tmp.XXXXXXXX"; }
AGENT_DIR="/usr/local/opnmgr"
CONF_FILE="/usr/local/etc/opnmgr_agent.conf"
LOG_FILE="/var/log/opnmgr_agent.log"
HARDWARE_ID_FILE="/usr/local/etc/opnmanager_hardware_id"
API_KEY_FILE="/usr/local/etc/opnmanager_api_key"
API_SECRET_FILE="/usr/local/etc/opnmanager_api_secret"
PHP="/usr/local/bin/php"
MAX_LOG_SIZE=10485760
# Quick check-ins after commands (1.0.8): every FOLLOWUP_DELAY seconds until FOLLOWUP_WINDOW pass without a command,
# never more than FOLLOWUP_CAP in a row.
FOLLOWUP_DELAY=20
FOLLOWUP_WINDOW=9
FOLLOWUP_CAP=45

PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH

log_message() {
    if [ -f "$LOG_FILE" ] && [ "$(stat -f%z "$LOG_FILE" 2>/dev/null || echo 0)" -gt "$MAX_LOG_SIZE" ]; then
        mv "$LOG_FILE" "$LOG_FILE.old"; : > "$LOG_FILE"; chmod 600 "$LOG_FILE"
    fi
    printf '%s [%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$AGENT_VERSION" \
        "$(printf '%s' "$1" | tr '\n\r\t' '   ')" >> "$LOG_FILE"
}

load_config() {
    SERVER_URL=""; CHECKIN_INTERVAL=120; VERIFY_SSL=1; ENROLL_TOKEN=""
    # shellcheck disable=SC1090
    [ -f "$CONF_FILE" ] && . "$CONF_FILE"
    SERVER_URL="${SERVER_URL%/}"
    case "$CHECKIN_INTERVAL" in ''|*[!0-9]*) CHECKIN_INTERVAL=120 ;; esac
    [ "$CHECKIN_INTERVAL" -lt 60 ] && CHECKIN_INTERVAL=60
    CURL="/usr/local/bin/curl -s"
    [ "$VERIFY_SSL" = "1" ] || CURL="$CURL -k"
}

get_hardware_id() {
    if [ -s "$HARDWARE_ID_FILE" ]; then
        cat "$HARDWARE_ID_FILE"; return
    fi
    seed=$(kenv -q smbios.system.uuid 2>/dev/null)
    case "$seed" in ''|"Not Settable"|"Not Present") seed=$(cat /etc/hostid 2>/dev/null) ;; esac
    [ -z "$seed" ] && seed=$(ifconfig | awk '/ether/ {print $2; exit}')
    [ -z "$seed" ] && seed=$(head -c 16 /dev/urandom | md5)
    id=$(printf '%s' "$seed" | md5 | cut -c1-32)
    ( umask 077; printf '%s\n' "$id" > "$HARDWARE_ID_FILE" )
    log_message "Generated hardware ID $id"
    echo "$id"
}

store_credential() {
    [ -z "$2" ] && return 0
    [ "$(cat "$1" 2>/dev/null)" = "$2" ] && return 0
    ( umask 077; printf '%s' "$2" > "$1" ) && chmod 600 "$1" && log_message "Stored updated credential in $1"
}

# Signature: METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256HEX(BODY), HMAC-SHA256 with
# api_secret - byte-for-byte the canonical string inc/agent_auth.php verifies.
signing_headers() {
    [ -s "$API_SECRET_FILE" ] || return 0
    _ts=$(date +%s)
    _nonce=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
    _bh=$(printf '%s' "$3" | openssl dgst -sha256 -r | cut -d' ' -f1)
    # The key is read from its file by PHP (1.0.2), never passed on a command line where ps would show it.
    _sig=$(printf '%s\n%s\n%s\n%s\n%s' "$1" "$2" "$_ts" "$_nonce" "$_bh" \
           | "$PHP" -r 'echo hash_hmac("sha256", stream_get_contents(STDIN), trim((string)file_get_contents($argv[1])));' "$API_SECRET_FILE" 2>/dev/null)
    [ -z "$_sig" ] && return 0
    printf -- '-H\nX-OPNMGR-Timestamp: %s\n-H\nX-OPNMGR-Nonce: %s\n-H\nX-OPNMGR-Signature: %s\n' "$_ts" "$_nonce" "$_sig"
}

post_to_manager() {
    _path="$1"; _body="$2"; _timeout="${3:-15}"
    _key=$(cat "$API_KEY_FILE" 2>/dev/null)
    _sig=$(signing_headers POST "$_path" "$_body")
    # Headers from a private file, body on stdin (1.0.2): not on the command line, where any local user could read them.
    _hdr=$(agent_tmp) || return 1
    {
        printf 'Content-Type: application/json\n'
        [ -n "$_key" ] && printf 'X-OPNMGR-API-Key: %s\n' "$_key"
        printf '%s\n' "$_sig" | sed -n 's/^\(X-OPNMGR-[A-Za-z]*: .*\)$/\1/p'
    } > "$_hdr"
    printf '%s' "$_body" | $CURL -m "$_timeout" -X POST -H "@$_hdr" --data-binary @- "${SERVER_URL}${_path}"
    _rc=$?
    rm -f "$_hdr"
    return $_rc
}

# JSON helpers run in pfSense's PHP: there is no jq or Python in base.
# The outcome of the last check-ins (1.0.5), for the status page: key=value lines, written whole and renamed into place.
# The page parses it; nothing sources it. The error text is the manager's reply, cut to 200 printable characters.
STATUS_FILE="$AGENT_STATE_DIR/status"
LAST_OK=$(sed -n 's/^last_success=\([0-9][0-9]*\)$/\1/p' "$STATUS_FILE" 2>/dev/null)
LAST_ERR_AT=""; LAST_ERR_MSG=""
write_status() {
    _st=$(agent_tmp) || return 0
    {
        printf 'last_attempt=%s\nlast_success=%s\nconsecutive_failures=%s\ninterval=%s\n' \
            "$(date +%s)" "$LAST_OK" "$errors" "$CHECKIN_INTERVAL"
        printf 'last_error=%s\nlast_error_message=%s\nserver=%s\npid=%s\n' "$LAST_ERR_AT" "$LAST_ERR_MSG" "$SERVER_URL" "$$"
    } > "$_st" && mv -f "$_st" "$STATUS_FILE"
}

json_get() {
    printf '%s' "$1" | "$PHP" -r '$d=json_decode(stream_get_contents(STDIN),true); $k=$argv[1];
        $v=$d; foreach(explode(".",$k) as $p){ $v=is_array($v)&&array_key_exists($p,$v)?$v[$p]:null; }
        if(is_bool($v)) echo $v?"true":"false"; elseif(is_scalar($v)) echo $v;' "$2" 2>/dev/null
}

enroll_if_needed() {
    [ -s "$API_KEY_FILE" ] && return 0
    [ -z "$ENROLL_TOKEN" ] && return 0
    body=$(printf '{"token":"%s","hardware_id":"%s","hostname":"%s","agent_version":"%s","agent_flavor":"pfsense-agent"}' \
        "$ENROLL_TOKEN" "$HARDWARE_ID" "$(hostname)" "$AGENT_VERSION")
    # The single-use token travels on stdin, not the command line (1.0.2).
    resp=$(printf '%s' "$body" | $CURL -m 20 -X POST -H "Content-Type: application/json" --data-binary @- "${SERVER_URL}/agent_enroll.php")
    if [ "$(json_get "$resp" success)" = "true" ]; then
        log_message "Enrolled with manager (firewall $(json_get "$resp" firewall_id))"
        # The token is single use; forget it so it is not replayed.
        sed -i '' '/^ENROLL_TOKEN=/d' "$CONF_FILE"
        ENROLL_TOKEN=""
    else
        log_message "Enrollment failed: $(json_get "$resp" message)"
    fi
}

# Round trip to the manager (1.0.6), the number the manager charts (latency_stats.average_latency), as the OPNsense
# agent: three pings to the manager's host; when it does not answer ICMP, the average of 8.8.8.8 and 1.1.1.1.
latency_stats() {
    host="${SERVER_URL#*://}"; host="${host%%/*}"; host="${host%%:*}"
    avg=$(ping -c 3 -W 2000 "$host" 2>/dev/null | awk -F'/' '/round-trip/ {print $5; exit}')
    case "$avg" in ''|*[!0-9.]*) avg="" ;; esac
    if [ -n "$avg" ] && [ "$avg" != "0" ] && [ "$avg" != "0.000" ]; then
        printf '{"target3":"%s","latency3":%s,"average_latency":%s}' "$host" "$avg" "$avg"
        return 0
    fi
    p1=$(ping -c 3 -W 2000 8.8.8.8 2>/dev/null | awk -F'/' '/round-trip/ {print $5; exit}')
    p2=$(ping -c 3 -W 2000 1.1.1.1 2>/dev/null | awk -F'/' '/round-trip/ {print $5; exit}')
    case "$p1" in ''|*[!0-9.]*) p1=0 ;; esac
    case "$p2" in ''|*[!0-9.]*) p2=0 ;; esac
    avg=$(awk -v a="$p1" -v b="$p2" 'BEGIN { n = 0; s = 0; if (a + 0 > 0) { s += a; n++ } if (b + 0 > 0) { s += b; n++ }
                                          if (n) printf "%.2f", s / n; else printf "0" }')
    printf '{"target1":"8.8.8.8","latency1":%s,"target2":"1.1.1.1","latency2":%s,"target3":"%s","latency3":0,"average_latency":%s}' \
        "$p1" "$p2" "$host" "$avg"
}

# Ookla Speedtest CLI (1.0.6), the OPNsense agent's engine: Ookla's own FreeBSD package, fetched from Ookla,
# checksum-pinned (package and binary), only the binary unpacked to /usr/local/opnmgr/bin. Never installed through pkg.
# The manager sends engine=ookla only for firewalls an administrator enabled after recording acceptance of Ookla's terms.
OOKLA_PKG_URL="https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-freebsd13-x86_64.pkg"
OOKLA_PKG_SHA256="23b20119066df5b08c4f3a8920334ccaab0783780f9b2494629394d1ef33e6f8"
OOKLA_BIN_SHA256="a3a65ac2a40ab28061af3fa803afabe8f3a3d58bf3fc58041c2c1be84dd43997"
OOKLA_BIN="${OPNMGR_OOKLA_BIN:-$AGENT_DIR/bin/speedtest}"
OOKLA_HOME="/var/db/opnmgr-ookla"

ensure_ookla() {
    [ -x "$OOKLA_BIN" ] && [ "$(sha256 -q "$OOKLA_BIN" 2>/dev/null)" = "$OOKLA_BIN_SHA256" ] && return 0
    log_message "Fetching Ookla Speedtest CLI (checksum-pinned)"
    okt=$(mktemp -d "$AGENT_STATE_DIR/ookla.XXXXXXXX") || return 1
    if ! fetch -q -o "$okt/ookla.pkg" "$OOKLA_PKG_URL" 2>/dev/null; then
        rm -rf "$okt"; echo "download failed"; return 1
    fi
    if [ "$(sha256 -q "$okt/ookla.pkg" 2>/dev/null)" != "$OOKLA_PKG_SHA256" ]; then
        rm -rf "$okt"; echo "package checksum mismatch"; return 1
    fi
    tar -xf "$okt/ookla.pkg" -C "$okt" /usr/local/bin/speedtest 2>/dev/null || tar -xf "$okt/ookla.pkg" -C "$okt" usr/local/bin/speedtest 2>/dev/null
    if [ "$(sha256 -q "$okt/usr/local/bin/speedtest" 2>/dev/null)" != "$OOKLA_BIN_SHA256" ]; then
        rm -rf "$okt"; echo "binary checksum mismatch"; return 1
    fi
    mkdir -p "$(dirname "$OOKLA_BIN")" && install -m 0755 "$okt/usr/local/bin/speedtest" "$OOKLA_BIN"
    rm -rf "$okt"
    [ -x "$OOKLA_BIN" ]
}

# Ookla's JSON (bandwidth in bytes per second) to the manager's result fields; null, never 0, for a missing leg.
OOKLA_PARSE='$raw = stream_get_contents(STDIN); $d = null;
foreach (preg_split("/\r?\n/", (string)$raw) as $l) { $l = trim($l);
    if ($l !== "" && $l[0] === "{") { $j = json_decode($l, true); if (is_array($j) && (($j["type"] ?? "") === "result" || isset($j["download"]))) { $d = $j; } } }
if ($d === null) { $ls = array_values(array_filter(preg_split("/\r?\n/", trim((string)$raw))));
    echo json_encode(["error" => "Ookla test failed: " . substr($ls ? (string)end($ls) : "no output", 0, 200), "engine" => "ookla"]); exit(1); }
$mb = function ($leg) use ($d) { $b = $d[$leg]["bandwidth"] ?? null; return (is_int($b) || is_float($b)) && $b > 0 ? (int)($b * 8 / 1e6) : null; };
$s = $d["server"] ?? [];
$r = ["download_mbps" => $mb("download"), "upload_mbps" => $mb("upload"), "ping_ms" => $d["ping"]["latency"] ?? null,
      "jitter_ms" => $d["ping"]["jitter"] ?? null, "packet_loss" => $d["packetLoss"] ?? null, "engine" => "ookla",
      "server" => sprintf("OOKLA-%s (%s) #%s", $s["name"] ?? "?", $s["location"] ?? "?", $s["id"] ?? "?"),
      "result_url" => $d["result"]["url"] ?? null, "test_type" => "ookla"];
if ($r["download_mbps"] === null) { $r = ["error" => "Ookla test returned no download measurement", "engine" => "ookla"]; }
elseif ($r["upload_mbps"] === null) { $r["upload_error"] = "upload leg did not complete"; }
echo json_encode($r, JSON_UNESCAPED_SLASHES);'

run_ookla_test() {
    sid="$1"
    case "$sid" in *[!0-9]*) sid="" ;; esac
    if ! why=$(ensure_ookla); then
        printf '{"error":"Ookla CLI unavailable: %s","engine":"ookla"}\n' "${why:-install failed}"
        return 1
    fi
    mkdir -p "$OOKLA_HOME" && chmod 700 "$OOKLA_HOME"
    HOME="$OOKLA_HOME" timeout 150 "$OOKLA_BIN" --accept-license --accept-gdpr -f json -p no ${sid:+-s "$sid"} 2>&1 \
        | "$PHP" -r "$OOKLA_PARSE"
}

# iperf3 (1.0.6): only when iperf3 is already installed; pfSense's packages are the administrator's, so this agent
# does not install one. Receiver-side throughput for both directions, as the OPNsense agent reports it.
IPERF_PARSE='$d = json_decode(stream_get_contents(STDIN), true); $r = $d["end"]["sum_received"]["bits_per_second"] ?? null;
echo (is_int($r) || is_float($r)) && $r > 0 ? (int)($r / 1e6) : "x";'

run_iperf3_test() {
    servers="${1:-iperf.he.net,bouygues.iperf.fr,speedtest.wtnet.de,iperf.par2.as49434.net}"
    streams="${2:-16}"; duration="${3:-10}"
    case "$streams" in ''|*[!0-9]*) streams=16 ;; esac
    case "$duration" in ''|*[!0-9]*) duration=10 ;; esac
    [ "$streams" -lt 1 ] && streams=1;   [ "$streams" -gt 128 ] && streams=128
    [ "$duration" -lt 5 ] && duration=5; [ "$duration" -gt 60 ] && duration=60
    if ! command -v iperf3 >/dev/null 2>&1; then
        echo '{"error":"iperf3 is not installed on this pfSense; choose the Ookla engine for this firewall in OPNManager"}'
        return 1
    fi
    tmo=$((duration + 20))
    for entry in $(echo "$servers" | tr ',' ' '); do
        host="${entry%%:*}"; port=5201
        [ "$entry" != "$host" ] && port="${entry##*:}"
        echo "$host" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$' || continue
        case "$port" in ''|*[!0-9]*) continue ;; esac
        down=$(timeout "$tmo" iperf3 -c "$host" -p "$port" -R -P "$streams" -t "$duration" -O 2 -J --connect-timeout 3000 2>/dev/null | "$PHP" -r "$IPERF_PARSE")
        [ "$down" = "x" ] || [ -z "$down" ] && continue
        sleep 2
        up=$(timeout "$tmo" iperf3 -c "$host" -p "$port" -P "$streams" -t "$duration" -O 2 -J --connect-timeout 3000 2>/dev/null | "$PHP" -r "$IPERF_PARSE")
        upj=null; uperr=null
        if [ -n "$up" ] && [ "$up" != "x" ]; then upj=$up; else uperr='"upload leg did not complete"'; fi
        png=$(ping -c 3 -t 5 "$host" 2>/dev/null | awk -F'/' '/round-trip/ {print $5}')
        case "$png" in ''|*[!0-9.]*) png=null ;; esac
        printf '{"download_mbps":%s,"upload_mbps":%s,"ping_ms":%s,"server":"WAN-%s","server_port":%s,"streams":%s,"duration_s":%s,"upload_error":%s,"timestamp":"%s","test_type":"iperf3"}\n' \
            "$down" "$upj" "$png" "$host" "$port" "$streams" "$duration" "$uperr" "$(date '+%Y-%m-%d %H:%M:%S')"
        return 0
    done
    echo '{"error":"iperf3 test failed - all servers busy or unreachable"}'
    return 1
}

# The manager's "run_speedtest [key=value ...]" word (1.0.6): servers=, streams=, duration=, engine=ookla, ookla_server=.
run_speedtest() {
    servers=""; streams=""; duration=""; engine=iperf3; ookla_server=""
    for kv in "$@"; do
        case "$kv" in
            servers=*)      servers="${kv#servers=}" ;;
            streams=*)      streams="${kv#streams=}" ;;
            duration=*)     duration="${kv#duration=}" ;;
            engine=ookla)   engine=ookla ;;
            ookla_server=*) ookla_server="${kv#ookla_server=}" ;;
        esac
    done
    log_message "Running bandwidth test ($engine)"
    if [ "$engine" = "ookla" ]; then
        run_ookla_test "$ookla_server"
    else
        run_iperf3_test "$servers" "$streams" "$duration"
    fi
}

# Emergency blocks (1.0.7). The manager's emergency_block script records "VALUE EXPIRY id=N" lines in the list and adds
# the value to the table; pfSense empties the table on every filter reload and at boot, and the OPNsense boot hook does
# not exist here. So: make the table exactly the unexpired values in the list, and drop expired lines. Values are checked
# (addresses and prefixes only). Nothing happens while the table is not loaded (no profile with emergency blocking).
EMERGENCY_LIST="/var/db/opnmgr/emergency.list"
emergency_reapply() {
    [ -f "$EMERGENCY_LIST" ] || return 0
    pfctl -t OPNMGR_EMERGENCY -T show >/dev/null 2>&1 || return 0
    now=$(date +%s)
    keep=$(agent_tmp) || return 0
    awk -v now="$now" '$1 ~ /^[0-9a-fA-F.:]+\/[0-9]+$/ && $2 ~ /^[0-9]+$/ && ($2 == 0 || $2 > now) { print }' "$EMERGENCY_LIST" > "$keep"
    awk '{ print $1 }' "$keep" | sort -u > "$keep.v"
    if [ -s "$keep.v" ]; then
        pfctl -t OPNMGR_EMERGENCY -T replace -f "$keep.v" >/dev/null 2>&1
    else
        pfctl -t OPNMGR_EMERGENCY -T flush >/dev/null 2>&1
    fi
    if ! cmp -s "$keep" "$EMERGENCY_LIST"; then
        cat "$keep" > "$EMERGENCY_LIST"
        log_message "Emergency list: expired entries removed"
    fi
    rm -f "$keep" "$keep.v"
}

run_queued_commands() {
    printf '%s' "$1" | "$PHP" -r '$d=json_decode(stream_get_contents(STDIN),true);
        foreach(($d["queued_commands"] ?? []) as $c){ echo (int)$c["id"], "|", base64_encode((string)$c["command"]), "\n"; }' 2>/dev/null \
    | while IFS='|' read -r cmd_id cmd_b64; do
        [ -z "$cmd_id" ] && continue
        cmd=$(printf '%s' "$cmd_b64" | openssl base64 -d -A 2>/dev/null)
        [ -z "$cmd" ] && continue
        log_message "Executing command $cmd_id ($(printf '%s' "$cmd" | wc -c | tr -d ' ') bytes)"
        out=$(agent_tmp) || continue
        status="completed"
        # timeout(1) bounds the run; output is capped before it is reported. --foreground (1.0.1): otherwise
        # timeout reaps and kills every descendant at the limit, including a policy apply's recovery timer.
        case "$cmd" in
            run_speedtest|run_speedtest\ *)
                # A word this agent handles itself (1.0.6), never shell: the arguments are split without globbing.
                # shellcheck disable=SC2086  # word splitting of the key=value arguments is the point
                (set -f; run_speedtest ${cmd#run_speedtest}) > "$out" 2>&1 || status="failed" ;;
            *)
                timeout --foreground 300 sh -c "$cmd" > "$out" 2>&1 || [ $? -ne 124 ] || status="failed" ;;
        esac
        result=$(head -c 200000 "$out" | openssl base64 -A)
        rm -f "$out"
        post_to_manager "/agent_checkin.php" \
            "{\"hardware_id\":\"$HARDWARE_ID\",\"command_id\":$cmd_id,\"status\":\"$status\",\"result\":\"$result\"}" \
            > /dev/null 2>&1
        log_message "Command $cmd_id $status"
    done
}

# 1.0.8: after running commands, stay in a short busy window of quick check-ins. A policy push is a chain of steps
# (apply, read-back, verify, confirm) that the manager advances on its two-minute reconciler and that each need a
# check-in; waiting a full interval after every step made a push take ten minutes or more. Commands (ncmd > 0) open or
# reopen the window; it closes after FOLLOWUP_WINDOW quick check-ins without any, and FOLLOWUP_CAP bounds how many quick
# check-ins can run in a row. Failed check-ins always back off. Sets SLEEP_FOR; keeps state in followups and quiet.
plan_next_sleep() {
    case "$ncmd" in ''|*[!0-9]*) ncmd=0 ;; esac
    if [ "$ncmd" -gt 0 ]; then quiet=0; else quiet=$((quiet + 1)); fi
    if [ "$errors" -eq 0 ] && [ "$quiet" -lt "$FOLLOWUP_WINDOW" ] && [ "$followups" -lt "$FOLLOWUP_CAP" ]; then
        followups=$((followups + 1))
        SLEEP_FOR=$FOLLOWUP_DELAY
    else
        followups=0
        quiet=$FOLLOWUP_WINDOW
        SLEEP_FOR=$((CHECKIN_INTERVAL + errors * 30))
    fi
}

main() {
    load_config
    HARDWARE_ID=$(get_hardware_id)
    while [ -z "$SERVER_URL" ]; do
        log_message "SERVER_URL not configured in $CONF_FILE - waiting"
        sleep 60; load_config
    done
    log_message "Starting OPNManager pfSense agent v$AGENT_VERSION (server $SERVER_URL)"
    errors=0
    followups=0
    quiet=$FOLLOWUP_WINDOW
    ncmd=0

    while true; do
        load_config
        enroll_if_needed

        collected=$("$PHP" -f "$AGENT_DIR/opnmgr_collect.php" 2>/dev/null)
        case "$collected" in \{*\}) ;; *) collected='{}' ;; esac
        latency=$(latency_stats)
        payload=$(printf '%s' "$collected" | "$PHP" -r '$d=json_decode(stream_get_contents(STDIN),true) ?: [];
            $d["hardware_id"]=$argv[1]; $d["agent_version"]=$argv[2]; $d["agent_type"]="primary";
            $l=json_decode($argv[3], true); if (is_array($l)) { $d["latency_stats"]=$l; }
            echo json_encode($d, JSON_UNESCAPED_SLASHES);' "$HARDWARE_ID" "$AGENT_VERSION" "$latency")

        resp=$(post_to_manager "/agent_checkin.php" "$payload" 30)
        if [ "$(json_get "$resp" success)" = "true" ]; then
            errors=0
            LAST_OK=$(date +%s)
            # Adopt before use: credentials in this response sign the next one.
            if printf '%s' "$resp" | grep -q '"agent_credentials"'; then
                store_credential "$API_KEY_FILE" "$(json_get "$resp" agent_credentials.api_key)"
                store_credential "$API_SECRET_FILE" "$(json_get "$resp" agent_credentials.api_secret)"
            fi
            upd=$(json_get "$resp" update_command)
            if [ "$(json_get "$resp" agent_update_available)" = "true" ] && [ -n "$upd" ]; then
                log_message "Agent update to $(json_get "$resp" latest_version) offered; running installer"
                nohup sh -c "$upd" >/dev/null 2>&1 &
            fi
            ncmd=$(printf '%s' "$resp" | "$PHP" -r '$d=json_decode(stream_get_contents(STDIN),true); echo count($d["queued_commands"] ?? []);' 2>/dev/null)
            run_queued_commands "$resp"
            ivl=$(json_get "$resp" checkin_interval)
            case "$ivl" in ''|*[!0-9]*) ;; *) [ "$ivl" -ge 60 ] && CHECKIN_INTERVAL=$ivl ;; esac
        else
            errors=$((errors + 1)); [ $errors -gt 10 ] && errors=10
            log_message "Check-in failed: $(printf '%s' "$resp" | head -c 200)"
            LAST_ERR_AT=$(date +%s)
            LAST_ERR_MSG=$(printf '%s' "${resp:-no reply from the manager}" | head -c 200 | tr -c '[:print:]' ' ')
        fi
        write_status
        emergency_reapply

        plan_next_sleep
        sleep "$SLEEP_FOR"
        ncmd=0
    done
}

main "$@"
