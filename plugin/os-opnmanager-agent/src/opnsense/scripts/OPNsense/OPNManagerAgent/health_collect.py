#!/usr/local/bin/python3
"""
OPNManager agent - OPNsense health collector.

Emits a single JSON object on stdout describing gateways, VPN tunnels, CARP
state, services and certificate metadata, for the agent to include in its
check-in payload:

    {"gateways": [...], "vpn": [...], "carp": {...},
     "services": [...], "certificates": [...], "blocks": {...}, "routes": {...}}

Design rules:

* Every collector is independent and wrapped. A firewall without WireGuard, or
  with a configctl that behaves differently on its OPNsense release, produces an
  empty list for that section instead of failing the whole check-in.
* A section is omitted entirely when it could not be determined, and present but
  empty when it was determined that none exist. The server treats those
  differently: absent means "unknown", empty means "none here".
* Certificate PRIVATE KEYS ARE NEVER READ. Only the <crt> public certificate is
  parsed, for its dates, issuer and subject. The <prv> element is not touched.
* Vulnerable packages (agent 1.9.4) come from pkg audit, refreshed in the background at most every six hours with
  the package-update check; see refresh_audit().
* The kernel routing table (agent 1.9.6) comes from netstat -rn, IPv4 and IPv6, capped and reported only when it
  changed or ten minutes passed; see collect_routes().
* Values that depend only on config.xml (certificate metadata, the HA peer, which VPN types are configured) are cached
  by config.xml's inode, size and modification time (agent 1.9.8); see config_derived().
* Block telemetry (agent 1.9.0) covers only the block rules OPNManager manages:
  rules whose description carries an "[opnmgr:tpl=N:obj=KEY]" marker. Other
  rules and passed traffic are never reported.
"""

import base64
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

CONFIG_XML = "/conf/config.xml"
TIMEOUT = 10


def run(cmd, timeout=TIMEOUT):
    """Run a command, returning stdout or None. Never raises."""
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
        if result.returncode != 0 and not result.stdout.strip():
            return None
        return result.stdout
    except Exception:
        return None


def have(binary):
    """Whether an executable is available."""
    return shutil.which(binary) is not None


def configctl(*args):
    """Call configctl and parse JSON if possible."""
    path = "/usr/local/sbin/configctl"
    if not os.path.exists(path):
        return None
    out = run([path] + list(args))
    if not out:
        return None
    try:
        return json.loads(out)
    except Exception:
        return out


# ---------------------------------------------------------------------------
# Gateways
# ---------------------------------------------------------------------------
def collect_gateways():
    data = configctl("interface", "gateways", "status")
    if data is None:
        return None

    rows = []
    items = []
    if isinstance(data, dict):
        items = data.get("items") or data.get("gateways") or []
        if isinstance(items, dict):
            items = list(items.values())
        # OPNsense returns the gateways as a bare object keyed by gateway name -
        # {"WAN_DHCP": {...}, "WAN_DHCP6": {...}} - with no envelope at all. Any
        # dict-shaped value is a gateway; scalar keys are envelope metadata.
        if not items:
            items = [v for v in data.values() if isinstance(v, dict)]
    elif isinstance(data, list):
        items = data

    for item in items:
        if not isinstance(item, dict):
            continue

        def text(value):
            """Field value or None. '~' is how OPNsense writes 'not measured'."""
            if value is None:
                return None
            value = str(value).strip()
            return value if value and value != "~" else None

        def num(value):
            """'12.3ms' / '0.0 %' / '~' / '' -> float or None."""
            value = text(value)
            if value is None:
                return None
            match = re.search(r"[-+]?\d*\.?\d+", value)
            return float(match.group(0)) if match else None

        name = text(item.get("name")) or text(item.get("gateway_name"))
        if not name:
            continue

        status = text(item.get("status_translated")) or text(item.get("status"))
        rows.append({
            "name": name[:64],
            "interface": (text(item.get("interface")) or "")[:64] or None,
            "address": (text(item.get("address")) or text(item.get("gateway")) or "")[:45] or None,
            "monitor": (text(item.get("monitor")) or "")[:45] or None,
            "status": (status or "unknown")[:32].lower(),
            "latency_ms": num(item.get("delay")),
            "stddev_ms": num(item.get("stddev")),
            "loss_percent": num(item.get("loss")),
            "is_default": bool(item.get("defaultgw") or item.get("is_default")),
            "priority": item.get("priority") if isinstance(item.get("priority"), int) else None,
        })

    return rows


# ---------------------------------------------------------------------------
# VPN
# ---------------------------------------------------------------------------
def collect_wireguard():
    """`wg show all dump` - tab separated, one line per peer."""
    if not have("wg"):
        return []

    out = run(["wg", "show", "all", "dump"])
    if not out:
        return []

    tunnels = []
    for line in out.splitlines():
        parts = line.split("\t")
        # Interface line has 5 fields, peer lines have 9.
        if len(parts) < 9:
            continue

        iface, pubkey, _psk, endpoint, _allowed, handshake, rx, tx, _keepalive = parts[:9]

        try:
            handshake_ts = int(handshake)
        except ValueError:
            handshake_ts = 0

        # WireGuard is connectionless; "up" means a recent handshake.
        status = "up" if handshake_ts and (
            datetime.now(timezone.utc).timestamp() - handshake_ts
        ) < 180 else "down"

        tunnels.append({
            "type": "wireguard",
            "name": f"{iface}:{pubkey[:12]}",
            # The peer PUBLIC key, truncated. Never a private key.
            "peer": pubkey[:44],
            "endpoint": endpoint if endpoint != "(none)" else None,
            "status": status,
            "latest_handshake": handshake_ts or None,
            "rx_bytes": int(rx) if rx.isdigit() else None,
            "tx_bytes": int(tx) if tx.isdigit() else None,
        })

    return tunnels


def _vpn_configured(kind):
    """False only when config.xml provably has no tunnel of this kind (agent 1.9.8): configctl is a Python program on
    OPNsense, so asking it about a VPN type with nothing configured cost an interpreter per check-in. Unknown -> True."""
    derived = config_derived()
    if not derived or not isinstance(derived.get("vpn_configured"), dict):
        return True
    return derived["vpn_configured"].get(kind, True) is not False


def collect_openvpn():
    if not _vpn_configured("openvpn"):
        return []
    data = configctl("openvpn", "connections")
    tunnels = []

    if isinstance(data, dict):
        for key, entry in data.items():
            if not isinstance(entry, dict):
                continue
            tunnels.append({
                "type": "openvpn",
                "name": str(entry.get("description") or key)[:128],
                "status": "up" if str(entry.get("status", "")).lower() in ("connected", "up", "ok") else "down",
                "peer": str(entry.get("real_address") or "")[:255] or None,
                "endpoint": str(entry.get("virtual_address") or "")[:255] or None,
                "rx_bytes": entry.get("bytes_received") if isinstance(entry.get("bytes_received"), int) else None,
                "tx_bytes": entry.get("bytes_sent") if isinstance(entry.get("bytes_sent"), int) else None,
            })

    return tunnels


def collect_ipsec():
    if not _vpn_configured("ipsec"):
        return []
    tunnels = []

    if have("swanctl"):
        out = run(["swanctl", "--list-sas", "--raw"])
        if out:
            for match in re.finditer(r"^(\S+):", out, re.M):
                name = match.group(1)
                tunnels.append({
                    "type": "ipsec",
                    "name": name[:128],
                    "status": "up" if "ESTABLISHED" in out else "down",
                })
            if tunnels:
                return tunnels

    data = configctl("ipsec", "status")
    if isinstance(data, dict):
        for key, entry in data.items():
            if not isinstance(entry, dict):
                continue
            tunnels.append({
                "type": "ipsec",
                "name": str(key)[:128],
                "status": "up" if str(entry.get("status", "")).lower() in ("established", "up") else "down",
            })

    return tunnels


def collect_vpn():
    tunnels = []
    for collector in (collect_wireguard, collect_openvpn, collect_ipsec):
        try:
            tunnels.extend(collector() or [])
        except Exception:
            continue
    return tunnels


# ---------------------------------------------------------------------------
# CARP / HA
# ---------------------------------------------------------------------------
def collect_carp():
    out = run(["ifconfig"])
    if not out:
        return None

    vhids = []
    current_iface = None

    for line in out.splitlines():
        if line and not line[0].isspace():
            current_iface = line.split(":")[0]
            continue

        # carp: MASTER vhid 1 advbase 1 advskew 0
        match = re.search(
            r"carp:\s+(\w+)\s+vhid\s+(\d+)(?:\s+advbase\s+(\d+))?(?:\s+advskew\s+(\d+))?",
            line,
        )
        if match:
            vhids.append({
                "vhid": match.group(2),
                "state": match.group(1).upper(),
                "interface": current_iface,
                "advbase": int(match.group(3)) if match.group(3) else None,
                "advskew": int(match.group(4)) if match.group(4) else None,
            })

    carp = {"vhids": vhids}

    # HA sync peer from config.xml, if configured (cached with the configuration, see config_derived()).
    derived = config_derived()
    if derived and derived.get("peer_host"):
        carp["peer_host"] = str(derived["peer_host"])[:255]

    return carp


def _peer_from(root):
    node = root.find("./hasync")
    if node is not None:
        peer = (node.findtext("synchronizetoip") or "").strip()
        if peer:
            return peer[:255]
    return None


# ---------------------------------------------------------------------------
# Services
# ---------------------------------------------------------------------------
# Only services that are meaningful to an MSP. A service that is not installed
# on this firewall is omitted, not reported as stopped.
def _service_running(status):
    """OPNsense status strings: 'X is running as pid N.', 'X is not running.'"""
    if not status:
        return None
    text = str(status).lower()
    if "is not running" in text:
        return False
    if "is running" in text:
        return True
    return None


def collect_services():
    """The services OPNsense itself has configured, and whether each is running.

    `configctl service list` is the authority: it reports only services the
    firewall actually has configured, which is what "enabled" has to mean here.
    The previous approach - a hardcoded candidate list probed by testing whether
    /usr/local/etc/rc.d/<name> exists - reported every service belonging to an
    installed package, configured or not, so an unconfigured openvpn or radvd
    appeared as a stopped service on a perfectly healthy firewall.

    Returns None when the registry cannot be read, so the server keeps the last
    known list rather than concluding every service disappeared.
    """
    data = configctl("service", "list")
    if not isinstance(data, list):
        return None

    merged = {}
    for item in data:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        if not name:
            continue
        running = _service_running(item.get("status"))
        if running is None:
            # Listed but unparseable: reporting it as stopped is the false
            # positive this function exists to remove.
            continue
        name = str(name)[:64]
        if name in merged:
            # Multi-instance services (dpinger per gateway, wireguard per
            # tunnel) appear once per instance; the service is up only if
            # every instance is.
            merged[name]["running"] = merged[name]["running"] and running
            continue
        merged[name] = {
            "name": name,
            "description": str(item.get("description") or "")[:128] or None,
            "running": running,
            # Present in the registry means configured on this firewall.
            "enabled": True,
        }

    return sorted(merged.values(), key=lambda s: s["name"])


# ---------------------------------------------------------------------------
# Certificates
# ---------------------------------------------------------------------------
def parse_certificate(pem_bytes):
    """
    Extract dates, issuer and subject from a PEM certificate using openssl.

    Only ever called with the PUBLIC certificate body.
    """
    if not have("openssl"):
        return None

    try:
        result = subprocess.run(
            ["openssl", "x509", "-noout", "-subject", "-issuer", "-startdate", "-enddate"],
            input=pem_bytes, capture_output=True, timeout=TIMEOUT, check=False,
        )
        text = result.stdout.decode("utf-8", "replace")
    except Exception:
        return None

    def field(prefix):
        match = re.search(rf"^{prefix}=(.*)$", text, re.M)
        return match.group(1).strip() if match else None

    def date(prefix):
        raw = field(prefix)
        if not raw:
            return None
        try:
            return int(datetime.strptime(raw, "%b %d %H:%M:%S %Y %Z")
                       .replace(tzinfo=timezone.utc).timestamp())
        except Exception:
            return None

    return {
        "subject": field("subject"),
        "issuer": field("issuer"),
        "not_before": date("notBefore"),
        "not_after": date("notAfter"),
    }


def collect_certificates():
    """Certificate metadata; parsed (one openssl per certificate) only when config.xml changed, see config_derived()."""
    derived = config_derived()
    if not derived or not isinstance(derived.get("certificates"), list):
        return None
    return derived["certificates"]


def _certificates_from(tree):
    # Which certificates anything actually references.
    #
    # OPNsense keeps every certificate ever created in config.xml, including the
    # self-signed one it generates at install and any superseded by ACME. All of
    # them were reported identically, so an expiring leftover raised the same
    # alert as the certificate the GUI is actually serving - and on 2026-09-17
    # that produced a CRITICAL "expires in 4 days" for a certificate nothing
    # used, while the live Let's Encrypt one had 89 days.
    #
    # A refid appearing anywhere outside its own <cert>/<ca> element is a
    # reference: system/webgui/ssl-certref, an OpenVPN certref, an IPsec or
    # HAProxy binding. Matching on the value rather than enumerating every
    # consumer means a reference from a plugin we have never heard of still
    # counts.
    root = tree.getroot()
    all_refids = set()
    for tag in ("cert", "ca"):
        for node in root.findall(f"./{tag}"):
            refid = node.findtext("refid") or ""
            if refid:
                all_refids.add(refid)

    referenced = set()
    reference_count = {}
    if all_refids:
        cert_nodes = set()
        for tag in ("cert", "ca"):
            for node in root.findall(f"./{tag}"):
                for el in node.iter():
                    cert_nodes.add(id(el))
        for el in root.iter():
            if id(el) in cert_nodes:
                continue
            text = (el.text or "").strip()
            if text and text in all_refids:
                referenced.add(text)
                reference_count[text] = reference_count.get(text, 0) + 1

    # A web GUI serving plain HTTP presents no certificate, so its
    # <ssl-certref> is a reference to something nothing uses. OPNsense keeps the
    # element populated either way, so the certificate looked in use and an
    # expiring one raised a warning nobody could act on - there is no TLS to
    # renew a certificate for.
    #
    # Only discounted when the GUI is the certificate's sole reference: the same
    # certificate bound to an OpenVPN server is still very much in use.
    webgui = root.find("./system/webgui")
    if webgui is not None:
        protocol = (webgui.findtext("protocol") or "").strip().lower()
        certref = (webgui.findtext("ssl-certref") or "").strip()
        if protocol and protocol != "https" and certref:
            if reference_count.get(certref, 0) <= 1:
                referenced.discard(certref)

    certificates = []

    for tag, cert_type in (("cert", "certificate"), ("ca", "ca")):
        for node in tree.getroot().findall(f"./{tag}"):
            refid = node.findtext("refid") or ""
            if not refid:
                continue

            # PUBLIC certificate only. The sibling <prv> element holds the
            # private key and is deliberately never read.
            body = node.findtext("crt") or ""
            parsed = None
            if body.strip():
                try:
                    parsed = parse_certificate(base64.b64decode(body))
                except Exception:
                    parsed = None

            entry = {
                "refid": refid[:64],
                "name": (node.findtext("descr") or "")[:255] or None,
                "type": cert_type,
                "in_use": "yes" if refid in referenced else "no",
            }
            if parsed:
                entry.update({
                    "issuer": (parsed["issuer"] or "")[:255] or None,
                    "subject": (parsed["subject"] or "")[:255] or None,
                    "not_before": parsed["not_before"],
                    "not_after": parsed["not_after"],
                })
            certificates.append(entry)

    return certificates


# ---------------------------------------------------------------------------
# --- block telemetry (agent 1.9.0) -------------------------------------------

RULES_DEBUG = "/tmp/rules.debug"
FILTER_LOG = "/var/log/filter/latest.log"
BLOCK_STATE = "/var/db/opnmanager_agent/blocks_state.json"
MARKER_RE = re.compile(r"\[opnmgr:tpl=(\d{1,10}):obj=([a-z0-9_]{1,64})(?::bottom)?\]")
LABEL_RE = re.compile(r'label "([^"]{1,64})"')
COUNTER_RE = re.compile(r"Packets:\s*(\d+)\s+Bytes:\s*(\d+)")
LOG_READ_LIMIT = 4 * 1024 * 1024      # at most 4 MiB of new log per check-in
FIRST_READ_BACK = 1 * 1024 * 1024     # on the first run, only the last 1 MiB
MAX_TRACKED = 5000                    # distinct addresses kept while counting
TOP_REMOTES = 100
TOP_PORTS = 25


def managed_block_rules():
    """label -> {tpl, obj} for the OPNManager-managed block rules in the loaded rule set."""
    try:
        with open(RULES_DEBUG, "r", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return None
    out = {}
    for line in lines:
        text = line.strip()
        if not (text.startswith("block") or text.startswith("reject")):
            continue
        m = MARKER_RE.search(text)
        lab = LABEL_RE.search(text)
        if m and lab:
            out[lab.group(1)] = {"tpl": int(m.group(1)), "obj": m.group(2)}
    return out


_pf_rules = {}   # pfctl -vvsr, read once per run (block counters and rule counters use the same snapshot)


def pf_rules_text():
    """Every loaded rule with its counters (pfctl -vvsr), or None; one process per run, also when it fails."""
    if "text" not in _pf_rules:
        _pf_rules["text"] = run(["/sbin/pfctl", "-vvsr"], timeout=20)
    return _pf_rules["text"]


def rule_counters(labels):
    """Cumulative packets and bytes per label since the rules were last loaded."""
    out = pf_rules_text()
    if out is None:
        return None
    totals = {}
    current = None
    for line in out.splitlines():
        lab = LABEL_RE.search(line)
        if line.startswith("@") or (lab and not line.startswith(" ")):
            current = lab.group(1) if lab and lab.group(1) in labels else None
            continue
        if current is not None:
            c = COUNTER_RE.search(line)
            if c:
                t = totals.setdefault(current, [0, 0])
                t[0] += int(c.group(1))
                t[1] += int(c.group(2))
                current = None
    return totals


def load_state():
    try:
        with open(BLOCK_STATE, "r") as f:
            st = json.load(f)
            return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(st):
    try:
        os.makedirs(os.path.dirname(BLOCK_STATE), mode=0o700, exist_ok=True)
        tmp = BLOCK_STATE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(st, f)
        os.replace(tmp, BLOCK_STATE)
    except OSError:
        pass


def _valid_ip(v):
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def parse_filterlog_line(line):
    """(rid, action, src, dst, proto, dport) from one OPNsense filterlog line, or None."""
    i = line.find("filterlog")
    if i < 0:
        return None
    rest = line[i:]
    if "] " in rest:
        csv = rest.split("] ", 1)[1]
    elif ": " in rest:
        csv = rest.split(": ", 1)[1]
    else:
        return None
    f = csv.strip().split(",")
    if len(f) < 17:
        return None
    rid, action, ipver = f[3], f[6], f[8]
    if ipver == "4" and len(f) >= 20:
        proto, src, dst = f[16].lower(), f[18], f[19]
        dport = f[21] if proto in ("tcp", "udp") and len(f) > 21 else ""
    elif ipver == "6" and len(f) >= 17:
        proto, src, dst = f[12].lower(), f[15], f[16]
        dport = f[18] if proto in ("tcp", "udp") and len(f) > 18 else ""
    else:
        return None
    return rid, action, src, dst, proto, dport


def scan_filter_log(labels, state):
    """Count blocked remote addresses and ports for managed rules in new log lines."""
    try:
        st = os.stat(FILTER_LOG)
    except OSError:
        return None
    ident = "%d:%d" % (st.st_dev, st.st_ino)
    offset = state.get("offset", None)
    if state.get("log") != ident or offset is None or offset > st.st_size:
        offset = 0 if state.get("log") not in (None, ident) else max(0, st.st_size - FIRST_READ_BACK)
    end = min(st.st_size, offset + LOG_READ_LIMIT)
    remotes, ports, hits = {}, {}, {}
    scanned = 0
    try:
        with open(FILTER_LOG, "rb") as f:
            if offset > 0:
                # Resume at a line boundary: skip the rest of a line only when the
                # stored position is inside one (the first run reads back mid-file).
                f.seek(offset - 1)
                if f.read(1) != b"\n":
                    f.readline()
            else:
                f.seek(0)
            while f.tell() < end:
                raw = f.readline()
                if not raw:
                    break
                scanned += 1
                p = parse_filterlog_line(raw.decode("utf-8", "replace"))
                if p is None:
                    continue
                rid, action, src, dst, proto, dport = p
                if rid not in labels or action != "block":
                    continue
                rule = labels[rid]
                outbound = rule["obj"].endswith("__out")
                remote = dst if outbound else src
                hits[rid] = hits.get(rid, 0) + 1
                if _valid_ip(remote):
                    k = (rid, remote)
                    if k in remotes or len(remotes) < MAX_TRACKED:
                        remotes[k] = remotes.get(k, 0) + 1
                if dport.isdigit() and not outbound:
                    pk = (rid, proto, int(dport))
                    if pk in ports or len(ports) < MAX_TRACKED:
                        ports[pk] = ports.get(pk, 0) + 1
            pos = f.tell()
    except OSError:
        return None
    state["log"] = ident
    state["offset"] = pos
    top = sorted(remotes.items(), key=lambda kv: -kv[1])[:TOP_REMOTES]
    topp = sorted(ports.items(), key=lambda kv: -kv[1])[:TOP_PORTS]
    return {
        "scanned": scanned,
        "complete": pos >= st.st_size,
        "hits": [dict(labels[r], label=r, hits=n) for r, n in hits.items()],
        "remotes": [dict(labels[r], address=a, hits=n, direction="out" if labels[r]["obj"].endswith("__out") else "in") for (r, a), n in top],
        "ports": [dict(labels[r], proto=pr, port=po, hits=n) for (r, pr, po), n in topp],
    }


def collect_blocks():
    """Counters and top sources for OPNManager-managed block rules; None when unknown."""
    labels = managed_block_rules()
    if labels is None:
        return None
    state = load_state()
    result = {"rules": [], "remotes": [], "ports": [], "hits": [], "log_scanned": 0, "log_complete": True}
    if labels:
        counters = rule_counters(labels)
        if counters is not None:
            result["rules"] = [dict(labels[l], label=l, packets=v[0], bytes=v[1]) for l, v in counters.items()]
        log = scan_filter_log(labels, state)
        if log is not None:
            result["remotes"] = log["remotes"]
            result["ports"] = log["ports"]
            result["hits"] = log["hits"]
            result["log_scanned"] = log["scanned"]
            result["log_complete"] = log["complete"]
    else:
        # Nothing managed to report; keep the log position current so a later
        # rule does not count history from before it existed.
        try:
            st = os.stat(FILTER_LOG)
            state["log"] = "%d:%d" % (st.st_dev, st.st_ino)
            state["offset"] = st.st_size
        except OSError:
            pass
    save_state(state)
    return result


# --- per-rule counters (agent 1.9.10, manager roadmap policy.rule_usage) ------------------------------------------
# Every loaded pf rule with its cumulative packets and bytes since the rule set was loaded. A rule is identified by
# what pf itself carries: "ridentifier <n>" (a tracker), a label that is a uuid, or otherwise only the label. The
# manager attributes a plain label only when it proves exactly one rule; it never guesses.

RIDENT_RE = re.compile(r"\bridentifier\s+(\d{1,20})\b")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
BOOTTIME_RE = re.compile(r"\bsec\s*=\s*(\d+)")   # "{ sec = 1765000000, usec = 0 } ..."; not usec
_boot = {}   # boot time read once per run (cp_time())
RULE_LABEL_RE = re.compile(r'label "([^"]{1,128})"')


def parse_rule_counters(text):
    """pfctl -vvsr output -> [{tracker|uuid|label: value, packets, bytes}], summed per identity."""
    totals = {}
    current = None
    for line in (text or "").splitlines():
        if line.startswith("@"):
            current = None
            rid = RIDENT_RE.search(line)
            lab = RULE_LABEL_RE.search(line)
            if rid:
                current = ("tracker", rid.group(1))
            elif lab and UUID_RE.match(lab.group(1)):
                current = ("uuid", lab.group(1).lower())
            elif lab:
                current = ("label", lab.group(1))
            continue
        if current is not None:
            c = COUNTER_RE.search(line)
            if c:
                t = totals.setdefault(current, [0, 0])
                t[0] += int(c.group(1))
                t[1] += int(c.group(2))
                current = None
    return [{kind: value, "packets": t[0], "bytes": t[1]} for (kind, value), t in totals.items()][:5000]


def collect_rule_counters():
    """Counters of every loaded rule, with the run they belong to (boot time, rule set load time); None when unknown."""
    import time
    out = pf_rules_text()
    if out is None:
        return None
    boot = _boot.get("time")
    if boot is None:
        m = BOOTTIME_RE.search(run(["/sbin/sysctl", "-n", "kern.boottime"]) or "")
        boot = int(m.group(1)) if m else None
    try:
        loaded = int(os.stat(RULES_DEBUG).st_mtime)
    except OSError:
        loaded = None
    return {"source": "pf_counters", "agent_time": int(time.time()), "boot_time": boot, "ruleset_loaded_at": loaded,
            "counter_bits": 64, "rules": parse_rule_counters(out)}


# --- CPU utilisation, DNS health, package updates (agent 1.9.3) --------------------------------------------------

AGENT_STATE_DIR = os.environ.get("OPNMGR_AGENT_STATE_DIR") or "/var/db/opnmanager_agent"   # override: tests only
CPU_STATE = os.path.join(AGENT_STATE_DIR, "cpu_state.json")
PKG_STATE = os.path.join(AGENT_STATE_DIR, "pkg_updates.json")
PKG_INTERVAL = 6 * 3600
DNS_TARGETS = ("opnsense.org", "pkg.opnsense.org")


def _read_json(path):
    try:
        with open(path, "r") as f:
            v = json.load(f)
            return v if isinstance(v, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_json(path, value):
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(value, f)
        os.replace(tmp, path)
    except OSError:
        pass


def cp_time():
    """kern.cp_time: cumulative ticks user, nice, system, interrupt, idle (all CPUs)."""
    # The boot time comes with the same call, for collect_rule_counters() later in this run (no extra process).
    out = run(["/sbin/sysctl", "-n", "kern.boottime", "kern.cp_time"])
    ticks = None
    for line in (out or "").splitlines():
        m = BOOTTIME_RE.search(line)
        if m:
            _boot["time"] = int(m.group(1))
        parts = line.split()
        if len(parts) == 5 and all(x.isdigit() for x in parts):
            ticks = [int(x) for x in parts]
    return ticks


def cpu_busy_percent(prev, cur):
    """Share of non-idle ticks between two kern.cp_time samples, or None when no time passed."""
    if not prev or not cur or len(prev) != 5 or len(cur) != 5:
        return None
    delta = [c - p for c, p in zip(cur, prev)]
    total = sum(delta)
    if total <= 0 or any(d < 0 for d in delta):
        return None
    return round(100.0 * (total - delta[4]) / total, 1)


def collect_cpu():
    """Utilisation since the previous check-in (the load average is not utilisation); a short sample on first run."""
    cur = cp_time()
    if cur is None:
        return None
    st = _read_json(CPU_STATE)
    prev = st.get("cp_time")
    pct = cpu_busy_percent(prev, cur)
    # The core count is kept with the sample (agent 1.9.8) and read again only after a gap in the samples (first run,
    # reboot: counters reset), the only time it can have changed.
    cores = st.get("ncpu") if isinstance(st.get("ncpu"), int) and st.get("ncpu") > 0 else None
    if pct is None:
        cores = None
        import time
        time.sleep(1)
        later = cp_time()
        pct = cpu_busy_percent(cur, later)
        cur = later or cur
    if cores is None:
        ncpu = (run(["/sbin/sysctl", "-n", "hw.ncpu"]) or "").strip()
        cores = int(ncpu) if ncpu.isdigit() else None
    _write_json(CPU_STATE, {"cp_time": cur, "ncpu": cores})
    if pct is None:
        return None
    return {"percent": pct, "cores": cores}


def parse_drill(output):
    """rcode and query time (ms) from drill's output; (None, None) when it did not answer."""
    rcode = re.search(r"rcode:\s*([A-Z]+)", output or "")
    ms = re.search(r"Query time:\s*(\d+)\s*msec", output or "")
    return (rcode.group(1) if rcode else None), (int(ms.group(1)) if ms else None)


def collect_dns():
    """Can the firewall's own resolver (Unbound on 127.0.0.1) answer? Two well-known names, timed."""
    if not have("drill"):
        return None
    results = []
    for name in DNS_TARGETS:
        out = run(["drill", "@127.0.0.1", name, "A"], timeout=8)
        rcode, ms = parse_drill(out)
        results.append({"name": name, "rcode": rcode, "ms": ms, "ok": rcode == "NOERROR"})
    ok = [r for r in results if r["ok"]]
    return {
        "resolver": "127.0.0.1",
        "ok": bool(ok),
        "ms": min(r["ms"] for r in ok if r["ms"] is not None) if any(r["ms"] is not None for r in ok) else None,
        "checks": results,
    }


def parse_pkg_upgrade(output):
    """Packages pkg would upgrade: lines like "\tname: 1.0 -> 1.1" under "to be UPGRADED"."""
    pkgs = []
    section = False
    for line in (output or "").splitlines():
        if re.match(r"^\s*Installed packages to be UPGRADED", line):
            section = True
            continue
        if section:
            m = re.match(r"^\s+([A-Za-z0-9_.+@-]+):\s+(\S+)\s+->\s+(\S+)", line)
            if m:
                pkgs.append({"name": m.group(1)[:80], "from": m.group(2)[:40], "to": m.group(3)[:40]})
            elif line.strip() == "" or not line.startswith((" ", "\t")):
                section = False
    return pkgs[:300]


PKG_LOCK = os.path.join(AGENT_STATE_DIR, "pkg_refresh.lock")


def refresh_packages():
    """Run pkg upgrade -n and store the result (the detached refresher; can take a minute)."""
    import time
    # pkg itself, not /tmp/pkg_upgrade.json: that file is only as fresh as the last check someone ran in the GUI
    # (on one production firewall it was four days old and listed none of three pending updates).
    if not have("pkg"):
        return
    out = run(["pkg", "upgrade", "-n"], timeout=120)
    if out:
        _write_json(PKG_STATE, {"checked_at": int(time.time()), "source": "pkg", "packages": parse_pkg_upgrade(out)})


# --- Vulnerable packages (agent 1.9.4) ---------------------------------------------------------------------------
# pkg audit -F fetches FreeBSD's VuXML and matches every installed package against it: the same check as OPNsense's
# own firmware "security audit". --raw=json (pkg 1.16+) prints
#   {"pkg_count": N, "packages": {"<name>": {"version": "...", "issue_count": n,
#     "issues": [{"Affected versions": ["< 1.2"], "description": "...", "cve": ["CVE-..."], "url": "https://..."}],
#     "reverse dependencies": [...]}}}
# and only {"pkg_count": 0} when nothing is vulnerable. It exits 1 when something is vulnerable, so the exit status is
# not an error signal; empty or unparseable output is (the fetch failed, the database is locked): nothing is stored then,
# and the manager keeps the previous audit rather than concluding everything was fixed.

AUDIT_STATE = os.path.join(AGENT_STATE_DIR, "pkg_audit.json")
AUDIT_MAX_PACKAGES = 200
AUDIT_MAX_ISSUES = 25
AUDIT_RETRY = 3600   # after a failed audit (no network, locked database), try again in an hour
VUXML_URL = re.compile(r"vuxml\.freebsd\.org/freebsd/([0-9a-f-]{8,64})\.html", re.IGNORECASE)
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,7}$")


def _audit_issue(desc, cves, url, affected):
    m = VUXML_URL.search(url or "")
    return {
        "id": m.group(1).lower() if m else None,
        "description": (desc or "").strip()[:300],
        "cves": [c for c in cves if isinstance(c, str) and CVE_ID.match(c)][:40],
        "url": (url or "")[:300] or None,
        "affected": [a[:60] for a in affected if isinstance(a, str)][:10],
    }


def parse_pkg_audit_json(output):
    """Vulnerable packages from pkg audit --raw=json output; None when it is not an audit report."""
    text = (output or "").strip()
    start = text.find("{")
    if start < 0:
        return None
    try:
        data = json.loads(text[start:])
    except ValueError:
        return None
    if not isinstance(data, dict) or "pkg_count" not in data:
        return None
    pkgs = data.get("packages") or {}
    if not isinstance(pkgs, dict):
        return None
    result = []
    for name in sorted(pkgs):
        info = pkgs[name]
        if not isinstance(info, dict):
            continue
        issues = []
        for i in (info.get("issues") or [])[:AUDIT_MAX_ISSUES]:
            if not isinstance(i, dict):
                continue
            cves = i.get("cve") or []
            aff = i.get("Affected versions") or []
            issues.append(_audit_issue(i.get("description"), cves if isinstance(cves, list) else [],
                                       i.get("url") if isinstance(i.get("url"), str) else None,
                                       aff if isinstance(aff, list) else []))
        version = info.get("version")
        result.append({"name": str(name)[:80], "version": version[:60] if isinstance(version, str) else "", "issues": issues})
    return result[:AUDIT_MAX_PACKAGES]


def parse_pkg_audit_text(output):
    """Fallback for a pkg without --raw: "name-1.2 is vulnerable:", then "  <description>", "  CVE: ...", "  WWW: ...";
    "0 problem(s) in 0 package(s) found." when clean. None when the output is neither."""
    lines = (output or "").splitlines()
    if not any(re.match(r"^\d+ problem\(s\) in \d+ (installed )?package\(s\) found\.", ln) for ln in lines):
        return None
    result, cur, issue = [], None, None

    def close_issue():
        if cur is not None and issue is not None:
            cur["issues"].append(_audit_issue(issue["desc"], issue["cves"], issue["url"], []))

    for ln in lines:
        m = re.match(r"^(\S+)-([^-\s]+) is vulnerable:\s*$", ln)
        if m:
            close_issue()
            cur = {"name": m.group(1)[:80], "version": m.group(2)[:60], "issues": []}
            result.append(cur)
            issue = None
            continue
        if cur is None or not ln.startswith("  "):
            continue
        body = ln.strip()
        if body.startswith("CVE: ") and issue is not None:
            issue["cves"].append(body[5:].strip())
        elif body.startswith("WWW: ") and issue is not None:
            issue["url"] = body[5:].strip()
            close_issue()
            issue = None
        elif body.startswith("Packages that depend on") or body.startswith("Affected versions:"):
            continue
        elif body:
            close_issue()
            issue = {"desc": body, "cves": [], "url": None}
    close_issue()
    for p in result:
        p["issues"] = p["issues"][:AUDIT_MAX_ISSUES]
    return result[:AUDIT_MAX_PACKAGES]


def refresh_audit():
    """Run pkg audit (fetching the current VuXML) and store the result; keeps the previous one when it fails."""
    import time
    if not have("pkg"):
        return
    out = run(["pkg", "audit", "-F", "-q", "--raw=json"], timeout=180)
    pkgs = parse_pkg_audit_json(out)
    source = "pkg-audit"
    if pkgs is None:
        # A pkg that predates --raw rejects the option; the plain report says the same.
        out = run(["pkg", "audit", "-F"], timeout=180)
        pkgs = parse_pkg_audit_text(out)
        source = "pkg-audit-text"
    now = int(time.time())
    if pkgs is not None:
        _write_json(AUDIT_STATE, {"checked_at": now, "source": source, "packages": pkgs})
    else:
        # Keep the last good audit, and do not retry the download on every check-in while it keeps failing.
        st = _read_json(AUDIT_STATE)
        st["attempted_at"] = now
        _write_json(AUDIT_STATE, st)


def collect_vulns():
    """The last stored audit (None before the first one finished); refreshed by the same detached refresher as
    collect_packages, so a slow VuXML download never delays a check-in."""
    import time
    st = _read_json(AUDIT_STATE)
    now = time.time()
    fresh = (st.get("checked_at") and now - int(st["checked_at"]) < PKG_INTERVAL) \
        or (st.get("attempted_at") and now - int(st["attempted_at"]) < AUDIT_RETRY)
    if not fresh:
        _start_refresh()
    if isinstance(st.get("packages"), list) and st.get("checked_at"):
        return {"checked_at": st["checked_at"], "source": st.get("source", "pkg-audit"), "packages": st["packages"]}
    return None


# --- Kernel routing table (agent 1.9.6) ---------------------------------------------------------------------------
# What the kernel actually routes, IPv4 and IPv6, for the manager's Routes page (roadmap vpn.ipv6_routes), which
# otherwise only knows what the configuration says. `netstat -rn -W --libxo json` (FreeBSD 11+) prints
#   {"statistics": {"route-information": {"route-table": {"rt-family": [
#     {"address-family": "Internet", "rt-entry": [{"destination": "default", "gateway": "192.0.2.1", "flags": "UGS",
#                                                 "interface-name": "igc0", ...}, ...]},
#     {"address-family": "Internet6", "rt-entry": [...]}]}}}}
# and plain `netstat -rnW` is the fallback. Read-only, numeric (-n: no DNS lookups), with a timeout. At most
# ROUTES_MAX entries are sent; the report says how many there were and that it was cut. It is reported when the table
# changed (its hash) or ROUTES_INTERVAL has passed since the last report; between those the section is omitted and the
# manager keeps the previous table. Every field is clamped here and validated again by the manager.

ROUTES_STATE = os.path.join(AGENT_STATE_DIR, "routes_state.json")
ROUTES_MAX = 2000
ROUTES_INTERVAL = 600
ROUTE_FAMILIES = {"internet": 4, "inet": 4, "internet6": 6, "inet6": 6}


def _route_entry(af, dst, gw, flags, netif):
    dst = (dst or "").strip() if isinstance(dst, str) else ""
    if not dst:
        return None
    clean = lambda v, n: v.strip()[:n] if isinstance(v, str) else ""
    return {"af": af, "dst": dst[:80], "gw": clean(gw, 80), "flags": clean(flags, 16), "if": clean(netif, 32)}


def _find_key(obj, key, depth=0):
    """The first value stored under key anywhere in obj (libxo nests the tables a little differently by release)."""
    if depth > 6:
        return None
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            found = _find_key(v, key, depth + 1)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for v in obj:
            found = _find_key(v, key, depth + 1)
            if found is not None:
                return found
    return None


def parse_netstat_json(output):
    """Routes from netstat --libxo json; None when the output is not a routing table."""
    text = (output or "").strip()
    start = text.find("{")
    if start < 0:
        return None
    try:
        data = json.loads(text[start:])
    except ValueError:
        return None
    fams = _find_key(data, "rt-family")
    if isinstance(fams, dict):
        fams = [fams]
    if not isinstance(fams, list):
        return None
    routes = []
    for fam in fams:
        if not isinstance(fam, dict):
            continue
        af = ROUTE_FAMILIES.get(str(fam.get("address-family", "")).strip().lower())
        entries = fam.get("rt-entry") or []
        if af is None or not isinstance(entries, list):
            continue
        for e in entries:
            if not isinstance(e, dict):
                continue
            netif = e.get("interface-name", e.get("netif", e.get("interface")))
            r = _route_entry(af, e.get("destination"), e.get("gateway"), e.get("flags"), netif)
            if r:
                routes.append(r)
    return routes


def parse_netstat_text(output):
    """Routes from plain `netstat -rnW`: "Internet:" / "Internet6:" sections, each with a Destination header line.
    None when no table header is found."""
    routes, af, cols, seen = [], None, None, False
    for line in (output or "").splitlines():
        s = line.strip()
        if not s:
            continue
        head = s.rstrip(":").lower()
        if s.endswith(":") and " " not in s:
            af, cols = ROUTE_FAMILIES.get(head), None
            continue
        tok = s.split()
        if tok[0] == "Destination":
            cols, seen = tok, True
            continue
        if af is None or cols is None or len(tok) < 3:
            continue
        ni = cols.index("Netif") if "Netif" in cols else None
        netif = tok[ni] if ni is not None and len(tok) > ni else ""
        r = _route_entry(af, tok[0], tok[1], tok[2], netif)
        if r:
            routes.append(r)
    return routes if seen else None


def collect_routes():
    """The kernel routing table when it changed or ROUTES_INTERVAL passed; None otherwise (or when netstat failed)."""
    import hashlib
    import time
    if not have("netstat"):
        return None
    routes = parse_netstat_json(run(["netstat", "-rn", "-W", "--libxo", "json"], timeout=TIMEOUT))
    source = "netstat-json"
    if routes is None:
        routes = parse_netstat_text(run(["netstat", "-rnW"], timeout=TIMEOUT))
        source = "netstat-text"
    if routes is None:
        return None
    total = len(routes)
    routes = routes[:ROUTES_MAX]
    digest = hashlib.sha256(json.dumps(routes, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    now = int(time.time())
    st = _read_json(ROUTES_STATE)
    if st.get("hash") == digest and isinstance(st.get("reported_at"), int) and 0 <= now - st["reported_at"] < ROUTES_INTERVAL:
        return None
    _write_json(ROUTES_STATE, {"hash": digest, "reported_at": now})
    return {"collected_at": now, "source": source, "hash": digest, "total": total,
            "truncated": total > ROUTES_MAX, "routes": routes}


# --- Values derived from config.xml (agent 1.9.8) --------------------------------------------------------------------
# Certificate metadata (one openssl per certificate), the HA peer and which VPN types have anything configured depend
# only on config.xml, which changes when someone saves the configuration, not every two minutes. They are cached in the
# agent's private state directory, keyed by config.xml's inode, size and modification time (OPNsense replaces the file
# on save, so each of the three changes), and config.xml is parsed at most once per run.

CONFIG_CACHE = os.path.join(AGENT_STATE_DIR, "config_derived.json")
CONFIG_CACHE_VERSION = 1
_CONFIG_DERIVED = {}


def _config_key():
    st = os.stat(CONFIG_XML)
    return [st.st_ino, st.st_size, st.st_mtime_ns]


def _vpn_kinds_configured(root):
    """Which VPN types have at least one tunnel defined, legacy or MVC. Anything unexpected counts as configured."""
    ovpn = any(el.tag in ("openvpn-server", "openvpn-client") for el in root.iter()) \
        or any(len(inst) > 0 for o in root.iter("OpenVPN") for insts in o.iter("Instances") for inst in insts)
    ipsec = any(el.tag == "phase1" for el in root.iter()) \
        or any(len(conn) > 0 for sw in root.iter("Swanctl") for conns in sw.iter("Connections") for conn in conns)
    return {"openvpn": bool(ovpn), "ipsec": bool(ipsec)}


def config_derived():
    """{"certificates": [...], "peer_host": str|None, "vpn_configured": {...}}, or None when config.xml is unreadable."""
    if "data" in _CONFIG_DERIVED:
        return _CONFIG_DERIVED["data"]
    try:
        key = _config_key()
    except OSError:
        return None
    cached = _read_json(CONFIG_CACHE)
    if cached.get("v") == CONFIG_CACHE_VERSION and cached.get("key") == key and isinstance(cached.get("data"), dict):
        _CONFIG_DERIVED["data"] = cached["data"]
        return cached["data"]
    try:
        tree = ET.parse(CONFIG_XML)
    except Exception:
        return None
    root = tree.getroot()
    data = {"peer_host": None, "vpn_configured": None, "certificates": None}
    for k, fn in (("peer_host", lambda: _peer_from(root)), ("vpn_configured", lambda: _vpn_kinds_configured(root)),
                  ("certificates", lambda: _certificates_from(tree))):
        try:
            data[k] = fn()
        except Exception:
            data[k] = None
    _CONFIG_DERIVED["data"] = data
    # Not cached while openssl is missing: the certificates would stay without dates until the next configuration save.
    if have("openssl") and data["certificates"] is not None and data["vpn_configured"] is not None:
        _write_json(CONFIG_CACHE, {"v": CONFIG_CACHE_VERSION, "key": key, "data": data})
    return data


def _start_refresh():
    """Start one detached refresher unless one is running (a lock younger than 10 minutes)."""
    import time
    try:
        if os.path.exists(PKG_LOCK) and time.time() - os.path.getmtime(PKG_LOCK) < 600:
            return
        os.makedirs(AGENT_STATE_DIR, mode=0o700, exist_ok=True)
        with open(PKG_LOCK, "w") as f:
            f.write(str(os.getpid()))
        subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__), "--refresh-packages"],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True, close_fds=True)
    except OSError:
        pass


def collect_packages():
    """Packages with updates. Refreshed at most every six hours, in the background, so a slow pkg run never delays a
    check-in: this reports the last stored list (None before the first refresh has finished)."""
    import time
    st = _read_json(PKG_STATE)
    fresh = st.get("checked_at") and time.time() - int(st["checked_at"]) < PKG_INTERVAL
    if not fresh:
        _start_refresh()
    if isinstance(st.get("packages"), list) and st.get("checked_at"):
        return {"checked_at": st["checked_at"], "source": st.get("source", "pkg"), "packages": st["packages"]}
    return None


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--refresh-packages":
        try:
            # Each refresh is independent: a failed upgrade check must not skip the audit, and the reverse.
            for refresh in (refresh_packages, refresh_audit):
                try:
                    refresh()
                except Exception:
                    pass
        finally:
            try:
                os.unlink(PKG_LOCK)
            except OSError:
                pass
        return

    health = {}

    for key, collector in (
        ("gateways", collect_gateways),
        ("vpn", collect_vpn),
        ("carp", collect_carp),
        ("services", collect_services),
        ("certificates", collect_certificates),
        ("blocks", collect_blocks),
        ("cpu", collect_cpu),
        ("dns", collect_dns),
        ("packages", collect_packages),
        ("vulns", collect_vulns),
        ("routes", collect_routes),
        ("rule_counters", collect_rule_counters),
    ):
        try:
            value = collector()
        except Exception:
            value = None
        # None means "could not determine" and is omitted, so the server leaves
        # the previous state alone rather than concluding everything vanished.
        if value is not None:
            health[key] = value

    json.dump(health, sys.stdout, separators=(",", ":"))
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
