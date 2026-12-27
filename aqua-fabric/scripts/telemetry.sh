#!/usr/bin/env bash
# telemetry.sh - streaming telemetry for the lab: gNMI (gnmic) + eAPI/firewall exporter -> Prometheus -> Grafana
#
#   ./telemetry.sh start     write files, enable gNMI in the AVD data, start the stack
#   ./telemetry.sh enable    only add the gNMI block to the AVD data (then: ./lab.sh build && ./lab.sh deploy)
#   ./telemetry.sh check     test every link in the chain and say what is missing
#   ./telemetry.sh status | logs [service] | stop | reset
#
# Grafana:    http://<VM-IP>:3000   user admin, password in ~/lab/.env (GRAFANA_PASSWORD)
# Prometheus: http://<VM-IP>:9090
set -Eeuo pipefail

LAB_HOME="${LAB_HOME:-$HOME/lab}"
T="$LAB_HOME/telemetry"
ENVF="$LAB_HOME/.env"
FABRIC="$LAB_HOME/avd/inventory/group_vars/FABRIC.yml"
G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; N=$'\033[0m'
say(){ echo "${G}==>${N} $*"; }
warn(){ echo "${Y}!!${N} $*" >&2; }
die(){ echo "${R}xx${N} $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] && die "Run as your normal user, not root."
[[ -d "$LAB_HOME" ]] || die "$LAB_HOME not found. Run ./lab.sh first."

if docker info >/dev/null 2>&1; then D=(docker); else D=(sudo docker); fi
dc(){ "${D[@]}" compose -f "$T/docker-compose.yml" --env-file "$ENVF" "$@"; }

put(){ # put <relative path>  (content on stdin); keeps hand-edited files unless FORCE=1
  local f="$T/$1"; mkdir -p "$(dirname "$f")"
  if [[ -e "$f" && "${FORCE:-0}" != 1 && "$1" != grafana/dashboards/* && "$1" != exporter/* ]]; then cat >/dev/null; return; fi
  cat > "$f"
}

write_files(){
  say "Writing telemetry files to $T"
put docker-compose.yml <<'EOF_FILE_0'
# Everything uses host networking so it can reach the switch management network (172.20.20.0/24)
# without fighting Docker's bridge isolation rules.
services:
  exporter:
    build: ./exporter
    container_name: lab-exporter
    network_mode: host
    restart: unless-stopped
    security_opt: ["label=disable"]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    environment:
      LAB_NAME: lab
      EAPI_USER: admin
      EAPI_PASS: admin

  gnmic:
    image: ghcr.io/openconfig/gnmic:latest
    container_name: lab-gnmic
    network_mode: host
    restart: unless-stopped
    command: ["subscribe", "--config", "/etc/gnmic.yml"]
    volumes:
      - ./gnmic/gnmic.yml:/etc/gnmic.yml:ro

  prometheus:
    image: prom/prometheus:v2.55.1
    container_name: lab-prometheus
    network_mode: host
    restart: unless-stopped
    command:
      - --config.file=/etc/prometheus/prometheus.yml
      - --storage.tsdb.retention.time=7d
      - --web.listen-address=:9090
    volumes:
      - ./prometheus/prometheus.yml:/etc/prometheus/prometheus.yml:ro
      - prom-data:/prometheus

  grafana:
    image: grafana/grafana-oss:11.3.0
    container_name: lab-grafana
    network_mode: host
    restart: unless-stopped
    environment:
      GF_SECURITY_ADMIN_USER: admin
      GF_SECURITY_ADMIN_PASSWORD: ${GRAFANA_PASSWORD}
      GF_USERS_DEFAULT_THEME: dark
      GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH: /var/lib/grafana/dashboards/01-fabric-overview.json
      GF_ANALYTICS_REPORTING_ENABLED: "false"
      GF_ANALYTICS_CHECK_FOR_UPDATES: "false"
    volumes:
      - grafana-data:/var/lib/grafana
      - ./grafana/provisioning:/etc/grafana/provisioning:ro
      - ./grafana/dashboards:/var/lib/grafana/dashboards:ro

volumes:
  prom-data:
  grafana-data:
EOF_FILE_0
put exporter/Dockerfile <<'EOF_FILE_1'
FROM python:3.12-slim
COPY --from=docker:27-cli /usr/local/bin/docker /usr/local/bin/docker
COPY lab_exporter.py /app/lab_exporter.py
ENV PYTHONUNBUFFERED=1
CMD ["python3", "/app/lab_exporter.py"]
EOF_FILE_1
put exporter/lab_exporter.py <<'EOF_FILE_2'
#!/usr/bin/env python3
"""Prometheus exporter for the home lab.

Reads what gNMI/OpenConfig does not give cleanly: BGP, EVPN, VXLAN state from the
switches over eAPI, plus core firewall counters and container state through Docker.
Standard library only (works with the python3 that ships with OL9).
"""
import base64
import json
import os
import ssl
import subprocess
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_SWITCHES = "spine1=172.20.20.11,spine2=172.20.20.12,leaf1=172.20.20.21,leaf2=172.20.20.22"
SWITCHES = dict(p.split("=", 1) for p in os.environ.get("LAB_SWITCHES", DEFAULT_SWITCHES).split(",") if p)
USER = os.environ.get("EAPI_USER", "admin")
PASSWORD = os.environ.get("EAPI_PASS", "admin")
PORT = int(os.environ.get("EXPORTER_PORT", "9805"))
INTERVAL = int(os.environ.get("EXPORTER_INTERVAL", "15"))
LAB = os.environ.get("LAB_NAME", "lab")
NODES = ["spine1", "spine2", "leaf1", "leaf2", "host1", "host2", "fw1", "fw2", "inet1"]
FIREWALLS = ["fw1", "fw2"]
CTX = ssl._create_unverified_context()


class Metrics:
    def __init__(self):
        self.meta = {}
        self.rows = {}

    def add(self, name, labels, value, help_text="", mtype="gauge"):
        if value is None:
            return
        self.meta.setdefault(name, (help_text, mtype))
        lbl = ",".join('%s="%s"' % (k, str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " "))
                       for k, v in sorted(labels.items()))
        self.rows.setdefault(name, []).append("%s{%s} %s" % (name, lbl, repr(float(value))))

    def render(self):
        out = []
        for name in sorted(self.rows):
            help_text, mtype = self.meta[name]
            out.append("# HELP %s %s" % (name, help_text or name))
            out.append("# TYPE %s %s" % (name, mtype))
            out.extend(self.rows[name])
        return "\n".join(out) + "\n"


def eapi(addr, cmd, timeout=6):
    body = json.dumps({"jsonrpc": "2.0", "method": "runCmds", "id": "lab",
                       "params": {"version": 1, "cmds": [cmd], "format": "json"}}).encode()
    req = urllib.request.Request("https://%s/command-api" % addr, body, {"Content-Type": "application/json"})
    req.add_header("Authorization", "Basic " + base64.b64encode(("%s:%s" % (USER, PASSWORD)).encode()).decode())
    with urllib.request.urlopen(req, timeout=timeout, context=CTX) as resp:
        data = json.loads(resp.read())
    if "error" in data:
        raise RuntimeError(data["error"].get("message", "eAPI error"))
    return data["result"][0]


def num(v, default=0.0):
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def try_cmd(addr, cmd):
    try:
        return eapi(addr, cmd)
    except Exception:
        return None


def bgp_peers(m, sw, res, family):
    for vrf, vd in (res.get("vrfs") or {}).items():
        for peer, p in (vd.get("peers") or {}).items():
            state = p.get("peerState", "unknown")
            lab = {"switch": sw, "vrf": vrf, "peer": peer, "asn": str(p.get("asn", "")), "family": family}
            m.add("lab_bgp_peer_up", dict(lab, state=state), 1 if state == "Established" else 0,
                  "1 if the BGP session is Established")
            m.add("lab_bgp_peer_prefixes_received", lab, num(p.get("prefixReceived")), "Prefixes received from peer")
            m.add("lab_bgp_peer_prefixes_accepted", lab, num(p.get("prefixAccepted")), "Prefixes accepted from peer")
            m.add("lab_bgp_peer_messages_received_total", lab, num(p.get("msgReceived")), "BGP messages received", "counter")
            m.add("lab_bgp_peer_messages_sent_total", lab, num(p.get("msgSent")), "BGP messages sent", "counter")
            ts = num(p.get("upDownTime"))
            if ts > 1e9:
                ts = max(0.0, time.time() - ts)
            m.add("lab_bgp_peer_state_age_seconds", lab, ts, "Seconds since the session last changed state")


def collect_switch(sw, addr):
    m = Metrics()
    ver = try_cmd(addr, "show version")
    if ver is None:
        m.add("lab_switch_up", {"switch": sw}, 0, "1 if the switch answers eAPI")
        return m
    m.add("lab_switch_up", {"switch": sw}, 1, "1 if the switch answers eAPI")
    m.add("lab_switch_info", {"switch": sw, "version": ver.get("version", ""), "model": ver.get("modelName", "")}, 1,
          "Switch software and model")
    m.add("lab_switch_mem_total_bytes", {"switch": sw}, num(ver.get("memTotal")) * 1024, "Total memory")
    m.add("lab_switch_mem_free_bytes", {"switch": sw}, num(ver.get("memFree")) * 1024, "Free memory")
    boot = num(ver.get("bootupTimestamp"))
    if boot > 1e9:
        m.add("lab_switch_uptime_seconds", {"switch": sw}, max(0.0, time.time() - boot), "Uptime")

    res = try_cmd(addr, "show ip bgp summary vrf all")
    if res:
        bgp_peers(m, sw, res, "ipv4-underlay")
    res = try_cmd(addr, "show bgp evpn summary")
    if res:
        bgp_peers(m, sw, res, "evpn")

    for rtype, cmd in (("imet", "show bgp evpn route-type imet"),
                       ("mac-ip", "show bgp evpn route-type mac-ip"),
                       ("ip-prefix", "show bgp evpn route-type ip-prefix ipv4")):
        res = try_cmd(addr, cmd)
        if res is not None:
            m.add("lab_evpn_routes", {"switch": sw, "type": rtype}, len(res.get("evpnRoutes") or {}),
                  "EVPN routes in the table by route type")

    res = try_cmd(addr, "show vxlan vtep")
    if res is not None:
        vteps = set()
        if isinstance(res.get("vteps"), dict):
            vteps |= set(res["vteps"].keys())
        for itf in (res.get("interfaces") or {}).values():
            vteps |= set(itf.get("vteps") or [])
        m.add("lab_vxlan_vteps", {"switch": sw}, len(vteps), "Remote VTEPs known")
        for v in sorted(vteps):
            m.add("lab_vxlan_vtep_info", {"switch": sw, "vtep": v}, 1, "Remote VTEP")
    res = try_cmd(addr, "show vxlan vni")
    if res is not None:
        l2 = res.get("vniBindings") or {}
        l3 = res.get("vniBindingsToVrf") or {}
        m.add("lab_vxlan_vnis", {"switch": sw, "type": "l2"}, len(l2), "VNIs by type")
        m.add("lab_vxlan_vnis", {"switch": sw, "type": "l3"}, len(l3), "VNIs by type")
        for vni, d in l2.items():
            m.add("lab_vxlan_vni_info", {"switch": sw, "vni": vni, "type": "l2", "vlan": str(d.get("vlan", "")),
                                         "vrf": ""}, 1, "VNI binding")
        for vni, d in l3.items():
            m.add("lab_vxlan_vni_info", {"switch": sw, "vni": vni, "type": "l3", "vlan": "",
                                         "vrf": str(d.get("vrfName", d.get("vrf", "")))}, 1, "VNI binding")
    res = try_cmd(addr, "show vxlan address-table")
    if res is not None:
        addrs = res.get("addresses")
        m.add("lab_vxlan_remote_macs", {"switch": sw}, len(addrs) if addrs is not None else 0,
              "MAC addresses learned from remote VTEPs")
    res = try_cmd(addr, "show mac address-table")
    if res is not None:
        entries = (res.get("unicastTable") or {}).get("tableEntries") or []
        m.add("lab_mac_entries", {"switch": sw}, len(entries), "Unicast MAC table entries")
    res = try_cmd(addr, "show interfaces Vxlan1")
    if res is not None:
        v1 = (res.get("interfaces") or {}).get("Vxlan1") or {}
        m.add("lab_vxlan_interface_up", {"switch": sw}, 1 if v1.get("lineProtocolStatus") == "up" else 0,
              "1 if Vxlan1 line protocol is up")
    res = try_cmd(addr, "show interfaces status")
    if res is not None:
        for ifname, d in (res.get("interfaceStatuses") or {}).items():
            if ifname.startswith(("Ethernet", "Management", "Vxlan", "Loopback")):
                m.add("lab_if_link_up", {"switch": sw, "interface": ifname},
                      1 if d.get("linkStatus") == "connected" else 0, "1 if the link is connected")
    return m


def run(cmd, timeout=8):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout


def collect_docker(m):
    for n in NODES:
        try:
            st = run(["docker", "inspect", "-f", "{{.State.Status}}", "clab-%s-%s" % (LAB, n)]).strip()
        except Exception:
            st = ""
        m.add("lab_node_up", {"node": n}, 1 if st == "running" else 0, "1 if the container is running")


def collect_firewall(m):
    for fw in FIREWALLS:
        collect_one_firewall(m, fw)


def collect_one_firewall(m, fw):
    box, items = "clab-%s-%s" % (LAB, fw), []
    for table in ("aqua", "corefw"):                    # AQUA-FW, or the static policy it replaces
        try:
            items = json.loads(run(["docker", "exec", box, "nft", "-j", "list", "chain", "inet", table, "forward"])).get("nftables", [])
            break
        except Exception:
            pass
    idx = 0
    for item in items:
        r = item.get("rule")
        if not r:
            continue
        idx += 1
        packets = byts = None
        verdict = "none"
        for e in r.get("expr", []):
            if "counter" in e:
                packets, byts = e["counter"].get("packets"), e["counter"].get("bytes")
            for v in ("accept", "drop", "reject"):
                if v in e:
                    verdict = v
        if packets is None:
            continue
        lab = {"fw": fw, "rule": r.get("comment") or ("rule-%d" % idx), "verdict": verdict, "order": "%02d" % idx}
        m.add("lab_fw_rule_packets_total", lab, packets, "Packets matched by a firewall rule", "counter")
        m.add("lab_fw_rule_bytes_total", lab, byts, "Bytes matched by a firewall rule", "counter")
    try:
        for line in run(["docker", "exec", box, "cat", "/proc/net/dev"]).splitlines()[2:]:
            iface, _, rest = line.partition(":")
            iface = iface.strip()
            f = rest.split()
            if iface in ("eth1", "eth2") and len(f) >= 16:
                m.add("lab_fw_if_rx_bytes_total", {"fw": fw, "iface": iface}, f[0], "Firewall interface bytes received", "counter")
                m.add("lab_fw_if_tx_bytes_total", {"fw": fw, "iface": iface}, f[8], "Firewall interface bytes sent", "counter")
                m.add("lab_fw_if_rx_drops_total", {"fw": fw, "iface": iface}, f[3], "Firewall interface receive drops", "counter")
    except Exception:
        pass
    for path, name, help_text in (("/proc/sys/net/netfilter/nf_conntrack_count", "lab_fw_conntrack_entries",
                                   "Tracked connections on the firewall"),
                                  ("/proc/sys/net/netfilter/nf_conntrack_max", "lab_fw_conntrack_max",
                                   "Connection tracking table size")):
        try:
            val = run(["docker", "exec", box, "cat", path]).strip()
            if val:
                m.add(name, {"fw": fw}, val, help_text)
        except Exception:
            pass


_cache = {"text": "# no data yet\n"}
_lock = threading.Lock()


def collect_all():
    t0 = time.time()
    merged = Metrics()
    with ThreadPoolExecutor(max_workers=len(SWITCHES) + 1) as pool:
        futures = [pool.submit(collect_switch, sw, addr) for sw, addr in SWITCHES.items()]
        for f in futures:
            try:
                part = f.result()
            except Exception:
                continue
            for name, rows in part.rows.items():
                merged.meta.setdefault(name, part.meta[name])
                merged.rows.setdefault(name, []).extend(rows)
    collect_docker(merged)
    collect_firewall(merged)
    merged.add("lab_exporter_scrape_seconds", {}, time.time() - t0, "Time to collect all data")
    merged.add("lab_exporter_last_success_timestamp_seconds", {}, time.time(), "When the last collection finished")
    return merged.render()


def loop():
    while True:
        try:
            text = collect_all()
            with _lock:
                _cache["text"] = text
        except Exception as exc:  # keep running
            print("collect error:", exc, flush=True)
        time.sleep(INTERVAL)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/metrics"):
            with _lock:
                body = _cache["text"].encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        else:
            body = b"lab exporter: see /metrics\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    threading.Thread(target=loop, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
EOF_FILE_2
put gnmic/gnmic.yml <<'EOF_FILE_3'
# gNMI streaming from the four switches (plain gRPC on 6030, inside the MGMT VRF)
username: admin
password: admin
insecure: true
encoding: json
log: true

targets:
  172.20.20.11:6030: { name: spine1 }
  172.20.20.12:6030: { name: spine2 }
  172.20.20.21:6030: { name: leaf1 }
  172.20.20.22:6030: { name: leaf2 }

subscriptions:
  if_counters:
    paths:
      - /interfaces/interface/state/counters
    mode: stream
    stream-mode: sample
    sample-interval: 10s
  sys_cpu:
    paths:
      - /system/cpus/cpu/state
    mode: stream
    stream-mode: sample
    sample-interval: 15s
  sys_mem:
    paths:
      - /system/memory/state
    mode: stream
    stream-mode: sample
    sample-interval: 15s

outputs:
  prom:
    type: prometheus
    listen: :9804
    path: /metrics
    expiration: 90s
    metric-prefix: gnmi
    append-subscription-name: false
    strings-as-labels: false
EOF_FILE_3
put prometheus/prometheus.yml <<'EOF_FILE_4'
global:
  scrape_interval: 15s
  evaluation_interval: 15s

scrape_configs:
  - job_name: gnmic
    static_configs:
      - targets: ["localhost:9804"]
    metric_relabel_configs:
      # gnmic labels series with the target address; turn that into a switch name
      - source_labels: [source]
        regex: "172.20.20.11:6030"
        target_label: switch
        replacement: spine1
      - source_labels: [source]
        regex: "172.20.20.12:6030"
        target_label: switch
        replacement: spine2
      - source_labels: [source]
        regex: "172.20.20.21:6030"
        target_label: switch
        replacement: leaf1
      - source_labels: [source]
        regex: "172.20.20.22:6030"
        target_label: switch
        replacement: leaf2

  - job_name: lab_exporter
    scrape_interval: 15s
    static_configs:
      - targets: ["localhost:9805"]

  - job_name: prometheus
    static_configs:
      - targets: ["localhost:9090"]
EOF_FILE_4
put grafana/provisioning/datasources/ds.yml <<'EOF_FILE_5'
apiVersion: 1
datasources:
  - name: Prometheus
    uid: prometheus
    type: prometheus
    access: proxy
    url: http://localhost:9090
    isDefault: true
    jsonData:
      timeInterval: 15s
EOF_FILE_5
put grafana/provisioning/dashboards/dashboards.yml <<'EOF_FILE_6'
apiVersion: 1
providers:
  - name: lab
    folder: Lab
    type: file
    disableDeletion: false
    updateIntervalSeconds: 30
    options:
      path: /var/lib/grafana/dashboards
EOF_FILE_6
put grafana/dashboards/01-fabric-overview.json <<'EOF_FILE_7'
{
 "uid": "lab-overview",
 "title": "Fabric Overview",
 "tags": [
  "lab",
  "overview"
 ],
 "timezone": "browser",
 "schemaVersion": 39,
 "version": 1,
 "refresh": "15s",
 "time": {
  "from": "now-30m",
  "to": "now"
 },
 "editable": true,
 "graphTooltip": 1,
 "style": "dark",
 "panels": [
  {
   "id": 1,
   "type": "stat",
   "title": "Switches up",
   "description": "Answering eAPI, out of 4",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum(lab_switch_up)",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "none",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#e5534b",
        "value": null
       },
       {
        "color": "#2eb67d",
        "value": 4
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "background",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 2,
   "type": "stat",
   "title": "Underlay BGP",
   "description": "eBGP leaf-spine sessions established (8 expected)",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 4,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum(lab_bgp_peer_up{family=\"ipv4-underlay\"}) or vector(0)",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "none",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#e5534b",
        "value": null
       },
       {
        "color": "#2eb67d",
        "value": 8
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "background",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 3,
   "type": "stat",
   "title": "EVPN sessions",
   "description": "EVPN overlay sessions established (4 expected)",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 8,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum(lab_bgp_peer_up{family=\"evpn\"}) or vector(0)",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "none",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#e5534b",
        "value": null
       },
       {
        "color": "#2eb67d",
        "value": 4
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "background",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 4,
   "type": "stat",
   "title": "Remote VTEPs seen",
   "description": "Each leaf should see 1",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 12,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum(lab_vxlan_vteps{switch=~\"leaf.*\"}) or vector(0)",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "none",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#e5534b",
        "value": null
       },
       {
        "color": "#2eb67d",
        "value": 2
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "background",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 5,
   "type": "stat",
   "title": "Containers up",
   "description": "Out of 8 lab nodes",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 16,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum(lab_node_up)",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "none",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#e5534b",
        "value": null
       },
       {
        "color": "#2eb67d",
        "value": 8
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "background",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 6,
   "type": "stat",
   "title": "Firewall drops /s",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 20,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum(rate(lab_fw_rule_packets_total{verdict=\"drop\"}[2m]))",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "pps",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#2eb67d",
        "value": null
       },
       {
        "color": "#e3b341",
        "value": 5
       },
       {
        "color": "#e5534b",
        "value": 50
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "value",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 7,
   "type": "row",
   "title": "Fabric traffic (gNMI)",
   "collapsed": false,
   "gridPos": {
    "x": 0,
    "y": 4,
    "w": 24,
    "h": 1
   },
   "panels": []
  },
  {
   "id": 8,
   "type": "timeseries",
   "title": "Fabric throughput in",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 5,
    "w": 12,
    "h": 8
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum by (switch)(rate(gnmi_interfaces_interface_state_counters_in_octets{interface_name=~\"Ethernet.*\"}[2m]))*8",
     "legendFormat": "{{switch}}",
     "refId": "A",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "bps",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "normal"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 9,
   "type": "timeseries",
   "title": "Fabric throughput out",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 12,
    "y": 5,
    "w": 12,
    "h": 8
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum by (switch)(rate(gnmi_interfaces_interface_state_counters_out_octets{interface_name=~\"Ethernet.*\"}[2m]))*8",
     "legendFormat": "{{switch}}",
     "refId": "A",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "bps",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "normal"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 10,
   "type": "row",
   "title": "Health",
   "collapsed": false,
   "gridPos": {
    "x": 0,
    "y": 13,
    "w": 24,
    "h": 1
   },
   "panels": []
  },
  {
   "id": 11,
   "type": "table",
   "title": "Switches",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 14,
    "w": 12,
    "h": 7
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "lab_switch_info * on(switch) group_left() lab_switch_up",
     "legendFormat": "",
     "refId": "A",
     "format": "table",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "custom": {
      "align": "auto",
      "cellOptions": {
       "type": "auto"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "showHeader": true,
    "sortBy": []
   },
   "transformations": [
    {
     "id": "organize",
     "options": {
      "excludeByName": {
       "Time": true,
       "__name__": true,
       "job": true,
       "instance": true,
       "Value": true
      },
      "renameByName": {
       "switch": "Switch",
       "version": "EOS",
       "model": "Model"
      }
     }
    }
   ]
  },
  {
   "id": 12,
   "type": "timeseries",
   "title": "Switch memory used",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 12,
    "y": 14,
    "w": 12,
    "h": 7
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "(1 - lab_switch_mem_free_bytes / lab_switch_mem_total_bytes) * 100",
     "legendFormat": "{{switch}}",
     "refId": "A",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "percent",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     },
     "min": 0
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 13,
   "type": "timeseries",
   "title": "Switch uptime",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 21,
    "w": 12,
    "h": 6
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "lab_switch_uptime_seconds",
     "legendFormat": "{{switch}}",
     "refId": "A",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "s",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 14,
   "type": "table",
   "title": "Lab nodes",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 12,
    "y": 21,
    "w": 12,
    "h": 6
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "lab_node_up",
     "legendFormat": "",
     "refId": "A",
     "format": "table",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "custom": {
      "align": "auto",
      "cellOptions": {
       "type": "auto"
      }
     }
    },
    "overrides": [
     {
      "matcher": {
       "id": "byName",
       "options": "State"
      },
      "properties": [
       {
        "id": "mappings",
        "value": [
         {
          "type": "value",
          "options": {
           "1": {
            "text": "UP",
            "color": "#2eb67d"
           },
           "0": {
            "text": "DOWN",
            "color": "#e5534b"
           }
          }
         }
        ]
       },
       {
        "id": "custom.cellOptions",
        "value": {
         "type": "color-background"
        }
       },
       {
        "id": "thresholds",
        "value": {
         "mode": "absolute",
         "steps": [
          {
           "color": "#e5534b",
           "value": null
          },
          {
           "color": "#2eb67d",
           "value": 1
          }
         ]
        }
       },
       {
        "id": "color",
        "value": {
         "mode": "thresholds"
        }
       }
      ]
     }
    ]
   },
   "options": {
    "showHeader": true,
    "sortBy": [
     {
      "displayName": "Node",
      "desc": false
     }
    ]
   },
   "transformations": [
    {
     "id": "organize",
     "options": {
      "excludeByName": {
       "Time": true,
       "__name__": true,
       "job": true,
       "instance": true
      },
      "renameByName": {
       "node": "Node",
       "Value": "State"
      }
     }
    }
   ]
  }
 ],
 "templating": {
  "list": []
 },
 "links": [
  {
   "title": "Lab dashboards",
   "type": "dashboards",
   "tags": [
    "lab"
   ],
   "asDropdown": true,
   "includeVars": true,
   "keepTime": true
  },
  {
   "title": "Topology",
   "type": "link",
   "url": "http://${__url.host}:8088",
   "targetBlank": true,
   "icon": "external link"
  }
 ]
}
EOF_FILE_7
put grafana/dashboards/02-interfaces.json <<'EOF_FILE_8'
{
 "uid": "lab-interfaces",
 "title": "Interfaces (gNMI)",
 "tags": [
  "lab",
  "gnmi"
 ],
 "timezone": "browser",
 "schemaVersion": 39,
 "version": 1,
 "refresh": "10s",
 "time": {
  "from": "now-30m",
  "to": "now"
 },
 "editable": true,
 "graphTooltip": 1,
 "style": "dark",
 "panels": [
  {
   "id": 15,
   "type": "timeseries",
   "title": "Traffic in",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 0,
    "w": 12,
    "h": 9
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "rate(gnmi_interfaces_interface_state_counters_in_octets{switch=~\"$switch\",interface_name=~\"$interface\"}[2m])*8",
     "legendFormat": "{{switch}} {{interface_name}}",
     "refId": "A",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "bps",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 16,
   "type": "timeseries",
   "title": "Traffic out",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 12,
    "y": 0,
    "w": 12,
    "h": 9
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "rate(gnmi_interfaces_interface_state_counters_out_octets{switch=~\"$switch\",interface_name=~\"$interface\"}[2m])*8",
     "legendFormat": "{{switch}} {{interface_name}}",
     "refId": "A",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "bps",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 17,
   "type": "timeseries",
   "title": "Packets in",
   "description": "Needs the switch to report in-pkts; unicast/multicast/broadcast are on the next row",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 9,
    "w": 12,
    "h": 8
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "rate(gnmi_interfaces_interface_state_counters_in_pkts{switch=~\"$switch\",interface_name=~\"$interface\"}[2m])",
     "legendFormat": "{{switch}} {{interface_name}}",
     "refId": "A",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "pps",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 18,
   "type": "timeseries",
   "title": "Unicast / multicast / broadcast in",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 12,
    "y": 9,
    "w": 12,
    "h": 8
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum by (switch)(rate(gnmi_interfaces_interface_state_counters_in_unicast_pkts{switch=~\"$switch\",interface_name=~\"$interface\"}[2m]))",
     "legendFormat": "{{switch}} unicast",
     "refId": "A",
     "format": "time_series"
    },
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum by (switch)(rate(gnmi_interfaces_interface_state_counters_in_multicast_pkts{switch=~\"$switch\",interface_name=~\"$interface\"}[2m]))",
     "legendFormat": "{{switch}} multicast",
     "refId": "B",
     "format": "time_series"
    },
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum by (switch)(rate(gnmi_interfaces_interface_state_counters_in_broadcast_pkts{switch=~\"$switch\",interface_name=~\"$interface\"}[2m]))",
     "legendFormat": "{{switch}} broadcast",
     "refId": "C",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "pps",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 19,
   "type": "timeseries",
   "title": "Errors",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 17,
    "w": 12,
    "h": 7
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "rate(gnmi_interfaces_interface_state_counters_in_errors{switch=~\"$switch\",interface_name=~\"$interface\"}[5m])",
     "legendFormat": "{{switch}} {{interface_name}} in",
     "refId": "A",
     "format": "time_series"
    },
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "rate(gnmi_interfaces_interface_state_counters_out_errors{switch=~\"$switch\",interface_name=~\"$interface\"}[5m])",
     "legendFormat": "{{switch}} {{interface_name}} out",
     "refId": "B",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "pps",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 20,
   "type": "timeseries",
   "title": "Discards",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 12,
    "y": 17,
    "w": 12,
    "h": 7
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "rate(gnmi_interfaces_interface_state_counters_in_discards{switch=~\"$switch\",interface_name=~\"$interface\"}[5m])",
     "legendFormat": "{{switch}} {{interface_name}} in",
     "refId": "A",
     "format": "time_series"
    },
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "rate(gnmi_interfaces_interface_state_counters_out_discards{switch=~\"$switch\",interface_name=~\"$interface\"}[5m])",
     "legendFormat": "{{switch}} {{interface_name}} out",
     "refId": "B",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "pps",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 21,
   "type": "table",
   "title": "Link state",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 24,
    "w": 24,
    "h": 9
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "lab_if_link_up{switch=~\"$switch\"}",
     "legendFormat": "",
     "refId": "A",
     "format": "table",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "custom": {
      "align": "auto",
      "cellOptions": {
       "type": "auto"
      }
     }
    },
    "overrides": [
     {
      "matcher": {
       "id": "byName",
       "options": "Link"
      },
      "properties": [
       {
        "id": "mappings",
        "value": [
         {
          "type": "value",
          "options": {
           "1": {
            "text": "UP",
            "color": "#2eb67d"
           },
           "0": {
            "text": "DOWN",
            "color": "#e5534b"
           }
          }
         }
        ]
       },
       {
        "id": "custom.cellOptions",
        "value": {
         "type": "color-background"
        }
       },
       {
        "id": "thresholds",
        "value": {
         "mode": "absolute",
         "steps": [
          {
           "color": "#e5534b",
           "value": null
          },
          {
           "color": "#2eb67d",
           "value": 1
          }
         ]
        }
       },
       {
        "id": "color",
        "value": {
         "mode": "thresholds"
        }
       }
      ]
     }
    ]
   },
   "options": {
    "showHeader": true,
    "sortBy": [
     {
      "displayName": "Switch",
      "desc": false
     }
    ]
   },
   "transformations": [
    {
     "id": "organize",
     "options": {
      "excludeByName": {
       "Time": true,
       "__name__": true,
       "job": true,
       "instance": true
      },
      "renameByName": {
       "switch": "Switch",
       "interface": "Interface",
       "Value": "Link"
      }
     }
    }
   ]
  }
 ],
 "templating": {
  "list": [
   {
    "name": "switch",
    "label": "Switch",
    "type": "query",
    "datasource": {
     "type": "prometheus",
     "uid": "prometheus"
    },
    "query": {
     "query": "label_values(lab_switch_up, switch)",
     "refId": "v"
    },
    "definition": "label_values(lab_switch_up, switch)",
    "includeAll": true,
    "multi": true,
    "allValue": ".*",
    "refresh": 2,
    "sort": 1,
    "current": {
     "selected": true,
     "text": "All",
     "value": "$__all"
    },
    "regex": ""
   },
   {
    "name": "interface",
    "label": "Interface",
    "type": "query",
    "datasource": {
     "type": "prometheus",
     "uid": "prometheus"
    },
    "query": {
     "query": "label_values(gnmi_interfaces_interface_state_counters_in_octets{switch=~\"$switch\"}, interface_name)",
     "refId": "v"
    },
    "definition": "label_values(gnmi_interfaces_interface_state_counters_in_octets{switch=~\"$switch\"}, interface_name)",
    "includeAll": true,
    "multi": true,
    "allValue": ".*",
    "refresh": 2,
    "sort": 1,
    "current": {
     "selected": true,
     "text": "All",
     "value": "$__all"
    },
    "regex": ""
   }
  ]
 },
 "links": [
  {
   "title": "Lab dashboards",
   "type": "dashboards",
   "tags": [
    "lab"
   ],
   "asDropdown": true,
   "includeVars": true,
   "keepTime": true
  },
  {
   "title": "Topology",
   "type": "link",
   "url": "http://${__url.host}:8088",
   "targetBlank": true,
   "icon": "external link"
  }
 ]
}
EOF_FILE_8
put grafana/dashboards/03-bgp-evpn.json <<'EOF_FILE_9'
{
 "uid": "lab-bgp-evpn",
 "title": "BGP and EVPN",
 "tags": [
  "lab",
  "bgp",
  "evpn"
 ],
 "timezone": "browser",
 "schemaVersion": 39,
 "version": 1,
 "refresh": "15s",
 "time": {
  "from": "now-30m",
  "to": "now"
 },
 "editable": true,
 "graphTooltip": 1,
 "style": "dark",
 "panels": [
  {
   "id": 22,
   "type": "stat",
   "title": "Underlay up",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum(lab_bgp_peer_up{switch=~\"$switch\",family=\"ipv4-underlay\"}) or vector(0)",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "none",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#e5534b",
        "value": null
       },
       {
        "color": "#e3b341",
        "value": 1
       },
       {
        "color": "#2eb67d",
        "value": 8
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "background",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 23,
   "type": "stat",
   "title": "Underlay down",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 4,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "count(lab_bgp_peer_up{switch=~\"$switch\",family=\"ipv4-underlay\"} == 0) or vector(0)",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "none",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#2eb67d",
        "value": null
       },
       {
        "color": "#e5534b",
        "value": 1
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "background",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 24,
   "type": "stat",
   "title": "EVPN up",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 8,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum(lab_bgp_peer_up{switch=~\"$switch\",family=\"evpn\"}) or vector(0)",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "none",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#e5534b",
        "value": null
       },
       {
        "color": "#e3b341",
        "value": 1
       },
       {
        "color": "#2eb67d",
        "value": 4
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "background",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 25,
   "type": "stat",
   "title": "EVPN down",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 12,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "count(lab_bgp_peer_up{switch=~\"$switch\",family=\"evpn\"} == 0) or vector(0)",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "none",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#2eb67d",
        "value": null
       },
       {
        "color": "#e5534b",
        "value": 1
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "background",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 26,
   "type": "stat",
   "title": "EVPN routes",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 16,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum(lab_evpn_routes{switch=~\"$switch\"})",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "none",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#4c9be8",
        "value": null
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "value",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 27,
   "type": "stat",
   "title": "Prefixes received",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 20,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum(lab_bgp_peer_prefixes_received{switch=~\"$switch\"})",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "none",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#4c9be8",
        "value": null
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "value",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 28,
   "type": "table",
   "title": "BGP sessions",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 4,
    "w": 24,
    "h": 9
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "lab_bgp_peer_up{switch=~\"$switch\"}",
     "legendFormat": "",
     "refId": "A",
     "format": "table",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "custom": {
      "align": "auto",
      "cellOptions": {
       "type": "auto"
      }
     }
    },
    "overrides": [
     {
      "matcher": {
       "id": "byName",
       "options": "Up"
      },
      "properties": [
       {
        "id": "mappings",
        "value": [
         {
          "type": "value",
          "options": {
           "1": {
            "text": "UP",
            "color": "#2eb67d"
           },
           "0": {
            "text": "DOWN",
            "color": "#e5534b"
           }
          }
         }
        ]
       },
       {
        "id": "custom.cellOptions",
        "value": {
         "type": "color-background"
        }
       },
       {
        "id": "thresholds",
        "value": {
         "mode": "absolute",
         "steps": [
          {
           "color": "#e5534b",
           "value": null
          },
          {
           "color": "#2eb67d",
           "value": 1
          }
         ]
        }
       },
       {
        "id": "color",
        "value": {
         "mode": "thresholds"
        }
       }
      ]
     }
    ]
   },
   "options": {
    "showHeader": true,
    "sortBy": [
     {
      "displayName": "Switch",
      "desc": false
     }
    ]
   },
   "transformations": [
    {
     "id": "organize",
     "options": {
      "excludeByName": {
       "Time": true,
       "__name__": true,
       "job": true,
       "instance": true,
       "vrf": true
      },
      "renameByName": {
       "switch": "Switch",
       "peer": "Neighbor",
       "asn": "Remote AS",
       "family": "Address family",
       "state": "State",
       "Value": "Up"
      }
     }
    }
   ]
  },
  {
   "id": 29,
   "type": "timeseries",
   "title": "Prefixes received per neighbor",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 13,
    "w": 12,
    "h": 8
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "lab_bgp_peer_prefixes_received{switch=~\"$switch\"}",
     "legendFormat": "{{switch}} \u2192 {{peer}} ({{family}})",
     "refId": "A",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "short",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 30,
   "type": "timeseries",
   "title": "Time in current state",
   "description": "A line that keeps dropping to zero is a flapping session",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 12,
    "y": 13,
    "w": 12,
    "h": 8
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "lab_bgp_peer_state_age_seconds{switch=~\"$switch\"}",
     "legendFormat": "{{switch}} \u2192 {{peer}}",
     "refId": "A",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "s",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 31,
   "type": "timeseries",
   "title": "BGP messages received /s",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 21,
    "w": 12,
    "h": 7
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "rate(lab_bgp_peer_messages_received_total{switch=~\"$switch\"}[2m])",
     "legendFormat": "{{switch}} \u2190 {{peer}}",
     "refId": "A",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "ops",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 32,
   "type": "timeseries",
   "title": "BGP messages sent /s",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 12,
    "y": 21,
    "w": 12,
    "h": 7
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "rate(lab_bgp_peer_messages_sent_total{switch=~\"$switch\"}[2m])",
     "legendFormat": "{{switch}} \u2192 {{peer}}",
     "refId": "A",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "ops",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 33,
   "type": "row",
   "title": "EVPN route table",
   "collapsed": false,
   "gridPos": {
    "x": 0,
    "y": 28,
    "w": 24,
    "h": 1
   },
   "panels": []
  },
  {
   "id": 34,
   "type": "timeseries",
   "title": "EVPN routes by type",
   "description": "imet = type-3 (flood list), mac-ip = type-2, ip-prefix = type-5",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 29,
    "w": 12,
    "h": 8
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "lab_evpn_routes{switch=~\"$switch\"}",
     "legendFormat": "{{switch}} {{type}}",
     "refId": "A",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "short",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 35,
   "type": "table",
   "title": "EVPN routes now",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 12,
    "y": 29,
    "w": 12,
    "h": 8
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "lab_evpn_routes{switch=~\"$switch\"}",
     "legendFormat": "",
     "refId": "A",
     "format": "table",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "custom": {
      "align": "auto",
      "cellOptions": {
       "type": "auto"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "showHeader": true,
    "sortBy": [
     {
      "displayName": "Switch",
      "desc": false
     }
    ]
   },
   "transformations": [
    {
     "id": "organize",
     "options": {
      "excludeByName": {
       "Time": true,
       "__name__": true,
       "job": true,
       "instance": true
      },
      "renameByName": {
       "switch": "Switch",
       "type": "Route type",
       "Value": "Routes"
      }
     }
    }
   ]
  }
 ],
 "templating": {
  "list": [
   {
    "name": "switch",
    "label": "Switch",
    "type": "query",
    "datasource": {
     "type": "prometheus",
     "uid": "prometheus"
    },
    "query": {
     "query": "label_values(lab_switch_up, switch)",
     "refId": "v"
    },
    "definition": "label_values(lab_switch_up, switch)",
    "includeAll": true,
    "multi": true,
    "allValue": ".*",
    "refresh": 2,
    "sort": 1,
    "current": {
     "selected": true,
     "text": "All",
     "value": "$__all"
    },
    "regex": ""
   }
  ]
 },
 "links": [
  {
   "title": "Lab dashboards",
   "type": "dashboards",
   "tags": [
    "lab"
   ],
   "asDropdown": true,
   "includeVars": true,
   "keepTime": true
  },
  {
   "title": "Topology",
   "type": "link",
   "url": "http://${__url.host}:8088",
   "targetBlank": true,
   "icon": "external link"
  }
 ]
}
EOF_FILE_9
put grafana/dashboards/04-vxlan.json <<'EOF_FILE_10'
{
 "uid": "lab-vxlan",
 "title": "VXLAN",
 "tags": [
  "lab",
  "vxlan"
 ],
 "timezone": "browser",
 "schemaVersion": 39,
 "version": 1,
 "refresh": "15s",
 "time": {
  "from": "now-30m",
  "to": "now"
 },
 "editable": true,
 "graphTooltip": 1,
 "style": "dark",
 "panels": [
  {
   "id": 36,
   "type": "stat",
   "title": "Vxlan1 up",
   "description": "Leaves only (2 expected)",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum(lab_vxlan_interface_up{switch=~\"$switch\"})",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "none",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#e5534b",
        "value": null
       },
       {
        "color": "#e3b341",
        "value": 1
       },
       {
        "color": "#2eb67d",
        "value": 2
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "background",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 37,
   "type": "stat",
   "title": "Remote VTEPs",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 4,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum(lab_vxlan_vteps{switch=~\"$switch\"})",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "none",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#e5534b",
        "value": null
       },
       {
        "color": "#2eb67d",
        "value": 1
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "background",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 38,
   "type": "stat",
   "title": "L2 VNIs",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 8,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum(lab_vxlan_vnis{switch=~\"$switch\",type=\"l2\"})",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "none",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#4c9be8",
        "value": null
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "value",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 39,
   "type": "stat",
   "title": "L3 VNIs",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 12,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum(lab_vxlan_vnis{switch=~\"$switch\",type=\"l3\"})",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "none",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#4c9be8",
        "value": null
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "value",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 40,
   "type": "stat",
   "title": "Remote MACs",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 16,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum(lab_vxlan_remote_macs{switch=~\"$switch\"})",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "none",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#4c9be8",
        "value": null
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "value",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 41,
   "type": "stat",
   "title": "Local MACs",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 20,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum(lab_mac_entries{switch=~\"$switch\"})",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "none",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#4c9be8",
        "value": null
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "value",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 42,
   "type": "table",
   "title": "VNI bindings",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 4,
    "w": 12,
    "h": 8
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "lab_vxlan_vni_info{switch=~\"$switch\"}",
     "legendFormat": "",
     "refId": "A",
     "format": "table",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "custom": {
      "align": "auto",
      "cellOptions": {
       "type": "auto"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "showHeader": true,
    "sortBy": [
     {
      "displayName": "Switch",
      "desc": false
     }
    ]
   },
   "transformations": [
    {
     "id": "organize",
     "options": {
      "excludeByName": {
       "Time": true,
       "__name__": true,
       "job": true,
       "instance": true,
       "Value": true
      },
      "renameByName": {
       "switch": "Switch",
       "vni": "VNI",
       "type": "Type",
       "vlan": "VLAN",
       "vrf": "VRF"
      }
     }
    }
   ]
  },
  {
   "id": 43,
   "type": "table",
   "title": "Remote VTEPs",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 12,
    "y": 4,
    "w": 12,
    "h": 8
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "lab_vxlan_vtep_info{switch=~\"$switch\"}",
     "legendFormat": "",
     "refId": "A",
     "format": "table",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "custom": {
      "align": "auto",
      "cellOptions": {
       "type": "auto"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "showHeader": true,
    "sortBy": [
     {
      "displayName": "Seen by",
      "desc": false
     }
    ]
   },
   "transformations": [
    {
     "id": "organize",
     "options": {
      "excludeByName": {
       "Time": true,
       "__name__": true,
       "job": true,
       "instance": true,
       "Value": true
      },
      "renameByName": {
       "switch": "Seen by",
       "vtep": "VTEP address"
      }
     }
    }
   ]
  },
  {
   "id": 44,
   "type": "timeseries",
   "title": "Remote MACs learned (EVPN type-2)",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 12,
    "w": 12,
    "h": 8
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "lab_vxlan_remote_macs{switch=~\"$switch\"}",
     "legendFormat": "{{switch}}",
     "refId": "A",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "short",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 45,
   "type": "timeseries",
   "title": "MAC table size",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 12,
    "y": 12,
    "w": 12,
    "h": 8
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "lab_mac_entries{switch=~\"$switch\"}",
     "legendFormat": "{{switch}}",
     "refId": "A",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "short",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 46,
   "type": "timeseries",
   "title": "VTEP count over time",
   "description": "A drop means a tunnel endpoint disappeared from the fabric",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 20,
    "w": 12,
    "h": 7
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "lab_vxlan_vteps{switch=~\"$switch\"}",
     "legendFormat": "{{switch}}",
     "refId": "A",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "short",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 47,
   "type": "timeseries",
   "title": "Vxlan1 state",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 12,
    "y": 20,
    "w": 12,
    "h": 7
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "lab_vxlan_interface_up{switch=~\"$switch\"}",
     "legendFormat": "{{switch}}",
     "refId": "A",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "short",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     },
     "min": 0
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  }
 ],
 "templating": {
  "list": [
   {
    "name": "switch",
    "label": "Switch",
    "type": "query",
    "datasource": {
     "type": "prometheus",
     "uid": "prometheus"
    },
    "query": {
     "query": "label_values(lab_switch_up, switch)",
     "refId": "v"
    },
    "definition": "label_values(lab_switch_up, switch)",
    "includeAll": true,
    "multi": true,
    "allValue": ".*",
    "refresh": 2,
    "sort": 1,
    "current": {
     "selected": true,
     "text": "All",
     "value": "$__all"
    },
    "regex": ""
   }
  ]
 },
 "links": [
  {
   "title": "Lab dashboards",
   "type": "dashboards",
   "tags": [
    "lab"
   ],
   "asDropdown": true,
   "includeVars": true,
   "keepTime": true
  },
  {
   "title": "Topology",
   "type": "link",
   "url": "http://${__url.host}:8088",
   "targetBlank": true,
   "icon": "external link"
  }
 ]
}
EOF_FILE_10
put grafana/dashboards/05-firewall.json <<'EOF_FILE_11'
{
 "uid": "lab-firewall",
 "title": "Core Firewall",
 "tags": [
  "lab",
  "firewall"
 ],
 "timezone": "browser",
 "schemaVersion": 39,
 "version": 1,
 "refresh": "15s",
 "time": {
  "from": "now-30m",
  "to": "now"
 },
 "editable": true,
 "graphTooltip": 1,
 "style": "dark",
 "panels": [
  {
   "id": 48,
   "type": "stat",
   "title": "Allowed /s",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum(rate(lab_fw_rule_packets_total{verdict=\"accept\"}[2m]))",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "pps",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#2eb67d",
        "value": null
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "value",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 49,
   "type": "stat",
   "title": "Dropped /s",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 4,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum(rate(lab_fw_rule_packets_total{verdict=\"drop\"}[2m]))",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "pps",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#2eb67d",
        "value": null
       },
       {
        "color": "#e3b341",
        "value": 5
       },
       {
        "color": "#e5534b",
        "value": 50
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "value",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 50,
   "type": "stat",
   "title": "Connections",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 8,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "lab_fw_conntrack_entries",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "none",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#4c9be8",
        "value": null
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "value",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 51,
   "type": "stat",
   "title": "Conntrack used",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 12,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "lab_fw_conntrack_entries / lab_fw_conntrack_max * 100",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "percent",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#2eb67d",
        "value": null
       },
       {
        "color": "#e3b341",
        "value": 70
       },
       {
        "color": "#e5534b",
        "value": 90
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "background",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 52,
   "type": "stat",
   "title": "Inside link (eth1)",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 16,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "rate(lab_fw_if_rx_bytes_total{iface=\"eth1\"}[2m]) * 8",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "bps",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#4c9be8",
        "value": null
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "value",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 53,
   "type": "stat",
   "title": "Outside link (eth2)",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 20,
    "y": 0,
    "w": 4,
    "h": 4
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "rate(lab_fw_if_rx_bytes_total{iface=\"eth2\"}[2m]) * 8",
     "legendFormat": "",
     "refId": "A",
     "format": "time_series",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "bps",
     "mappings": [],
     "color": {
      "mode": "thresholds"
     },
     "thresholds": {
      "mode": "absolute",
      "steps": [
       {
        "color": "#4c9be8",
        "value": null
       }
      ]
     }
    },
    "overrides": []
   },
   "options": {
    "reduceOptions": {
     "calcs": [
      "lastNotNull"
     ],
     "fields": "",
     "values": false
    },
    "colorMode": "value",
    "graphMode": "none",
    "textMode": "value",
    "justifyMode": "center"
   }
  },
  {
   "id": 54,
   "type": "timeseries",
   "title": "Packets per rule",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 4,
    "w": 12,
    "h": 9
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum by (rule, verdict)(rate(lab_fw_rule_packets_total[2m]))",
     "legendFormat": "{{rule}} ({{verdict}})",
     "refId": "A",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "pps",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 55,
   "type": "timeseries",
   "title": "Bytes per rule",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 12,
    "y": 4,
    "w": 12,
    "h": 9
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "sum by (rule, verdict)(rate(lab_fw_rule_bytes_total[2m])) * 8",
     "legendFormat": "{{rule}} ({{verdict}})",
     "refId": "A",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "bps",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 56,
   "type": "table",
   "title": "Rule counters (since boot)",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 13,
    "w": 12,
    "h": 8
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "lab_fw_rule_packets_total",
     "legendFormat": "",
     "refId": "A",
     "format": "table",
     "instant": true,
     "range": false
    }
   ],
   "fieldConfig": {
    "defaults": {
     "custom": {
      "align": "auto",
      "cellOptions": {
       "type": "auto"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "showHeader": true,
    "sortBy": [
     {
      "displayName": "Rule",
      "desc": false
     }
    ]
   },
   "transformations": [
    {
     "id": "organize",
     "options": {
      "excludeByName": {
       "Time": true,
       "__name__": true,
       "job": true,
       "instance": true,
       "order": true
      },
      "renameByName": {
       "rule": "Rule",
       "verdict": "Verdict",
       "Value": "Packets"
      }
     }
    }
   ]
  },
  {
   "id": 57,
   "type": "timeseries",
   "title": "Interface throughput",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 12,
    "y": 13,
    "w": 12,
    "h": 8
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "rate(lab_fw_if_rx_bytes_total[2m]) * 8",
     "legendFormat": "{{iface}} rx",
     "refId": "A",
     "format": "time_series"
    },
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "rate(lab_fw_if_tx_bytes_total[2m]) * 8",
     "legendFormat": "{{iface}} tx",
     "refId": "B",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "bps",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 58,
   "type": "timeseries",
   "title": "Interface receive drops",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 0,
    "y": 21,
    "w": 12,
    "h": 6
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "rate(lab_fw_if_rx_drops_total[2m])",
     "legendFormat": "{{iface}}",
     "refId": "A",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "pps",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  },
  {
   "id": 59,
   "type": "timeseries",
   "title": "Tracked connections",
   "description": "",
   "datasource": {
    "type": "prometheus",
    "uid": "prometheus"
   },
   "gridPos": {
    "x": 12,
    "y": 21,
    "w": 12,
    "h": 6
   },
   "targets": [
    {
     "datasource": {
      "type": "prometheus",
      "uid": "prometheus"
     },
     "expr": "lab_fw_conntrack_entries",
     "legendFormat": "connections",
     "refId": "A",
     "format": "time_series"
    }
   ],
   "fieldConfig": {
    "defaults": {
     "unit": "short",
     "custom": {
      "lineWidth": 2,
      "fillOpacity": 12,
      "showPoints": "never",
      "spanNulls": true,
      "stacking": {
       "mode": "none"
      }
     }
    },
    "overrides": []
   },
   "options": {
    "legend": {
     "displayMode": "table",
     "placement": "bottom",
     "calcs": [
      "lastNotNull",
      "max"
     ]
    },
    "tooltip": {
     "mode": "multi",
     "sort": "desc"
    }
   }
  }
 ],
 "templating": {
  "list": []
 },
 "links": [
  {
   "title": "Lab dashboards",
   "type": "dashboards",
   "tags": [
    "lab"
   ],
   "asDropdown": true,
   "includeVars": true,
   "keepTime": true
  },
  {
   "title": "Topology",
   "type": "link",
   "url": "http://${__url.host}:8088",
   "targetBlank": true,
   "icon": "external link"
  }
 ]
}
EOF_FILE_11

}

ensure_env(){
  touch "$ENVF"; chmod 600 "$ENVF"
  if ! grep -q '^GRAFANA_PASSWORD=' "$ENVF"; then
    echo "GRAFANA_PASSWORD=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20)" >> "$ENVF"
    say "Generated a Grafana admin password in $ENVF"
  fi
}

cmd_enable(){
  [[ -f "$FABRIC" ]] || die "$FABRIC missing. Run ./lab.sh files first."
  if grep -q 'custom_structured_configuration_management_api_gnmi' "$FABRIC"; then
    say "gNMI already enabled in the AVD data"; return 1
  fi
  cat >> "$FABRIC" <<'YML'

# gNMI streaming telemetry (added by telemetry.sh)
custom_structured_configuration_management_api_gnmi:
  transport:
    grpc:
      - name: MGMT
        vrf: MGMT
YML
  say "Added gNMI to the AVD data. Switches get it on the next ./lab.sh build && ./lab.sh deploy"
  return 0
}

cmd_start(){
  ensure_env
  write_files
  if command -v firewall-cmd >/dev/null 2>&1 && sudo firewall-cmd --state >/dev/null 2>&1; then
    sudo firewall-cmd --permanent --add-port=3000/tcp --add-port=9090/tcp >/dev/null && sudo firewall-cmd --reload >/dev/null || true
  fi
  local changed=0
  cmd_enable && changed=1 || true
  if (( changed )) && "${D[@]}" ps --format '{{.Names}}' | grep -q '^clab-lab-leaf1$'; then
    say "Lab is running, pushing the gNMI config to the switches"
    ( cd "$LAB_HOME" && ./lab.sh build && ./lab.sh deploy ) || warn "Deploy failed. Run ./lab.sh build && ./lab.sh deploy by hand, telemetry will start working after that."
  fi
  say "Starting the stack (first run pulls images and builds the exporter)"
  dc up -d --build
  echo
  cmd_status
  local ip; ip=$(hostname -I | awk '{print $1}')
  echo; say "Grafana:  http://$ip:3000   (admin / password in $ENVF)"
  say "Check the chain any time with: ./telemetry.sh check"
}

cmd_status(){ dc ps; }
cmd_logs(){ dc logs --tail=60 "${@}"; }
cmd_stop(){ dc down; }
cmd_reset(){ dc down -v; say "Stack removed, history deleted."; }

cmd_check(){
  local ok=1 line
  chk(){ if "$@" >/dev/null 2>&1; then echo "  ${G}ok${N}    $DESC"; else echo "  ${R}FAIL${N}  $DESC"; ok=0; fi; }
  say "Chain: switch gNMI -> gnmic -> Prometheus -> Grafana"
  for p in "spine1 172.20.20.11" "spine2 172.20.20.12" "leaf1 172.20.20.21" "leaf2 172.20.20.22"; do
    set -- $p; DESC="$1 gNMI port 6030 open"; chk timeout 3 bash -c "echo > /dev/tcp/$2/6030"
  done
  DESC="exporter serving /metrics";            chk curl -sf localhost:9805/metrics
  DESC="gnmic serving /metrics";               chk curl -sf localhost:9804/metrics
  DESC="Prometheus ready";                     chk curl -sf localhost:9090/-/ready
  DESC="Grafana healthy";                      chk curl -sf localhost:3000/api/health
  n=$(curl -sf 'localhost:9090/api/v1/query?query=count(up==1)' | python3 -c 'import sys,json;print(json.load(sys.stdin)["data"]["result"][0]["value"][1])' 2>/dev/null || echo 0)
  echo "  scrape targets up: $n of 3 expected"
  g=$(curl -sf 'localhost:9090/api/v1/query?query=count(gnmi_interfaces_interface_state_counters_in_octets)' | python3 -c 'import sys,json;r=json.load(sys.stdin)["data"]["result"];print(r[0]["value"][1] if r else 0)' 2>/dev/null || echo 0)
  echo "  gNMI interface series: $g"
  if [[ "$g" == 0 ]]; then
    warn "No gNMI data yet. Usual causes:"
    echo "     1. Switches do not have gNMI yet: ./lab.sh build && ./lab.sh deploy"
    echo "     2. gnmic cannot subscribe: ./telemetry.sh logs gnmic"
    echo "     3. cEOS needs a moment after deploy, wait a minute and run check again"
    echo "     The BGP, EVPN, VXLAN and firewall dashboards do not depend on gNMI and work already."
  fi
  (( ok )) || return 1
}

case "${1:-help}" in
  start) cmd_start ;;
  enable) cmd_enable || true ;;
  check) cmd_check ;;
  status) cmd_status ;;
  logs) shift; cmd_logs "$@" ;;
  stop) cmd_stop ;;
  reset) cmd_reset ;;
  *) sed -n '2,12p' "$0" ;;
esac
