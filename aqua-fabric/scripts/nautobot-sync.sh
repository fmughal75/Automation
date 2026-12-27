#!/usr/bin/env bash
# nautobot-sync.sh - load the lab devices into Nautobot (inventory only, AVD still pushes the configs)
#
#   ./nautobot-sync.sh            create or update everything from ~/lab/avd/inventory/inventory.yml
#   ./nautobot-sync.sh check      show what Nautobot has now
#
# Creates: location type and location "Lab", manufacturer Arista, platform arista_eos, device type cEOS,
# roles (spine, leaf), prefix 172.20.20.0/24, then each device with a Management0 interface and its management IP.
# Safe to run again. It never deletes anything.
# Needs: Nautobot up on port 8080 (./lab.sh nautobot), python3 on this machine. No extra packages.
set -Eeuo pipefail
[ "$(id -u)" -ne 0 ] || { echo "Run this as your normal user, not root." >&2; exit 1; }
LAB_HOME="${LAB_HOME:-$HOME/lab}"
ENV_FILE="$LAB_HOME/.env"
INV="${INVENTORY:-$LAB_HOME/avd/inventory/inventory.yml}"
export NB_URL="${NB_URL:-http://127.0.0.1:8080}"
[ -f "$ENV_FILE" ] || { echo "No $ENV_FILE. Run ./lab.sh nautobot first." >&2; exit 1; }
[ -f "$INV" ] || { echo "No inventory at $INV" >&2; exit 1; }
NB_TOKEN="$(sed -n 's/^NAUTOBOT_API_TOKEN=//p' "$ENV_FILE" | head -1 | tr -d '"'"'")"
[ -n "$NB_TOKEN" ] || { echo "NAUTOBOT_API_TOKEN is not in $ENV_FILE" >&2; exit 1; }
export NB_TOKEN INV
command -v python3 >/dev/null || { echo "python3 is needed" >&2; exit 1; }

python3 -I - "${1:-sync}" <<'PY'
import json, os, re, sys, time, urllib.request, urllib.error, urllib.parse

URL, TOKEN, INV = os.environ["NB_URL"].rstrip("/"), os.environ["NB_TOKEN"], os.environ["INV"]
MODE = sys.argv[1]

def call(method, path, body=None):
    req = urllib.request.Request(URL + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Token " + TOKEN, "Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            t = r.read()
            return json.loads(t) if t else {}
    except urllib.error.HTTPError as e:
        raise SystemExit("Nautobot said %s for %s %s:\n%s" % (e.code, method, path, e.read().decode()[:600]))
    except urllib.error.URLError as e:
        raise SystemExit("Cannot reach Nautobot at %s (%s). Is it up? ./lab.sh nautobot" % (URL, e.reason))

def find(path, **q):
    r = call("GET", path + "?" + urllib.parse.urlencode(dict(q, limit=2)))
    return (r.get("results") or [None])[0]

def ensure(path, label, key, body, **extra_lookup):
    cur = find(path, **{key: body[key]}, **extra_lookup)
    if cur:
        print("  have   %s" % label); return cur
    r = call("POST", path, body)
    print("  made   %s" % label); return r

def status(name="Active"):
    s = find("/api/extras/statuses/", name=name)
    if not s: raise SystemExit("Nautobot has no status called %s" % name)
    return {"id": s["id"]}

# ---- read the inventory (plain text, no yaml library) ----
hosts, group_of, grp = {}, {}, None
for ln in open(INV):
    m = re.match(r"^\s{12}(\w+):\s*$", ln)           # DC1_SPINES: / DC1_LEAFS:
    if m: grp = m.group(1)
    m = re.match(r"^\s+(\w[\w-]*):\s*\{ansible_host:\s*([\d.]+)\}", ln)
    if m:
        hosts[m.group(1)] = m.group(2); group_of[m.group(1)] = grp
if not hosts: raise SystemExit("Found no hosts in " + INV)

if MODE == "check":
    for d in call("GET", "/api/dcim/devices/?limit=100")["results"]:
        print("  %-8s %-8s %s" % (d["name"], (d.get("role") or {}).get("display", "?"), (d.get("primary_ip4") or {}).get("display", "no primary IP")))
    sys.exit(0)

# ---- wait for the API ----
for i in range(30):
    try:
        urllib.request.urlopen(urllib.request.Request(URL + "/api/status/", headers={"Authorization": "Token " + TOKEN}), timeout=10); break
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise SystemExit("Nautobot refused the API token from .env (NAUTOBOT_API_TOKEN). If Nautobot was first started with a different .env, the token in the database is the old one.")
        if e.code < 500: break
    except (urllib.error.URLError, OSError):
        if i == 0: print("Waiting for Nautobot to answer (up to 2.5 minutes)")
    if i == 29: raise SystemExit("Nautobot is not answering at %s. Check: docker ps | grep nautobot" % URL)
    time.sleep(5)

print("Nautobot objects")
active = status("Active")
ltype = ensure("/api/dcim/location-types/", "location type Lab", "name", {"name": "Lab", "content_types": ["dcim.device"]})
loc = ensure("/api/dcim/locations/", "location Lab", "name", {"name": "Lab", "location_type": {"id": ltype["id"]}, "status": active})
mfr = ensure("/api/dcim/manufacturers/", "manufacturer Arista", "name", {"name": "Arista"})
ensure("/api/dcim/platforms/", "platform arista_eos", "name", {"name": "arista_eos", "manufacturer": {"id": mfr["id"]}, "network_driver": "arista_eos"})
dtype = ensure("/api/dcim/device-types/", "device type cEOS", "model", {"model": "cEOS", "manufacturer": {"id": mfr["id"]}})
roles = {}
for r in sorted(set(group_of.values())):
    n = "spine" if "SPINE" in (r or "") else "leaf"
    roles[r] = ensure("/api/extras/roles/", "role " + n, "name", {"name": n, "content_types": ["dcim.device"]})
ns = find("/api/ipam/namespaces/", name="Global")
prefix_ok = True
try:
    if ns:
        ensure("/api/ipam/prefixes/", "prefix 172.20.20.0/24", "prefix", {"prefix": "172.20.20.0/24", "namespace": {"id": ns["id"]}, "status": active})
except SystemExit as e:
    prefix_ok = False; print("  warn   prefix not created:", str(e).splitlines()[0])

print("Devices")
for name, ip in hosts.items():
    dev = find("/api/dcim/devices/", name=name)
    if dev: print("  have   device %s" % name)
    else:
        dev = call("POST", "/api/dcim/devices/", {"name": name, "role": {"id": roles[group_of[name]]["id"]}, "device_type": {"id": dtype["id"]},
                   "location": {"id": loc["id"]}, "status": active})
        print("  made   device %s" % name)
    try:   # management interface and IP: nice to have, so a problem here is a warning, not a stop
        itf = find("/api/dcim/interfaces/", device_id=dev["id"], name="Management0")
        if not itf:
            itf = call("POST", "/api/dcim/interfaces/", {"device": {"id": dev["id"]}, "name": "Management0", "type": "virtual", "status": active})
            print("  made   %s Management0" % name)
        ipo = find("/api/ipam/ip-addresses/", address=ip + "/24")
        if not ipo:
            ipo = call("POST", "/api/ipam/ip-addresses/", {"address": ip + "/24", "status": active, "type": "host",
                       "namespace": {"id": ns["id"]} if ns else None, "dns_name": name} if ns else {"address": ip + "/24", "status": active})
            print("  made   %s %s" % (name, ip))
        if not find("/api/ipam/ip-address-to-interface/", ip_address=ipo["id"], interface=itf["id"]):
            call("POST", "/api/ipam/ip-address-to-interface/", {"ip_address": {"id": ipo["id"]}, "interface": {"id": itf["id"]}})
        if not (dev.get("primary_ip4") or {}).get("id"):
            call("PATCH", "/api/dcim/devices/%s/" % dev["id"], {"primary_ip4": {"id": ipo["id"]}})
            print("  set    %s primary IP %s" % (name, ip))
    except SystemExit as e:
        print("  warn   %s: interface or IP step failed:\n         %s" % (name, str(e).replace("\n", "\n         ")))
print("\nDone. Look at it: %s/dcim/devices/" % URL.replace("127.0.0.1", "<this VM>"))
PY
