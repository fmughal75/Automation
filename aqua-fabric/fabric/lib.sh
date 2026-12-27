# Shared by ztp.sh and fabric.sh. Sourced, not run.
set -Eeuo pipefail
LAB_HOME="${LAB_HOME:-$HOME/lab}"
FAB="$LAB_HOME/fabric"; DATA="$FAB/data"; CHG="$FAB/changes"
TOPO="$LAB_HOME/clab/topology.clab.yml"
AVD_IMG="lab-avd:${AVD_VERSION:-5.7.2}"
EDIT_IMG=lab-fabric-edit:1.0
G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; N=$'\033[0m'
[ -t 1 ] || { G=; Y=; R=; N=; }
say()  { echo "${G}==>${N} $*"; }
warn() { echo "${Y}!!${N}  $*" >&2; }
die()  { echo "${R}xx${N}  $*" >&2; exit 1; }
trap 'echo "${R}xx${N}  stopped at line $LINENO of ${BASH_SOURCE[0]##*/}: $BASH_COMMAND" >&2' ERR

[ "$(id -u)" -ne 0 ] || [ "${AQUA_ALLOW_ROOT:-}" = 1 ] || die "Run as your normal lab user, not root."
docker info >/dev/null 2>&1 || die "Cannot talk to Docker as $(id -un)."
CLAB="${CLAB_BIN:-containerlab}"; CLAB_IMG="${CLAB_IMG:-ghcr.io/srl-labs/clab:0.83.0}"
clab_new() { local v; v=$("$CLAB" version 2>/dev/null | awk '/version:/{print $2; exit}' || true); [ -n "$v" ] && [ "$(printf '%s\n0.77.0\n' "$v" | sort -V | head -1)" = 0.77.0 ]; }
clab() { # changing a running lab needs containerlab 0.77. With an older one on the server, use the official container image, which needs no install
  if clab_new; then   # it changes networking, so it needs root: sudo unless this user is in clab_admins
    if [ "$(id -u)" -eq 0 ] || id -nG | grep -qw clab_admins; then "$CLAB" "$@"; else sudo "$CLAB" "$@"; fi
  else
    docker run --rm --privileged --network host --pid host -v /var/run/docker.sock:/var/run/docker.sock -v /var/run/netns:/var/run/netns -v /etc/hosts:/etc/hosts -v /var/lib/docker/containers:/var/lib/docker/containers \
      -v "$LAB_HOME:$LAB_HOME" -w "$LAB_HOME/clab" "$CLAB_IMG" containerlab "$@"; fi; }

lock() { mkdir -p "$FAB"; exec 9>"$FAB/.lock"; flock -n 9 || die "Another change is running. Try again when it's done."; }

audit() { # audit <who> <what> <result> <detail>
  mkdir -p "$CHG"
  python3 - "$CHG/audit.jsonl" "$@" <<'PY'
import json,sys,time
p,who,what,res,det=sys.argv[1:6]
open(p,"a").write(json.dumps({"t":time.strftime("%Y-%m-%d %H:%M:%S"),"who":who,"what":what,"result":res,"detail":det[:500]})+"\n")
PY
}

# every file a change may touch, relative to LAB_HOME
SOURCES="avd/inventory/inventory.yml avd/inventory/group_vars avd/anta/inventory.yml avd/inventory/intended clab/topology.clab.yml clab/aqua-routes.txt telemetry/gnmic/gnmic.yml"
snapshot() { # snapshot <dir>
  mkdir -p "$1"; local f=()
  for s in $SOURCES; do [ -e "$LAB_HOME/$s" ] && f+=("$s"); done
  ( umask 077; tar czf "$1/before.tgz" -C "$LAB_HOME" "${f[@]}" ); tar tzf "$1/before.tgz" >/dev/null || die "The backup could not be read back. Nothing was changed."
}
restore() { # restore <dir>: puts contents back from the backup. Keeps each file's inode, because some are mounted into containers
  python3 - "$1/before.tgz" "$LAB_HOME" <<'PY'
import os,sys,tarfile
src,home=sys.argv[1:]
with tarfile.open(src) as t:
    names=set()
    for m in t.getmembers():
        if not m.isfile(): continue
        names.add(m.name); p=os.path.join(home,m.name); new=t.extractfile(m).read()
        os.makedirs(os.path.dirname(p),exist_ok=True)
        if not os.path.exists(p) or open(p,"rb").read()!=new: open(p,"wb").write(new)
if "clab/aqua-routes.txt" not in names and os.path.exists(home+"/clab/aqua-routes.txt"): open(home+"/clab/aqua-routes.txt","w").close()
# configs that were built for a switch which didn't exist at backup time
d="avd/inventory/intended/configs"
if any(n.startswith(d+"/") for n in names):
    for f in os.listdir(os.path.join(home,d)):
        if f.endswith(".cfg") and d+"/"+f not in names: os.remove(os.path.join(home,d,f))
PY
}

edit() { # edit <fabric_edit.py arguments>: prints its JSON, fails if it refused
  local m=(-v "$LAB_HOME/avd:/lab/avd" -v "$LAB_HOME/clab:/lab/clab")
  [ -d "$LAB_HOME/telemetry/gnmic" ] && m+=(-v "$LAB_HOME/telemetry/gnmic:/lab/gnmic")
  docker run --rm --network none --user "$(id -u):$(id -g)" "${m[@]}" -v "$FAB/edit/fabric_edit.py:/fabric_edit.py:ro" "$EDIT_IMG" python3 /fabric_edit.py "$@"
}
jget() { python3 -c 'import json,sys
d=json.load(sys.stdin)
for k in sys.argv[1].split("."): d=d[int(k)] if isinstance(d,list) else d.get(k)
print("" if d is None else d)' "$1"; }

avd() { docker run --rm --network host --user "$(id -u):$(id -g)" -e ANSIBLE_HOME=/tmp/.ansible -v "$LAB_HOME/avd:/work" -w /work "$AVD_IMG" "$@"; }
CFG="$LAB_HOME/avd/inventory/intended/configs"
build() { avd ansible-playbook playbooks/build.yml > "$1" 2>&1 || { tail -30 "$1" >&2; die "The AVD build failed. The full output is in $1"; }; }
deploy() { # deploy <log> <hosts, comma separated>
  avd ansible-playbook playbooks/deploy.yml --limit "$2" > "$1" 2>&1 || { tail -30 "$1" >&2; return 1; }; }
in_sync() { # in_sync <log> <hosts>: does the switch run exactly what AVD built?
  avd ansible-playbook playbooks/deploy.yml --limit "$2" --check --diff > "$1" 2>&1 || return 1
  python3 - "$1" "$2" <<'PY'
import re,sys
t=re.sub(r"\x1b\[[0-9;]*m","",open(sys.argv[1]).read()); want=set(sys.argv[2].split(","))
r={m[1]:m[2] for m in re.finditer(r"^(\S+)\s+: (ok=.*)$",t,re.M)}
sys.exit(0 if want<=set(r) and all("changed=0 " in r[h] and "unreachable=0" in r[h] and "failed=0" in r[h] for h in want) else 1)
PY
}

eos() { docker exec "clab-lab-$1" FastCli -p 15 -c "$2"; }
evpn_up() { # how many EVPN neighbours are up on this switch
  { eos "$1" "show bgp evpn summary | json" 2>/dev/null || true; } | python3 -c 'import json,sys
try: p=json.load(sys.stdin)["vrfs"]["default"]["peers"]
except Exception: print(0); raise SystemExit
print(sum(1 for x in p.values() if x.get("peerState")=="Established"))'; }
wait_evpn() { # wait_evpn <switch> <count> <seconds>
  local t=$((SECONDS + $3)); while [ "$SECONDS" -lt "$t" ]; do [ "$(evpn_up "$1")" -ge "$2" ] && return 0; sleep "${AQUA_POLL:-5}"; done; return 1; }

tag_set() { # tag_set <address> <number, or "" to remove>: the security tag of a lab host. A host without one is dropped by the firewall
  local f="$LAB_HOME/idp/sgt-map"; [ -s "$f" ] || { warn "There is no tag list at $f"; return 1; }
  python3 - "$f" "$1" "${2:-}" <<'PY' || return 0
import sys
p,ip,t=sys.argv[1:]; m=dict(x.strip().split("=") for x in open(p).read().strip().split(",") if "=" in x); o=dict(m)
if t: m[ip]=str(int(t))
else: m.pop(ip,None)
if m==o or not m: sys.exit(1)
open(p,"w").write(",".join("%s=%s"%x for x in m.items())+"\n")
PY
  docker restart lab-radius >/dev/null || { warn "The tag server lab-radius didn't restart"; return 1; }; }
tag_get() { python3 - "$LAB_HOME/idp/sgt-map" "$1" <<'PY' 2>/dev/null || true
import sys
print(dict(x.strip().split("=") for x in open(sys.argv[1]).read().strip().split(",") if "=" in x).get(sys.argv[2],""))
PY
}
extra_routes() { # the firewall's routes back to subnets that were added later
  [ -s "$LAB_HOME/clab/aqua-routes.txt" ] || return 0; local n c
  while read -r n c; do docker exec "clab-lab-$n" sh -c "$c" </dev/null || warn "$n didn't take: $c"; done < "$LAB_HOME/clab/aqua-routes.txt"; }

ids() { docker ps -a --filter "label=containerlab=lab" --format '{{.Names}} {{.ID}}' | sort; }

apply_topo() { # apply_topo <added nodes> <restarted nodes> <deleted nodes>, comma separated or "": refuses any other effect
  local plan="$CHG/plan.json"; mkdir -p "$CHG"
  clab deploy -t "$TOPO" --dry-run --format json > "$plan" 2>"$plan.log" || { tail -5 "$plan.log" >&2; die "containerlab could not plan the change."; }
  python3 - "$plan" "$1" "$2" "$3" <<'PY' || die "Nothing was changed on the running lab."
import json,sys
t=open(sys.argv[1]).read(); p=json.loads(t[t.index("{"):])
want={"added-nodes":sys.argv[2],"restarted-nodes":sys.argv[3],"deleted-nodes":sys.argv[4]}
bad=[]
for k,v in p.items():
    if k in("added-nodes","restarted-nodes","deleted-nodes","recreated-nodes","started-nodes"):
        extra=set(v or [])-set(filter(None,want.get(k,"").split(",")))
        if extra: bad.append("%s: %s"%(k.replace("-"," "),", ".join(sorted(extra))))
if p.get("deployed-lab"): bad.append("it would deploy the whole lab from scratch (is the lab running?)")
hint=sorted(set(p.get("restarted-nodes") or [])-set(filter(None,want["restarted-nodes"].split(","))))
if hint: bad.append("a plain docker restart removes a switch's cables, so first run: "+"; ".join("./ztp.sh repair "+h for h in hint))
if bad: print("xx  containerlab would do more than this step should: "+"; ".join(bad),file=sys.stderr); sys.exit(1)
PY
  clab deploy -t "$TOPO" > "$plan.log" 2>&1 || { tail -15 "$plan.log" >&2; return 1; }
}

ops_was=0
ops_pause() { # the ops agent restarts stopped containers every 10 s, which would collide with a planned restart
  if [ -f "$LAB_HOME/console/console.pid" ] && kill -0 "$(cat "$LAB_HOME/console/console.pid")" 2>/dev/null; then
    ops_was=1; say "Pausing the dashboard and its ops agent while containers restart"; "$LAB_HOME/console.sh" gui-stop >/dev/null; fi; }
ops_resume() { if [ "$ops_was" = 1 ]; then ops_was=0; if "$LAB_HOME/console.sh" gui-start >/dev/null 2>&1 9>&-; then say "Dashboard is back"; else warn "Start the dashboard by hand: ./console.sh gui-start"; fi; fi; }
