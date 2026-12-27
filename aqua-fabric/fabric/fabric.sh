#!/usr/bin/env bash
# fabric.sh - change AQUA Fabric safely. The dashboard's Provision page calls this, and you can use it by hand.
#   ./fabric.sh show                                  what there is now, as JSON
#   ./fabric.sh plan vlan-add 120 CAMERAS --gateway 10.10.20.1/24     preview: changes nothing, prints an id
#               also: vlan-del 120 | subnet-add 120 10.10.21.1/24 | subnet-del 120 10.10.21.0/24
#                     port-set leaf1 Ethernet5 120 cam1 | port-clear cam1 | switch-add leaf3 | switch-del leaf3
#   ./fabric.sh apply <id>                            do what the preview showed, test it, roll back by itself if a test fails
#   ./fabric.sh rollback <id>                         take a finished change back
#   ./fabric.sh routes                                after a restart of the lab: the firewall's routes to added subnets
#   ./fabric.sh tag 10.10.10.13 20                    give a lab host its security tag, or take it away with  tag 10.10.10.13 none
#   ./fabric.sh status <id>  |  ./fabric.sh log       one change, or the last 20 lines of who did what
cd "$(dirname "$(readlink -f "$0")")" || exit 1; export LAB_HOME="${LAB_HOME:-$(dirname "$PWD")}"; . ./lib.sh
WHO="${AQUA_WHO:-$(id -un)}"; [[ "$WHO" =~ ^[A-Za-z0-9._@\\-]{1,64}$ ]] || die "Not a valid user name."; export AQUA_WHO="$WHO"

src_hash() { ( cd "$LAB_HOME" || exit 1; { find avd/inventory/inventory.yml avd/inventory/group_vars avd/anta/inventory.yml clab/topology.clab.yml clab/aqua-routes.txt telemetry/gnmic/gnmic.yml -type f -size +0 2>/dev/null || true; } | sort | xargs sha256sum | sha256sum | cut -d' ' -f1 ); }
st() { # st <dir> key=value ...   (key+=value adds a line to a list)
  python3 - "$@" <<'PY'
import json,os,sys,time
p=sys.argv[1]+"/state.json"; d=json.load(open(p)) if os.path.exists(p) else {}
for a in sys.argv[2:]:
    k,_,v=a.partition("=")
    if k.endswith("+"): d.setdefault(k[:-1],[]).append(v)
    else: d[k]=v
d["t"]=time.strftime("%Y-%m-%d %H:%M:%S"); open(p+".new","w").write(json.dumps(d,indent=1)); os.replace(p+".new",p)
PY
}
get() { python3 -c 'import json,sys;v=json.load(open(sys.argv[1]+"/state.json")).get(sys.argv[2],"");print(v if isinstance(v,str) else json.dumps(v))' "$1" "$2"; }
dir() { [[ "${1:-}" =~ ^[0-9]{8}-[0-9]{6}-[a-z-]+$ ]] || die "That isn't a change id."; [ -f "$CHG/$1/state.json" ] || die "No change with the id $1."; echo "$CHG/$1"; }
step() { say "$2"; st "$1" "steps+=$2"; }
refuse() { echo "{\"ok\":false,\"error\":$(python3 -c 'import json,sys;print(json.dumps(sys.argv[1]))' "$1")}"; exit 1; }
changed() { { diff -rq "$1" "$CFG" || true; } | sed -nE 's/.*\/([a-z0-9-]+)\.cfg.*differ$/\1/p' | sort | paste -sd,; }
words() { # what a change does, in plain words
  local k="$1" g=""; shift; case "$k" in
    vlan-add) for g in "$@"; do :; done; if [[ "$*" = *--gateway* ]]; then echo "Add VLAN $1 $2 with gateway $g"; else echo "Add VLAN $1 $2"; fi;;
    vlan-del) echo "Remove VLAN $1";; subnet-add) echo "Add subnet with gateway $2 to VLAN $1";; subnet-del) echo "Remove subnet $2 from VLAN $1";;
    port-set) echo "Give $1 $2 to VLAN $3 for $4";; port-clear) echo "Free the port of $1";; *) echo "$k $*";; esac; }
routes() { # routes <json from the editor> <do|undo>: the firewall's way back to a subnet, on the running firewall
  echo "$1" | python3 -c '
import json,sys
for r in json.load(sys.stdin).get("routes") or []:
    c=r["cmd"]
    if sys.argv[1]=="undo": c=c.replace("ip route del ","ip route replace ",1) if "ip route del " in c else c.replace("ip route replace ","ip route del ",1)
    print(r["node"]+"\t"+c)' "$2" | while IFS=$'\t' read -r n cmd; do docker exec "clab-lab-$n" sh -c "$cmd" </dev/null || return 1; done
}

cmd_show() { edit show; }

cmd_plan() {
  local k="${1:-}" id c r out f d; shift || true
  case "$k" in vlan-add|vlan-del|subnet-add|subnet-del|port-set|port-clear|switch-add|switch-del) ;; *) refuse "Unknown change: $k";; esac
  docker image inspect "$EDIT_IMG" >/dev/null 2>&1 || refuse "Run ./ztp.sh install first."
  id="$(date +%Y%m%d-%H%M%S)-$k"; c="$CHG/$id"
  if [[ "$k" = switch-* ]]; then
    [[ "${1:-}" =~ ^leaf[0-9]+$ ]] || refuse "Name the switch like leaf3."
    mkdir -p "$c"; if [ "$k" = switch-add ]; then f=join; else f=leave; fi
    if ! ./ztp.sh $f "$1" > "$c/preview.txt" 2>&1; then r=$(sed -n 's/^.*xx[^ ]*  //p' "$c/preview.txt" | grep -v '^stopped at' | tail -1); rm -rf -- "${c:?}"; refuse "${r:-The preview failed.}"; fi
    st "$c" state=planned kind="$k" arg="$1" who="$WHO" "summary=$([ $f = join ] && echo "Add switch $1. It joins by itself through ZTP" || echo "Remove switch $1")" "before=$(src_hash)"
  else
    lock; snapshot "$c"; mkdir -p "$c/configs-before"; cp "$CFG"/*.cfg "$c/configs-before/"
    if ! r=$(edit "$k" "$@"); then restore "$c"; d=$(echo "$r" | jget error 2>/dev/null || true); rm -rf -- "${c:?}"; refuse "${d:-The change was refused.}"; fi
    if ! ( build "$c/build.log" ) 2>/dev/null; then restore "$c"; refuse "AVD can't build this. The reason is in $c/build.log"; fi
    d=$(changed "$c/configs-before"); { diff -U2 -r "$c/configs-before" "$CFG" || true; } | grep -vE '^diff ' | sed -E "s#^(---|\+\+\+) .*/([a-z0-9-]+\.cfg).*#\1 \2#" > "$c/preview.txt"
    echo "$r" | python3 -c 'import json,sys
for x in json.load(sys.stdin).get("routes") or []: print("firewall "+x["node"]+":\n+"+x["cmd"])' >> "$c/preview.txt"
    restore "$c"
    [ -n "$d" ] || { rm -rf -- "${c:?}"; refuse "This changes nothing on any switch."; }
    python3 -c 'import json,sys;json.dump(sys.argv[2:],open(sys.argv[1],"w"))' "$c/args.json" "$k" "$@"
    st "$c" state=planned kind="$k" who="$WHO" "summary=$(words "$k" "$@")" hosts="$d" "before=$(src_hash)" "sha=$(sha256sum < "$c/preview.txt" | cut -d' ' -f1)"
  fi
  python3 -c 'import json,sys
d=json.load(open(sys.argv[1]+"/state.json"));print(json.dumps({"ok":True,"id":sys.argv[2],"summary":d["summary"],"hosts":d.get("hosts",""),"diff":open(sys.argv[1]+"/preview.txt").read()[:60000]}))' "$c" "$id"
}

undo_change() { # <dir>: files back, configs built again, switches and firewall routes back
  local c="$1" h; h=$(get "$c" hosts); restore "$c"
  if ( build "$c/rebuild.log" ) && deploy "$c/redeploy.log" "$h" && routes "$(cat "$c/edit.json")" undo && in_sync "$c/resync.log" "$h"; then return 0; fi; return 1; }

cmd_apply() {
  local c h r id a=(); c=$(dir "${1:-}"); id=$(basename "$c"); [ "$(get "$c" state)" = planned ] || die "This change is already $(get "$c" state)."
  if [ "$(get "$c" before)" != "$(src_hash)" ]; then st "$c" state=stale; die "The lab's files changed since this preview. Make a new preview."; fi
  st "$c" state=running applied_by="$WHO"
  if [[ "$(get "$c" kind)" = switch-* ]]; then
    if [ "$(get "$c" kind)" = switch-add ]; then a=(join); else a=(leave); fi
    ./ztp.sh "${a[0]}" "$(get "$c" arg)" --yes 2>&1 | while IFS= read -r l; do echo "$l"; case "$l" in "==>"*|"xx"*|"  ok"*|"  FAIL"*|"!!"*|"    "[0-9]*) st "$c" "steps+=$l";; esac; done || { st "$c" state=failed; exit 1; }
    st "$c" state=done "after=$(src_hash)"; return 0; fi
  lock; h=$(get "$c" hosts)
  step "$c" "Testing the lab before the change"
  "$LAB_HOME/lab.sh" test >"$c/labtest-before.log" 2>&1 || { st "$c" state=failed "error=The lab's own test fails already, so nothing was changed"; die "The lab's own test fails already. Nothing was changed."; }
  mapfile -t a < <(python3 -c 'import json,sys;print("\n".join(json.load(open(sys.argv[1]))))' "$c/args.json")
  if ! r=$(edit "${a[@]}"); then restore "$c"; st "$c" state=failed "error=$(echo "$r" | jget error)"; die "The change was refused."; fi
  echo "$r" > "$c/edit.json"; step "$c" "Building the configs"
  if ! ( build "$c/build2.log" ); then restore "$c"; st "$c" state=failed "error=AVD build failed, nothing was changed"; exit 1; fi
  if [ "$(changed "$c/configs-before")" != "$h" ]; then restore "$c"; st "$c" state=failed "error=The build differs from the preview, nothing was changed"; die "The build differs from the preview."; fi
  local why=""
  step "$c" "Sending it to $h"
  if ! deploy "$c/deploy.log" "$h"; then why="a switch refused the change"
  elif ! routes "$r" do; then why="the firewall refused the route"
  else step "$c" "Testing"
    if ! in_sync "$c/sync.log" "$h"; then why="a switch doesn't run what was built"
    elif ! evpn_ok; then why="EVPN is down on a switch"
    elif ! "$LAB_HOME/lab.sh" test >"$c/labtest.log" 2>&1; then why="the lab's own test fails: $(grep -m1 FAIL "$c/labtest.log" | cut -c1-120)"; fi; fi
  if [ -n "$why" ]; then
    step "$c" "Rolling back, because $why"
    if undo_change "$c" && "$LAB_HOME/lab.sh" test >"$c/labtest-after-undo.log" 2>&1; then st "$c" state="rolled back" "error=$why"; audit "$WHO" "$(get "$c" summary)" "rolled back" "$why"; die "Rolled back: $why. The lab's own test passes again."
    else st "$c" state="needs you" "error=$why, and the rollback didn't pass its test"; audit "$WHO" "$(get "$c" summary)" "ROLLBACK FAILED" "$why"; die "The rollback didn't pass its test. The files from before are in $c/before.tgz"; fi; fi
  st "$c" state=done "after=$(src_hash)"; audit "$WHO" "$(get "$c" summary)" ok "$id"; step "$c" "Done, and every test passes"
}
evpn_ok() { local s; for s in $(edit show | python3 -c 'import json,sys;print(" ".join(x["name"] for x in json.load(sys.stdin)["switches"]))'); do wait_evpn "$s" 2 "${AQUA_WAIT:-60}" || return 1; done; }

cmd_rollback() {
  local c k; c=$(dir "${1:-}"); [ "$(get "$c" state)" = done ] || die "Only a finished change can be taken back. This one is $(get "$c" state)."
  [ "$(get "$c" after)" = "$(src_hash)" ] || die "Something else changed after this one. Take the newer change back first."
  k=$(get "$c" kind)
  if [ "$k" = switch-add ]; then ./ztp.sh leave "$(get "$c" arg)" --yes; elif [ "$k" = switch-del ]; then ./ztp.sh join "$(get "$c" arg)" --yes
  else lock; step "$c" "Taking it back"
    if ! undo_change "$c" || ! evpn_ok || ! "$LAB_HOME/lab.sh" test >"$c/labtest-rollback.log" 2>&1; then st "$c" state="needs you" "error=the rollback didn't pass its test"; audit "$WHO" "rollback $(basename "$c")" failed ""; die "The rollback didn't pass its test. See $c"; fi
    audit "$WHO" "rollback $(basename "$c")" ok "$(get "$c" summary)"; fi
  st "$c" state="taken back"; say "Taken back, and the lab's own test passes"
}
cmd_tag() { [[ "${1:-}" =~ ^10(\.[0-9]{1,3}){3}$ && "${2:-}" =~ ^([0-9]{1,5}|none)$ ]] || die "Like: ./fabric.sh tag 10.10.10.13 20"; lock; tag_set "$1" "${2/none/}" || exit 1; audit "$WHO" "tag $1" ok "$2"; say "Tag of $1: $(tag_get "$1" | grep . || echo none)"; }
cmd_routes() { extra_routes; }
cmd_status() { cat "$(dir "${1:-}")/state.json"; }
cmd_log() { if [ -f "$CHG/audit.jsonl" ]; then tail -20 "$CHG/audit.jsonl"; fi; }

c="${1:-}"; shift || true
case "$c" in show|plan|apply|rollback|routes|tag|status|log) "cmd_$c" "$@";; *) sed -n '2,12p' fabric.sh | sed 's/^# \{0,1\}//';; esac
