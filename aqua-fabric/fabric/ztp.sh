#!/usr/bin/env bash
# ztp.sh - new switches join AQUA Fabric by themselves. Run as the lab user from ~/lab/fabric.
#   ./ztp.sh check              read only: is this lab ready for it?
#   ./ztp.sh install            build two small images, make a CA, start the ZTP server. The running lab isn't touched
#   ./ztp.sh test               prove that the server refuses what it should
#   ./ztp.sh prep --yes         once: cable spare spine ports to a patch panel. Restarts spine1, then spine2
#   ./ztp.sh join leaf3         show what would change. Add --yes to do it
#   ./ztp.sh status             registered switches and the last events
#   ./ztp.sh leave leaf3 --yes  remove a switch that joined this way
#   ./ztp.sh repair leaf3      put the cables back after a plain docker restart of that node
#   ./ztp.sh undo --yes         remove everything: joined switches, patch panel, ZTP server
#   ./ztp.sh probe              does EOS's own ZTP run in this cEOS image? Uses one throwaway container
cd "$(dirname "$(readlink -f "$0")")" || exit 1; . ./lib.sh

ZIP="${ZTP_IP:-172.20.20.53}"; ZNET=172.20.20.0; ZMASK=255.255.255.0; ZPORT=8443
MGMT_NET="${MGMT_NET:-lab-mgmt}"; PANEL=patch1; PANEL_IP="${PANEL_IP:-172.20.20.40}"
SPINES=spine1,spine2; BAYS=2; FIRST=3                 # bay 1 = spine port 3, bay 2 = spine port 4
NODE_IMG="${NODE_IMG:-lab-node:1.0}"; WINDOW="${ZTP_WINDOW_MIN:-60}"
WHO="${AQUA_WHO:-$(id -un)}"

need_yes() { [ "$YES" = 1 ] || { echo; echo "Nothing has been changed. Run it again with --yes to go ahead."; exit 0; }; }
okf() { echo "  ${G}ok${N}    $*"; }
bad() { echo "  ${R}FAIL${N}  $*"; FAILS=$((FAILS + 1)); }
expect() { # expect <description if fine> <description if not> <command...>
  local y="$1" n="$2"; shift 2; if "$@" >/dev/null 2>&1; then okf "$y"; else bad "$n"; fi; }

cmd_check() {
  FAILS=0; local v f i s a
  for f in clab/topology.clab.yml avd/inventory/inventory.yml avd/playbooks/build.yml avd/playbooks/deploy.yml avd/anta/inventory.yml; do expect "$f" "missing $f" test -f "$LAB_HOME/$f"; done
  for i in "$AVD_IMG" "$NODE_IMG"; do expect "image $i" "image $i is missing" docker image inspect "$i"; done
  expect "network $MGMT_NET" "network $MGMT_NET is missing (is the lab up?)" docker network inspect "$MGMT_NET"
  if clab_new; then okf "containerlab can change a running lab"
  elif docker image inspect "$CLAB_IMG" >/dev/null 2>&1; then okf "the server's containerlab is too old to change a running lab, so $CLAB_IMG does that part"
  else bad "containerlab is older than 0.77 and can't change a running lab. Fetch the newer one: docker pull $CLAB_IMG"; fi
  if ( clab deploy -t "$TOPO" --dry-run --format json ) > /tmp/ztp-plan.$$ 2>&1 && python3 - /tmp/ztp-plan.$$ <<'PY'
import json,sys
t=open(sys.argv[1]).read(); p=json.loads(t[t.index("{"):]); sys.exit(1 if any(v for k,v in p.items() if k not in("dry-run",)) else 0)
PY
  then okf "and it sees nothing to change in the lab as it runs now"; else bad "containerlab wants to change the lab as it is: $(tail -c 300 /tmp/ztp-plan.$$ | tr '\n' ' ')"; fi; rm -f "/tmp/ztp-plan.$$"
  if docker run --rm --entrypoint ip "$NODE_IMG" -V 2>/dev/null | grep -q iproute2; then okf "$NODE_IMG has iproute2"; else bad "$NODE_IMG has no full ip command, which the patch panel needs"; fi
  for s in ${SPINES//,/ } leaf1 leaf2; do v=$(evpn_up "$s"); if [ "$v" -ge 2 ]; then okf "$s has $v EVPN neighbours up"; else bad "$s has $v EVPN neighbours up, expected 2 or more"; fi; done
  for a in "$ZIP lab-ztp" "$PANEL_IP clab-lab-$PANEL"; do set -- $a
    v=$(docker network inspect "$MGMT_NET" -f '{{range .Containers}}{{.IPv4Address}} {{.Name}}{{"\n"}}{{end}}' 2>/dev/null | awk -v i="$1/" 'index($1,i)==1{print $2}' || true)
    if [ -z "$v" ] || [ "$v" = "$2" ]; then okf "address $1 is free for $2"; else bad "address $1 is used by $v"; fi; done
  v=$(awk '/MemAvailable/{printf "%d",$2/1048576}' /proc/meminfo)
  if [ "$v" -ge 3 ]; then okf "$v GB memory free (allow about 2 for each new cEOS)"; else bad "only $v GB memory free, allow about 2 for each new cEOS"; fi
  echo; [ "$FAILS" = 0 ] || die "$FAILS check(s) failed. Nothing was changed."; say "Ready"
}

make_tls() { # a CA for this purpose only. Its key never leaves this server and is in no container
  local t="$DATA/tls"; mkdir -p "$t"; [ ! -f "$t/server.crt" ] || return 0
  ( umask 077
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj "/CN=AQUA Fabric ZTP CA" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout "$t/ca.key" -out "$t/ca.crt" 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=aqua-ztp" -keyout "$t/server.key" -out "$t/server.csr" 2>/dev/null
    printf 'subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n' "$ZIP" > "$t/server.ext"
    openssl x509 -req -in "$t/server.csr" -CA "$t/ca.crt" -CAkey "$t/ca.key" -CAcreateserial -days 825 -extfile "$t/server.ext" -out "$t/server.crt" 2>/dev/null )
  openssl verify -CAfile "$t/ca.crt" "$t/server.crt" >/dev/null || die "The new certificate doesn't check out."
}

start_server() {
  docker rm -f lab-ztp >/dev/null 2>&1 || true
  # /data is read-only for the server, /state is the only place it can write
  docker run -d --name lab-ztp --hostname lab-ztp --network "$MGMT_NET" --ip "$ZIP" --restart unless-stopped \
    --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID --cap-add SETPCAP --cap-add KILL --cap-add CHOWN --cap-add DAC_OVERRIDE \
    -e ZTP_NET=$ZNET -e ZTP_MASK=$ZMASK -e ZTP_PORT=$ZPORT \
    -v "$DATA/srv:/data:ro" -v "$DATA/tls/server.crt:/data/tls/server.crt:ro" -v "$DATA/tls/server.key:/data/tls/server.key:ro" \
    -v "$DATA/state:/state" lab-ztp:1.0 >/dev/null
  for _ in $(seq 20); do docker exec lab-ztp python3 -c 'import ssl,urllib.request as u;u.urlopen("https://127.0.0.1:8443/healthz",context=ssl._create_unverified_context(),timeout=2)' 2>/dev/null && return 0; sleep 0.5; done
  docker logs --tail 15 lab-ztp >&2; die "The ZTP server didn't start."
}
publish() { # writes the DHCP files from devices.json and tells dnsmasq to read them again
  python3 - "$DATA/srv" "$ZIP" "$ZPORT" <<'PY'
import json,sys
d,ip,port=sys.argv[1:]
dev=json.load(open(d+"/devices.json"))
open(d+"/hosts.conf","w").write("".join("id:%s,%s,%s,30m\n"%(s,v["ip"],v["name"]) for s,v in dev.items()))
open(d+"/options.conf","w").write("option:bootfile-name,https://%s:%s/bootstrap\noption:router,172.20.20.1\n"%(ip,port))
PY
  docker exec lab-ztp sh -c 'kill -HUP $(pidof dnsmasq)' 2>/dev/null || true
}

cmd_install() {
  lock; mkdir -p "$DATA/srv/configs" "$DATA/srv/tls" "$DATA/state" "$DATA/switch/common" "$CHG"; chmod 700 "$DATA/srv/configs" "$DATA/tls" 2>/dev/null || true
  touch "$DATA/srv/tls/server.crt" "$DATA/srv/tls/server.key"        # mount points inside the read-only folder
  if [ ! -f "$CHG/baseline/before.tgz" ]; then snapshot "$CHG/baseline"; say "Backup of the lab's files as they are now: fabric/changes/baseline/before.tgz"; fi
  make_tls
  [ -f "$DATA/srv/devices.json" ] || echo '{}' > "$DATA/srv/devices.json"
  cp ztp/bootstrap.py "$DATA/srv/"; cp ztp/ztp_agent.py ztp/patch.sh "$DATA/tls/ca.crt" "$DATA/switch/common/"; chmod 644 "$DATA/switch/common/"*
  say "Building the two helper images"
  docker build -q -t "$EDIT_IMG" --build-arg BASE="$AVD_IMG" edit >/dev/null; docker build -q -t lab-ztp:1.0 ztp >/dev/null
  publish; start_server; audit "$WHO" "ztp install" ok ""
  say "ZTP server is up at $ZIP, reachable only on $MGMT_NET. The running lab wasn't touched. Next: ./ztp.sh test, then ./ztp.sh prep"
}

cmd_test() {
  FAILS=0; docker inspect lab-ztp >/dev/null 2>&1 || die "No ZTP server. Run ./ztp.sh install first."
  local ip=172.20.20.250 out code p
  q() { docker run --rm --network "$MGMT_NET" --ip $ip -v "$DATA/switch/common/ca.crt:/ca.crt:ro" --entrypoint python3 lab-ztp:1.0 -c '
import ssl,sys,urllib.request as u,urllib.error as e
c=ssl.create_default_context(cafile="/ca.crt")
try: print(u.urlopen(sys.argv[1],timeout=5,context=c).status)
except e.HTTPError as x: print(x.code)
except Exception as x: print("ERR",x)' "$1" 2>/dev/null || echo "ERR no answer"; }
  code=$(q "https://$ZIP:$ZPORT/healthz"); if [ "$code" = 200 ]; then okf "answers over TLS, checked against the lab CA"; else bad "health check gave: $code"; fi
  code=$(q "https://$ZIP:$ZPORT/config/NOT-REGISTERED"); if [ "$code" = 403 ]; then okf "an unregistered serial gets no config"; else bad "unregistered serial gave: $code"; fi
  out=$(python3 -c 'import json,sys;print(next(iter(json.load(open(sys.argv[1]))),""))' "$DATA/srv/devices.json")
  if [ -n "$out" ]; then code=$(q "https://$ZIP:$ZPORT/config/$out"); if [ "$code" = 403 ]; then okf "a registered serial gets no config when another address asks"; else bad "wrong address gave: $code"; fi; fi
  for p in /config/../devices.json /tls/server.key /devices.json; do code=$(q "https://$ZIP:$ZPORT$p"); case "$code" in 40[0-9]) okf "$p is not served";; *) bad "$p gave: $code";; esac; done
  dhcp() { docker run --rm --network "$MGMT_NET" --ip $ip --cap-add NET_RAW -v "$FAB/ztp/ztp_agent.py:/a.py:ro" --entrypoint python3 lab-ztp:1.0 -c '
import sys; sys.path.insert(0,"/"); import a
print(a.Dhcp("eth0",sys.argv[1],"test").lease())' "$1" 2>&1 | tail -1 || true; }
  out=$(dhcp NOT-REGISTERED); if [ "$out" = None ]; then okf "an unregistered serial gets no DHCP lease"; else bad "DHCP for an unregistered serial gave: $out"; fi
  # the same questions for a made-up switch that is registered, so a dead server can't pass this test
  local tmp; tmp=$(mktemp); echo "hostname selftest" > "$tmp"; WINDOW=5 register AQUA-SELFTEST selftest $ip "$tmp"; sleep 1
  out=$(dhcp AQUA-SELFTEST); if [ "$out" = "('$ip', 'https://$ZIP:$ZPORT/bootstrap')" ]; then okf "a registered serial gets its own address and the boot file"; else bad "DHCP for a registered serial gave: $out"; fi
  code=$(q "https://$ZIP:$ZPORT/config/AQUA-SELFTEST"); if [ "$code" = 200 ]; then okf "and its config while the join window is open"; else bad "open window gave: $code"; fi
  WINDOW=-1 register AQUA-SELFTEST selftest $ip "$tmp"; code=$(q "https://$ZIP:$ZPORT/config/AQUA-SELFTEST"); if [ "$code" = 403 ]; then okf "but not once the window has closed"; else bad "closed window gave: $code"; fi
  WINDOW=5 register AQUA-SELFTEST selftest $ip "$tmp"; echo "! changed" >> "$DATA/srv/configs/selftest.cfg"; code=$(q "https://$ZIP:$ZPORT/config/AQUA-SELFTEST"); if [ "$code" = 409 ]; then okf "and not if the file was altered after approval"; else bad "altered config gave: $code"; fi
  unregister selftest; rm -f -- "${tmp:?}"
  echo; [ "$FAILS" = 0 ] || die "$FAILS check(s) failed"; say "ZTP server test passed"
}

cmd_prep() {
  lock; docker image inspect "$EDIT_IMG" >/dev/null 2>&1 || die "Run ./ztp.sh install first."
  cat <<OUT
This cables ports Ethernet$FIRST and Ethernet$((FIRST + 1)) of both spines to a small patch-panel container, so later switches plug in without touching the spines.
cEOS only sees new ports after a restart. So spine1 restarts first, and spine2 follows once EVPN is back. Traffic should stay up on the other spine.
OUT
  need_yes
  local c s before other; c="$CHG/$(date +%Y%m%d-%H%M%S)-prep"; snapshot "$c"
  for s in ${SPINES//,/ } leaf1 leaf2; do [ "$(evpn_up "$s")" -ge 2 ] || die "$s doesn't have its EVPN neighbours up. Fix that first. Nothing was changed."; done
  for s in ${SPINES//,/ } leaf1 leaf2; do eos "$s" "write memory" >/dev/null; done
  say "Saved the running config on all four switches"
  before=$(ids); ops_pause; trap 'ops_resume' EXIT
  for s in ${SPINES//,/ }; do
    edit panel-add --name $PANEL --image "$NODE_IMG" --mgmt-ip "$PANEL_IP" --data "$DATA" --spine "$s" --spines $SPINES --bays $BAYS --first-port $FIRST >/dev/null
    say "Cabling $s (it restarts now)"
    if ! ( apply_topo "$PANEL" "$s" "" ); then audit "$WHO" "ztp prep" failed "$s"; die "containerlab failed on $s. To go back: ./ztp.sh undo --yes"; fi
    if ! wait_evpn "$s" 2 "${AQUA_WAIT:-420}"; then audit "$WHO" "ztp prep" failed "$s EVPN"; die "$s didn't get its EVPN neighbours back in time. To go back: ./ztp.sh undo --yes"; fi
    say "$s is back with $(evpn_up "$s") EVPN neighbours"
  done
  docker exec "clab-lab-$PANEL" sh /opt/patch.sh >/dev/null
  other=$(comm -23 <(echo "$before") <(ids)); [ -z "$other" ] || die "These containers were replaced, which should not happen: $other"
  "$LAB_HOME/lab.sh" test || { audit "$WHO" "ztp prep" failed "lab test"; die "The lab test failed after the change. To go back: ./ztp.sh undo --yes"; }
  audit "$WHO" "ztp prep" ok ""; say "The patch panel is in, with $BAYS free bays. Next: ./ztp.sh join leaf3"
}

register() { # register <serial> <name> <ip> <cfg>
  python3 - "$DATA/srv/devices.json" "$1" "$2" "$3" "$4" "$WINDOW" <<'PY'
import hashlib,json,sys,time
p,s,n,ip,cfg,w=sys.argv[1:]
d=json.load(open(p)); d[s]={"name":n,"ip":ip,"config":n+".cfg","sha256":hashlib.sha256(open(cfg,"rb").read()).hexdigest(),"open_until":time.time()+60*float(w)}
open(p,"w").write(json.dumps(d,indent=1))
PY
  ( umask 077; cat "$4" > "$DATA/srv/configs/$2.cfg" ); publish; }
unregister() { # unregister <name>
  python3 - "$DATA/srv" "$1" <<'PY'
import json,os,sys
s,n=sys.argv[1:]; p=s+"/devices.json"; d=json.load(open(p)); d={k:v for k,v in d.items() if v["name"]!=n}; open(p,"w").write(json.dumps(d,indent=1))
f=s+"/configs/"+os.path.basename(n)+".cfg"
if os.path.exists(f): os.remove(f)
PY
  publish; }
last_event() { python3 - "$DATA/state/events.jsonl" "$1" "$2" <<'PY'
import json,sys
p,s,since=sys.argv[1:]; r=""
try:
    for l in open(p):
        e=json.loads(l)
        if e["serial"]==s and e["ts"]>=float(since): r=e["state"]+"|"+e["detail"]
except FileNotFoundError: pass
print(r)
PY
}
forget_disk() { # a removed switch must start empty next time. Its old folder is moved aside, not deleted
  docker run --rm --network none -v "$LAB_HOME/clab/clab-lab:/x" --entrypoint sh "$NODE_IMG" -c 'if [ -d "/x/$1" ]; then mkdir -p /x/removed && mv "/x/$1" "/x/removed/$1-$2"; fi' _ "$1" "$(date +%Y%m%d-%H%M%S)"; }

cmd_join() {
  local n="${1:-}" num bay c sn r a ip host t0 t e last=""; [[ "$n" =~ ^leaf[0-9]+$ ]] || die "Name it like leaf3."
  num=${n#leaf}; bay=$((num - 2)); if [ "$bay" -lt 1 ] || [ "$bay" -gt $BAYS ]; then die "The patch panel has $BAYS bays, for leaf3 to leaf$((BAYS + 2))."; fi
  lock; docker inspect "clab-lab-$PANEL" >/dev/null 2>&1 || die "Run ./ztp.sh prep first."
  c="$CHG/$(date +%Y%m%d-%H%M%S)-join-$n"; snapshot "$c"; cp -r "$CFG" "$c/configs-before"; sn="AQUA-${n^^}"
  back() { restore "$c"; unregister "$n" || true; }
  if ! r=$(edit switch-add "$n" --like leaf2 --spine-port $((FIRST + bay - 1)) --bay "$bay" --panel $PANEL --data "$DATA" --host-like host2); then
    e=$(echo "$r" | jget error 2>/dev/null || true); restore "$c"; die "${e:-The edit failed.}"; fi
  ip=$(echo "$r" | jget mgmt_ip); host=$(echo "$r" | jget host)
  say "Building with AVD"; if ! ( build "$c/build.log" ); then back; exit 1; fi
  [ -s "$CFG/$n.cfg" ] || { back; die "AVD built no config for $n."; }
  diff -ru "$c/configs-before" "$CFG" > "$c/diff.txt" || true
  a=$({ diff -rq "$c/configs-before" "$CFG" || true; } | sed -nE 's/.*\/([a-z0-9-]+)\.cfg.*differ$/\1/p' | sort | paste -sd,)
  say "What changes"
  echo "  new switch: $n, serial $sn, address $ip, BGP AS $(echo "$r" | jget bgp_as), config of $(wc -l < "$CFG/$n.cfg") lines"
  echo "  test host:  $host behind it"; echo "  changed:    ${a:-none}"; sed -n '/^[+-][^+-]/p' "$c/diff.txt" | sed 's/^/    /' | head -60
  if [ "$a" != "$SPINES" ]; then back; die "Only the spines should change, but AVD changed: ${a:-nothing}. The files are back as they were."; fi
  if [ "$YES" != 1 ]; then back; need_yes; fi

  undo_spines() { back; ( build "$c/rebuild.log" ) || true; deploy "$c/redeploy.log" "$SPINES" || warn "The spines may still have the new port. Run ./lab.sh deploy"; }
  mkdir -p "$DATA/switch/$n"; echo "SERIALNUMBER=$sn" > "$DATA/switch/$n/ceos-config"
  register "$sn" "$n" "$ip" "$CFG/$n.cfg"; t0=$(date +%s)
  say "Opening the spine ports for $n"; if ! deploy "$c/deploy.log" "$SPINES"; then undo_spines; audit "$WHO" "join $n" failed "spines"; die "The spines didn't take the change. Everything is back as it was."; fi
  say "Plugging in $n. It has no fabric config yet"; forget_disk "$n"
  if ! ( apply_topo "$n,$host" "" "" ); then undo_spines; audit "$WHO" "join $n" failed "containerlab"; die "$n was not added. Everything is back as it was."; fi
  docker exec "clab-lab-$PANEL" sh /opt/patch.sh >/dev/null
  docker exec -d "clab-lab-$n" bash -c 'python3 /opt/aqua-ztp/ztp_agent.py >>/var/log/aqua-ztp.log 2>&1' || true   # if one runs already, this one exits at once
  say "Waiting for it to provision itself"; t=$((SECONDS + ${AQUA_WAIT:-720}))
  shut_window() { WINDOW=-1 register "$sn" "$n" "$ip" "$CFG/$n.cfg"; }
  while :; do
    e=$(last_event "$sn" "$t0"); if [ -n "$e" ] && [ "$e" != "$last" ]; then echo "    $(date +%T)  ${e%%|*}  ${e#*|}"; last="$e"; fi
    case "$e" in joined*) shut_window; break;;
      failed*) shut_window; audit "$WHO" "join $n" failed "$e"; die "$n could not provision itself. Its log: docker exec clab-lab-$n cat /var/log/aqua-ztp.log. To remove it: ./ztp.sh leave $n --yes";; esac
    if [ "$SECONDS" -ge "$t" ]; then shut_window; audit "$WHO" "join $n" failed timeout; docker exec "clab-lab-$n" tail -15 /var/log/aqua-ztp.log >&2 || true; die "$n didn't join in time. To remove it: ./ztp.sh leave $n --yes"; fi
    sleep "${AQUA_POLL:-5}"; done
  say "Joined after $(( $(date +%s) - t0 )) s. Checking it"; FAILS=0
  if wait_evpn "$n" 2 "${AQUA_WAIT:-180}"; then okf "EVPN is up to both spines"; else bad "EVPN isn't up to both spines"; fi
  if in_sync "$c/sync.log" "$n"; then okf "it runs exactly what AVD built"; else bad "its config differs from AVD, see $c/sync.log"; fi
  try() { local i; for i in $(seq 10); do docker exec "clab-lab-$host" ping -c1 -W2 "$1" && return 0; sleep 1; done; return 1; }
  expect "$host reaches the gateway" "$host can't reach the gateway" try 10.10.10.1
  expect "$host reaches host1 across VXLAN" "$host can't reach host1" try 10.10.10.11
  if "$LAB_HOME/lab.sh" test >"$c/labtest.log" 2>&1; then okf "the lab's own test still passes"; else tail -20 "$c/labtest.log"; bad "the lab's own test fails now"; fi
  if "$LAB_HOME/lab.sh" anta > "$c/anta.log" 2>&1 && ! grep -qE '│ (failure|error)' "$c/anta.log"; then okf "ANTA passes on every switch"; else bad "ANTA has failures, see $c/anta.log. One test wants a minute of uptime, so try ./lab.sh anta again"; fi
  if docker restart lab-gnmic >/dev/null 2>&1; then okf "telemetry now includes $n"; else warn "Restart lab-gnmic by hand for telemetry"; fi
  if [ "$FAILS" != 0 ]; then audit "$WHO" "join $n" "joined, $FAILS checks failed" ""; die "$FAILS check(s) failed. To remove $n: ./ztp.sh leave $n --yes"; fi
  audit "$WHO" "join $n" ok "serial $sn"; say "$n is part of the fabric"
}

cmd_leave() {
  local n="${1:-}" c r gone; [[ "$n" =~ ^leaf[0-9]+$ ]] || die "Which switch? Like leaf3."
  lock; c="$CHG/$(date +%Y%m%d-%H%M%S)-leave-$n"; snapshot "$c"
  if ! r=$(edit switch-del "$n"); then restore "$c"; die "$(echo "$r" | jget error)"; fi
  gone=$(echo "$r" | python3 -c 'import json,sys;print(",".join(json.load(sys.stdin)["removed"]))')
  echo "This removes $gone, and takes their ports and neighbours off the spines."
  if [ "$YES" != 1 ]; then restore "$c"; need_yes; fi
  if ! ( build "$c/build.log" ); then restore "$c"; exit 1; fi
  rm -f -- "${CFG:?}/${n:?}.cfg"
  if ! ( apply_topo "" "" "$gone" ); then restore "$c"; die "containerlab didn't remove it. The files are back as they were."; fi
  deploy "$c/deploy.log" "$SPINES" || die "The containers are gone, but the spines still have the old ports. Run ./lab.sh deploy"
  unregister "$n"; forget_disk "$n"; docker restart lab-gnmic >/dev/null 2>&1 || true
  "$LAB_HOME/lab.sh" test >"$c/labtest.log" 2>&1 || { tail -20 "$c/labtest.log"; audit "$WHO" "leave $n" failed "lab test"; die "$n is gone, but the lab test fails."; }
  audit "$WHO" "leave $n" ok "$gone"; say "$gone removed, and the lab's own test passes"
}

cmd_repair() { # puts back the cables of a node that somebody restarted with docker
  local n="${1:-}" p; [[ "$n" =~ ^[a-z0-9-]+$ ]] || die "Which one? Like leaf3."
  lock; say "Cabling $n again. This can take three minutes"; if ! ( apply_topo "" "$n" "" ); then die "Repair of $n didn't work"; fi
  if docker inspect "clab-lab-$PANEL" >/dev/null 2>&1; then docker exec "clab-lab-$PANEL" sh /opt/patch.sh >/dev/null; fi     # new cables have to be patched through again
  edit neighbours "$n" | python3 -c 'import json,sys
for x in json.load(sys.stdin)["nodes"]:
    for c in x["exec"]: print(x["node"]+"\t"+c)' | while IFS=$'\t' read -r h c; do docker exec "clab-lab-$h" sh -c "$c" </dev/null >/dev/null 2>&1 || true; done   # "exists already" is fine
  extra_routes
  if [[ "$n" =~ ^(leaf|spine) ]]; then wait_evpn "$n" 2 "${AQUA_WAIT:-420}" || die "$n is cabled again, but EVPN isn't up on it"; fi
  audit "$WHO" "repair $n" ok ""; say "$n is cabled again"
}

cmd_undo() {
  echo "This removes every switch that joined through ZTP, the patch panel and the ZTP server. Both spines restart, one after the other."; need_yes
  local n s c r list; list=$(edit show)
  for n in $(echo "$list" | python3 -c 'import json,sys;print(" ".join(s["name"] for s in json.load(sys.stdin)["switches"] if s["ztp"]))'); do ./ztp.sh leave "$n" --yes; done
  lock; c="$CHG/$(date +%Y%m%d-%H%M%S)-undo"; snapshot "$c"
  if [ -n "$(echo "$list" | python3 -c 'import json,sys;print(" ".join(json.load(sys.stdin)["panel"]))')" ]; then
    for s in ${SPINES//,/ } leaf1 leaf2; do eos "$s" "write memory" >/dev/null || true; done
    ops_pause; trap 'ops_resume' EXIT
    for s in ${SPINES//,/ }; do
      r=$(edit panel-del --name $PANEL --spine "$s"); [ "$(echo "$r" | jget files.0 2>/dev/null || true)" != "" ] || continue
      say "Uncabling $s (it restarts now)"; ( apply_topo "" "$s" "" ) || die "containerlab failed on $s"
      wait_evpn "$s" 2 "${AQUA_WAIT:-420}" || die "$s didn't come back. The other spine wasn't touched"; done
    edit panel-del --name $PANEL >/dev/null; ( apply_topo "" "" $PANEL ) || die "The patch panel is still there"
  fi
  docker rm -f lab-ztp >/dev/null 2>&1 || true
  "$LAB_HOME/lab.sh" test || die "The lab test fails after the undo. The first backup is fabric/changes/baseline/before.tgz"
  audit "$WHO" "ztp undo" ok ""; say "ZTP is gone and the lab's own test passes. The backups and the log stay in fabric/changes"
}

cmd_status() {
  docker ps --filter name=lab-ztp --format '{{.Names}}  {{.Status}}' | grep . || echo "ZTP server is not running"
  python3 - "$DATA/srv/devices.json" "$DATA/state/events.jsonl" <<'PY'
import json,sys,time
try: d=json.load(open(sys.argv[1]))
except FileNotFoundError: d={}
for s,v in d.items(): print("  %-12s %-7s %-15s join window %s"%(s,v["name"],v["ip"],"open" if v["open_until"]>time.time() else "closed"))
if not d: print("  no switches registered")
try: l=open(sys.argv[2]).read().splitlines()[-12:]
except FileNotFoundError: l=[]
for x in l: e=json.loads(x); print("  %s  %-12s %-16s %s"%(e["t"],e["serial"],e["state"],e["detail"]))
PY
}

cmd_probe() { # answers one open question and leaves nothing behind
  local img v e=() out=""; img=$(docker inspect clab-lab-leaf1 -f '{{.Config.Image}}'); docker rm -f ztp-probe >/dev/null 2>&1 || true
  say "Starting one empty $img with no config and without the setting that skips ZTP. This takes about 3 minutes"
  for v in INTFTYPE=eth ETBA=1 CEOS=1 EOS_PLATFORM=ceoslab container=docker MAPETH0=1 MGMT_INTF=eth0; do e+=("systemd.setenv=$v"); done
  trap 'docker rm -f ztp-probe >/dev/null 2>&1' EXIT
  docker run -d --name ztp-probe --privileged --network "$MGMT_NET" --ip 172.20.20.251 "$img" /sbin/init "${e[@]}" >/dev/null
  for _ in $(seq 24); do sleep "${AQUA_POLL:-8}"; out=$(docker exec ztp-probe FastCli -p 15 -c "show zerotouch" 2>&1 || true); if echo "$out" | grep -qi 'mode'; then break; fi; done
  echo "--- show zerotouch"; echo "$out"; echo "--- ZTP lines in the log"; docker exec ztp-probe sh -c 'grep -hi "ztp\|zerotouch" /var/log/messages /var/log/eos-console 2>/dev/null | tail -8' || true
  echo "--- DHCP requests seen by our server"; { docker logs --since 5m lab-ztp 2>&1 | grep -i 'DHCPDISCOVER' | tail -5; } || echo none
  echo; say "If the mode says enabled and DHCP requests show up, EOS's own ZTP works here and can replace the stand-in agent."
}

YES=0; args=(); for a in "$@"; do if [ "$a" = --yes ]; then YES=1; else args+=("$a"); fi; done; set -- "${args[@]:-help}"
c="$1"; shift || true
case "$c" in check|install|test|prep|join|leave|repair|undo|status|probe) "cmd_$c" "$@";; *) sed -n '2,12p' ztp.sh | sed 's/^# \{0,1\}//';; esac
