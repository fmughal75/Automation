#!/usr/bin/env bash
# ips.sh - intrusion prevention, application control and malware checks beside AQUA-FW, on both firewalls.
#   ./ips.sh check            read only: can this server run it?
#   ./ips.sh install          fetch it, start it in detect mode. It reports and blocks nothing. The lab's containers keep running
#   ./ips.sh test             make harmless test attacks from host1 and see what happens to them
#   ./ips.sh prevent          block from now on. Goes back to detect by itself if the lab's tests fail
#   ./ips.sh detect           report only again
#   ./ips.sh av-on | av-off   check files that cross the firewall with ClamAV (needs about 1.3 GB of memory)
#   ./ips.sh feed             fetch today's Emerging Threats rules, check them, load them
#   ./ips.sh start            after a restart of the lab
#   ./ips.sh status | undo    what it sees | take it out completely
# If it stops, traffic goes on without it. AQUA-FW's own rules keep working and still block what they block.
cd "$(dirname "$(readlink -f "$0")")" || exit 1; export LAB_HOME="${LAB_HOME:-$(dirname "$PWD")}"; . ./lib.sh
IMG="${IPS_IMG:-jasonish/suricata:8.0.9}"; AV_IMG="${AV_IMG:-clamav/clamav:stable}"; FW="${IPS_FW:-clab-lab-fw1}"; D="$DATA/ips"; WHO="$(id -un)"
H="${IPS_HOST:-clab-lab-host1}"; WEB="${IPS_WEB:-clab-lab-inet1}"; HOME_NET="[10.10.0.0/16,10.20.0.0/16]"; FW2="${IPS_FW2:-clab-lab-fw2}"; units() { echo "$FW aqua-ips cmd.sock"; if docker inspect "$FW2" >/dev/null 2>&1; then echo "$FW2 aqua-ips-2 cmd2.sock"; fi; }   # one Suricata beside each firewall unit, both active
U=aqua-ips; if [ "${IPS_UNIT:-1}" = 2 ]; then U=aqua-ips-2; H="${IPS_HOST:-clab-lab-host2}"; fi   # IPS_UNIT=2: run the tests through fw2
mode() { cat "$D/mode" 2>/dev/null || echo off; }
hook() { local f n s; while read -r f n s; do hook1 "$1" "$f"; done < <(units); }
hook1() { # hook1 on|off <firewall>: the firewall shows traffic to Suricata after AQUA-FW let it pass. "bypass" = go on when nobody listens
  if [ -n "${IPS_HOOK:-}" ]; then "$IPS_HOOK" "$1" "$2"; return; fi
  if [ "$1" = on ]; then docker exec -i "$2" nft -f - <<'NFT'
add table inet aqua_ips
delete table inet aqua_ips
table inet aqua_ips {
  chain look {
    type filter hook forward priority 10; policy accept;
    ct mark & 0x00040000 == 0x00040000 accept
    counter queue flags bypass,fanout to 10-11
  }
  chain remember {
    type filter hook forward priority 11; policy accept;
    meta mark & 0x00040000 == 0x00040000 ct mark set ct mark | 0x00040000
  }
}
NFT
  else docker exec "$2" nft delete table inet aqua_ips 2>/dev/null || true; fi; }
rules() { # rules <mode>: own rules from apps.yml and local.rules, plus the feed, which only drops in prevent mode
  python3 ips/rulegen.py "$1" ips "$D/rules" >/dev/null || die "apps.yml has an error, see above. Nothing was changed"
  if [ -s "$D/feed/suricata.rules" ]; then
    # block only what the feed itself calls certain and serious. The rest is reported
    if [ "$1" = prevent ]; then sed -E '/confidence High/{/signature_severity (Major|Critical)/s/^alert /drop /}' "$D/feed/suricata.rules" > "$D/rules/suricata.rules"; else cp "$D/feed/suricata.rules" "$D/rules/suricata.rules"; fi
  else : > "$D/rules/suricata.rules"; fi; }
SUR=(-c /etc/suricata/suricata.yaml --include /aqua.yaml --set "vars.address-groups.HOME_NET=$HOME_NET")
M=(-v "$D/rules:/rules" -v "$D/log:/var/log/suricata" -v "$D/run:/var/run/suricata" -v "$PWD/ips/aqua.yaml:/aqua.yaml:ro" -e "PUID=$(id -u)" -e "PGID=$(id -g)")
verify() { docker run --rm --network none "${M[@]}" "$IMG" -T "${SUR[@]}" > "$D/verify.log" 2>&1 || { grep -E '^E' "$D/verify.log" | tail -5 >&2; die "Suricata refuses these rules. Nothing was changed on the firewall"; }; }
run_ips() {
  local f n k; docker rm -f aqua-ips aqua-ips-2 aqua-ips-watch >/dev/null 2>&1 || true; rm -f "$D"/run/cmd*.sock 2>/dev/null || true
  while read -r f n k; do docker run -d --name "$n" --restart unless-stopped --network "container:$f" --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_NICE --memory 1500m "${M[@]}" "$IMG" "${SUR[@]}" --set "unix-command.filename=/var/run/suricata/$k" -q 10 -q 11 -k none </dev/null >/dev/null; done < <(units)
  while read -r f n k; do
    for _ in $(seq 120); do docker logs "$n" 2>&1 | grep -q 'Engine started' && break; [ "$(docker inspect -f '{{.RestartCount}}' "$n")" = 0 ] || break; sleep 1; done
    docker logs "$n" 2>&1 | grep -q 'Engine started' || { docker logs --tail 15 "$n" >&2; hook off; docker rm -f aqua-ips aqua-ips-2 >/dev/null 2>&1; return 1; }; done < <(units)
  docker run -d --name aqua-ips-watch --restart unless-stopped --network none --user "$(id -u):$(id -g)" -v "$D/rules:/rules" -v "$D/log:/var/log/suricata" -v "$D/run:/var/run/suricata" -v "$D/clam:/clam" \
    -v "$PWD/ips/watch.py:/watch.py:ro" --entrypoint python3 "$IMG" -u /watch.py >/dev/null; }
labtest() { { "$LAB_HOME/lab.sh" test && "$LAB_HOME/aquafw.sh" fw-test; } > "$D/labtest.log" 2>&1 || { grep FAIL "$D/labtest.log" | head -3 >&2; return 1; }; }

cmd_check() {
  local m; docker inspect "$FW" >/dev/null 2>&1 || die "$FW isn't running"; docker exec "$FW" nft list table inet aqua >/dev/null 2>&1 || warn "AQUA-FW isn't in line on $FW"
  m=$(awk '/MemAvailable/{printf "%d",$2/1024}' /proc/meminfo); echo "  memory free: $m MB. It needs about 600, and about 1300 more with ClamAV"; [ "$m" -ge 1200 ] || die "Too little memory is free"
  docker exec -i "$FW" sh -c 'nft -c -f -' <<<'table inet aqua_try { chain x { type filter hook forward priority 10; counter queue flags bypass,fanout to 10-11; }; }' || die "$FW can't queue packets this way"
  say "Ready"; }
cmd_install() {
  lock; docker image inspect "$IMG" >/dev/null 2>&1 || docker pull -q "$IMG"
  mkdir -p "$D"/{rules,log/files,run,feed,clam}; chmod 700 "$D"; [ -f "$D/rules/badfiles.list" ] || echo 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f > "$D/rules/badfiles.list"   # the harmless EICAR test file
  labtest || die "The lab's own test fails already. Nothing was changed."
  fetch || warn "Couldn't fetch the Emerging Threats rules, going on with AQUA's own. Later: ./ips.sh feed"
  rules detect; verify; echo detect > "$D/mode"; run_ips || die "It didn't start. The firewall is as it was"; hook on
  if ! labtest; then hook off; docker rm -f aqua-ips aqua-ips-2 aqua-ips-watch >/dev/null; audit "$WHO" "IPS install" "rolled back" ""; die "The lab's test fails with it, so it's out again"; fi
  audit "$WHO" "IPS install" ok detect; say "Suricata watches everything that AQUA-FW lets through, $(grep -c '^alert' "$D/rules/suricata.rules" || true) feed rules loaded. It blocks nothing yet. Next: ./ips.sh test"; }
fetch() { # Emerging Threats Open, through Suricata's own updater
  say "Fetching the Emerging Threats rules"
  mkdir -p "$D/etc"; docker run --rm --network none --entrypoint tar "$IMG" -C /etc/suricata -cf - . | tar -C "$D/etc" --no-same-owner --no-same-permissions -xf -; chmod -R u+rwX "$D/etc"   # inside the image only root may read it
  docker run --rm --network host --user "$(id -u):$(id -g)" -v "$D/etc:/etc/suricata:ro" -v "$D/feed:/feed" --entrypoint suricata-update "$IMG" -D /feed/work -o /feed --no-test --no-reload --suricata-conf /etc/suricata/suricata.yaml > "$D/feed.log" 2>&1 && [ "$(grep -c '^alert' "$D/feed/suricata.rules")" -gt 10000 ]; }
cmd_feed() { lock; cp "$D/feed/suricata.rules" "$D/feed/old.rules" 2>/dev/null || true; fetch || { cp "$D/feed/old.rules" "$D/feed/suricata.rules" 2>/dev/null || true; die "The feed didn't come. The old rules stay. See $D/feed.log"; }
  rules "$(mode)"; if ! ( verify ); then cp "$D/feed/old.rules" "$D/feed/suricata.rules"; rules "$(mode)"; exit 1; fi; reload; audit "$WHO" "IPS rules updated" ok ""; say "Loaded"; }
reload() { local f n k; while read -r f n k; do docker exec "$n" suricatasc -c ruleset-reload-rules "/var/run/suricata/$k" </dev/null | grep -q OK || die "Suricata beside $f didn't take the rules"; done < <(units); }
cmd_prevent() { lock; [ "$(mode)" != off ] || die "Run ./ips.sh install first."; rules prevent; verify; reload; echo prevent > "$D/mode"
  if ! labtest; then rules detect; reload; echo detect > "$D/mode"; audit "$WHO" "IPS prevent" "rolled back" "lab test"; die "The lab's test fails when it blocks, so it only reports again"; fi
  audit "$WHO" "IPS prevent" ok ""; say "It blocks now"; }
cmd_detect() { lock; [ "$(mode)" != off ] || die "Run ./ips.sh install first."; rules detect; reload; echo detect > "$D/mode"; audit "$WHO" "IPS detect" ok ""; say "It only reports now"; }
cmd_start() { lock; [ "$(mode)" != off ] || die "Run ./ips.sh install first."; rules "$(mode)"; run_ips || die "It didn't start"; hook on; say "Running, mode $(mode)"; }

cmd_test() {
  FAILS=0; local m a h=$H w=198.51.100.2 r t0; m=$(mode); [ "$m" != off ] || die "Run ./ips.sh install first."
  ok() { echo "  ok    $*"; }; bad() { echo "  FAIL  $*"; FAILS=$((FAILS + 1)); }
  get() { docker exec "$h" curl -s -m4 "$@" 2>/dev/null || true; }
  r=$(get "http://$w/"); if [ -n "$r" ]; then ok "a normal web page still comes through"; else bad "a normal web page doesn't come through"; fi
  docker exec "$WEB" sh -c 'printf "%s%s" "X5O!P%@AP[4\PZX54(P^)7CC)7}\$EICAR-STANDARD-" "ANTIVIRUS-TEST-FILE!\$H+H*" > /www/eicar.txt'
  probe() { # probe <signature> <what> <curl arguments>: did it see it, and did the request get its answer?
    local sig="$1" what="$2" got seen="" i; shift 2; t0=$(date +%s); got=$(get "$@")
    for i in $(seq 12); do seen=$(python3 - "$D/log/eve.json" "$sig" "$t0" <<'PY'
import json,sys,datetime
p,sig,t0=sys.argv[1:]
for l in open(p,errors="replace").readlines()[-3000:]:
    try: e=json.loads(l)
    except ValueError: continue
    if e.get("event_type")=="alert" and sig in e["alert"]["signature"] and datetime.datetime.strptime(e["timestamp"],"%Y-%m-%dT%H:%M:%S.%f%z").timestamp()>=float(t0)-1: print(e["alert"]["action"]); break
PY
); [ -n "$seen" ] && break; sleep 0.5; done
    if [ -z "$seen" ]; then bad "$what: not seen"
    elif [ "$m" = detect ]; then if [ "$seen" = allowed ] && [ -n "$got" ]; then ok "$what: reported, not blocked"; else bad "$what: $seen, though the mode is detect"; fi
    else if [ "$seen" = blocked ] && [ -z "$got" ]; then ok "$what: blocked"; else bad "$what: $seen, answer '${got:0:30}', though the mode is prevent"; fi; fi; }
  probe "AQUA IPS test attack" "a test attack" -A AQUA-IPS-TEST "http://$w/"
  probe "shellshock" "a Shellshock request" -H 'X-Test: () { :;}; echo hi' "http://$w/"
  probe "EICAR" "the EICAR test virus" "http://$w/eicar.txt"
  probe "AQUA site blocked: test-site" "a site on the block list" -H 'Host: www.blocked.test' "http://$w/"
  docker exec "$WEB" rm -f /www/eicar.txt
  if [ "$m" = prevent ]; then a=$(docker exec "$h" curl -s -m4 "http://$w/" || true); [ -n "$a" ] && ok "and the next normal page still comes through" || bad "normal pages are stuck after a block"; fi
  docker stop -t 3 $U >/dev/null; r=$(get "http://$w/"); t0=$(date +%s); docker start $U >/dev/null
  if [ -n "$r" ]; then ok "with it stopped, normal traffic goes on"; else bad "with it stopped, normal traffic stops too"; fi
  for _ in $(seq 60); do docker logs --since "$t0" $U 2>&1 | grep -q 'Engine started' && break; sleep 1; done
  [ "$FAILS" = 0 ] || die "$FAILS check(s) failed"; say "Test passed, mode $m"; }

cmd_av_on() {
  lock; [ "$(mode)" != off ] || die "Run ./ips.sh install first."; local m; m=$(awk '/MemAvailable/{printf "%d",$2/1024}' /proc/meminfo); [ "$m" -ge 1800 ] || die "Only $m MB of memory is free, ClamAV needs about 1300 and some room"
  docker image inspect "$AV_IMG" >/dev/null 2>&1 || docker pull -q "$AV_IMG"; docker rm -f aqua-av >/dev/null 2>&1 || true
  docker run -d --name aqua-av --restart unless-stopped --health-cmd 'echo PING | nc -w 5 local:/clam/clamd.sock | grep -q PONG' --health-interval 60s --health-start-period 6m --memory 2500m -v aqua-av-db:/var/lib/clamav -v "$D/clam:/clam" -e CLAMAV_NO_MILTERD=true ${AV_ARGS:-} "$AV_IMG" sh -c 'sed -i "s#^LocalSocket .*#LocalSocket /clam/clamd.sock#;s/^#*LocalSocketMode.*/LocalSocketMode 666/;s/^TCPSocket/#TCPSocket/;s/^TCPAddr/#TCPAddr/" /etc/clamav/clamd.conf; chmod 777 /clam; [ -f /var/lib/clamav/daily.cvd ] || [ -f /var/lib/clamav/daily.cld ] || freshclam --foreground --stdout; freshclam -d -c 4; exec clamd --foreground' >/dev/null
  say "ClamAV loads its signatures. The first time takes a few minutes"; for _ in $(seq 90); do [ -S "$D/clam/clamd.sock" ] && break; sleep 4; done; [ -S "$D/clam/clamd.sock" ] || { docker logs --tail 10 aqua-av >&2; die "ClamAV didn't start"; }
  audit "$WHO" "ClamAV on" ok ""; say "Files that cross the firewall are checked now. Test: ./ips.sh av-test"; }
cmd_av_test() { # the EICAR file inside a zip: Suricata's own rule can't see it there, ClamAV can
  local h=$H w=198.51.100.2 b s; b=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["bad"])' "$D/log/summary.json")
  python3 - <<'PY' | docker exec -i "$WEB" sh -c 'cat > /www/avtest.zip'
import io,sys,zipfile,os
b=io.BytesIO(); z=zipfile.ZipFile(b,"w",zipfile.ZIP_DEFLATED); z.writestr("t%d.txt"%int.from_bytes(os.urandom(3),"big"),"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-"+"ANTIVIRUS-TEST-FILE!$H+H*"); z.close(); sys.stdout.buffer.write(b.getvalue())
PY
  one() { docker exec "$h" sh -c "curl -sf -m5 -o /tmp/av http://$w/avtest.zip && wc -c < /tmp/av; rm -f /tmp/av" 2>/dev/null || true; }
  s=$(one); [ -n "$s" ] || die "The first download didn't come through at all"; for _ in $(seq 30); do [ "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["bad"])' "$D/log/summary.json")" -gt "$b" ] && break; sleep 1; done
  [ "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["bad"])' "$D/log/summary.json")" -gt "$b" ] || die "FAIL: ClamAV didn't report the file"; echo "  ok    ClamAV found the test virus inside a zip file"
  local t1=$SECONDS; while :; do s=$(one); [ -n "$s" ] && [ "$(mode)" = prevent ] && [ $((SECONDS - t1)) -lt 60 ] || break; sleep 2; done; docker exec "$WEB" rm -f /www/avtest.zip   # with the full feed a reload takes about half a minute
  if [ "$(mode)" = prevent ]; then [ -z "$s" ] || die "FAIL: copies still come through after 60 seconds"; echo "  ok    later copies are stopped at the firewall, $((SECONDS - t1)) seconds after ClamAV found the first"; fi; say "Malware test passed"; }
cmd_av_off() { docker rm -f aqua-av >/dev/null 2>&1 || true; rm -f "$D/clam/clamd.sock"; audit "$WHO" "ClamAV off" ok ""; say "ClamAV is off. Its signatures stay in the Docker volume aqua-av-db"; }
cmd_status() { echo "mode: $(mode)"; docker ps --filter name=aqua-ips --filter name=aqua-av --format '  {{.Names}}  {{.Status}}'; python3 - "$D/log/summary.json" <<'PY' || true
import json,sys
d=json.load(open(sys.argv[1])); print("since",d["since"],"| alerts",d["total"],"| blocked",d["blocked"],"| files",d["files"],"| virus check",d["av"],d["scanned"],"scanned",d["bad"],"bad")
print("applications:",", ".join(f"{k} {v}" for k,v in d["apps"])); print("sites:",", ".join(f"{k} {v}" for k,v in d["sites"][:8]))
for e in d["last"][:8]: print(" ",e["t"],e["action"],e["from"],">",e["to"],e["port"],e["what"])
PY
}
cmd_undo() { lock; hook off; docker rm -f aqua-ips aqua-ips-2 aqua-ips-watch aqua-av >/dev/null 2>&1 || true; echo off > "$D/mode"; labtest || die "The lab's test fails after taking it out"; audit "$WHO" "IPS removed" ok ""; say "It's out of the firewall, and the lab's own test passes. Its rules and logs stay in fabric/data/ips"; }

c="${1:-}"; shift || true
case "$c" in check|install|test|prevent|detect|feed|start|status|undo) "cmd_$c";; av-on) cmd_av_on;; av-off) cmd_av_off;; av-test) cmd_av_test;; *) sed -n '2,12p' ips.sh | sed 's/^# \{0,1\}//';; esac
