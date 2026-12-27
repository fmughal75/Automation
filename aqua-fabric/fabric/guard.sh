#!/usr/bin/env bash
# guard.sh - signed messages between AQUA-FW and the GPU machines, and a flood limit per source. For both firewalls and both GPU machines.
#   ./guard.sh check      read only
#   ./guard.sh gpu        put the signing key and the new service on each GPU machine, one at a time. They still answer unsigned questions
#   ./guard.sh install    new agent on both firewalls, one at a time, then the GPU machines stop answering unsigned questions.
#                         Goes back by itself if the lab's tests fail
#   ./guard.sh test       unsigned and forged questions, and a flood from host1 (fw1) and from host2 (fw2)
#   ./guard.sh status | undo
# The agent and the service themselves come from ../aquafw.sh. After a reboot ./aquafw.sh fw-install brings the signed agents back by itself.
cd "$(dirname "$(readlink -f "$0")")" || exit 1; export LAB_HOME="${LAB_HOME:-$(dirname "$PWD")}"; . ./lib.sh
D="$DATA/guard"; WHO="$(id -un)"; IMG=lab-aquafw:1.0; OLD=lab-aquafw:pre-sign; PORT="${GPU_PORT:-9000}"; HOSTS="${GPU_HOSTS:-192.168.86.60 192.168.86.56}"
GU="${GPU_USER:-$(cat "$LAB_HOME/console/gpu_user" 2>/dev/null || echo user)}"; O=(-o BatchMode=yes -o ConnectTimeout=6 -o StrictHostKeyChecking=yes)
FWS=("clab-lab-fw1 172.20.20.31 clab-lab-host1" "clab-lab-fw2 172.20.20.33 clab-lab-host2")
on() { local h="$1"; shift; ssh -n "${O[@]}" "$GU@$h" "$@"; }
ask_gpu() { # ask_gpu <host> <plain|signed|forged>: fails when there is no verdict
  python3 -I - "$1" "$PORT" "$2" "$D/gpu.key" <<'PY'
import hashlib,hmac,os,socket,struct,sys
h,p,how,kf=sys.argv[1:]
m=struct.pack("!2sBBI",b"AQ",1,1,7)+struct.pack("!IIBHH",0x0A0A0A0B,0xC6336402,6,40000,80)
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(1.5); n=os.urandom(8); k=b""
if how!="plain":
    k=os.urandom(32) if how=="forged" else bytes.fromhex(open(kf).read().strip()); m=b"AS"+n+m+hmac.new(k,b"Q"+n+m,hashlib.sha256).digest()[:16]
s.sendto(m,(h,int(p)))
try: d=s.recv(999)
except OSError: sys.exit(1)
if k and (d[:2]!=b"AS" or d[2:10]!=n or hmac.new(k,b"R"+n+d[10:-16],hashlib.sha256).digest()[:16]!=d[-16:]): sys.exit(1)
PY
}
until_ok() { local i; for i in $(seq 20); do "$@" && return 0; sleep 1; done; return 1; }
labtest() { mkdir -p "$D"; { "$LAB_HOME/lab.sh" test && "$LAB_HOME/aquafw.sh" fw-test; } > "$D/labtest.log" 2>&1 || { grep FAIL "$D/labtest.log" | head -4 >&2; return 1; }; }
metric() { curl -s -m4 "http://$1:9806/metrics" | awk -v k="$2" '$1==k{print int($2)}'; }
trusted() { local x f ip h; for x in "${FWS[@]}"; do read -r f ip _ <<<"$x"; [ "$(metric "$ip" aqua_gpu_signed)" = 1 ] || return 1
  for h in $HOSTS; do [ "$(metric "$ip" "aqua_gpu_node_up{node=\"$h\"}")" = 1 ] || return 1; done; done; }
restart_gpu() { on "$1" 'sudo -n /usr/bin/systemctl restart aquafw-gpu'; }
back() { on "$1" 'cd aquafw && rm -f gpu.key.only gpu.key && if [ -f service/aqua_service.py.before-sign ]; then mv service/aqua_service.py.before-sign service/aqua_service.py; fi' && restart_gpu "$1" && until_ok ask_gpu "$1" plain || warn "$1 isn't back to its old service"; }

cmd_check() { local h; for h in $HOSTS; do ask_gpu "$h" plain && echo "  $h answers unsigned questions" || echo "  $h doesn't answer unsigned questions"; [ ! -s "$D/gpu.key" ] || { ask_gpu "$h" signed && echo "  $h answers signed questions" || echo "  $h doesn't answer signed questions"; }
  on "$h" 'test -f aquafw/service/aqua_service.py && sudo -n -l /usr/bin/systemctl restart aquafw-gpu >/dev/null' && echo "  $h: SSH and restart work" || die "$h: no SSH login or restart without a password"; done
  grep -q 'aqua_gpu_forged_total' "$LAB_HOME/aquafw.sh" || die "aquafw.sh has no signing in it"; say "Ready"; }
cmd_gpu() {
  lock; mkdir -p "$D"; chmod 700 "$D"; [ -s "$D/gpu.key" ] || ( umask 077; python3 -I -c 'import os;print(os.urandom(32).hex())' > "$D/gpu.key" )
  local h; t=$(mktemp -d); trap 'rm -rf -- "${t:?}"' EXIT
  sed -n "/^put service\/aqua_service.py <<'AQUA_EOF_3'/,/^AQUA_EOF_3/p" "$LAB_HOME/aquafw.sh" | sed '1d;$d' > "$t/s.py"; python3 -I -m py_compile "$t/s.py" || die "The new service has an error"
  for h in $HOSTS; do
    if ask_gpu "$h" signed; then echo "  $h signs already"; continue; fi
    on "$h" 'cd aquafw/service && { [ -f aqua_service.py.before-sign ] || cp -p aqua_service.py aqua_service.py.before-sign; }' || die "$h: SSH failed"
    scp -q "${O[@]}" "$t/s.py" "$GU@$h:aquafw/service/aqua_service.py.new" && scp -q "${O[@]}" "$D/gpu.key" "$GU@$h:aquafw/gpu.key.new" || die "$h: copy failed"
    on "$h" 'cd aquafw && chmod 600 gpu.key.new && mv gpu.key.new gpu.key && mv service/aqua_service.py.new service/aqua_service.py' && restart_gpu "$h" || { back "$h"; die "$h didn't take the new service, so the old one is back"; }
    if until_ok ask_gpu "$h" signed && ask_gpu "$h" plain; then echo "  $h signs now, and still answers the old agents"; else back "$h"; die "$h didn't sign, so its old service is back"; fi
    sleep 5; done   # the agents take a machine back after two good checks
  audit "$WHO" "GPU service can sign" ok "$HOSTS"; say "Both can sign. Next: ./guard.sh install"; }
cmd_install() {
  lock; local h; for h in $HOSTS; do ask_gpu "$h" signed || die "$h doesn't sign yet: ./guard.sh gpu"; done
  labtest || die "The lab's own test fails already. Nothing was changed."
  docker image inspect $OLD >/dev/null 2>&1 || docker tag $IMG $OLD; touch "$D/signed"; say "New agents, one firewall at a time"
  local why=""; if ! "$LAB_HOME/aquafw.sh" fw-install > "$D/install.log" 2>&1; then why="the install itself"; elif ! until_ok trusted; then why="signed contact with both GPU machines from both firewalls"; elif ! labtest; then why="the lab's own tests"; fi
  if [ -n "$why" ]; then warn "Failed: $why"; cp "$D/labtest.log" "$D/labtest-failed.log"; revert; die "The old agents are back. See $D/install.log and $D/labtest-failed.log"; fi
  say "Both agents sign. Now the GPU machines stop answering unsigned questions"
  for h in $HOSTS; do on "$h" 'touch aquafw/gpu.key.only' && restart_gpu "$h" && until_ok ask_gpu "$h" signed && ! ask_gpu "$h" plain && until_ok trusted || { for h in $HOSTS; do on "$h" 'rm -f aquafw/gpu.key.only'; restart_gpu "$h"; done; die "$h didn't switch, so both still answer unsigned questions too"; }; echo "  $h ignores unsigned questions"; done
  labtest || die "The lab's test fails now. Take it back with ./guard.sh undo"; audit "$WHO" "signed agents and flood limit" ok ""; say "Done. Next: ./guard.sh test"; }
revert() { rm -f "$D/signed"; docker tag $OLD $IMG; "$LAB_HOME/aquafw.sh" fw-start >> "$D/install.log" 2>&1; labtest || warn "The old agents are back, but the lab's test still fails"; }
cmd_test() {
  FAILS=0; ok() { echo "  ok    $*"; }; bad() { echo "  FAIL  $*"; FAILS=$((FAILS + 1)); }; local h x f ip c other a b p q
  trusted && ok "both agents use both GPU machines, signed" || bad "an agent doesn't trust a GPU machine"
  for h in $HOSTS; do ask_gpu "$h" plain && bad "$h answers an unsigned question" || ok "$h ignores an unsigned question"; ask_gpu "$h" forged && bad "$h answers a question with a wrong key" || ok "$h ignores a question with a wrong key"; ask_gpu "$h" signed && ok "$h answers a signed one" || bad "$h doesn't answer a signed question"; done
  for x in "${FWS[@]}"; do read -r f ip c <<<"$x"; other=clab-lab-host3
    n() { docker exec "$f" nft list table inet aqua | awk '/counter flooded/{f=1} f&&/packets/&&!s{d=$2;f=0;s=1} /queue to 0/{for(i=1;i<=NF;i++)if($i=="packets")q=$(i+1)} END{print d+0,q+0}'; }; read -r b q <<<"$(n)"
    docker run --rm --network "container:$c" --entrypoint python3 $IMG -c 'import socket
for i in range(6000):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b"x",("198.51.100.2",20000+i%40000)); s.close()' &
    sleep 0.7; docker exec "$other" sh -c 'for i in 1 2 3 4 5 6 7 8; do curl -sf -m4 http://198.51.100.2/ >/dev/null || exit 1; done' && ok "while ${c#clab-lab-} floods ${f#clab-lab-}, host3 loads eight pages in a row" || bad "a flood from $c stops host3"
    wait $!; sleep 1; read -r a p <<<"$(n)"; a=$((a - b)); p=$((p - q))   # the virtual switch loses most of so short a burst by itself, about 1000 of the 6000 arrive
    [ "$a" -ge 200 ] && [ "$p" -le 1000 ] && ok "of the $((a + p)) new connections that reached ${f#clab-lab-}, the agent only got $p and $a were dropped" || bad "$f let $p new connections through and dropped $a"
    sleep 4; docker exec "$c" curl -sf -m5 http://198.51.100.2/ >/dev/null && ok "and ${c#clab-lab-} works again right after" || bad "$c stays cut off"; done
  labtest && ok "the lab's own tests pass" || bad "the lab's own tests"
  [ "$FAILS" = 0 ] || die "$FAILS check(s) failed"; say "Test passed"; }
cmd_status() { local x f ip h; for x in "${FWS[@]}"; do read -r f ip _ <<<"$x"; echo "  ${f#clab-lab-}: signed $(metric "$ip" aqua_gpu_signed), forged answers $(metric "$ip" aqua_gpu_forged_total | grep . || echo 0), flood drops $(docker exec "$f" nft list counter inet aqua flooded 2>/dev/null | awk '/packets/{print $2}')"; for h in $HOSTS; do echo "    GPU $h up $(metric "$ip" "aqua_gpu_node_up{node=\"$h\"}")"; done; done; }
cmd_undo() { lock; local h; for h in $HOSTS; do on "$h" 'rm -f aquafw/gpu.key.only'; restart_gpu "$h"; until_ok ask_gpu "$h" plain || warn "$h doesn't answer unsigned questions"; done; revert; for h in $HOSTS; do back "$h"; done; audit "$WHO" "signed agents removed" ok ""; say "The old agents and service are back. aquafw.sh still has the new code: put its backup back before the next fw-install"; }
c="${1:-}"; case "$c" in check|gpu|install|test|status|undo) "cmd_$c";; *) sed -n '2,10p' guard.sh | sed 's/^# \{0,1\}//';; esac
