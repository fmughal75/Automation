#!/usr/bin/env bash
# dash.sh - puts the Provision page into the lab dashboard. Run from ~/lab/fabric.
#   ./dash.sh install [admin user ...]   adds the page and restarts the dashboard. The users (default labuser) may change the lab, everybody else may look
#   ./dash.sh test                       is the page there, and does it refuse who it should?
#   ./dash.sh undo                       takes the page out again
# It edits console.sh, because that file writes the dashboard's own files again at each start. Everything it adds is marked AQUA-PROVISION.
cd "$(dirname "$(readlink -f "$0")")" || exit 1; export LAB_HOME="${LAB_HOME:-$(dirname "$PWD")}"; . ./lib.sh
WHO="$(id -un)"; C="$LAB_HOME/console.sh"; URL="http://127.0.0.1:${CONSOLE_PORT:-8090}"

patch() { # patch <file> <in|out>: every anchor has to be there exactly once, or nothing is written
  python3 - "$1" "$2" <<'PY'
import re,sys
p,way=sys.argv[1:]; s=open(p).read(); M="AQUA-PROVISION"
clean="".join(l for l in s.splitlines(True) if M not in l)
clean=clean.replace("</script>\n</body>","</script></body>")
if way=="in":
    A=[("import rules_io as R, sgt_io as S,","after",'try: sys.path.insert(1, os.path.join(os.environ.get("LAB_HOME", os.path.expanduser("~/lab")), "fabric/dash")); import provision as PROV  # AQUA-PROVISION\nexcept Exception as e: PROV = None; print("no Provision page:", e, flush=True)  # AQUA-PROVISION\n'),
       ('            if path == "/api/me":',"before",'            if PROV and path == "/prov.js": return self.send(200, PROV.page(), "text/javascript; charset=utf-8")  # AQUA-PROVISION\n'),
       ('            if path == "/api/status":',"before",'            if PROV and path.startswith("/api/prov"): return self.send(*PROV.get(self, path))  # AQUA-PROVISION\n'),
       ('            if path == "/api/logout":',"before",'            if PROV and path not in ("/api/logout", "/api/test") and auth_required() and self.user() and not PROV.may(self.user()): return self.send(200, {"ok": False, "error": "%s may look, but not change anything" % self.user()})  # AQUA-PROVISION\n'),
       ('            if path == "/api/test":',"before",'            if PROV and path.startswith("/api/prov"): return self.send(*PROV.post(self, path, d))  # AQUA-PROVISION\n'),
       ('<button data-go="lab">',"before",'<button data-go="provision"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 5v14M5 12h14"/><rect x="3" y="3" width="18" height="18" rx="5"/></svg>Provision</button><!-- AQUA-PROVISION -->\n'),
       ('<section class="view" id="v-lab">',"before",'<section class="view" id="v-provision"></section><!-- AQUA-PROVISION -->\n'),
       ('</body>',"tail",'<script src="/prov.js"></script><!-- AQUA-PROVISION -->\n')]
    L=clean.splitlines(True)
    for a,where,new in A:
        hit=[i for i,l in enumerate(L) if a in l and M not in l]
        if len(hit)!=1: sys.exit(f"xx  {p} doesn't look as expected ({len(hit)} places for: {a[:50]}). Nothing was changed")
        i=hit[0]
        if where=="tail": L[i]=L[i].replace(a,"\n"+new+a,1)
        else: L.insert(i+(where=="after"),new)
    clean="".join(L)
if clean!=s: open(p,"w").write(clean)
print("changed" if clean!=s else "same")
PY
}
restart() { "$C" gui-stop >/dev/null 2>&1 || true; "$C" gui-start 9>&- >"$CHG/dash.log" 2>&1 || return 1; for _ in $(seq 20); do curl -fsm2 "$URL/api/me" >/dev/null 2>&1 && return 0; sleep 0.5; done; return 1; }

cmd_install() {
  [ -f "$C" ] || die "No $C"; docker image inspect "$EDIT_IMG" >/dev/null 2>&1 || die "Run ./ztp.sh install first."
  lock; local b; b="$CHG/$(date +%Y%m%d-%H%M%S)-dash"; mkdir -p "$b"; cp -p "$C" "$b/console.sh"
  patch "$C" in || exit 1
  bash -n "$C" || { cp -p "$b/console.sh" "$C"; die "The patched console.sh has a syntax error. The old one is back."; }
  if [ ! -f admins ]; then { echo "# who may change the lab from the dashboard, one name a line"; printf '%s\n' "${@:-labuser}"; } > admins; fi
  if ! restart || ! cmd_test; then cp -p "$b/console.sh" "$C"; restart || warn "Start the dashboard by hand: ./console.sh gui-start"; audit "$WHO" "dashboard page" "rolled back" ""; die "The page didn't work, so the dashboard is as it was. See $CHG/dash.log"; fi
  audit "$WHO" "dashboard page" ok ""; say "The dashboard has a Provision page. The backup of console.sh is in $b"
}
cmd_test() {
  local bad=0 c; t() { if [ "$2" = "$3" ]; then echo "  ok    $1"; else echo "  FAIL  $1 (expected $3, got $2)"; bad=1; fi; }
  code() { curl -s -o /dev/null -m 60 -w '%{http_code}' "$@" || true; }
  t "the dashboard answers" "$(code "$URL/api/me")" 200
  t "the page is in it" "$(curl -sm5 "$URL/" | grep -c 'id="v-provision"' || true)" 1
  t "its script is served" "$(code "$URL/prov.js")" 200
  c=$(curl -sm5 "$URL/api/me" | jget auth_required)
  if [ "$c" = True ]; then t "without a login it shows nothing" "$(code "$URL/api/prov")" 401; t "without a login nothing can be changed" "$(code -X POST -H 'X-Lab: 1' -d '{"kind":"vlan-add","vlan":3999,"name":"X"}' "$URL/api/prov/plan")" 401
  else warn "The dashboard's login is off, so nobody can change anything"; t "with the login off nothing can be changed" "$(code -X POST -H 'X-Lab: 1' -d '{"kind":"vlan-add","vlan":3999,"name":"X"}' "$URL/api/prov/plan")" 403; fi
  t "the change engine answers" "$(./fabric.sh show | jget ok)" True
  return $bad
}
cmd_undo() { lock; patch "$C" out; bash -n "$C" || die "console.sh has a syntax error"; restart || die "The dashboard didn't start. See $CHG/dash.log"; audit "$WHO" "dashboard page removed" ok ""; say "The Provision page is out of the dashboard"; }

c="${1:-}"; shift || true
case "$c" in install|test|undo) "cmd_$c" "$@";; *) sed -n '2,6p' dash.sh | sed 's/^# \{0,1\}//';; esac
