"""Provision page of the lab dashboard. app.py hands every /api/prov request to this file.
Nothing here edits a switch file itself: fabric.sh does, with its preview, tests and rollback. Firewall rules get the same treatment here.
Only a signed-in user who is in fabric/admins can change something, also when the dashboard's login is switched off."""
import difflib, fcntl, glob, json, os, re, subprocess, sys, threading, time

APP = sys.modules.get("__main__")
HOME = os.environ.get("LAB_HOME", os.path.expanduser("~/lab"))
FAB, CHG = os.path.join(HOME, "fabric"), os.path.join(HOME, "fabric/changes")
ADMINS = os.path.join(FAB, "admins")
ID = re.compile(r"^\d{8}-\d{6}-[a-z-]+$")
JOBS, LOCK, NEXT = {}, threading.Lock(), {}
TESTS = [("aquafw.sh", "fw-test"), ("lab.sh", "test")]


def admins():
    try:
        return {l.split("#")[0].strip().lower() for l in open(ADMINS)} - {""}
    except OSError:
        return set()


def may(user):
    return bool(user) and user.lower() in admins()


def call(args, user, timeout=120):
    env = dict(os.environ, AQUA_WHO=user or "dashboard")
    try:
        r = subprocess.run([os.path.join(FAB, "fabric.sh")] + args, capture_output=True, text=True, timeout=timeout, env=env, stdin=subprocess.DEVNULL, start_new_session=True)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return 1, "", "It took too long."


def last(text):
    l = [re.sub(r"^(xx|!!)\s+", "", re.sub(r"\x1b\[[0-9;]*m", "", x)).strip() for x in text.splitlines() if x.strip() and "stopped at line" not in x]
    return l[-1] if l else ""


def audit(who, what, result, detail=""):
    os.makedirs(CHG, exist_ok=True)
    with open(os.path.join(CHG, "audit.jsonl"), "a") as f:
        f.write(json.dumps({"t": time.strftime("%Y-%m-%d %H:%M:%S"), "who": who, "what": what, "result": result, "detail": detail[:500]}) + "\n")


def state(cid):
    if not ID.match(cid or ""):
        return None
    try:
        return json.load(open(os.path.join(CHG, cid, "state.json")))
    except (OSError, ValueError):
        return None


def save(cid, d):
    d["t"] = time.strftime("%Y-%m-%d %H:%M:%S")
    p = os.path.join(CHG, cid, "state.json")
    with open(p + ".new", "w") as f:
        json.dump(d, f, indent=1)
    os.replace(p + ".new", p)


# ---------------------------------------------------------------- fabric changes
def args_for(d):
    """form -> fabric.sh arguments. Every value is checked here, and again by the editor behind fabric.sh"""
    k = d.get("kind")
    num = lambda v, w: str(int(v)) if str(v).strip().isdigit() else bad(w + " must be a number")
    word = lambda v, w: str(v).strip() if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,31}", str(v).strip()) else bad(w + ": letters, digits, - and _ only")
    net = lambda v, w: str(v).strip() if re.fullmatch(r"[0-9.]{7,15}/\d{1,2}", str(v).strip()) else bad(w + " is written like 10.10.20.1/24")
    if k == "vlan-add":
        a = [k, num(d.get("vlan"), "VLAN"), word(d.get("name", ""), "Name")]
        return a + (["--gateway", net(d["gateway"], "Gateway")] if str(d.get("gateway") or "").strip() else [])
    if k == "vlan-del":
        return [k, num(d.get("vlan"), "VLAN")]
    if k == "subnet-add":
        return [k, num(d.get("vlan"), "VLAN"), net(d.get("gateway", ""), "Gateway")]
    if k == "subnet-del":
        return [k, num(d.get("vlan"), "VLAN"), net(d.get("subnet", ""), "Subnet")]
    if k == "port-set":
        return [k, word(d.get("switch", ""), "Switch"), word(d.get("port", ""), "Port"), num(d.get("vlan"), "VLAN"), word(d.get("name", ""), "Name").lower()]
    if k == "port-clear":
        return [k, word(d.get("name", ""), "Name")]
    if k in ("switch-add", "switch-del"):
        return [k, word(d.get("switch", ""), "Switch")]
    bad("Unknown change")


def bad(msg):
    raise ValueError(msg)


# ---------------------------------------------------------------- firewall rules
def rule_plan(d, user):
    R = APP.R
    text = open(APP.RULES).read()
    doc = R.parse(text)
    doc["rules"] = [R.check_rule(r, i) for i, r in enumerate(doc["rules"])]
    was = list(doc["rules"])
    if d["kind"] == "rule-add":
        r = R.check_rule({k: d.get(k) for k in ("name", "src", "dst", "proto", "dport", "action")}, len(doc["rules"]))
        if not str(d.get("name") or "").strip():
            bad("Give the rule a name")
        if any(x["name"] == r["name"] for x in doc["rules"]):
            bad("There is a rule with the name %s already" % r["name"])
        if r["action"] == "allow" and "src" not in r and "dst" not in r:
            bad("An allow rule needs a source or a destination. Allowing everything from everywhere isn't possible here")
        if r.get("dport") and r["proto"] not in ("tcp", "udp"):
            bad("Ports only make sense with tcp or udp")
        # a block has to come before the rules that allow, an allow goes last because the default is deny
        doc["rules"].insert(0 if r["action"] == "deny" else len(doc["rules"]), r)
        what = "%s %s from %s to %s%s" % ("Allow" if r["action"] == "allow" else "Block", r["proto"], r.get("src", "anywhere"), r.get("dst", "anywhere"), " port " + ",".join(r["dport"]) if r.get("dport") else "")
    else:
        n = len(doc["rules"])
        doc["rules"] = [r for r in doc["rules"] if r["name"] != d.get("name")]
        if len(doc["rules"]) == n:
            bad("No rule with that name")
        what = "Remove rule %s" % d.get("name")
    new = R.emit(doc)
    R.parse(new)
    cid = time.strftime("%Y%m%d-%H%M%S-") + d["kind"]
    os.makedirs(os.path.join(CHG, cid))
    open(os.path.join(CHG, cid, "rules.before"), "w").write(text)
    open(os.path.join(CHG, cid, "rules.after"), "w").write(new)
    diff = "\n".join(difflib.unified_diff(R.emit(dict(doc, rules=was)).splitlines(), new.splitlines(), "rules.yml now", "rules.yml after", lineterm=""))
    save(cid, {"state": "planned", "kind": d["kind"], "who": user, "summary": what, "steps": []})
    return {"ok": True, "id": cid, "summary": what, "hosts": "every firewall", "diff": diff}


def run_tests():
    for sh, arg in TESTS:
        try:
            r = subprocess.run([os.path.join(HOME, sh), arg], capture_output=True, text=True, timeout=150, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return "%s took too long" % sh
        if r.returncode:
            f = [l.strip() for l in re.sub(r"\x1b\[[0-9;]*m", "", r.stdout).splitlines() if re.search(r"\bFAIL\b", l)]
            return "a firewall test fails: %s" % (f[0][:140] if f else sh)
    return None


def rule_apply(cid, user, src, dst):
    """puts rules file <src> live. If anything fails, puts <dst> back"""
    st = state(cid)
    d = os.path.join(CHG, cid)

    def step(t):
        st["steps"].append(t)
        save(cid, st)
    now = open(APP.RULES).read()
    if now != open(os.path.join(d, dst)).read():
        st["state"], st["error"] = "stale" if st["state"] == "planned" else st["state"], "The rules changed since then. Make a new preview."
        return save(cid, st)
    old_state = st["state"]
    st["state"], st["applied_by"] = "running", user
    step("Testing the firewall before the change")
    why = run_tests()
    if why:
        st["state"], st["error"] = ("failed" if old_state == "planned" else old_state), "Nothing was changed: " + why
        return save(cid, st)
    step("Sending the rules to the GPU node")
    with APP.lock:
        APP.write_file(APP.RULES, open(os.path.join(d, src)).read())
    r = APP.do_push()
    why = None if r["ok"] else r["error"]
    if not why:
        step("Testing")
        time.sleep(3)
        why = run_tests()
    if why:
        step("Rolling back, because " + why)
        with APP.lock:
            APP.write_file(APP.RULES, open(os.path.join(d, dst)).read())
        r = APP.do_push()
        time.sleep(3)
        again = r.get("error") if not r["ok"] else run_tests()
        st["state"], st["error"] = ("needs you", why + ". The rollback didn't pass its test: " + again) if again else ("rolled back" if old_state == "planned" else old_state, why)
        audit(user, st["summary"], st["state"], st["error"])
        return save(cid, st)
    st["state"] = "done" if src == "rules.after" else "taken back"
    audit(user, ("" if src == "rules.after" else "take back: ") + st["summary"], "ok", cid)
    step("Done, and every test passes")


# ---------------------------------------------------------------- requests
def busy():
    j = next((c for c, t in JOBS.items() if t.is_alive()), None)
    if j:
        return j
    try:                                                # a change from the command line, or one that outlived a restart of the dashboard
        with open(os.path.join(FAB, ".lock"), "a") as f:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return None
    except BlockingIOError:
        run = [p for p in glob.glob(os.path.join(CHG, "*/state.json")) if (state(p.split("/")[-2]) or {}).get("state") == "running"]
        return max(run).split("/")[-2] if run else "another"
    except OSError:
        return None


def start(cid, fn):
    with LOCK:
        b = busy()
        if b:
            return {"ok": False, "error": "Another change is running. Try again when it's done."}
        t = threading.Thread(target=fn, daemon=True)
        JOBS.clear()
        JOBS[cid] = t
        t.start()
    return {"ok": True, "id": cid}


def fabric_job(verb, cid, user):
    log = os.path.join(CHG, cid, verb + ".log")           # a file and not a pipe, so the change goes on if the dashboard restarts
    with open(log, "w") as f:
        rc = subprocess.run([os.path.join(FAB, "fabric.sh"), verb, cid], stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True,
                            env=dict(os.environ, AQUA_WHO=user)).returncode
    st = state(cid) or {}
    if rc and (st.get("state") in ("running", "planned") or verb == "rollback"):       # it stopped before it could write why
        st["error"] = last(open(log).read()) or "It stopped without a reason."
        if verb == "apply":
            st["state"] = "failed"
        save(cid, st)


def get(h, path):
    user = h.user()
    if path == "/api/prov":
        rc, out, err = call(["show"], user, 40)
        try:
            show = json.loads(out)
        except ValueError:
            show = {"ok": False, "error": last(err) or "fabric.sh gave no answer"}
        ch = []
        for p in sorted(glob.glob(os.path.join(CHG, "*/state.json")), reverse=True)[:25]:
            cid = os.path.basename(os.path.dirname(p))
            s = state(cid)
            if s and s.get("state") != "planned":
                ch.append({"id": cid, **{k: s.get(k) for k in ("state", "summary", "who", "applied_by", "t", "error")}})
        try:
            rules = [r["name"] for r in APP.read_rules()["rules"]]
        except Exception:
            rules = []
        ready = {"patch": "patch1" in show.get("panel", []), "bays": 2}
        return 200, {"show": show, "changes": ch[:12], "rules": rules, "may": may(user), "user": user, "running": busy(), "ready": ready}
    m = re.fullmatch(r"/api/prov/change/([0-9a-z-]+)", path)
    if m:
        s = state(m.group(1))
        return (200, dict(s, id=m.group(1), alive=busy() == m.group(1))) if s else (404, {"error": "not found"})
    return 404, {"error": "not found"}


def post(h, path, d):
    user = h.user()
    if not may(user):
        return 403, {"ok": False, "error": "Sign in as a user who may change the lab. The list is in fabric/admins." if not user else "%s may look, but not change anything. The list is in fabric/admins." % user}
    if not (h.headers.get("X-Lab") == "1"):           # a form on another site can't set this header
        return 403, {"ok": False, "error": "bad request"}
    try:
        if path == "/api/prov/plan":
            if busy():
                return 200, {"ok": False, "error": "Another change is running. Try again when it's done."}
            if str(d.get("kind", "")).startswith("rule-"):
                return 200, rule_plan(d, user)
            rc, out, err = call(["plan"] + args_for(d), user, 170)
            try:
                return 200, json.loads(out)
            except ValueError:
                return 200, {"ok": False, "error": last(err) or "The preview failed."}
        cid = str(d.get("id", ""))
        s = state(cid)
        if not s:
            return 200, {"ok": False, "error": "No such change."}
        rule = s.get("kind", "").startswith("rule-")
        if path == "/api/prov/apply":
            if s["state"] != "planned":
                return 200, {"ok": False, "error": "This change is already %s." % s["state"]}
            return 200, start(cid, (lambda: rule_apply(cid, user, "rules.after", "rules.before")) if rule else (lambda: fabric_job("apply", cid, user)))
        if path == "/api/prov/rollback":
            if s["state"] != "done":
                return 200, {"ok": False, "error": "Only a finished change can be taken back."}
            return 200, start(cid, (lambda: rule_apply(cid, user, "rules.before", "rules.after")) if rule else (lambda: fabric_job("rollback", cid, user)))
    except (ValueError, KeyError, TypeError) as e:
        return 200, {"ok": False, "error": str(e)}
    except Exception as e:                              # rules_io has its own error class
        return 200, {"ok": False, "error": str(e)}
    return 404, {"ok": False, "error": "not found"}


def page():
    return open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "provision.js"), "rb").read()
