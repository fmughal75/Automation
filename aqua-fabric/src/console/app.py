#!/usr/bin/env python3
"""Lab glass pane: firewall, SGT policy, SD-WAN, Active Directory and RADIUS from one page. Python 3 standard library only."""
import concurrent.futures as cf, hashlib, http.cookies, http.server, json, os, re, secrets, shutil, subprocess, sys, threading, time, urllib.parse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rules_io as R, sgt_io as S, radius_client as RC, ops as OPSMOD, wlc as WLCMOD
try: sys.path.insert(1, os.path.join(os.environ.get("LAB_HOME", os.path.expanduser("~/lab")), "fabric/dash")); import provision as PROV  # AQUA-PROVISION
except Exception as e: PROV = None; print("no Provision page:", e, flush=True)  # AQUA-PROVISION

HOME = os.environ.get("LAB_HOME", os.path.expanduser("~/lab"))
RULES = os.path.join(HOME, "aquafw/rules/rules.yml")
SGTF = os.path.join(HOME, "aquafw/rules/sgt.yml")
MAPF = os.path.join(HOME, "idp/sgt-map")
STATE = os.path.join(HOME, "console/state.json")
SELF_SH = os.environ.get("CONSOLE_SH", os.path.join(HOME, "console.sh"))
AQUA_SH = os.environ.get("AQUA_SH", os.path.join(HOME, "aquafw.sh"))
PORT = int(os.environ.get("CONSOLE_PORT", "8090"))
GPU_USER = os.environ.get("GPU_USER", "")
GPU_HOSTS = [h.strip() for h in (os.environ.get("GPU_HOSTS") or os.environ.get("GPU_HOST") or "192.168.86.60,192.168.86.56").split(",") if h.strip()]
def _firewalls():
    fw = {"fw1": {"ip": "172.20.20.31", "agent": "aquafw-agent", "guard": "aquafw-guard"}}
    try:                                                        # two firewalls, both active, once the lab has an fw2
        if re.search(r"^\s+fw2:", open(os.path.join(HOME, "clab/topology.clab.yml")).read(), re.M):
            fw["fw2"] = {"ip": "172.20.20.33", "agent": "aquafw-agent2", "guard": "aquafw-guard2"}
    except OSError:
        pass
    return fw


FWS = _firewalls()
RAD_HOST, RAD_PORT, RAD_SECRET = os.environ.get("RADIUS_HOST", "172.20.20.52"), int(os.environ.get("RADIUS_PORT", "1812")), os.environ.get("RADIUS_SECRET", "change-me-radius")
AUTH_MODE = os.environ.get("CONSOLE_AUTH", "auto")             # auto = on while the identity stack is up, on, off
PAGE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html")
lock = threading.Lock()
SESS, FAILS = {}, {}
OPS = None
WLC = None
AGENT_SH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent.sh")
POOL = cf.ThreadPoolExecutor(max_workers=8)


def run(cmd, timeout=15):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr)
    except Exception as e:
        return 1, str(e)


def md5(path):
    try:
        return hashlib.md5(open(path, "rb").read()).hexdigest()
    except Exception:
        return None


def load_state():
    try:
        return json.load(open(STATE))
    except Exception:
        return {}


def save_state(d):
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    json.dump(d, open(STATE, "w"))


def write_file(path, text):
    if os.path.exists(path):
        shutil.copy(path, path + ".bak")
    tmp = path + ".tmp"
    open(tmp, "w").write(text)
    os.replace(tmp, path)


def auth_required():
    if AUTH_MODE == "off":
        return False
    return AUTH_MODE == "on" or os.path.exists(os.path.join(HOME, "idp/enabled"))


def read_rules():
    doc = R.parse(open(RULES).read())
    doc["rules"] = [R.check_rule(r, i) for i, r in enumerate(doc["rules"])]
    return doc


def parse_prom(text):
    out = {}
    for ln in text.splitlines():
        m = re.match(r"^([a-z_]+)(\{[^}]*\})?\s+([-\d.eE+]+)$", ln.strip())
        if m:
            out.setdefault(m.group(1), []).append((m.group(2) or "", float(m.group(3))))
    return out


def labels(s):
    return dict(re.findall(r'(\w+)="([^"]*)"', s))


def agent_logs(tail):
    """decisions of all firewalls, oldest first"""
    lines = []
    for f, x in FWS.items():
        rc, out = run(["docker", "logs", "--tail=%d" % tail, x["agent"]], 6)
        if rc == 0:
            lines += [l + (" fw=" + f if len(FWS) > 1 else "") for l in out.splitlines() if " rule=" in l]
    return sorted(lines, key=lambda l: l[:8])


def firewall_status():
    res = {"agent_up": False, "decisions": {}, "rule_hits": {}, "gpu_up": None, "gpu_nodes": {}, "gpu_errors": 0, "rtt_ms": None, "verdicts": [], "firewalls": {}}
    s = n = 0
    for name, x in FWS.items():
        me = res["firewalls"][name] = {"agent_up": False, "state": "unknown", "why": ""}
        if len(FWS) > 1:
            rc, out = run(["curl", "-s", "-m", "2", "http://%s:9807/" % x["ip"]], 4)
            try:
                g = json.loads(out); me["state"], me["why"] = g["state"], g["why"]
            except (ValueError, KeyError):
                me["state"], me["why"] = "down", "the guard does not answer"
        rc, out = run(["curl", "-s", "-m", "3", "http://%s:9806/metrics" % x["ip"]], 5)
        if rc or "aqua_" not in out:
            continue
        p = parse_prom(out); res["agent_up"] = me["agent_up"] = True
        if len(FWS) == 1:
            me["state"] = "active"
        for lb, v in p.get("aqua_decisions_total", []):
            l = labels(lb); k = "%s/%s" % (l.get("action"), l.get("via")); res["decisions"][k] = res["decisions"].get(k, 0) + v
        for lb, v in p.get("aqua_rule_hits_total", []):
            k = labels(lb).get("rule", "?"); res["rule_hits"][k] = res["rule_hits"].get(k, 0) + v
        res["gpu_up"] = bool(res["gpu_up"]) or bool(p.get("aqua_gpu_up", [("", 0)])[0][1])
        for lb, v in p.get("aqua_gpu_node_up", []):             # a node counts as up when every firewall can use it
            g = res["gpu_nodes"].setdefault(labels(lb).get("node", "?"), {"up": True}); g["up"] = g["up"] and bool(v)
        for lb, v in p.get("aqua_gpu_node_rules_ok", []):
            g = res["gpu_nodes"].setdefault(labels(lb).get("node", "?"), {"up": False}); g["rules_ok"] = min(g.get("rules_ok", 1), v)
        for metric, key in (("aqua_gpu_node_verdicts_total", "verdicts"), ("aqua_gpu_node_errors_total", "errors")):
            for lb, v in p.get(metric, []):
                g = res["gpu_nodes"].setdefault(labels(lb).get("node", "?"), {"up": False}); g[key] = g.get(key, 0) + v
        res["gpu_errors"] += p.get("aqua_gpu_errors_total", [("", 0)])[0][1]
        s += p.get("aqua_gpu_rtt_seconds_sum", [("", 0)])[0][1]; n += p.get("aqua_gpu_rtt_seconds_count", [("", 0)])[0][1]
    res["rtt_ms"] = round(1000 * s / n, 2) if n else None
    res["verdicts"] = agent_logs(40)[-14:][::-1]
    return res


def agent_sgt():
    first = None
    for x in FWS.values():
        rc, out = run(["curl", "-s", "-m", "3", "http://%s:9806/sgt" % x["ip"]], 5)
        try:
            d = json.loads(out)
        except ValueError:
            continue
        if first is None:
            first = d
        else:                                                   # each firewall only knows the hosts it has seen itself
            have = {json.dumps(b, sort_keys=True) for b in first["bindings"]}
            ips = {b.get("ip") for b in first["bindings"] if isinstance(b, dict)}
            first["bindings"] += [b for b in d["bindings"] if json.dumps(b, sort_keys=True) not in have and not (isinstance(b, dict) and b.get("ip") in ips)]
            first["stats"] = {k: first["stats"].get(k, 0) + d["stats"].get(k, 0) for k in set(first["stats"]) | set(d["stats"])}
    return first


def roll_agents():
    """restarts the agents one firewall at a time, so the other one carries the traffic"""
    return run([AQUA_SH, "fw-roll"], 90)


def sdwan_status():
    out = {}
    for site in ("br1", "br2"):
        rc, txt = run(["docker", "exec", site, "cat", "/run/sdwan/paths.json"], 5)
        try:
            out[site] = json.loads(txt)
        except Exception:
            out[site] = None
    return out


PREFIXES = ("clab-lab-", "aquafw-", "br1", "br2", "h-br", "lab-")


def containers():
    rc, out = run(["docker", "ps", "-a", "--format", "{{.Names}}|{{.State}}|{{.Status}}"], 8)
    res = []
    for ln in out.splitlines():
        p = ln.split("|", 2)
        if len(p) == 3 and p[0].startswith(PREFIXES):
            res.append({"name": p[0], "state": p[1], "status": p[2]})
    return sorted(res, key=lambda c: c["name"])


def sgt_state():
    try:
        f = S.parse(open(SGTF).read())
    except Exception as e:
        f = {"error": str(e)}
    return {"file": f, "agent": agent_sgt()}


def idp_info():
    res = {"users": [], "map": None, "ad_up": False, "radius_up": False}
    try:
        res["map"] = [{"ip": p.split("=")[0], "tag": int(p.split("=")[1])} for p in open(MAPF).read().strip().split(",") if "=" in p]
    except Exception:
        pass
    rc, out = run(["docker", "ps", "--format", "{{.Names}}"], 6)
    names = out.split()
    res["ad_up"], res["radius_up"] = "lab-ad" in names, "lab-radius" in names
    if res["ad_up"]:
        rc, out = run(["docker", "exec", "lab-ad", "samba-tool", "user", "list"], 10)
        if rc == 0:
            res["users"] = [u for u in out.split() if u and u.lower() not in ("administrator", "guest", "krbtgt")]
    return res


def do_push():
    if not GPU_USER:
        return {"ok": False, "error": "GPU_USER is not set. Start the console with GPU_USER=<login on gpu-node-2>.", "manual": "GPU_USER=<you> ./aquafw.sh rules-push"}
    ssh = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=6"]
    bad = []
    for h in GPU_HOSTS:                                     # one dead node must not block a push: the agent leaves it out until it has these rules
        rc, out = run(["scp"] + ssh + [RULES, "%s@%s:aquafw/rules/rules.yml" % (GPU_USER, h)], 20)
        if rc:
            bad.append("%s: scp failed (this needs SSH key login, no password prompt): %s" % (h, out.strip()[-200:])); continue
        rc, out = run(["ssh"] + ssh + ["%s@%s" % (GPU_USER, h), "sudo -n systemctl restart aquafw-gpu"], 25)
        if rc:
            bad.append("%s: file copied, but restarting the GPU service failed (sudo needs to work without a password): %s" % (h, out.strip()[-200:]))
    if len(bad) == len(GPU_HOSTS):
        return {"ok": False, "error": "no GPU node took the rules. " + "; ".join(bad), "manual": "GPU_USER=%s ./aquafw.sh rules-push" % GPU_USER}
    rc, out = roll_agents()
    if rc:
        return {"ok": False, "error": "GPU side restarted, agent restart failed: " + out.strip()[-200:]}
    st = load_state(); st["pushed_md5"] = md5(RULES); save_state(st)
    return {"ok": True, "warning": "; ".join(bad)}


def metrics_text():
    lines = ["# TYPE sdwan_path_rtt_ms gauge", "# TYPE sdwan_path_loss_percent gauge", "# TYPE sdwan_path_active gauge"]
    for site, d in sdwan_status().items():
        if not d: continue
        for p, v in d["paths"].items():
            if v["rtt_ms"] is not None:
                lines.append('sdwan_path_rtt_ms{site="%s",path="%s"} %s' % (site, p, v["rtt_ms"]))
            lines.append('sdwan_path_loss_percent{site="%s",path="%s"} %s' % (site, p, v["loss_percent"]))
            lines.append('sdwan_path_active{site="%s",path="%s"} %d' % (site, p, 1 if d["policy_path"] == p else 0))
    return "\n".join(lines) + "\n"


class H(http.server.BaseHTTPRequestHandler):
    def send(self, code, body, ctype="application/json", extra=None):
        b = body if isinstance(body, bytes) else (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store"); self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def user(self):
        c = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
        tok = c.get("lab_session")
        s = SESS.get(tok.value) if tok else None
        if s and s[1] > time.time():
            return s[0]
        return None

    def gate(self):
        """True when the request may go on. Otherwise a 401 has been sent."""
        if not auth_required() or self.user():
            return True
        self.send(401, {"error": "login required"})
        return False

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        try:
            if path == "/":
                return self.send(200, open(PAGE, "rb").read(), "text/html; charset=utf-8")
            if path == "/metrics":
                return self.send(200, metrics_text(), "text/plain; version=0.0.4")
            if PROV and path == "/prov.js": return self.send(200, PROV.page(), "text/javascript; charset=utf-8")  # AQUA-PROVISION
            if path == "/api/me":
                return self.send(200, {"auth_required": auth_required(), "user": self.user()})
            if path == "/wlc/agent.sh":
                return self.send(200, open(AGENT_SH, "rb").read(), "text/x-shellscript")
            if path == "/wlc/ap/config":
                q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                mac = WLC.verify(q.get("mac", [""])[0], q.get("ts", [""])[0], q.get("sig", [""])[0], b"")
                ap = WLC.s["aps"].get(mac) if mac else None
                if not ap or ap["status"] != "adopted":
                    return self.send(403, "not allowed", "text/plain")
                ver, body = WLC.render(mac)
                return self.send(200, "version=%s\n%s" % (ver, body), "text/plain")
            if not self.gate():
                return
            if PROV and path.startswith("/api/prov"): return self.send(*PROV.get(self, path))  # AQUA-PROVISION
            if path == "/api/status":
                f = {"fw": POOL.submit(firewall_status), "sdwan": POOL.submit(sdwan_status), "sgt": POOL.submit(agent_sgt),
                     "containers": POOL.submit(containers)}
                d = {k: v.result() for k, v in f.items()}
                d["wlc"] = WLC.summary()
                d["time"] = time.strftime("%H:%M:%S"); d["user"] = self.user(); d["ops"] = OPS.summary()
                return self.send(200, d)
            if path == "/api/rules":
                try:
                    doc = read_rules(); st = load_state()
                    return self.send(200, {"ok": True, "default": doc["default"], "rules": doc["rules"], "md5": md5(RULES),
                                           "pushed": st.get("pushed_md5") == md5(RULES)})
                except Exception as e:
                    return self.send(200, {"ok": False, "error": str(e)})
            if path == "/api/sgt":
                return self.send(200, sgt_state())
            if path == "/api/idp":
                return self.send(200, idp_info())
            if path == "/api/ops":
                return self.send(200, OPS.view())
            if path == "/api/wlc":
                return self.send(200, WLC.view())
            return self.send(404, {"error": "not found"})
        except Exception as e:
            return self.send(500, {"error": str(e)})

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        try:
            if path == "/wlc/ap/checkin":
                n = min(int(self.headers.get("Content-Length") or 0), 200000)
                raw = self.rfile.read(n)
                q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                mac = WLC.verify(q.get("mac", [""])[0], q.get("ts", [""])[0], q.get("sig", [""])[0], raw)
                if not mac:
                    return self.send(403, "bad signature", "text/plain")
                r = WLC.checkin(mac, raw, self.client_address[0])
                return self.send(200, "adopted=%d\nversion=%s\ninterval=%d\n" % (r["adopted"], r["version"], r["interval"]), "text/plain")
            d = self.body()
            ip = self.client_address[0]
            if path == "/api/login":
                if FAILS.get(ip, (0, 0))[0] >= 6 and FAILS[ip][1] > time.time():
                    return self.send(429, {"ok": False, "error": "Too many tries. Wait a minute."})
                try:
                    r = RC.authenticate(RAD_HOST, RAD_PORT, RAD_SECRET, str(d.get("user", "")), str(d.get("password", "")), calling=ip, timeout=2.0)
                except (OSError, ValueError):
                    return self.send(200, {"ok": False, "error": "RADIUS is not answering. If it is down on purpose, restart the console with CONSOLE_AUTH=off."})
                if not r["accepted"]:
                    n = FAILS.get(ip, (0, 0))[0] + 1
                    FAILS[ip] = (n, time.time() + 60)
                    return self.send(200, {"ok": False, "error": "Wrong user name or password."})
                FAILS.pop(ip, None)
                tok = secrets.token_urlsafe(24); SESS[tok] = (str(d["user"]), time.time() + 8 * 3600)
                return self.send(200, {"ok": True, "user": d["user"]}, extra=[("Set-Cookie", "lab_session=%s; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800" % tok)])
            if PROV and path not in ("/api/logout", "/api/test") and auth_required() and self.user() and not PROV.may(self.user()): return self.send(200, {"ok": False, "error": "%s may look, but not change anything" % self.user()})  # AQUA-PROVISION
            if path == "/api/logout":
                c = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
                if c.get("lab_session"):
                    SESS.pop(c["lab_session"].value, None)
                return self.send(200, {"ok": True}, extra=[("Set-Cookie", "lab_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")])
            if not self.gate():
                return
            if path == "/api/rules":
                with lock:
                    try:
                        old = R.parse(open(RULES).read())
                    except R.RulesError as e:
                        return self.send(200, {"ok": False, "error": "The file on disk is not in a shape this editor understands, so it was not touched. " + str(e)})
                    rules = [R.check_rule(r, i) for i, r in enumerate(d["rules"])]
                    if d["default"] not in ("allow", "deny"):
                        raise R.RulesError("default must be allow or deny")
                    write_file(RULES, R.emit({"header": old["header"], "default": d["default"], "rules": rules}))
                return self.send(200, {"ok": True, "md5": md5(RULES)})
            if PROV and path.startswith("/api/prov"): return self.send(*PROV.post(self, path, d))  # AQUA-PROVISION
            if path == "/api/test":
                doc = {"default": d["default"], "rules": [R.check_rule(r, i) for i, r in enumerate(d["rules"])]}
                act, name = R.match(doc, d["src"], d["dst"], d["proto"], int(d.get("dport") or 0))
                return self.send(200, {"ok": True, "action": act, "rule": name or "default"})
            if path == "/api/push":
                return self.send(200, do_push())
            if path == "/api/sgt":
                with lock:
                    try:
                        txt = open(SGTF).read()
                        new = S.apply(txt, d["enabled"], {int(k): v for k, v in d["tags"].items()}, d["matrix"], d["default"])
                    except S.SgtError as e:
                        return self.send(200, {"ok": False, "error": str(e)})
                    write_file(SGTF, new)
                rc, out = roll_agents()
                return self.send(200, {"ok": rc == 0, "error": None if rc == 0 else "saved, but the agent did not restart: " + out.strip()[-200:]})
            if path == "/api/idp/test":
                try:
                    ipq = str(d["ip"]).strip()
                    r = RC.authenticate(RAD_HOST, RAD_PORT, RAD_SECRET, "labuser", str(d.get("password", "change-me-lab")), calling=ipq, timeout=2.0)
                    return self.send(200, {"ok": True, "accepted": r["accepted"], "tag": r["tag"], "avpairs": r["avpairs"]})
                except (OSError, ValueError) as e:
                    return self.send(200, {"ok": False, "error": "RADIUS did not answer: %s" % e})
            if path == "/api/idp/map":
                pairs = []
                for e in d["map"]:
                    ipq, tag = str(e["ip"]).strip(), int(e["tag"])
                    if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ipq) or any(int(x) > 255 for x in ipq.split(".")) or not 1 <= tag <= 65535:
                        return self.send(200, {"ok": False, "error": "bad entry %s=%s" % (ipq, tag)})
                    pairs.append("%s=%d" % (ipq, tag))
                if not pairs:
                    return self.send(200, {"ok": False, "error": "keep at least one host"})
                os.makedirs(os.path.dirname(MAPF), exist_ok=True)
                write_file(MAPF, ",".join(pairs) + "\n")
                rc, out = run(["docker", "restart", "lab-radius"], 30)
                return self.send(200, {"ok": rc == 0, "error": None if rc == 0 else out.strip()[-200:]})
            if path == "/api/wlc/ssids":
                WLC.set_ssids(d["ssids"])
                return self.send(200, {"ok": True})
            if path == "/api/wlc/global":
                WLC.set_global(d.get("country"), d.get("roaming"))
                return self.send(200, {"ok": True})
            if path == "/api/wlc/adopt":
                WLC.adopt(d["mac"])
                return self.send(200, {"ok": True})
            if path == "/api/wlc/remove":
                WLC.remove(d["mac"])
                return self.send(200, {"ok": True})
            if path == "/api/wlc/ap":
                WLC.set_ap(d["mac"], d.get("name"), d.get("radios"))
                return self.send(200, {"ok": True})
            if path == "/api/wlc/rotate":
                WLC.rotate_key()
                return self.send(200, {"ok": True})
            if path == "/api/ops/mode":
                OPS.set_mode(str(d.get("mode")))
                return self.send(200, {"ok": True})
            if path == "/api/ops/decide":
                return self.send(200, OPS.decide(int(d["id"]), str(d.get("decision")), d.get("tag")))
            if path == "/api/ops/run":
                threading.Thread(target=OPS.tick, daemon=True).start()
                return self.send(200, {"ok": True})
            if path == "/api/sdwan":
                a, p = d.get("action"), d.get("path", "")
                if a not in ("fail", "heal", "degrade", "clear") or p not in ("A", "B"):
                    return self.send(400, {"ok": False, "error": "bad action"})
                args = [SELF_SH, a, p] + ([str(int(d.get("delay", 80))), str(float(d.get("loss", 0)))] if a == "degrade" else [])
                rc, out = run(args, 30)
                if rc == 0:
                    OPS.note_intentional(a, p)
                return self.send(200, {"ok": rc == 0, "output": out.strip()[-300:]})
            return self.send(404, {"error": "not found"})
        except (R.RulesError, WLCMOD.WlcError, ValueError, KeyError, TypeError) as e:
            return self.send(200, {"ok": False, "error": str(e)})
        except Exception as e:
            return self.send(500, {"ok": False, "error": str(e)})

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    OPS = OPSMOD.Ops(sys.modules[__name__], os.path.join(HOME, "console/ops.json"))
    WLC = WLCMOD.Wlc(os.path.join(HOME, "wlc/wlc.json"))
    OPS.start()
    print("console on http://0.0.0.0:%d (login %s)" % (PORT, "required" if auth_required() else "off"), flush=True)
    http.server.ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
