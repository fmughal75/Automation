"""Ops agent: watches the lab every few seconds like an on-call engineer.
- fixes safe problems by itself (restart a stopped container, heal a failed path, restart RADIUS)
- asks a human before anything that changes security (allow traffic, tag a host, turn tags off, touch the GPU node)
- in "own" mode Claude decides those requests instead (brain/brain.py). It only answers yes, no or ask. The limits below are fixed in this
  file, the lab is tested after each security change, and a change that breaks a test is undone
- every action goes in a log. Python 3 standard library only; the Claude SDK lives in its own container."""
import collections, fcntl, ipaddress, json, os, re, threading, time

MODES = ("off", "watch", "auto", "own")
# ---- hard limits for Claude's own decisions. Whatever it answers, it can't go past these
AI_ACTIONS = {"start_container", "restart_agent", "restart_radius", "restart_ad", "heal_path", "clear_path", "restart_gpu", "add_allow", "tag_host"}
AI_NEVER_OPEN = {("198.51.100.2", "tcp", 8080)}            # the lab's own tests need this one blocked
AI_INSIDE = ipaddress.ip_network("10.10.0.0/16")           # new allow rules may only start here, never from outside
AI_CALLS_DAY = 40                                           # questions to Claude per 24 hours, which also caps the cost
AI_SECURITY_DAY = 3                                         # firewall rules and tags per 24 hours
AI_IMAGE = "lab-ops-brain:1.0"
INTERVAL = 10
DEBOUNCE = 2            # a problem must be seen on this many checks in a row before anyone acts on it
MAX_AUTO = 3            # automatic tries per problem in WINDOW seconds, then it goes to a human
WINDOW = 600
RETRY_GAP = 30
SCAN_PORTS = 10         # more blocked ports than this from one host is a scan or a flood
MIN_DENIES = 2          # a blocked flow must be tried this many times before we ask a human about it
SENSITIVE = {22: "SSH", 23: "Telnet", 445: "SMB", 3389: "RDP", 5900: "VNC", 3306: "MySQL", 5432: "Postgres", 1433: "SQL Server"}
LINE = re.compile(r"^(\S+)\s+(ALLOW|DENY)\s+rule=(\S+)\s+(\S+) > (\S+) proto=(\d+) via=(\S+)")
SAFE = {"start_container", "restart_agent", "restart_radius", "restart_ad", "heal_path", "clear_path"}


def _hp(s):
    h, _, p = s.rpartition(":")
    return h, int(p or 0)


class Ops:
    def __init__(self, ctx, path):
        self.c, self.path = ctx, path
        self.lock = threading.RLock()
        self.mode = "auto"
        self.items = []                 # pending and recently decided, newest last
        self.log = collections.deque(maxlen=300)
        self.checks = []
        self.last_run = None
        self.seen_lines = collections.deque(maxlen=6000)
        self.agg = {}                   # (src,dst,proto,dport) -> {n, rule, last}
        self.rejected = {}              # key -> until
        self.scans = {}                 # host -> when it was last blocked on many ports
        self.streak = collections.Counter()
        self.attempts = collections.defaultdict(list)
        self.last_try = {}
        self.intentional = {}           # path -> time the user broke it on purpose
        self.next_id = 1
        self.ai = {"calls": [], "security": [], "state": "", "model": "", "wait": 0}
        self._stop = threading.Event()
        self._load()

    # ---------- persistence ----------
    def _load(self):
        try:
            d = json.load(open(self.path))
            self.mode = d.get("mode", "auto") if d.get("mode") in MODES else "auto"
            self.items = d.get("items", [])
            for i in self.items:
                if i["status"] == "working":                    # the console stopped halfway: a person looks at it
                    i.update(status="pending", ai="ask_human", why="The console stopped while Claude was carrying this out. Check the rules and tags first.")
            self.next_id = d.get("next_id", 1)
            self.rejected = d.get("rejected", {})
            self.ai.update({k: v for k, v in d.get("ai", {}).items() if k in ("calls", "security", "model")})
            for e in d.get("log", []):
                self.log.append(e)
        except Exception:
            pass

    def _save(self):
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            tmp = self.path + ".tmp"
            json.dump({"mode": self.mode, "items": self.items[-60:], "next_id": self.next_id, "rejected": self.rejected, "ai": self.ai,
                       "log": list(self.log)[-150:]}, open(tmp, "w"))
            os.replace(tmp, self.path)
        except Exception:
            pass

    def say(self, kind, msg, ok=True):
        with self.lock:
            self.log.append({"t": time.strftime("%H:%M:%S"), "kind": kind, "msg": msg, "ok": ok})

    # ---------- public ----------
    def start(self):
        threading.Thread(target=self._loop, daemon=True).start()
        threading.Thread(target=self._ai_loop, daemon=True).start()     # apart, so a slow answer never holds up the checks

    def _loop(self):
        while not self._stop.wait(INTERVAL):
            try:
                self.tick()
            except Exception as e:
                self.say("error", "check loop error: %s" % e, False)

    def set_mode(self, m):
        if m not in MODES:
            raise ValueError("mode must be off, watch, auto or own")
        with self.lock:
            self.mode = m
            self.say("mode", "mode is now %s" % m)
            self._save()

    def note_intentional(self, action, path):
        with self.lock:
            if action in ("fail", "degrade"):
                self.intentional[path] = time.time()
            else:
                self.intentional.pop(path, None)

    def summary(self):
        with self.lock:
            pend = [i for i in self.items if i["status"] == "pending"]
            bad = [c for c in self.checks if not c["ok"]]
            return {"mode": self.mode, "pending": len(pend), "problems": len(bad), "last_run": self.last_run}

    def view(self):
        with self.lock:
            return {"mode": self.mode, "ai": {"state": self.ai["state"], "model": self.ai["model"], "calls": len(self.ai["calls"]), "max": AI_CALLS_DAY}, "interval": INTERVAL, "last_run": self.last_run, "checks": list(self.checks),
                    "items": list(self.items)[-40:][::-1], "log": list(self.log)[-80:][::-1]}

    def decide(self, iid, decision, tag=None):
        with self.lock:
            it = next((i for i in self.items if i["id"] == iid), None)
            if not it or it["status"] != "pending":
                return {"ok": False, "error": "that request is not waiting any more"}
            if decision == "reject":
                it["status"] = "rejected"; it["when"] = time.strftime("%H:%M:%S")
                if it["kind"] in ("allow", "tag"):
                    self.rejected[it["key"]] = time.time() + 3600
                self.say("human", "rejected: " + it["title"])
                self._save()
                return {"ok": True}
            act = dict(it["action"])
            if it["kind"] == "tag":
                if not tag:
                    return {"ok": False, "error": "pick a tag first"}
                act["args"] = [act["args"][0], str(tag)]
        ok, msg = self._do(act)
        with self.lock:
            it["status"] = "done" if ok else "failed"; it["when"] = time.strftime("%H:%M:%S"); it["result"] = msg
            self.say("human", "approved: %s -> %s" % (it["title"], msg), ok)
            self._save()
        return {"ok": ok, "error": None if ok else msg, "result": msg}

    # ---------- one pass ----------
    def tick(self):
        with self.lock:
            mode = self.mode
        if mode == "off":
            with self.lock:
                self.checks, self.last_run = [], time.strftime("%H:%M:%S")
            return
        checks, problems = self._look()
        with self.lock:
            self.checks, self.last_run = checks, time.strftime("%H:%M:%S")
        self._handle(problems, mode)
        self._traffic()
        self._expire()
        with self.lock:
            self._save()

    # ---------- looking ----------
    def _look(self):
        c, checks, problems = self.c, [], {}

        def chk(name, ok, detail, key=None, title=None, action=None, why=None):
            checks.append({"name": name, "ok": ok, "detail": detail})
            if not ok and key:
                problems[key] = {"title": title, "detail": detail, "action": action, "why": why}
        cs = c.containers()
        by = {x["name"]: x for x in cs}
        down = [x for x in cs if x["state"] != "running" and x["name"].startswith(("clab-lab-", "aquafw-", "br", "h-br", "lab-ad", "lab-radius"))]
        for x in down:
            if x["state"] in ("exited", "created", "dead"):
                chk("Container " + x["name"], False, x["status"], "ctr:" + x["name"], "Container %s is stopped" % x["name"],
                    {"name": "start_container", "args": [x["name"]]})
        if not down:
            chk("Containers", True, "%d running" % sum(1 for x in cs if x["state"] == "running"))
        fw = c.firewall_status()
        run_ag = any(by.get(x["agent"], {}).get("state") == "running" for x in c.FWS.values())
        for f, x in c.FWS.items():
            v = fw["firewalls"][f]
            if by.get(x["agent"], {}).get("state") == "running":
                chk("Firewall agent " + f, v["agent_up"], "answering" if v["agent_up"] else "container is up but does not answer", "agent:" + f,
                    "Firewall agent on %s is not answering" % f, {"name": "restart_agent", "args": [x["agent"]]})
            if len(c.FWS) > 1:
                chk("Firewall " + f, v["state"] == "active", "active" if v["state"] == "active" else "%s: %s" % (v["state"], v["why"]), "fw:" + f,
                    "%s is not carrying traffic" % f, None)
        if run_ag:
            if fw["agent_up"]:
                nodes = fw["gpu_nodes"]
                off = sorted(h for h, v in nodes.items() if not v["up"])
                if off and len(off) < len(nodes):
                    det = "%s out, the other node takes every flow" % ", ".join(off)
                elif not fw["gpu_up"]:
                    det = "no answer, verdicts use the CPU fallback"
                else:
                    det = "%d of %d answering" % (len(nodes) - len(off), len(nodes)) if nodes else "answering"
                chk("GPU nodes", bool(fw["gpu_up"]) and not off, det, "gpu",
                    "GPU node %s is not in use" % ", ".join(off) if off else "GPU node is not answering", {"name": "restart_gpu", "args": []},
                    "The firewall keeps working on the other GPU node or the CPU fallback. Restarting the GPU service needs your OK. If the node was off during a rules push, push the rules again.")
        sg = c.agent_sgt() if fw["agent_up"] else None
        rad_up = by.get("lab-radius", {}).get("state") == "running"
        if rad_up:
            try:
                r = c.RC.authenticate(c.RAD_HOST, c.RAD_PORT, c.RAD_SECRET, "labuser", os.environ.get("LAB_PASS", "change-me-lab"), calling="10.10.10.11", timeout=2.0)
                ok, det = r["accepted"], "login works" if r["accepted"] else "RADIUS answers but rejects labuser (is AD up?)"
            except Exception:
                ok, det = False, "no answer on port 1812"
            chk("RADIUS", ok, det, "radius", "RADIUS is not working", {"name": "restart_radius", "args": []})
            if not ok and sg and sg.get("enabled"):
                problems["radius"]["escalate"] = {"name": "sgt_off", "args": [], "title": "Turn security tags off",
                    "detail": "RADIUS is down and tags are enforced, so every new flow is dropped. Turning tags off lets traffic through on the IP rules until RADIUS is back."}
        for br in ("br1",):
            d = c.sdwan_status().get(br)
            if d:
                now = time.time()
                for p in ("A", "B"):
                    v = d["paths"][p]
                    if now - self.intentional.get(p, 0) < 3600:
                        checks.append({"name": "SD-WAN path " + p, "ok": True, "detail": "you broke it on purpose, leaving it alone"})
                        continue
                    if v["bgp"] != "Established":
                        chk("SD-WAN path " + p, False, "BGP is %s" % v["bgp"], "path:" + p, "SD-WAN path %s is down" % p, {"name": "heal_path", "args": [p]})
                    elif not v["meets_sla"]:
                        chk("SD-WAN path " + p, False, "slow or lossy (%s ms, %s%% loss)" % (v["rtt_ms"], v["loss_percent"]), "sla:" + p,
                            "SD-WAN path %s is below SLA" % p, {"name": "clear_path", "args": [p]})
                    else:
                        chk("SD-WAN path " + p, True, "up, %s ms" % v["rtt_ms"])
            else:
                chk("SD-WAN", False, "edge container br1 is not answering", "sdwan", "SD-WAN edge br1 is not answering", None)
        w = getattr(c, "WLC", None)
        if w is not None:
            ws = w.summary()
            if ws["adopted"]:
                if not ws["offline"]:
                    checks.append({"name": "Wireless APs", "ok": True, "detail": "%d online, %d clients" % (ws["online"], ws["clients"])})
                for nm in ws["offline"]:
                    chk("Wireless AP " + nm, False, "has not checked in for over 90 seconds", "ap:" + nm, "Wireless AP %s is offline" % nm, None)
        if c.GPU_USER:
            try:
                st = c.load_state()
                if st.get("pushed_md5") != c.md5(c.RULES) and st.get("pushed_md5") is not None:
                    chk("Rules in sync", False, "rules.yml changed since the last push", "unpushed", "rules.yml has not been pushed to the GPU node", {"name": "push_rules", "args": []})
                else:
                    chk("Rules in sync", True, "GPU node has the current rules")
            except Exception:
                pass
        return checks, problems

    # ---------- deciding what to do ----------
    def _handle(self, problems, mode):
        now = time.time()
        for k in list(self.streak):
            if k not in problems:
                del self.streak[k]
        with self.lock:
            for it in self.items:                        # a request whose problem went away is closed
                if it["status"] == "pending" and it["kind"] == "fix" and (it["key"][:-4] if it["key"].endswith(":esc") else it["key"]) not in problems:
                    it["status"] = "resolved"; it["when"] = time.strftime("%H:%M:%S")
                    self.say("fix", "cleared on its own: " + it["title"])
        for k, p in problems.items():
            self.streak[k] += 1
            if self.streak[k] < DEBOUNCE:
                continue
            with self.lock:
                if any(i["status"] == "pending" and i["key"] == k for i in self.items):
                    continue
            if now - self.last_try.get(k, 0) < RETRY_GAP:
                continue
            act = p["action"]
            if not act:
                self._propose("fix", k, p["title"], p["detail"], None, "I can't fix this one by myself. Needs a person.")
                continue
            recent = [t for t in self.attempts[k] if now - t < WINDOW]
            self.attempts[k] = recent
            if act["name"] in SAFE and mode in ("auto", "own") and len(recent) < MAX_AUTO:
                self.last_try[k] = now
                self.attempts[k].append(now)
                ok, msg = self._do(act)
                self.say("fix", "%s: %s -> %s" % (p["title"], self._words(act), msg), ok)
                continue
            why = p.get("why")
            if act["name"] in SAFE and mode in ("auto", "own"):
                why = "I already tried %d times in %d minutes and it keeps coming back." % (MAX_AUTO, WINDOW // 60)
                esc = p.get("escalate")
                if esc:
                    self._propose("fix", k + ":esc", esc["title"], esc["detail"], {"name": esc["name"], "args": esc["args"]}, None)
            elif act["name"] in SAFE:
                why = "Watch mode: I only suggest, you decide."
            self._propose("fix", k, p["title"], p["detail"], act, why)
            self.last_try[k] = now

    def _words(self, a):
        return {"start_container": "started it", "restart_agent": "restarted the agent", "restart_radius": "restarted RADIUS",
                "restart_ad": "restarted AD", "heal_path": "brought the link back", "clear_path": "cleared the impairment"}.get(a["name"], a["name"])

    def _propose(self, kind, key, title, detail, action, why, extra=None):
        with self.lock:
            if any(i["status"] == "pending" and i["key"] == key for i in self.items):
                return
            it = {"id": self.next_id, "kind": kind, "key": key, "title": title, "detail": detail, "why": why, "action": action,
                  "status": "pending", "when": time.strftime("%H:%M:%S"), "ts": time.time()}
            if extra:
                it.update(extra)
            self.next_id += 1
            self.items.append(it)
            self.say("ask", "needs you: " + title)

    def _expire(self):
        now = time.time()
        with self.lock:
            for it in self.items:
                if it["status"] == "pending" and it["kind"] in ("allow", "tag") and now - it["ts"] > 86400:
                    it["status"] = "resolved"; it["when"] = time.strftime("%H:%M:%S")
            self.items = [i for i in self.items if i["status"] == "pending" or now - i["ts"] < 86400]
            self.rejected = {k: v for k, v in self.rejected.items() if v > now}

    # ---------- blocked traffic ----------
    def _traffic(self):
        c = self.c
        lines = c.agent_logs(300)
        try:
            sg = c.agent_sgt()
            nets = [ipaddress.ip_network(n) for n in (sg or {}).get("lookup_nets", [])] or [ipaddress.ip_network("10.10.0.0/16")]
        except Exception:
            nets = [ipaddress.ip_network("10.10.0.0/16")]
        now = time.time()
        for ln in lines:
            m = LINE.match(ln.strip())
            if not m or ln in self.seen_lines:
                continue
            self.seen_lines.append(ln)
            _, act, rule, s, d, pr, via = m.groups()
            if act != "DENY":
                continue
            try:
                si, _sp = _hp(s); di, dp = _hp(d)
                src = ipaddress.ip_address(si); ipaddress.ip_address(di)
            except ValueError:
                continue
            proto = {"1": "icmp", "6": "tcp", "17": "udp"}.get(pr)
            if not proto:
                continue
            if rule == "no-sgt" and any(src in n for n in nets):
                k = "tag:" + si
                a = self.agg.setdefault(k, {"n": 0})
                a["n"] += 1; a["info"] = (si,)
            elif rule == "default" and via != "sgt":
                k = "allow:%s>%s/%s/%d" % (si, di, proto, 0 if proto == "icmp" else dp)
                a = self.agg.setdefault(k, {"n": 0})
                a["n"] += 1; a["info"] = (si, di, proto, 0 if proto == "icmp" else dp)
            else:
                continue
        ports = {}
        for k, a in self.agg.items():
            if k.startswith("allow:") and a["n"] > 0:
                ports.setdefault(a["info"][0], []).append(k)
        for si, ks in ports.items():                         # many different ports from one host is a scan or a flood, not something to allow
            if len(ks) > SCAN_PORTS:
                for k in ks:
                    self.agg.pop(k)
                if now - self.scans.get(si, 0) > 600:
                    self.say("info", "%s was blocked on %d different ports. That looks like a scan or a flood, so I don't ask about them." % (si, len(ks)))
                self.scans[si] = now
        for k, a in list(self.agg.items()):
            if a["n"] < MIN_DENIES or self.rejected.get(k, 0) > now:
                continue
            if len(self.agg) > 400:
                self.agg.pop(k, None); continue
            with self.lock:
                if sum(1 for i in self.items if i["status"] == "pending" and i["kind"] in ("allow", "tag")) >= 20:
                    return
            if k.startswith("tag:"):
                ip_ = a["info"][0]
                self._propose("tag", k, "Host %s has no security tag" % ip_,
                              "Blocked %d times because RADIUS gave it no tag. Pick a tag and I add it to the host map." % a["n"],
                              {"name": "tag_host", "args": [ip_]}, None)
            else:
                si, di, proto, dp = a["info"]
                what = proto.upper() + ("" if proto == "icmp" else "/%d" % dp)
                note = []
                if dp in SENSITIVE:
                    note.append("%s is a sensitive service." % SENSITIVE[dp])
                try:
                    if not ipaddress.ip_address(di).is_private:
                        note.append("The destination is outside the lab.")
                except ValueError:
                    pass
                self._propose("allow", k, "Allow %s to %s %s?" % (si, di, what),
                              "Blocked %d times by the default rule. %s" % (a["n"], " ".join(note)),
                              {"name": "add_allow", "args": [si, di, proto, str(dp)]}, None)
            self.agg[k]["n"] = 0

    # ---------- own mode: Claude decides ----------
    def _ai_loop(self):
        while not self._stop.wait(5):
            try:
                if self.mode == "own":
                    self._ai_step()
            except Exception as e:
                self.ai["wait"] = time.time() + 600
                self.say("error", "own mode: %s" % e, False)

    def _key_file(self):
        return os.path.join(os.path.dirname(self.path), "claude.env")

    def _ai_state(self, txt, wait=0):
        with self.lock:
            if txt != self.ai["state"]:
                self.ai["state"] = txt
                if txt:
                    self.say("error", "own mode is waiting: " + txt, False)
            self.ai["wait"] = time.time() + wait if wait else 0
            self._save()

    def _hand_over(self, it, reason):
        with self.lock:
            it["ai"] = "ask_human"; it["why"] = reason; it["status"] = "pending"
            self.say("ask", "%s: %s" % (it["title"], reason))
            self._save()

    def _ai_limit(self, it, tag=0):
        """None if Claude may do this, else why not"""
        a = it["action"]
        if not a or a["name"] not in AI_ACTIONS:
            return "this one is outside what Claude may decide"
        if a["name"] in ("add_allow", "tag_host"):
            if len(self.ai["security"]) >= AI_SECURITY_DAY:
                return "the limit of %d security changes in 24 hours is reached" % AI_SECURITY_DAY
            src = ipaddress.ip_address(a["args"][0])
            if src not in AI_INSIDE:
                return "it starts outside %s" % AI_INSIDE
        if a["name"] == "add_allow":
            _, dst, proto, port = a["args"]
            if int(port) in SENSITIVE:
                return "%s is a sensitive service" % SENSITIVE[int(port)]
            if (dst, proto, int(port)) in AI_NEVER_OPEN:
                return "the lab's own tests need this blocked"
        if a["name"] == "tag_host" and str(tag) not in ((self.c.agent_sgt() or {}).get("tags") or {}):
            return "tag %s doesn't exist" % tag
        return None

    def _ai_step(self):
        now = time.time()
        with self.lock:
            for k in ("calls", "security"):
                self.ai[k] = [t for t in self.ai[k] if now - t < 86400]
            todo = [i for i in self.items if i["status"] == "pending" and not i.get("ai")]
        if not todo or now < self.ai["wait"]:
            return
        if not os.path.exists(self._key_file()):
            return self._ai_state("no Claude API key yet. Run ./console.sh ai-key", 30)
        if len(self.ai["calls"]) >= AI_CALLS_DAY:
            return self._ai_state("the limit of %d questions in 24 hours is reached" % AI_CALLS_DAY, 600)
        it = todo[0]
        if not it["action"] or it["action"]["name"] not in AI_ACTIONS:
            return self._hand_over(it, "This one stays with you: Claude may not decide it.")
        limit = self._ai_limit(it, 0) if it["kind"] != "tag" else None
        prov = getattr(self.c, "PROV", None)
        if prov and prov.busy():
            self.ai["wait"] = now + 60                          # someone is changing the lab: later, and without using a question
            return
        with self.lock:
            self.ai["calls"].append(now); self._save()
        d = self._ask_claude(it, limit)
        if d.get("error"):
            return self._ai_state(d["error"], 600)
        self._ai_state("")
        with self.lock:
            self.ai["model"] = d.get("model", "")
            if it["status"] != "pending" or self.mode != "own":  # you were faster, or switched it off
                return
        why = "Claude: " + d["reason"]
        if d["decision"] == "reject":
            with self.lock:
                it["ai"] = "reject"; it["status"] = "rejected"; it["when"] = time.strftime("%H:%M:%S"); it["result"] = why
                self.rejected[it["key"]] = time.time() + 86400
                self.last_try[it["key"]] = time.time() + 3600     # a repair it turned down is not proposed again for an hour
                self.say("claude", "rejected: %s. %s" % (it["title"], d["reason"]))
                self._save()
            return
        if d["decision"] != "approve":
            return self._hand_over(it, why)
        limit = self._ai_limit(it, d["tag"])
        if limit:
            return self._hand_over(it, "Claude wanted to approve this, but %s, so it's yours. %s" % (limit, d["reason"]))
        self._ai_apply(it, d)

    def _ask_claude(self, it, limit):
        c = self.c
        if c.run(["docker", "image", "inspect", AI_IMAGE], 10)[0]:
            return {"error": "the image %s is missing. Run ./console.sh ai-key" % AI_IMAGE}
        sg = c.agent_sgt() or {}
        with self.lock:
            req = {"request": {k: it.get(k) for k in ("kind", "title", "detail", "why", "action")},
                   "hard_limit_that_blocks_approval": limit,
                   "checks_now": [{k: x[k] for k in ("name", "ok", "detail")} for x in self.checks],
                   "earlier_answers_to_the_same_request": [{"answer": i["status"], "by": "Claude" if i.get("ai") in ("approve", "reject") else "owner"} for i in self.items
                                                          if i["key"] == it["key"] and i["id"] != it["id"] and i["status"] in ("done", "rejected", "failed")],
                   "recent_log": [e["msg"] for e in list(self.log)[-15:]]}
        try:
            req["firewall_rules"] = c.R.parse(open(c.RULES).read())["rules"]
        except Exception:
            req["firewall_rules"] = "could not be read"
        req["security_tags"] = {"names": sg.get("tags"), "matrix": sg.get("matrix"), "hosts": {b["ip"]: b["tag"] for b in sg.get("bindings", [])}}
        import subprocess
        try:
            r = subprocess.run(["docker", "run", "--rm", "-i", "--read-only", "--cap-drop", "ALL", "--memory", "256m", "--env-file", self._key_file(), AI_IMAGE],
                               input=json.dumps(req, default=str), capture_output=True, text=True, timeout=400)
            return json.loads(r.stdout)
        except subprocess.TimeoutExpired:
            return {"error": "Claude took too long"}
        except ValueError:
            return {"error": "the Claude container failed"}

    def _lab_tests(self):
        for cmd in ([self.c.AQUA_SH, "fw-test"], [os.path.join(self.c.HOME, "lab.sh"), "test"]):
            rc, out = self.c.run(cmd, 150)
            if rc:
                bad = [l.strip() for l in re.sub(r"\x1b\[[0-9;]*m", "", out).splitlines() if re.search(r"\bFAIL\b", l)]
                return bad[0][:120] if bad else "%s fails" % os.path.basename(cmd[0])
        return None

    def _ai_apply(self, it, d):
        c, act = self.c, dict(it["action"])
        name = act["name"]
        lock = None
        try:
            fab = os.path.join(c.HOME, "fabric")
            if os.path.isdir(fab):
                lock = open(os.path.join(fab, ".lock"), "a")
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    self.ai["wait"] = time.time() + 60
                    return
            with self.lock:
                if it["status"] != "pending" or self.mode != "own":
                    return
                it["status"] = "working"; self._save()           # from here on nobody else can answer it
            if name == "add_allow" and c.load_state().get("pushed_md5") != c.md5(c.RULES):
                return self._hand_over(it, "Claude approved this, but rules.yml has changes that were never pushed, and adding a rule would push those too.")
            if name == "tag_host":
                act["args"] = [act["args"][0], str(d["tag"])]
            path = {"add_allow": c.RULES, "tag_host": c.MAPF}.get(name)
            if path:
                why = self._lab_tests()
                if why:
                    return self._hand_over(it, "Claude approved this, but the lab's tests fail already (%s), so nothing was changed." % why)
            before = open(path).read() if path else None
            if path:
                with self.lock:
                    self.ai["security"].append(time.time()); self._save()
            ok, msg = self._do(act)
            after = open(path).read() if path else None
            if path:
                time.sleep(3)
                why = self._lab_tests() if ok and "failed" not in msg else msg
                if why:
                    if open(path).read() == after:
                        c.write_file(path, before)
                        back = c.do_push()["ok"] if name == "add_allow" else c.run(["docker", "restart", "lab-radius"], 40)[0] == 0
                        time.sleep(3)
                        again = self._lab_tests()
                        ok, msg = False, "undone, because %s%s" % (why, "" if back and not again else ". The undo needs you: %s" % (again or "it was not sent everywhere"))
                    else:
                        ok, msg = False, "%s. Not undone, because someone changed the file meanwhile" % why
            with self.lock:
                it["ai"] = "approve"; it["status"] = "done" if ok else "failed"; it["when"] = time.strftime("%H:%M:%S")
                it["result"] = "%s. Claude: %s" % (msg, d["reason"])
                if not ok:
                    self.rejected[it["key"]] = time.time() + 86400
                self.last_try[it["key"]] = time.time() + (0 if ok else 3600)
                self.say("claude", "approved: %s -> %s. %s" % (it["title"], msg, d["reason"]), ok)
                self._save()
        except Exception as e:
            self._hand_over(it, "Claude approved this, but carrying it out broke off (%s). Check the rules and tags first." % e)
        finally:
            if lock:
                lock.close()

    # ---------- the only things this agent is allowed to do ----------
    def _do(self, a):
        c, n, args = self.c, a["name"], [str(x) for x in a.get("args", [])]
        try:
            if n == "start_container":
                if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", args[0]) or not any(x["name"] == args[0] for x in c.containers()):
                    return False, "unknown container"
                rc, o = c.run(["docker", "start", args[0]], 30)
            elif n == "restart_agent":
                rc, o = c.run(["docker", "restart", "-t", "1", args[0] if args and args[0] in [x["agent"] for x in c.FWS.values()] else "aquafw-agent"], 40)
            elif n == "restart_radius":
                rc, o = c.run(["docker", "restart", "lab-radius"], 40)
            elif n == "restart_ad":
                rc, o = c.run(["docker", "restart", "lab-ad"], 60)
            elif n in ("heal_path", "clear_path"):
                if args[0] not in ("A", "B"):
                    return False, "bad path"
                rc, o = c.run([c.SELF_SH, "heal" if n == "heal_path" else "clear", args[0]], 30)
            elif n == "sgt_off":
                rc, o = c.run([c.AQUA_SH, "sgt-off"], 60)
            elif n == "push_rules":
                r = c.do_push()
                return r["ok"], "pushed" if r["ok"] else r["error"]
            elif n == "restart_gpu":
                if not c.GPU_USER:
                    return False, "GPU_USER is not set, so I can't reach the GPU node"
                nodes = c.firewall_status().get("gpu_nodes") or {}
                off = [h for h in c.GPU_HOSTS if not nodes.get(h, {}).get("up")]     # never touch a node that works
                if not off:
                    return True, "every GPU node is in use, nothing to restart"
                bad = []
                for h in off:
                    rc, o = c.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", "%s@%s" % (c.GPU_USER, h), "sudo -n systemctl restart aquafw-gpu"], 30)
                    if rc:
                        bad.append("%s: %s" % (h, o.strip()[-120:]))
                return (False, "; ".join(bad)) if bad else (True, "restarted on " + ", ".join(off))
            elif n == "add_allow":
                return self._add_allow(*args)
            elif n == "tag_host":
                return self._tag_host(args[0], int(args[1]))
            else:
                return False, "not an action I know"
            return rc == 0, "ok" if rc == 0 else o.strip()[-160:]
        except Exception as e:
            return False, str(e)

    def _add_allow(self, src, dst, proto, dport):
        c = self.c
        with c.lock:
            doc = c.R.parse(open(c.RULES).read())
            rules = [c.R.check_rule(r, i) for i, r in enumerate(doc["rules"])]
            new = {"name": "ops-%d" % self.next_id, "src": src, "dst": dst, "proto": proto, "action": "allow"}
            if proto != "icmp":
                new["dport"] = [dport]
            rules.append(c.R.check_rule(new, len(rules)))
            c.write_file(c.RULES, c.R.emit({"header": doc["header"], "default": doc["default"], "rules": rules}))
        if not c.GPU_USER:
            return True, "rule %s added to rules.yml. GPU_USER is not set, so push it yourself" % new["name"]
        r = c.do_push()
        return True, ("rule %s added and pushed" % new["name"]) if r["ok"] else "rule %s added, push failed: %s" % (new["name"], r["error"])

    def _tag_host(self, ip, tag):
        c = self.c
        if not 1 <= tag <= 65535:
            return False, "bad tag"
        ipaddress.ip_address(ip)
        pairs = {}
        try:
            for p in open(c.MAPF).read().strip().split(","):
                if "=" in p:
                    pairs[p.split("=")[0]] = p.split("=")[1]
        except OSError:
            pass
        pairs[ip] = str(tag)
        c.write_file(c.MAPF, ",".join("%s=%s" % kv for kv in pairs.items()) + "\n")
        rc, o = c.run(["docker", "restart", "lab-radius"], 40)
        return rc == 0, ("%s is now tag %d" % (ip, tag)) if rc == 0 else "map saved, RADIUS restart failed: " + o.strip()[-120:]
