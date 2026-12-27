#!/usr/bin/env python3
"""AQUA-FW inline agent. Runs as a sidecar in fw1's network namespace.
nftables sends the first packet of every NEW flow to NFQUEUE; this agent asks the GPU node for a verdict.
Allowed flows are then tracked by the kernel, so replies and later packets never come back here."""
import hashlib, hmac, http.server, os, socket, struct, subprocess, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aqua_rules as ar
try:
    import sgt as sgtmod
except Exception:
    sgtmod = None

GPU_HOSTS = [h.strip() for h in (os.environ.get("GPU_HOSTS") or os.environ.get("GPU_HOST", "")).split(",") if h.strip()]
GPU_PORT = int(os.environ.get("GPU_PORT", "9000"))
TIMEOUT = float(os.environ.get("GPU_TIMEOUT_MS", "50")) / 1000.0
FAIL_MODE = os.environ.get("FAIL_MODE", "cpu")             # cpu = evaluate locally if the GPU is unreachable, drop = fail closed
RULES = os.environ.get("RULES", "/rules/rules.yml")
QUEUE = int(os.environ.get("QUEUE", "0"))
METRICS_PORT = int(os.environ.get("METRICS_PORT", "9806"))
NFT = os.environ.get("NFT_FILE", "/app/aqua.nft")
QUIET = os.environ.get("QUIET", "0") == "1"
SGT_FILE = os.environ.get("SGT", "/rules/sgt.yml")
sgt = None                                                 # Security Group Tags: no tag on the source = drop, before the GPU is asked
if sgtmod and os.path.exists(SGT_FILE):
    _s = sgtmod.Sgt(SGT_FILE)
    sgt = _s if _s.enabled else None

HDR, REQ, RSP = "!2sBBI", "!IIBHH", "!Bi"
T_REQ, T_RSP, T_PING, T_PONG = 1, 2, 3, 4

arr, nrules, names, default = ar.load_rules(RULES)
rules_md5 = hashlib.md5(open(RULES, "rb").read()).hexdigest()
cpu = ar.bind(os.environ.get("CPU_LIB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "libaquamatch_cpu.so")))
cpu.aq_init(arr, nrules)

M = {}                                                       # metric -> value
lock = threading.Lock()


def inc(key, v=1.0):
    with lock:
        M[key] = M.get(key, 0.0) + v


KEYFILE = os.environ.get("GPU_KEY", "/guard/gpu.key")        # there = every question and answer is signed, anything else is ignored
KEY = bytes.fromhex(open(KEYFILE).read().strip()) if os.path.exists(KEYFILE) else b""


def ask(sock, pkt):
    """Sends one question. Returns its random number, which the answer has to carry."""
    if not KEY:
        sock.send(pkt)
        return b""
    n = os.urandom(8)
    sock.send(b"AS" + n + pkt + hmac.new(KEY, b"Q" + n + pkt, hashlib.sha256).digest()[:16])
    return n


def opened(d, n):
    """The answer without its signature, or b"" when it isn't a real answer to this question."""
    if not KEY:
        return d
    if d[:2] == b"AS" and len(d) >= 26 and hmac.compare_digest(hmac.new(KEY, b"R" + d[2:10] + d[10:-16], hashlib.sha256).digest()[:16], d[-16:]):
        return d[10:-16] if d[2:10] == n else b""             # signed but for another question: a late answer
    inc("aqua_gpu_forged_total")
    return b""


class Gpu:
    """One GPU node. A node gets flows only while it answers AND has the same rules file as this agent."""
    PING_EVERY, PING_TIMEOUT = 1.0, 0.3
    DOWN_AFTER, UP_AFTER = 2, 2                              # misses in a row to leave, good pings in a row to come back

    def __init__(self, host):
        self.host, self.seq, self.up, self.why = host, 0, False, "not checked yet"
        self.miss = self.good = 0
        self.backend, self.rules_ok, self.lk = "?", False, threading.Lock()
        self.sock, self.psock = self._open(TIMEOUT), self._open(self.PING_TIMEOUT)      # verdicts and health checks never share a socket

    def _open(self, timeout):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.connect((self.host, GPU_PORT))
        return s

    def ping(self):
        """Returns (backend, rules md5) or None."""
        self.pseq = (getattr(self, "pseq", 0) + 1) & 0xFFFFFFFF
        try:
            n = ask(self.psock, struct.pack(HDR, b"AQ", T_PING, 0, self.pseq))
            end = time.monotonic() + self.PING_TIMEOUT
            while time.monotonic() < end:
                d = opened(self.psock.recv(512), n)
                if not d:
                    continue
                magic, typ, _, s = struct.unpack_from(HDR, d, 0)
                if magic == b"AQ" and typ == T_PONG and s == self.pseq:
                    b, _, h = d[struct.calcsize(HDR):].decode().partition("|")
                    return b, h
        except (OSError, struct.error, UnicodeDecodeError):
            pass
        return None

    def _set(self, up, why):
        if up != self.up or (not up and why != self.why):
            print("gpu %s: %s (%s)" % (self.host, "UP" if up else "DOWN", why), flush=True)
            if up != self.up:
                inc('aqua_gpu_node_changes_total{node="%s"}' % self.host)
        self.up, self.why = up, why

    def missed(self, why, now=False):
        with self.lk:
            self.good, self.miss = 0, self.miss + 1
            if now or self.miss >= self.DOWN_AFTER or not self.up:
                self._set(False, why)

    def check(self, first=False):
        r = self.ping()
        self.rules_ok = bool(r and r[1] == rules_md5)
        if r is None:
            return self.missed("no answer")
        if not self.rules_ok:
            return self.missed("different rules file, run rules-push", now=True)
        with self.lk:
            self.backend, self.miss, self.good = r[0], 0, self.good + 1
            if self.up or first or self.good >= self.UP_AFTER:
                self._set(True, "backend=%s, same rules file" % r[0])

    def watch(self):
        while True:
            time.sleep(self.PING_EVERY)
            try:
                self.check()
            except Exception as e:
                self.missed("check failed: %s" % e)

    def verdict(self, t):
        self.seq = (self.seq + 1) & 0xFFFFFFFF
        n = ask(self.sock, struct.pack(HDR, b"AQ", T_REQ, 1, self.seq) + struct.pack(REQ, *t))
        end = time.monotonic() + TIMEOUT
        while time.monotonic() < end:                       # skip stale replies from earlier timeouts
            d = opened(self.sock.recv(512), n)
            if not d:
                continue
            magic, typ, count, s = struct.unpack_from(HDR, d, 0)
            if magic == b"AQ" and typ == T_RSP and s == self.seq and count == 1:
                self.miss = 0
                return struct.unpack_from(RSP, d, struct.calcsize(HDR))
        raise socket.timeout("timed out")


gpus = []
turn = 0
handled = 0


def gpu_open():
    for h in GPU_HOSTS:
        g = Gpu(h); g.check(first=True); gpus.append(g)


def cpu_verdict(t):
    pk = (ar.Pkt * 1)()
    pk[0].src, pk[0].dst, pk[0].proto, pk[0].sport, pk[0].dport = t[0], t[1], t[2], t[3], t[4]
    idx, _ = ar.match(cpu, pk, 1)
    i = idx[0]
    return (arr[i].action if i >= 0 else default), i


def decide(t):
    """t = (src, dst, proto, sport, dport) -> (allow, rule index, via, seconds, gpu node)
    Active/active: healthy nodes take turns. If one misses, the same flow goes to the next node, then to the local CPU."""
    global turn
    t0 = time.monotonic()
    live = [g for g in gpus if g.up]
    turn += 1
    for i in range(len(live)):
        g = live[(turn + i) % len(live)]
        t1 = time.monotonic()
        try:
            act, idx = g.verdict(t)
        except (OSError, struct.error) as e:
            inc("aqua_gpu_errors_total"); inc('aqua_gpu_node_errors_total{node="%s"}' % g.host)
            g.missed("no verdict: %s" % e, now=isinstance(e, ConnectionRefusedError))
            continue
        rtt = time.monotonic() - t1
        inc("aqua_gpu_rtt_seconds_sum", rtt); inc("aqua_gpu_rtt_seconds_count")
        inc('aqua_gpu_node_verdicts_total{node="%s"}' % g.host); inc('aqua_gpu_node_rtt_seconds_sum{node="%s"}' % g.host, rtt)
        return act, idx, "gpu", time.monotonic() - t0, g.host
    if FAIL_MODE == "cpu" or not gpus:
        act, idx = cpu_verdict(t)
        return act, idx, "cpu", time.monotonic() - t0, ""
    return 0, -1, "fail-closed", time.monotonic() - t0, ""


def parse(p):
    """IPv4 payload -> (src, dst, proto, sport, dport) or None."""
    if len(p) < 20 or p[0] >> 4 != 4:
        return None
    ihl = (p[0] & 15) * 4
    if struct.unpack_from("!H", p, 6)[0] & 0x1FFF:
        return None                                         # non-first fragment, no ports to read
    proto = p[9]
    src, dst = struct.unpack_from("!II", p, 12)
    sport = dport = 0
    if proto in (6, 17) and len(p) >= ihl + 4:
        sport, dport = struct.unpack_from("!HH", p, ihl)
    return src, dst, proto, sport, dport


def ntoa(i):
    return socket.inet_ntoa(struct.pack("!I", i))


def handle(payload):
    t = parse(payload)
    if t is None:
        inc('aqua_decisions_total{action="deny",via="unparsed"}')
        return False
    sg = ""
    if sgt:
        s_ok, s_rule, s_tag, d_tag = sgt.check(ntoa(t[0]), ntoa(t[1]))
        sg = " sgt=%d>%d" % (s_tag, d_tag)
        if not s_ok:
            inc('aqua_decisions_total{action="deny",via="sgt"}')
            inc('aqua_rule_hits_total{rule="%s"}' % s_rule)
            if not QUIET:
                print("%s %-5s rule=%-10s %s:%d > %s:%d proto=%d via=sgt 0.00ms%s" % (
                    time.strftime("%H:%M:%S"), "DENY", s_rule, ntoa(t[0]), t[3], ntoa(t[1]), t[4], t[2], sg), flush=True)
            return False
    allow, idx, via, rtt, node = decide(t)
    rule = names[idx] if 0 <= idx < len(names) else "default"
    inc('aqua_decisions_total{action="%s",via="%s"}' % ("allow" if allow else "deny", via))
    inc('aqua_rule_hits_total{rule="%s"}' % rule)
    if not QUIET:
        print("%s %-5s rule=%-10s %s:%d > %s:%d proto=%d via=%s %.2fms%s%s" % (
            time.strftime("%H:%M:%S"), "ALLOW" if allow else "DENY", rule, ntoa(t[0]), t[3], ntoa(t[1]), t[4], t[2], via, rtt * 1e3, sg, " gpu=" + node if node else ""), flush=True)
    return bool(allow)


class Metrics(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/healthz":                          # the guard asks this twice a second
            body = b"%d" % handled
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            return
        if self.path.startswith("/sgt"):
            import json
            doc = {"enabled": bool(sgt), "bindings": sgt.bindings() if sgt else [], "stats": sgt.stats if sgt else {},
                   "tags": {str(k): v for k, v in sgt.names.items()} if sgt else {}, "matrix": sgt.matrix if sgt else [],
                   "default": sgt.default if sgt else "deny", "lookup_nets": [str(n) for n in sgt.nets] if sgt else []}
            body = json.dumps(doc).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            return
        with lock:
            lines = ["# TYPE aqua_decisions_total counter", "# TYPE aqua_rule_hits_total counter",
                     "# TYPE aqua_gpu_rtt_seconds summary", "# TYPE aqua_gpu_errors_total counter"]
            lines += ["%s %r" % (k, v) for k, v in sorted(M.items())]
        lines.append("aqua_gpu_up %d" % (1 if any(g.up for g in gpus) else 0))
        for g in gpus:
            lines.append('aqua_gpu_node_up{node="%s"} %d' % (g.host, g.up))
            lines.append('aqua_gpu_node_rules_ok{node="%s"} %d' % (g.host, g.rules_ok))
        lines.append("aqua_gpu_signed %d" % bool(KEY))
        lines.append("aqua_sgt_enabled %d" % (1 if sgt else 0))
        if sgt:
            lines += ['aqua_sgt_lookups_total{result="%s"} %d' % (k, v) for k, v in sorted(sgt.stats.items())]
        body = ("\n".join(lines) + "\n").encode()
        self.send_response(200); self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

    def log_message(self, *a):
        pass


def selftest():
    def pkt(src, dst, proto, sport, dport):
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 24, 1, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
        return ip + struct.pack("!HH", sport, dport)
    cases = [("10.10.10.11", "198.51.100.2", 6, 40000, 80, True), ("10.10.10.11", "198.51.100.2", 6, 40000, 8080, False),
             ("10.10.10.12", "198.51.100.2", 1, 0, 0, True), ("10.10.10.11", "8.8.8.8", 17, 5353, 53, True),
             ("198.51.100.2", "10.10.10.11", 6, 40000, 80, False), ("10.10.10.11", "198.51.100.2", 17, 5000, 123, False)]
    bad = 0
    for s, d, pr, sp, dp, want in cases:
        got = handle(pkt(s, d, pr, sp, dp)); bad += got != want
        print("  %s %s:%d>%s:%d proto %d" % ("ok  " if got == want else "FAIL", s, sp, d, dp, pr))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    gpu_open()
    if "--selftest" in sys.argv:
        selftest()
    print("sgt: %s" % ("ON, source must carry a tag (radius %s)" % sgt.radius.get("host") if sgt else "off"), flush=True)
    print("gpu messages: %s" % ("signed" if KEY else "not signed"), flush=True)
    print("agent: rules=%d md5=%s gpus=%s fail_mode=%s" % (nrules, rules_md5[:8], ",".join(GPU_HOSTS) or "none (local cpu only)", FAIL_MODE), flush=True)
    ok = [g.host for g in gpus if g.up]
    if ok:
        print("gpu service ok: %d of %d nodes active, same rules file" % (len(ok), len(gpus)), flush=True)
    else:
        print("WARNING: no GPU node is usable, using %s" % ("local CPU matching" if FAIL_MODE == "cpu" or not gpus else "fail-closed drops"), flush=True)
    for g in gpus:
        threading.Thread(target=g.watch, daemon=True).start()
    threading.Thread(target=lambda: http.server.ThreadingHTTPServer(("0.0.0.0", METRICS_PORT), Metrics).serve_forever(), daemon=True).start()

    from netfilterqueue import NetfilterQueue
    nfq = NetfilterQueue()

    def cb(pkt):
        global handled
        handled += 1
        try:
            ok = handle(pkt.get_payload())
        except Exception as e:                              # fail closed on any bug
            print("error:", e, flush=True); ok = False
        pkt.accept() if ok else pkt.drop()

    nfq.bind(QUEUE, cb, max_len=4096)
    if os.path.exists(NFT):
        subprocess.run(["nft", "-f", NFT], check=True)
        subprocess.run(["nft", "delete", "table", "inet", "corefw"], stderr=subprocess.DEVNULL)   # the static policy is replaced
        print("nftables: table inet aqua active, inet corefw removed. new flows go to queue %d" % QUEUE, flush=True)
    try:
        nfq.run()
    finally:
        nfq.unbind()
