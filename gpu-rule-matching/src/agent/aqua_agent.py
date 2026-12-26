#!/usr/bin/env python3
"""AQUA-FW inline agent. Runs as a sidecar in fw1's network namespace.
nftables sends the first packet of every NEW flow to NFQUEUE; this agent asks the GPU node for a verdict.
Allowed flows are then tracked by the kernel, so replies and later packets never come back here."""
import hashlib, http.server, os, socket, struct, subprocess, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aqua_rules as ar

GPU_HOST = os.environ.get("GPU_HOST", "")
GPU_PORT = int(os.environ.get("GPU_PORT", "9000"))
TIMEOUT = float(os.environ.get("GPU_TIMEOUT_MS", "50")) / 1000.0
FAIL_MODE = os.environ.get("FAIL_MODE", "cpu")             # cpu = evaluate locally if the GPU is unreachable, drop = fail closed
RULES = os.environ.get("RULES", "/rules/rules.yml")
QUEUE = int(os.environ.get("QUEUE", "0"))
METRICS_PORT = int(os.environ.get("METRICS_PORT", "9806"))
NFT = os.environ.get("NFT_FILE", "/app/aqua.nft")
QUIET = os.environ.get("QUIET", "0") == "1"

HDR, REQ, RSP = "!2sBBI", "!IIBHH", "!Bi"
T_REQ, T_RSP, T_PING, T_PONG = 1, 2, 3, 4

arr, nrules, names, default = ar.load_rules(RULES)
rules_md5 = hashlib.md5(open(RULES, "rb").read()).hexdigest()
cpu = ar.bind(os.environ.get("CPU_LIB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "libaquamatch_cpu.so")))
cpu.aq_init(arr, nrules)

sock = None
seq = 0
M = {}                                                       # metric -> value
lock = threading.Lock()


def inc(key, v=1.0):
    with lock:
        M[key] = M.get(key, 0.0) + v


def gpu_open():
    global sock
    if not GPU_HOST:
        return
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(TIMEOUT)
    sock.connect((GPU_HOST, GPU_PORT))


def gpu_ping():
    """Returns (backend, rules md5) or None."""
    if not sock:
        return None
    try:
        sock.send(struct.pack(HDR, b"AQ", T_PING, 0, 0))
        d = sock.recv(512)
        if d[:2] == b"AQ" and d[2] == T_PONG:
            b, _, h = d[struct.calcsize(HDR):].decode().partition("|")
            return b, h
    except OSError:
        pass
    return None


def gpu_verdict(t):
    global seq
    seq = (seq + 1) & 0xFFFFFFFF
    sock.send(struct.pack(HDR, b"AQ", T_REQ, 1, seq) + struct.pack(REQ, *t))
    end = time.time() + TIMEOUT
    while time.time() < end:                                # skip stale replies from earlier timeouts
        d = sock.recv(512)
        magic, typ, count, s = struct.unpack_from(HDR, d, 0)
        if magic == b"AQ" and typ == T_RSP and s == seq and count == 1:
            act, idx = struct.unpack_from(RSP, d, struct.calcsize(HDR))
            return act, idx
    raise socket.timeout()


def cpu_verdict(t):
    pk = (ar.Pkt * 1)()
    pk[0].src, pk[0].dst, pk[0].proto, pk[0].sport, pk[0].dport = t[0], t[1], t[2], t[3], t[4]
    idx, _ = ar.match(cpu, pk, 1)
    i = idx[0]
    return (arr[i].action if i >= 0 else default), i


def decide(t):
    """t = (src, dst, proto, sport, dport) -> (allow, rule index, via)"""
    t0 = time.time()
    if sock:
        try:
            act, idx = gpu_verdict(t)
            rtt = time.time() - t0
            inc("aqua_gpu_rtt_seconds_sum", rtt); inc("aqua_gpu_rtt_seconds_count")
            return act, idx, "gpu", rtt
        except OSError:
            inc("aqua_gpu_errors_total")
    if FAIL_MODE == "cpu" or not sock:
        act, idx = cpu_verdict(t)
        return act, idx, "cpu", time.time() - t0
    return 0, -1, "fail-closed", time.time() - t0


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
    allow, idx, via, rtt = decide(t)
    rule = names[idx] if 0 <= idx < len(names) else "default"
    inc('aqua_decisions_total{action="%s",via="%s"}' % ("allow" if allow else "deny", via))
    inc('aqua_rule_hits_total{rule="%s"}' % rule)
    if not QUIET:
        print("%s %-5s rule=%-10s %s:%d > %s:%d proto=%d via=%s %.2fms" % (
            time.strftime("%H:%M:%S"), "ALLOW" if allow else "DENY", rule, ntoa(t[0]), t[3], ntoa(t[1]), t[4], t[2], via, rtt * 1e3), flush=True)
    return bool(allow)


class Metrics(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with lock:
            lines = ["# TYPE aqua_decisions_total counter", "# TYPE aqua_rule_hits_total counter",
                     "# TYPE aqua_gpu_rtt_seconds summary", "# TYPE aqua_gpu_errors_total counter"]
            lines += ["%s %r" % (k, v) for k, v in sorted(M.items())]
        lines.append("aqua_gpu_up %d" % (1 if gpu_ping() else 0))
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
    st = gpu_ping()
    print("agent: rules=%d md5=%s gpu=%s fail_mode=%s" % (nrules, rules_md5[:8], "%s:%d" % (GPU_HOST, GPU_PORT) if GPU_HOST else "none (local cpu only)", FAIL_MODE), flush=True)
    if st is None:
        print("WARNING: GPU service not answering, using %s" % ("local CPU matching" if FAIL_MODE == "cpu" else "fail-closed drops"), flush=True)
    elif st[1] != rules_md5:
        print("WARNING: rules file on the GPU node differs from this one (%s vs %s). Copy rules.yml and restart both." % (st[1][:8], rules_md5[:8]), flush=True)
    else:
        print("gpu service ok: backend=%s, same rules file" % st[0], flush=True)
    threading.Thread(target=lambda: http.server.ThreadingHTTPServer(("0.0.0.0", METRICS_PORT), Metrics).serve_forever(), daemon=True).start()

    from netfilterqueue import NetfilterQueue
    nfq = NetfilterQueue()

    def cb(pkt):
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
