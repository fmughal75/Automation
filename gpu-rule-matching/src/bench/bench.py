#!/usr/bin/env python3
"""Matcher benchmark. Same rules, same packets, CPU linear scan vs GPU. Writes raw CSV, prints median / p95.
  bench.py verify                      GPU and CPU must give identical answers on random traffic
  bench.py noop                        harness overhead: time calls into an empty library (same call path as the sweep)
  bench.py sweep --backend gpu|cpu|cpumt   latency vs rule count and batch size (the 50k baseline and the n>p crossover)"""
import argparse, csv, ctypes, os, platform, random, socket, statistics, subprocess, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "service"))
import aqua_rules as ar

ap = argparse.ArgumentParser()
ap.add_argument("mode", choices=["verify", "sweep", "noop", "verifytss"])
ap.add_argument("--backend", choices=["gpu", "cpu", "cpumt", "tss", "tssmt"], default="gpu")
ap.add_argument("--libdir", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "service"))
ap.add_argument("--rules", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "rules", "rules.yml"))
ap.add_argument("--sizes", default="100,1000,5000,10000,20000,30000,50000,100000,250000,500000,1000000")
ap.add_argument("--batches", default="1,64,1024")
ap.add_argument("--reps", type=int, default=30)
ap.add_argument("--warmup", type=int, default=5)
ap.add_argument("--out", default="bench_results.csv")
ap.add_argument("--ruleset", choices=["synth", "diverse"], default="synth", help="synth = one tuple of filler, packets hit the last rule; diverse = many tuples, packets hit random rules")
a = ap.parse_args()

real, nreal, _, _ = ar.load_rules(a.rules)
real_rows = [real[i] for i in range(nreal)]


def libpath(b):
    return os.path.join(a.libdir, {"gpu": "libaquamatch.so", "cpu": "libaquamatch_cpu.so", "cpumt": "libaquamatch_cpumt.so", "noop": "libaquamatch_noop.so", "tss": "libaquamatch_tss.so", "tssmt": "libaquamatch_tssmt.so"}[b])


def webpkts(count, rnd):
    pk = (ar.Pkt * count)()
    for i in range(count):                                   # matches the LAST real "web" rule: worst case for a linear scan
        pk[i].src, pk[i].dst, pk[i].proto, pk[i].sport, pk[i].dport = ar.ip4("10.10.10.11"), ar.ip4("198.51.100.2"), 6, rnd.randrange(1024, 65535), 80
    return pk


def randpkts(count, rnd):
    pk = (ar.Pkt * count)()
    for i in range(count):
        pk[i].src = ar.ip4("10.10.%d.%d" % (rnd.randrange(0, 3), rnd.randrange(1, 250))) if rnd.random() < .7 else rnd.getrandbits(32)
        pk[i].dst = rnd.getrandbits(32); pk[i].proto = rnd.choice([1, 6, 17]); pk[i].sport = rnd.getrandbits(16)
        pk[i].dport = rnd.choice([53, 80, 443, 8080, rnd.getrandbits(16)])
    return pk


def diversepkts(count, rnd, rules, nt):
    """each packet is drawn from inside a random rule, so it matches somewhere in the list (the first match may be an earlier overlapping rule)"""
    pk = (ar.Pkt * count)()
    for i in range(count):
        r = rules[rnd.randrange(nt)]
        pk[i].src = r.src_net | (rnd.getrandbits(32) & ~r.src_mask & 0xFFFFFFFF)
        pk[i].dst = r.dst_net | (rnd.getrandbits(32) & ~r.dst_mask & 0xFFFFFFFF)
        pk[i].proto = r.proto or rnd.choice((1, 6, 17)); pk[i].sport = rnd.getrandbits(16)
        pk[i].dport = rnd.randrange(r.dport_lo, r.dport_hi + 1)
    return pk


def sh(cmd):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception:
        return ""


if a.mode == "noop":
    lib = ar.bind(libpath("noop"))
    rnd = random.Random(1)
    newfile = not os.path.exists(a.out)
    f = open(a.out, "a", newline=""); w = csv.writer(f)
    if newfile:
        w.writerow(["time", "host", "backend", "device", "resident_threads_p", "n_rules", "batch", "rep", "wall_ms", "kernel_ms"])
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    print("harness overhead: wall time of ar.match() into an empty library (%d timed calls after %d warm-up)" % (a.reps, a.warmup))
    print("%-6s %10s %10s" % ("batch", "wall p50", "wall p95"))
    for b in [int(x) for x in a.batches.split(",")]:
        pk = webpkts(b, rnd); walls = []
        for r in range(a.warmup + a.reps):
            t0 = time.perf_counter(); ar.match(lib, pk, b); wall = (time.perf_counter() - t0) * 1e3
            if r >= a.warmup:
                walls.append(wall); w.writerow([stamp, socket.gethostname(), "noop", "empty library", 0, 0, b, r - a.warmup, "%.5f" % wall, "0.0000"])
        walls.sort()
        print("%-6d %8.2fus %8.2fus" % (b, statistics.median(walls) * 1e3, walls[int(len(walls) * .95) - 1 if len(walls) > 1 else 0] * 1e3))
    f.close(); print("raw data: %s" % a.out); sys.exit(0)

if a.mode == "verify":
    rnd = random.Random(7)
    g, c = ar.bind(libpath("gpu")), ar.bind(libpath("cpu"))
    m = ar.bind(libpath("cpumt")) if os.path.exists(libpath("cpumt")) else None
    bad = total = 0
    for n in (len(real_rows), 1000, 50000):
        rules, nt = ar.synthetic(n, real_rows) if n > len(real_rows) else (real, nreal)
        g.aq_init(rules, nt); c.aq_init(rules, nt)
        pk = randpkts(2000, rnd)
        gi, _ = ar.match(g, pk, 2000); ci, _ = ar.match(c, pk, 2000)
        d = sum(1 for x, y in zip(gi, ci) if x != y); bad += d; total += 2000
        print("n=%-6d packets=2000 differences=%d" % (nt, d))
        if m:                                                 # multithread CPU vs single-thread CPU, batch of 2000 and single packets
            m.aq_init(rules, nt)
            mi, _ = ar.match(m, pk, 2000)
            dm = sum(1 for x, y in zip(mi, ci) if x != y)
            for k in range(50):
                one = (ar.Pkt * 1)(); one[0] = pk[k]
                mi1, _ = ar.match(m, one, 1); dm += int(mi1[0] != ci[k])
            bad += dm; total += 2050
            print("n=%-6d cpumt vs cpu  differences=%d" % (nt, dm))
    print("VERIFY", "PASS" if bad == 0 else "FAIL (%d of %d differ)" % (bad, total))
    sys.exit(1 if bad else 0)

if a.mode == "verifytss":
    rnd = random.Random(11)
    c = ar.bind(libpath("cpu")); libs = [(b, ar.bind(libpath(b))) for b in ("tss", "tssmt")]
    bad = total = 0
    for kind, mk, n in (("synth", ar.synthetic, len(real_rows)), ("synth", ar.synthetic, 1000), ("synth", ar.synthetic, 50000),
                        ("diverse", ar.synthetic_diverse, 1000), ("diverse", ar.synthetic_diverse, 50000), ("diverse", ar.synthetic_diverse, 200000)):
        rules, nt = mk(n, real_rows) if n > len(real_rows) else (real, nreal)
        c.aq_init(rules, nt)
        sets = [randpkts(2000, rnd), diversepkts(2000, rnd, rules, nt)]
        ref = [ar.match(c, s, 2000)[0] for s in sets]
        for name, lib in libs:
            lib.aq_init(rules, nt); d = 0
            for s, rf in zip(sets, ref):
                d += sum(1 for x, y in zip(ar.match(lib, s, 2000)[0], rf) if x != y)
                for k in range(50):                                   # single-packet calls too
                    one = (ar.Pkt * 1)(); one[0] = s[k]; d += int(ar.match(lib, one, 1)[0][0] != rf[k])
            bad += d; total += 4100
            print("%-8s n=%-7d %-6s differences=%d" % (kind, nt, name, d))
    print("VERIFY TSS", "PASS" if bad == 0 else "FAIL (%d of %d differ)" % (bad, total))
    sys.exit(1 if bad else 0)

lib = ar.bind(libpath(a.backend))
dev, sms, tps = ar.device_info(lib)
p = sms * tps
meta = {"host": socket.gethostname(), "backend": a.backend, "device": dev, "resident_threads_p": p, "python": platform.python_version(),
        "cpu": sh("lscpu | grep 'Model name' | head -1 | cut -d: -f2").strip(),
        "gpu": sh("nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv,noheader"),
        "cuda": sh("nvcc --version | tail -1"), "time": time.strftime("%Y-%m-%d %H:%M:%S")}
print(meta)
newfile = not os.path.exists(a.out)
f = open(a.out, "a", newline=""); w = csv.writer(f)
if newfile:
    w.writerow(["time", "host", "backend", "device", "resident_threads_p", "n_rules", "batch", "rep", "wall_ms", "kernel_ms"])
rnd = random.Random(1)
print("%-9s %-6s %10s %10s %10s   (p = %d resident threads)" % ("rules", "batch", "wall p50", "wall p95", "kernel p50", p))
for n in [int(x) for x in a.sizes.split(",")]:
    rules, nt = (ar.synthetic_diverse if a.ruleset == "diverse" else ar.synthetic)(n, real_rows)
    t0 = time.perf_counter(); lib.aq_init(rules, nt); built = time.perf_counter() - t0
    extra = ""
    if hasattr(lib, "aq_tss_stats"):
        tn, tb = ctypes.c_int(), ctypes.c_long(); lib.aq_tss_stats(ctypes.byref(tn), ctypes.byref(tb))
        extra = ", %d tuples, %.1f MiB" % (tn.value, tb.value / 2**20)
    print("rules=%d  build %.2fs%s" % (nt, built, extra), flush=True)
    ref = None
    if a.ruleset == "diverse" and a.backend != "cpu":              # the single-thread linear scan is the reference for the answers
        ref = ar.bind(libpath("cpu")); ref.aq_init(rules, nt)
    for b in [int(x) for x in a.batches.split(",")]:
        expect = None
        if a.ruleset == "diverse":
            pk = diversepkts(b, rnd, rules, nt)
            expect = ar.match(ref, pk, b)[0] if ref else None
        else:
            pk = webpkts(b, rnd)
        want = nt - 3                                         # index of the web80 rule
        walls, kern = [], []
        reps = a.reps
        for r in range(a.warmup + reps):
            t0 = time.perf_counter()
            idx, kms = ar.match(lib, pk, b)
            wall = (time.perf_counter() - t0) * 1e3
            if a.ruleset == "diverse":
                if expect is not None and idx != expect:
                    sys.exit("WRONG ANSWER: n=%d batch=%d, %d of %d verdicts differ from the linear scan" % (nt, b, sum(1 for x, y in zip(idx, expect) if x != y), b))
            elif idx[0] != want:
                sys.exit("WRONG ANSWER: n=%d batch=%d got rule %d, expected %d" % (nt, b, idx[0], want))
            if r >= a.warmup:
                walls.append(wall); kern.append(kms); w.writerow([meta["time"], meta["host"], a.backend, dev, p, nt, b, r - a.warmup, "%.4f" % wall, "%.4f" % kms])
            if a.backend in ("cpu", "cpumt") and wall > 2000 and r >= 1:
                break                                         # a 2 s sample is enough, do not wait on 30 of them
        walls.sort()
        print("%-9d %-6d %9.3fms %9.3fms %9.3fms" % (nt, b, statistics.median(walls), walls[int(len(walls) * .95) - 1 if len(walls) > 1 else 0], statistics.median(kern)), flush=True)
f.close()
print("raw data: %s" % a.out)
