import csv, statistics, collections, json
allrows = list(csv.DictReader(open("bench_results.csv")))
noop = collections.defaultdict(list)
for r in allrows:
    if r["backend"] == "noop": noop[int(r["batch"])].append(float(r["wall_ms"]))
rows = [r for r in allrows if r["backend"] != "noop"]
W = collections.defaultdict(list); K = collections.defaultdict(list)
for r in rows:
    k = (r["backend"], int(r["n_rules"]), int(r["batch"]))
    W[k].append(float(r["wall_ms"])); K[k].append(float(r["kernel_ms"]))
def p(v, q):
    v = sorted(v); return v[min(len(v)-1, int(len(v)*q))]
med = {k: statistics.median(v) for k, v in W.items()}
kmed = {k: statistics.median(v) for k, v in K.items()}
p95 = {k: p(v, .95) for k, v in W.items()}
_all = ("gpu", "cpu", "cpumt")
N = sorted({k[1] for k in med if all((b, k[1], 1) in med for b in _all)}); N1024 = sorted({k[1] for k in med if k[0]=="gpu" and k[2]==1024 and all((b, k[1], 1024) in med for b in _all)}); NFINE = sorted({k[1] for k in med if k[0]=="gpu" and k[2]==1024 and (("cpu", k[1], 1024) not in med)}); noop_med = {b: statistics.median(v) for b, v in noop.items()}; B = [1, 64, 1024]
meta = {k: rows[0][k] for k in ("host", "device")}
# runs: a run is one (backend, n, batch, start time) group of 30 calls
R = collections.defaultdict(list)
for r in rows:
    R[(r["backend"], int(r["n_rules"]), int(r["batch"]), r["time"])].append(float(r["wall_ms"]))
runs = collections.defaultdict(list)
for (b, n, bt, t), v in sorted(R.items(), key=lambda kv: kv[0][3]):
    runs[(b, n, bt)].append((t, statistics.median(v)))
def rmed(b, n, bt, i): return runs[(b, n, bt)][i][1]
worst = sorted(((p(v, .95)/statistics.median(v), k) for k, v in R.items()), reverse=True)
NRUNS = len(R)
_rep = {k: v for k, v in runs.items() if len(v) > 1 and k[1] != 120000}
maxrunspread = max(max(m for t, m in v)/min(m for t, m in v) - 1 for v in _rep.values())
membw = collections.defaultdict(list)
import os
if os.path.exists("bench_results_membw.csv"):
    for r in csv.DictReader(open("bench_results_membw.csv")): membw[(int(r["threads"]), int(r["mib"]))].append(float(r["gbps"]))
membw_med = {k: statistics.median(v) for k, v in membw.items()}
