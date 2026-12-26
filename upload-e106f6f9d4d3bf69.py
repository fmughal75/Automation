import sys; sys.path.insert(0, '.')
from stats import *
import re

def us(v): return "%.1f" % (v * 1000)
def ms(v): return ("%.2f" % v) if v < 100 else ("%.0f" % v)
def x(r): return ("%.1f" % r) if r < 100 else ("%.0f" % r)
g = lambda n, b: med[('gpu', n, b)]; c1 = lambda n, b: med[('cpu', n, b)]; c8 = lambda n, b: med[('cpumt', n, b)]
gk = lambda n, b: kmed[('gpu', n, b)]

# ---------- tables
t1 = []
for n in (100, 1000, 5000, 10000, 30000, 50000, 100000, 250000, 500000, 1000000):
    t1.append("%s & %s & %s & %s & %s \\\\" % (format(n, ","), us(c1(n,1)), us(c8(n,1)), us(g(n,1)), us(gk(n,1))))
t2 = []
for n in (100, 1000, 5000, 10000, 30000, 50000, 100000, 150000, 200000, 250000, 500000, 1000000):
    t2.append("%s & %s & %s & %s & %s & %s \\\\" % (format(n, ","), ms(c1(n,1024)), ms(c8(n,1024)), ms(g(n,1024)), x(c1(n,1024)/g(n,1024)), x(c8(n,1024)/g(n,1024))))

big = [n for n in N1024 if n >= 5000]
r8 = [c8(n,1024)/g(n,1024) for n in big]; r1 = [c1(n,1024)/g(n,1024) for n in big]
small = [n for n in N if n <= 50000]
gw_lo = min(g(n,1) for n in small); gw_hi = max(g(n,1) for n in small)
gk_lo = min(gk(n,1) for n in N if n <= 100000); gk_hi = max(gk(n,1) for n in N if n <= 100000)
within10 = sum(1 for r,k in worst if r <= 1.10); maxspread = worst[0][0]
V = {
 "GW_LO": "%.3f" % gw_lo, "GW_HI": "%.3f" % gw_hi, "G100K": "%.3f" % g(100000,1), "G250K": "%.3f" % g(250000,1), "G1M": "%.3f" % g(1000000,1),
 "GK_LO": "%.3f" % gk_lo, "GK_HI": "%.3f" % gk_hi, "GK250": "%.3f" % gk(250000,1), "GK500": "%.3f" % gk(500000,1), "GK1M": "%.3f" % gk(1000000,1),
 "C1_20K": "%.3f" % c1(20000,1), "G_20K": "%.3f" % g(20000,1), "C1_30K": "%.3f" % c1(30000,1), "G_30K": "%.3f" % g(30000,1),
 "C1_50K": "%.3f" % c1(50000,1), "X1_50K": x(c1(50000,1)/g(50000,1)), "X1_1M": x(c1(1000000,1)/g(1000000,1)),
 "C8_100K": "%.3f" % c8(100000,1), "G_100K": "%.3f" % g(100000,1), "X8_250K": x(c8(250000,1)/g(250000,1)), "X8_500K": x(c8(500000,1)/g(500000,1)), "X8_1M": x(c8(1000000,1)/g(1000000,1)),
 "R8LO": "%.1f" % min(r8), "R8HI": "%.1f" % max(r8), "R1LO": "%.0f" % min(r1), "R1HI": "%.0f" % max(r1),
 "R8_50K": x(c8(50000,1024)/g(50000,1024)), "R1_50K": x(c1(50000,1024)/g(50000,1024)),
 "C1_50K_B": ms(c1(50000,1024)), "C8_50K_B": ms(c8(50000,1024)), "G_50K_B": ms(g(50000,1024)),
 "G_100K_B": ms(g(100000,1024)), "G_150K_B": ms(g(150000,1024)), "G_200K_B": ms(g(200000,1024)), "GSTEP": x(g(150000,1024)/g(100000,1024)), "G_250K_B": ms(g(250000,1024)), "G_500K_B": ms(g(500000,1024)),
 "TP_G": "%.0f" % (1024/g(50000,1024)*1000/1000), "TP_8": "%.0f" % (1024/c8(50000,1024)*1000/1000), "TP_1": "%.1f" % (1024/c1(50000,1024)*1000/1000),
 "RE_G": "%.1f" % (1024*1e6/(gk(1000000,1024)/1000)/1e9), "RE_8": "%.1f" % (1024*1e6/(kmed[('cpumt',1000000,1024)]/1000)/1e9), "RE_1": "%.2f" % (1024*1e6/(kmed[('cpu',1000000,1024)]/1000)/1e9),
 "G_5K_K": "%.3f" % gk(5000,1024), "G_1M_K": "%.1f" % gk(1000000,1024),
 "SPREAD": "%.0f" % ((maxspread-1)*100), "W10": str(within10), "NCELL": str(len(worst)), "NROWS": format(len(rows), ","),
}
import os
V["C8_100"] = us(c8(100,1)); V["C1_100"] = us(c1(100,1))
V["C1_100NET"] = "%.1f" % ((c1(100,1)-noop_med[1])*1000); V["C8_100NET"] = "%.1f" % ((c8(100,1)-noop_med[1])*1000); V["NOOP1US"] = us(noop_med[1])
for k,n in (("100",100000),("150",150000),("250",250000),("500",500000)): V["MIB"+k] = "%.1f" % (24*n/2**20)
em = os.environ.get("EMAIL", "").strip()
V["EMAILLINE"] = ("\\texttt{%s}\\\\\n" % em.replace("_", "\\_")) if em else ""
n1, n1024 = us(noop_med[1]), "%.0f" % (noop_med[1024]*1000)
V["NOOP"] = (", measured separately as a median of %s~$\\mu$s per call for one packet and %s~$\\mu$s for 1,024 packets over 30 calls into an empty library function" % (n1, n1024)) if (n1 and n1024) else ", which is a few microseconds"

bw = lambda f, n: 24*n/(f(n,1)/1000)/1e9
V.update({
 "S8_250": x(c1(250000,1)/c8(250000,1)), "S8_500": x(c1(500000,1)/c8(500000,1)), "S8_1M": x(c1(1000000,1)/c8(1000000,1)),
 "ST1_500": x(c1(500000,1)/c1(250000,1)), "ST1_1M": x(c1(1000000,1)/c1(500000,1)),
 "BW1_250": "%.0f" % bw(c1,250000), "BW8_250": "%.0f" % bw(c8,250000), "BW1_500": "%.0f" % bw(c1,500000), "BW8_500": "%.0f" % bw(c8,500000),
 "S8B_250": x(c1(250000,1024)/c8(250000,1024)), "S8B_500": x(c1(500000,1024)/c8(500000,1024)),
 "ST1B_500": x(c1(500000,1024)/c1(250000,1024)),
})

kr = lambda n: 24*n*1024/(kmed[('gpu',n,1024)]/1000)/1e9
hi = [kr(n) for n in N1024 if n >= 150000]
V.update({"BWG100": "%.0f" % kr(100000), "BWGLO": "%.0f" % min(hi), "BWGPCT": "%.0f" % (100*min(hi)/336),
 "PP1_500": "%.2f" % (c1(500000,1024)/1024), "SG1_500": "%.2f" % c1(500000,1), 
 "BB8_500": "%.0f" % (24*500000*1024/(c8(500000,1024)/1000)/1e9), "BB8_1M": "%.0f" % (24*1000000*1024/(c8(1000000,1024)/1000)/1e9)})

kb = lambda n: 24*n*1024/(kmed[('gpu',n,1024)]/1000)/1e9
V.update({"F120": ms(g(120000,1024)), "F128": ms(g(128000,1024)), "F132": ms(g(132000,1024)), "F136": ms(g(136000,1024)), "F144": ms(g(144000,1024)),
 "F120BW": "%.0f" % kb(120000), "F128BW": format(int(round(kb(128000))), ","), "F144BW": "%.0f" % kb(144000)})

m = membw_med
fa = max(abs(rmed("gpu",n,1024,0)/rmed("gpu",n,1024,1)-1) for n in (128000,131072,132000,136000,144000))
V.update({"F134": ms(g(134000,1024)), "F120A": ms(rmed("gpu",120000,1024,0)), "F120D": ms(rmed("gpu",120000,1024,1)),
 "FAGREE": "%.1f" % (100*fa), "SLOWBW": "780", "FASTBW": "1,125",
 "M8_6": "%.0f" % m[(8,6)], "M8_12": "%.1f" % m[(8,12)], "M1_12": "%.1f" % m[(1,12)], "M8_1G": "%.1f" % m[(8,1024)], "M1_1G": "%.1f" % m[(1,1024)],
 "RDRAM": "%.1f" % (24*250000/(c8(250000,1)/1000)/1e9/m[(8,1024)]), "RUNSPREAD": "%.1f" % (100*maxrunspread)})
V["NCELL"] = str(NRUNS)
V["SPBW250"] = "%.0f" % (24*250000/(gk(250000,1)*1e-3)/1e9)
V["NOOP1"] = n1
V["NOOP1024"] = n1024

# ---------- tuple space search (separate CSVs)
import csv, statistics, collections
def loadmed(fn):
    d = collections.defaultdict(list)
    for r in csv.DictReader(open(fn)): d[(r['backend'], int(r['n_rules']), int(r['batch']))].append(float(r['wall_ms']))
    return {k: statistics.median(v) for k, v in d.items()}
dv = loadmed("bench_results_diverse.csv"); ts = loadmed("bench_results_tss.csv")
NTSS = sum(1 for _ in open("bench_results_diverse.csv")) + sum(1 for _ in open("bench_results_tss.csv")) - 2
def f3(v): return ("%.3f" % v) if v < 10 else (("%.1f" % v) if v < 100 else "%.0f" % v)
DN = (1000, 10000, 50000, 100000, 250000, 500000, 1000000)
t4 = []
for n in DN:
    t4.append("%s & %s & %s & %s & %s & %s & %s \\\\" % (format(n, ","), f3(dv[('cpu',n,1024)]), f3(dv[('cpumt',n,1024)]), f3(dv[('gpu',n,1024)]), f3(dv[('tss',n,1024)]), f3(dv[('tssmt',n,1024)]), x(dv[('gpu',n,1024)]/dv[('tssmt',n,1024)])))
r8 = lambda n: dv[('gpu',n,1024)]/dv[('tssmt',n,1024)]; r1 = lambda n: dv[('gpu',n,1024)]/dv[('tss',n,1024)]
sp = [dv[(b,n,1)] for b in ('tss','tssmt') for n in DN]; gsp = [dv[('gpu',n,1)] for n in DN]
r64 = [dv[('gpu',n,64)]/dv[('tssmt',n,64)] for n in DN]
tso = [ts[('tss',n,1024)] for n in DN]
assert all(r64[i] > 1 for i in range(len(DN))), r64
assert r8(1000) < 1 and r8(10000) < 1 and r8(50000) > 1
assert abs(dv[('gpu',100000,1024)]/g(100000,1024)-1) < 0.035 and abs(dv[('gpu',250000,1024)]/g(250000,1024)-1) < 0.035
TSV = {"R_T8_50K": x(r8(50000)), "R_T8_250K": x(r8(250000)), "R_T8_1M": x(r8(1000000)), "R_T1_250K": x(r1(250000)), "R_T1_1M": x(r1(1000000)),
 "D_G_1K": f3(dv[('gpu',1000,1024)]), "D_G_10K": f3(dv[('gpu',10000,1024)]), "D_T8_1K": f3(dv[('tssmt',1000,1024)]), "D_T8_10K": f3(dv[('tssmt',10000,1024)]),
 "D_T1_50K": f3(dv[('tss',50000,1024)]), "D_G_50K": f3(dv[('gpu',50000,1024)]),
 "TGROW": "%.1f" % (dv[('tss',1000000,1024)]/dv[('tss',1000,1024)]), "R64_LO": x(min(r64)), "R64_HI": x(max(r64)),
 "TS_D1_LO": us(min(sp)), "TS_D1_HI": us(max(sp)), "GD_1_LO": us(min(gsp)), "GD_1_HI": us(max(gsp)),
 "TS_O1": us(statistics.median([ts[(b,n,1)] for b in ('tss',) for n in DN])), "TS_OB_LO": f3(min(tso)), "TS_OB_HI": f3(max(tso)),
 "G_100K_ORIG": f3(g(100000,1024)), "G_100K_DIV": f3(dv[('gpu',100000,1024)]), "G_250K_ORIG": f3(g(250000,1024)), "G_250K_DIV": f3(dv[('gpu',250000,1024)]), "TSS_1K_O": f3(ts[('tss',1000,1024)]), "TSS_1K_D": f3(dv[('tss',1000,1024)]),
 "NTSSROWS": format(NTSS, ","), "TSS_BUILD": "0.1", "TSS_MIB": "33"}
tpl = open("paper_template.tex").read()
tpl = tpl.replace("%%TABLE1%%", "\n".join(t1)).replace("%%TABLE2%%", "\n".join(t2)).replace("%%TABLE4%%", "\n".join(t4))
V.update(TSV)
for k, v in V.items(): tpl = tpl.replace("<<%s>>" % k, v)
left = re.findall(r"<<[A-Z0-9_]+>>", tpl); assert not left, left
open("paper.tex", "w").write(tpl); print("wrote paper.tex", len(tpl))
print(V)
