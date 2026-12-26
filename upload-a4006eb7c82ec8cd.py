import sys; sys.path.insert(0, '.')
from stats import *
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
plt.rcParams.update({"font.family": "serif", "font.serif": ["Liberation Serif"], "font.size": 8, "pdf.fonttype": 42,
                     "axes.edgecolor": "#444", "axes.linewidth": .6, "xtick.color": "#333", "ytick.color": "#333"})
INK, MUTE = "#191919", "#666666"
S = {"gpu": ("GPU (RTX 2060)", "#257de0", "-", "o"), "cpumt": ("CPU, 8 threads", "#00b894", "--", "s"), "cpu": ("CPU, 1 thread", "#f47230", ":", "^")}
fig, axs = plt.subplots(1, 2, figsize=(7.16, 2.55))
for ax, b, title in zip(axs, (1, 1024), ("(a) one packet per call", "(b) batch of 1,024 packets")):
    for key in ("cpu", "cpumt", "gpu"):
        name, col, ls, mk = S[key]
        ax.plot(N, [med[(key, n, b)] for n in N], color=col, ls=ls, marker=mk, ms=3.6, lw=1.3, mec="white", mew=.5, label=name, zorder=3)
    ax.axvline(30720, color=MUTE, lw=.7, ls=(0, (4, 3)), zorder=1)
    ax.set_xscale("log"); ax.set_yscale("log")
    ax.set_xlabel("rules in the list (n)"); ax.set_title(title, fontsize=8.5, color=INK, loc="left")
    ax.grid(True, which="major", color="#e4e4e4", lw=.5, zorder=0); ax.tick_params(length=2.5, width=.5)
    for s in ("top", "right"): ax.spines[s].set_visible(False)
axs[0].set_ylabel("median wall time per call (ms)")
axs[0].text(30720 * 1.12, axs[0].get_ylim()[0] * 1.5, "p = 30,720", color=MUTE, fontsize=7, va="bottom")
axs[1].text(30720 * 1.12, axs[1].get_ylim()[0] * 1.6, "p = 30,720", color=MUTE, fontsize=7, va="bottom")
axs[0].legend(loc="upper left", frameon=False, fontsize=7.5, handlelength=2.6)
fig.tight_layout(pad=.4, w_pad=1.4)
fig.savefig("fig1.pdf"); print("ok")
