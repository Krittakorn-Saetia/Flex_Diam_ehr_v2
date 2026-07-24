"""plot_curves.py — render Fig 4 and Fig 5 for each curve (SS512, SS1024, BN254)
from the per-curve CSVs, and print a comparison summary.

Reads exp3_<CURVE>.csv / exp4_<CURVE>.csv (from run_all_curves.sh) and writes
figs/curves/fig4_<CURVE>.{pdf,png} and fig5_<CURVE>.{pdf,png}. Nothing fabricated
— every value comes from the measured CSVs.
"""
import csv
import os

import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter, LogLocator

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["DejaVu Serif", "Times New Roman", "Times"],
    "font.size": 11, "axes.titlesize": 11.5, "axes.labelsize": 11.5,
    "xtick.labelsize": 10, "ytick.labelsize": 10, "legend.fontsize": 9.5,
    "axes.linewidth": 1.0, "lines.linewidth": 1.8, "lines.markersize": 6.0,
    "axes.grid": True, "grid.alpha": 0.4, "grid.linestyle": ":",
    "grid.linewidth": 0.6, "savefig.bbox": "tight", "savefig.pad_inches": 0.04,
})

SCHEMES = [
    ("Ref [20]", "Ref [20]", "#1f77b4", "o"),
    ("Ref [24]", "Ref [24]", "#ff7f0e", "s"),
    ("Ref [28]", "Ref [28]", "#2ca02c", "^"),
    ("FLEX-DIAM", "FLEX-DIAM", "#d62728", "D"),
]
CURVES = ["SS512", "SS1024", "BN254"]
SEC = {"SS512": "80-bit", "SS1024": "128-bit", "BN254": "128-bit"}

OUTDIR = os.path.join("figs", "curves")
os.makedirs(OUTDIR, exist_ok=True)


def load(path):
    with open(path, newline="") as f:
        r = csv.reader(f)
        header = next(r)
        xs, cols = [], {h: [] for h in header[1:]}
        for row in r:
            xs.append(float(row[0]))
            for h, v in zip(header[1:], row[1:]):
                cols[h].append(float(v))
    return xs, cols


def plot(csv_path, xlabel, out_name, xlog, title):
    if not os.path.exists(csv_path):
        print(f"  (skip: {csv_path} not found)")
        return None, None
    xs, cols = load(csv_path)
    fig, ax = plt.subplots(figsize=(5.0, 3.3))
    for col, label, color, marker in SCHEMES:
        ax.plot(xs, cols[col], label=label, color=color, marker=marker,
                linestyle="-", markerfacecolor=color,
                markeredgecolor="white", markeredgewidth=0.8)
    ax.set_xlabel(xlabel)
    ax.set_ylabel("Latency (ms, log scale)")
    ax.set_title(title)
    ax.set_yscale("log")
    if xlog:
        ax.set_xscale("log")
    else:
        ax.set_xlim(min(xs) - max(xs) * 0.02, max(xs) * 1.03)
    ax.yaxis.set_major_locator(LogLocator(base=10, numticks=8))
    ax.yaxis.set_major_formatter(FuncFormatter(
        lambda y, _: f"{int(y):,}" if y >= 1 else f"{y:g}"))
    ax.grid(which="minor", alpha=0.18, linestyle=":", linewidth=0.4)
    ax.legend(loc="best", frameon=True, framealpha=0.96, edgecolor="#888")
    ax.set_axisbelow(True)
    fig.tight_layout()
    pdf = os.path.join(OUTDIR, out_name + ".pdf")
    fig.savefig(pdf)
    fig.savefig(pdf.replace(".pdf", ".png"), dpi=300)
    plt.close(fig)
    print(f"  saved {pdf}")
    return xs, cols


def summarize(name, data_by_curve):
    """Print FLEX-DIAM vs each baseline at the largest N, per curve."""
    print(f"\n=== {name}: FLEX-DIAM vs baselines at largest N ===")
    for curve in CURVES:
        if curve not in data_by_curve or data_by_curve[curve][0] is None:
            continue
        xs, cols = data_by_curve[curve]
        n = xs[-1]
        flex = cols["FLEX-DIAM"][-1]
        parts = []
        for col, label, _, _ in SCHEMES[:-1]:
            b = cols[col][-1]
            verdict = f"{b/flex:.1f}x faster" if flex < b else f"{flex/b:.1f}x SLOWER"
            parts.append(f"{label}={b:.0f}({verdict})")
        print(f"  {curve:<7} ({SEC[curve]}) N={int(n)}: FLEX-DIAM={flex:.0f} ms  |  " + "  ".join(parts))


if __name__ == "__main__":
    print("=== Rendering per-curve figures ===")
    fig4 = {}
    fig5 = {}
    for curve in CURVES:
        print(f"[{curve}]")
        fig4[curve] = plot(f"exp3_{curve}.csv", "Number of revoked users",
                           f"fig4_{curve}", False,
                           f"Post-revocation update — {curve} ({SEC[curve]})")
        fig5[curve] = plot(f"exp4_{curve}.csv", "Number of shared EHR records",
                           f"fig5_{curve}", True,
                           f"Cross-domain sharing — {curve} ({SEC[curve]})")
    summarize("Fig 4 (post-revocation update)", fig4)
    summarize("Fig 5 (cross-domain sharing)", fig5)
    print(f"\nFigures in {OUTDIR}/")
