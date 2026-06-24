"""plot_figs.py — render Fig 4 and Fig 5 from the REAL measurement CSVs.

This replaces the data-generation half of the original build_figs.py (which
produced plausible-but-synthetic numbers). It keeps that script's IEEE
conference styling but READS exp3_post_revocation_update.csv and
exp4_sharing_latency.csv instead of inventing data. Nothing here fabricates a
value — every number comes from the CSVs the drivers measured.

Usage:  python plot_figs.py   (run from the dir holding the two CSVs)
Output: figs/exp3_post_revocation_update.{pdf,png}, figs/exp4_sharing_latency.{pdf,png}
"""
import csv
import os

import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter, LogLocator

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["DejaVu Serif", "Times New Roman", "Times"],
    "font.size": 11, "axes.titlesize": 12, "axes.labelsize": 11.5,
    "xtick.labelsize": 10, "ytick.labelsize": 10, "legend.fontsize": 10,
    "axes.linewidth": 1.0, "lines.linewidth": 1.8, "lines.markersize": 6.5,
    "axes.grid": True, "grid.alpha": 0.4, "grid.linestyle": ":",
    "grid.linewidth": 0.6, "savefig.bbox": "tight", "savefig.pad_inches": 0.04,
})

# Figure size: ~5x3.3 in for on-screen clarity / journal-style width. For an
# IEEE conference single-column camera-ready, set FIGSIZE="3.45,2.55".
_fw, _fh = (float(v) for v in os.environ.get("FIGSIZE", "5.0,3.3").split(","))

# CSV column header -> (legend label, color, marker)
SCHEMES = [
    ("Ref [20]", "Ref. [20]", "#1f77b4", "o"),
    ("Ref [24]", "Ref. [24]", "#ff7f0e", "s"),
    ("Ref [28]", "Ref. [28]", "#2ca02c", "^"),
    ("FLEX-DIAM", "FLEX-DIAM", "#d62728", "D"),
]

OUTDIR = os.environ.get("FIGS", "figs")
os.makedirs(OUTDIR, exist_ok=True)


def load(path: str):
    """Read a CSV -> (x list, {col: y list})."""
    with open(path, newline="") as f:
        r = csv.reader(f)
        header = next(r)
        xs, cols = [], {h: [] for h in header[1:]}
        for row in r:
            xs.append(float(row[0]))
            for h, v in zip(header[1:], row[1:]):
                cols[h].append(float(v))
    return xs, cols


def plot(csv_path, xlabel, out_name, xlog):
    xs, cols = load(csv_path)
    fig, ax = plt.subplots(figsize=(_fw, _fh))
    for col, label, color, marker in SCHEMES:
        ax.plot(xs, cols[col], label=label, color=color, marker=marker,
                linestyle="-", markerfacecolor=color,
                markeredgecolor="white", markeredgewidth=0.8)
    ax.set_xlabel(xlabel)
    ax.set_ylabel("Latency (ms, log scale)")
    ax.set_yscale("log")
    if xlog:
        ax.set_xscale("log")
    else:
        ax.set_xlim(min(xs) - max(xs) * 0.02, max(xs) * 1.03)
    ax.yaxis.set_major_locator(LogLocator(base=10, numticks=8))
    ax.yaxis.set_major_formatter(FuncFormatter(
        lambda y, _: f"{int(y):,}" if y >= 1 else f"{y:g}"))
    # light minor gridlines for the log y-axis -> reads like the journal figure
    ax.grid(which="major", alpha=0.4, linestyle=":", linewidth=0.6)
    ax.grid(which="minor", alpha=0.18, linestyle=":", linewidth=0.4)
    ax.legend(loc="lower right", frameon=True, framealpha=0.96,
              edgecolor="#888", borderpad=0.5, handlelength=2.0)
    ax.set_axisbelow(True)
    fig.tight_layout()
    pdf = os.path.join(OUTDIR, out_name + ".pdf")
    fig.savefig(pdf)
    fig.savefig(pdf.replace(".pdf", ".png"), dpi=300)
    plt.close(fig)
    print(f"Saved {pdf}")
    return xs, cols


def headline(name, xs, cols, at_index=-1):
    n = xs[at_index]
    flex = cols["FLEX-DIAM"][at_index]
    print(f"\n{name} at N={int(n)}:")
    for col, label, _, _ in SCHEMES[:-1]:
        b = cols[col][at_index]
        rel = (1 - flex / b) * 100
        fold = b / flex
        verdict = f"{rel:.1f}% lower, {fold:.1f}x" if flex < b else f"{-rel:.1f}% HIGHER"
        print(f"  vs {label}: {b:.0f} ms  ->  FLEX-DIAM {flex:.0f} ms  ({verdict})")


if __name__ == "__main__":
    print("=== Rendering figures from REAL measurement CSVs ===")
    x4, c4 = plot("exp3_post_revocation_update.csv",
                  "Number of revoked users", "exp3_post_revocation_update", xlog=False)
    x5, c5 = plot("exp4_sharing_latency.csv",
                  "Number of shared EHR records", "exp4_sharing_latency", xlog=True)
    headline("Fig 4 (post-revocation update)", x4, c4)
    headline("Fig 5 (cross-domain sharing)", x5, c5)
    print("\nDone. Figures in", OUTDIR + "/")
