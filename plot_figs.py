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
    "font.size": 9.5, "axes.titlesize": 10, "axes.labelsize": 10,
    "xtick.labelsize": 8.5, "ytick.labelsize": 8.5, "legend.fontsize": 8,
    "axes.linewidth": 0.9, "lines.linewidth": 1.4, "lines.markersize": 5.0,
    "axes.grid": True, "grid.alpha": 0.4, "grid.linestyle": ":",
    "grid.linewidth": 0.5, "savefig.bbox": "tight", "savefig.pad_inches": 0.03,
})

# Figure size: ~5x3.3 in journal-style width. For IEEE conference single-column
# camera-ready, set FIGSIZE="3.45,2.55".
_fw, _fh = (float(v) for v in os.environ.get("FIGSIZE", "5.0,3.3").split(","))

# CSV column header -> (legend label, color, marker)
# Advisor's convention: citation labels in the legend (Ref [20/24/28]), one
# color+marker per scheme, consistent across every figure.
SCHEMES = [
    ("Ref [20]", "Ref [20]", "#1f77b4", "o"),
    ("Ref [24]", "Ref [24]", "#ff7f0e", "s"),
    ("Ref [28]", "Ref [28]", "#2ca02c", "^"),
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


def plot(csv_path, xlabel, out_name, xlog, legend_loc="best"):
    xs, cols = load(csv_path)
    fig, ax = plt.subplots(figsize=(_fw, _fh))
    for col, label, color, marker in SCHEMES:
        ax.plot(xs, cols[col], label=label, color=color, marker=marker,
                linestyle="-", markerfacecolor=color,
                markeredgecolor="white", markeredgewidth=0.6)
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
    ax.grid(which="major", alpha=0.4, linestyle=":", linewidth=0.5)
    ax.grid(which="minor", alpha=0.16, linestyle=":", linewidth=0.35)
    # Compact legend tucked into the clear corner (journal style)
    ax.legend(loc=legend_loc, frameon=True, framealpha=0.92, fontsize=8,
              edgecolor="#999", borderpad=0.35, labelspacing=0.3,
              handlelength=1.6, handletextpad=0.5, borderaxespad=0.4)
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
    # Inputs/outputs are overridable so we can render alternative cost models
    # (e.g. EXP3_CSV=exp3_batched.csv FIG_TAG=_batched) into distinct figures.
    exp3_csv = os.environ.get("EXP3_CSV", "exp3_post_revocation_update.csv")
    exp4_csv = os.environ.get("EXP4_CSV", "exp4_sharing_latency.csv")
    tag = os.environ.get("FIG_TAG", "")
    print(f"=== Rendering figures from {exp3_csv}, {exp4_csv} (tag='{tag}') ===")
    # Fig 4: flat FLEX-DIAM line -> legend in lower-right (clear, below it).
    # Fig 5: lines rise left-to-right -> legend in upper-left (clear corner,
    #        matching the RBPRE-CALX journal figures).
    x4, c4 = plot(exp3_csv, "Number of revoked users",
                  "exp3_post_revocation_update" + tag, xlog=False,
                  legend_loc="best")
    x5, c5 = plot(exp4_csv, "Number of shared EHR records",
                  "exp4_sharing_latency" + tag, xlog=True,
                  legend_loc="upper left")
    if x4:
        headline("Fig 4 (post-revocation update)", x4, c4)
    if x5:
        headline("Fig 5 (cross-domain sharing)", x5, c5)
    print("\nDone. Figures in", OUTDIR + "/")
