#!/usr/bin/env python3
"""plot_new_figs.py — render the BatchZKP paper's Fig 2 + Fig 3 from the CSVs.

  Fig 2: exp_fig2_authz_throughput.csv   -> fig/exp1_batch_throughput.{png,pdf}
  Fig 3: exp_fig3_revocation_overhead.csv-> fig/exp2_revocation_overhead.{png,pdf}

Standardized identity (matches every other figure in the paper set):
  Ref [20] blue circle, Ref [24] orange square, Ref [28] green triangle,
  FLEX-DIAM red diamond; solid lines; no in-plot title (captions live in LaTeX).

Env: FIG2_CSV, FIG3_CSV to override input paths.
"""

import csv
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

plt.rcParams.update({
    "font.size": 13, "axes.titlesize": 15, "axes.labelsize": 14,
    "xtick.labelsize": 12, "ytick.labelsize": 12, "legend.fontsize": 12,
    "axes.grid": True, "grid.linestyle": "--", "grid.alpha": 0.5,
    "savefig.bbox": "tight",
})

SERIES = [  # (label, color, marker)
    ("FLEX-DIAM", "#d62728", "D"),
    ("Ref [20]",  "#1f77b4", "o"),
    ("Ref [24]",  "#ff7f0e", "s"),
    ("Ref [28]",  "#2ca02c", "^"),
]


def read_csv(path):
    with open(path, newline="") as f:
        rows = list(csv.reader(f))
    header, data = rows[0], rows[1:]
    xs = [float(r[0]) for r in data]
    cols = {h: [float(r[i]) for r in data] for i, h in enumerate(header) if i > 0}
    return xs, cols


def render(xs, cols, xlabel, ylabel, out, logy=False, legend_loc="best"):
    fig, ax = plt.subplots(figsize=(8, 6))
    for label, color, marker in SERIES:
        if label not in cols:
            print(f"  WARNING: column {label!r} missing")
            continue
        ax.plot(xs, cols[label], label=label, color=color, marker=marker,
                linestyle="-", linewidth=1.8, markersize=8,
                markeredgecolor="white", markeredgewidth=0.6)
    if logy:
        ax.set_yscale("log")
    ax.set_xlabel(xlabel)
    ax.set_ylabel(ylabel)
    ax.legend(loc=legend_loc, framealpha=0.95, edgecolor="#888")
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(out + ".png", dpi=300)
    fig.savefig(out + ".pdf")
    plt.close(fig)
    print(f"saved {out}.png / .pdf")


def main():
    os.makedirs("fig", exist_ok=True)

    f2 = os.environ.get("FIG2_CSV", "exp_fig2_authz_throughput.csv")
    if os.path.exists(f2):
        xs, cols = read_csv(f2)
        render(xs, cols,
               "Number of Concurrent Authorization Requests",
               "Authorization Throughput (requests/s)",
               "fig/exp1_batch_throughput",
               logy=False, legend_loc="best")
    else:
        print(f"skip Fig 2 ({f2} not found)")

    f3 = os.environ.get("FIG3_CSV", "exp_fig3_revocation_overhead.csv")
    if os.path.exists(f3):
        xs, cols = read_csv(f3)
        render(xs, cols,
               "Number of Revoked Users",
               "Revocation Latency (ms)",
               "fig/exp2_revocation_overhead",
               logy=True, legend_loc="best")
    else:
        print(f"skip Fig 3 ({f3} not found)")

    # Fig 4 — post-revocation update latency (existing exp3_driver output),
    # re-plotted in the same standardized no-title style for a consistent set.
    f4 = os.environ.get("FIG4_CSV", "exp3_post_revocation_update.csv")
    if os.path.exists(f4):
        xs, cols = read_csv(f4)
        render(xs, cols,
               "Number of Revoked Users",
               "Post-Revocation Update Latency (ms)",
               "fig/exp3_post_revocation_update",
               logy=True, legend_loc="best")
    else:
        print(f"skip Fig 4 ({f4} not found)")


if __name__ == "__main__":
    main()
