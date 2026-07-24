"""plot_friend_figs.py — render the friend's Fig 2 / Fig 3 with the advisor's
citation labels (FLEX-DIAM, Ref [20], Ref [24], Ref [28]) and colors/markers
matching plot_figs.py (Fig 4/5), so every figure shares one scheme identity.

Style follows the friend's reference images: linear axes, solid thick red
FLEX-DIAM line, dashed baselines, title on top, upper-left legend, dashed grid.

Columns are auto-detected by keyword, so it works regardless of the exact header
text. The FIRST column is taken as the X axis.

USAGE (WSL, venv active):
    python plot_friend_figs.py      # -> fig2.pdf/.png, fig3.pdf/.png
Needs: pip install matplotlib
"""
import csv
import matplotlib.pyplot as plt

plt.rcParams.update({
    "font.size": 13, "axes.titlesize": 15, "axes.labelsize": 14,
    "xtick.labelsize": 12, "ytick.labelsize": 12, "legend.fontsize": 12,
    "axes.grid": True, "grid.linestyle": "--", "grid.alpha": 0.5,
    "savefig.bbox": "tight",
})

# (legend label, color, marker, linestyle, linewidth, header-keywords)
# Colors/markers standardized to plot_figs.py. A column is matched to a scheme if
# its header (lowercased) contains ANY of the keywords. Add keywords here if your
# CSV uses different wording.
SERIES = [
    ("FLEX-DIAM", "#d62728", "D", "-", 1.8, ["flex"]),
    ("Ref [20]",  "#1f77b4", "o", "-", 1.8, ["zeng", "efficient"]),
    ("Ref [24]",  "#ff7f0e", "s", "-", 1.8, ["sraa", "li "]),
    ("Ref [28]",  "#2ca02c", "^", "-", 1.8, ["clc", "wang", "cams", "certificateless"]),
]


def _find_col(header, keywords):
    for i, h in enumerate(header):
        hl = h.strip().lower()
        if any(k in hl for k in keywords):
            return i
    return None


def plot(csv_path, title, xlabel, ylabel, out):
    with open(csv_path, newline="") as f:
        rows = list(csv.reader(f))
    header, data = rows[0], rows[1:]
    xs = [float(r[0]) for r in data]

    fig, ax = plt.subplots(figsize=(8, 6))
    plotted = 0
    for label, color, marker, ls, lw, kws in SERIES:
        ci = _find_col(header, kws)
        if ci is None:
            print(f"  WARNING: no column matched {label} (keywords {kws}).")
            print(f"           Headers in {csv_path}: {header}")
            continue
        ys = [float(r[ci]) for r in data]
        ax.plot(xs, ys, label=label, color=color, marker=marker, linestyle=ls,
                linewidth=lw, markersize=8, markeredgecolor="white",
                markeredgewidth=0.6)
        plotted += 1

    ax.set_title(title)
    ax.set_xlabel(xlabel)
    ax.set_ylabel(ylabel)
    ax.legend(loc="upper left", framealpha=0.95, edgecolor="#888")
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(out + ".pdf")
    fig.savefig(out + ".png", dpi=300)
    plt.close(fig)
    print(f"saved {out}.pdf / {out}.png  ({plotted}/4 series plotted)")


if __name__ == "__main__":
    plot("fig2_real_authentication_data.csv",
         "Fig. 2: Cross-domain authentication latency",
         "Number of Users",
         "Cross-Domain Authentication Latency (ms)",
         "fig2")
    plot("fig3_empirical_blockchain_data.csv",
         "Fig. 3: User revocation overhead",
         "Number of Revoked Devices",
         "Revocation Latency (ms)",
         "fig3")
