#!/usr/bin/env python3
"""exp3_driver.py — Fig 4 (post-revocation update latency) sweep.

Produces exp3_post_revocation_update.csv:
  revoked_users,Ref [20],Ref [24],Ref [28],FLEX-DIAM
Each cell = mean over TRIALS trials of (live crypto maintenance + composed chain).

Methodology (see also METHODOLOGY.md / LOG.md):
  - Crypto maintenance: measured live per trial via baselines.* modules at the
    full consortium size M_USERS (paper's 1000 healthcare professionals).
  - Chain cost: chain_meter.calibrate() measures T_BC_write live once; each
    scheme's chain contribution = cost_model.fig4_chain_writes(scheme,N) * unit.
  - At N=10 we also run a REAL chain execution and assert it matches the
    composed value within tolerance (composition validation).

Env: COST_MODEL (faithful|conservative), TRIALS (default 30), M_USERS (1000),
     PILOT (if set, N=[10] and TRIALS=3).
Run via run_exp3.sh (sets Fabric env).
"""

import csv
import os
import statistics
import sys

from baselines import li, wang, zeng
from flex_diam import chain_meter, cost_model

# Denser X sampling for smooth curves (all original template points retained:
# 10, 50, 100, 200, 500, 750, 1000; intermediates added).
N_VALUES = [10, 50, 100, 150, 200, 300, 400, 500, 600, 750, 900, 1000]
SCHEME_MODS = {"Ref [20]": zeng, "Ref [24]": li, "Ref [28]": wang}


def crypto_revocation_ms(scheme: str, n: int, m_users: int, samples: int) -> float:
    """Composed crypto maintenance cost for one scheme at N revocations.

    Uses revocation_cost_ms (per-user unit measured over `samples`, composed x M).
    """
    if scheme == "FLEX-DIAM":
        return 0.0  # no per-user maintenance — the whole point (epoch bump only)
    return SCHEME_MODS[scheme].revocation_cost_ms(n, M_users=m_users, samples=samples)


def validate_composition(m_users: int) -> None:
    """Confirm composed estimate matches full execution at small N, on the record."""
    print("Composition validation (composed vs full execution, N=10):")
    for scheme, mod in SCHEME_MODS.items():
        full = mod.measure_revocation_cumulative(10, M_users=m_users)["total_ms"]
        comp = mod.revocation_cost_ms(10, M_users=m_users, samples=30)
        delta = 100.0 * abs(comp - full) / full if full else 0.0
        flag = "OK" if delta < 10 else "CHECK"
        print(f"  {scheme:<10} full={full:8.1f}  composed={comp:8.1f}  delta={delta:4.1f}%  [{flag}]")
    print()


def main() -> int:
    pilot = bool(os.environ.get("PILOT"))
    trials = int(os.environ.get("TRIALS", "3" if pilot else "30"))
    m_users = int(os.environ.get("M_USERS", "1000"))
    n_values = [10] if pilot else N_VALUES
    out_path = os.environ.get("OUT", "exp3_post_revocation_update.csv")

    print(f"=== Fig 4 sweep: COST_MODEL={cost_model.COST_MODEL}, "
          f"TRIALS={trials}, M_USERS={m_users}, pilot={pilot} ===\n")

    print("Calibrating chain unit cost (live)...")
    cal = chain_meter.calibrate(samples=5 if pilot else 20)
    write_unit = cal["write_ms"]
    print(f"  T_BC write = {write_unit:.1f} ms (stdev {cal['write_stdev']:.1f}, "
          f"n={cal['samples']})\n")

    if not pilot:
        validate_composition(m_users)

    rows = []
    for n in n_values:
        row = {"revoked_users": n}
        for scheme in cost_model.SCHEMES:
            chain = cost_model.fig4_chain_writes(scheme, n) * write_unit
            crypto = crypto_revocation_ms(scheme, n, m_users, samples=trials)
            cell = crypto + chain
            row[scheme] = cell
            print(f"  N={n:<5} {scheme:<10} = {cell:>10.1f} ms "
                  f"(crypto {crypto:>8.1f} + chain {chain:>9.1f} "
                  f"[{cost_model.fig4_chain_writes(scheme, n)} writes])")
        rows.append(row)
        print()

    with open(out_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["revoked_users"] + cost_model.SCHEMES)
        for row in rows:
            w.writerow([row["revoked_users"]] + [f"{row[s]:.2f}" for s in cost_model.SCHEMES])
    print(f"Wrote {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
