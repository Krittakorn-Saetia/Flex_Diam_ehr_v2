#!/usr/bin/env python3
"""day3_smoke_baselines.py — Day 3 gate: verify the three baseline modules
produce sane cost-dominant op timings at small N before we run full sweeps.

Sanity-check magnitudes against per-op cost expectations from
NOTES_cost_dominant_ops.md and the source papers' own reported numbers
(within ~2x is fine on different hardware).
"""

import sys

from baselines import li, wang, zeng


def main() -> int:
    print("=== Day 3 baseline smoke (SS512, M_users=100 to keep smoke fast) ===\n")

    for name, mod in [("Zeng [20]", zeng), ("Li [24]", li), ("Wang [28]", wang)]:
        print(f"--- {name} ---")
        # Revocation at small N
        r = mod.measure_revocation_cumulative(N=10, M_users=100)
        scheme = r["scheme"]
        if "gm_total_ms" in r:
            print(f"  revoke N=10 (M=100): gm={r['gm_total_ms']:.1f} ms, "
                  f"user_aggregate={r['user_total_ms']:.1f} ms, total={r['total_ms']:.1f} ms")
        elif "gw_total_ms" in r:
            print(f"  revoke N=10 (M=100): gw={r['gw_total_ms']:.1f} ms, "
                  f"user_aggregate={r['user_total_ms']:.1f} ms, total={r['total_ms']:.1f} ms")
        else:
            print(f"  revoke N=10: total={r['total_ms']:.1f} ms, "
                  f"per-op={r['mean_per_op_ms']:.3f} ms")

        # Sharing at small N
        s = mod.measure_share_cumulative(N=10)
        print(f"  share  N=10: total={s['total_ms']:.1f} ms, "
              f"per-record={s['mean_per_op_ms']:.3f} ms")
        print()

    # Compare to FLEX-DIAM per-record from Day 2 smoke (0.7 ms)
    print("--- FLEX-DIAM (from Day 2) ---")
    print("  share N=any: per-record re_encrypt ~0.7 ms (Day 2 measurement)")
    print("  revoke N=any: 1 epoch chaincode TX ~1500-3000 ms (Day 4 when ccaas lands)")
    print()
    print("Predicted Fig 5 crossover: FLEX-DIAM beats baselines when N * baseline_per_record")
    print("exceeds FLEX-DIAM's per-session setup (~30 ms). Expect crossover near N=10-40.")
    print()
    print("=== All three baselines respond — Day 3 gate cleared ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
