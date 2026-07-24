#!/usr/bin/env python3
"""exp_fig3_revocation.py — Fig 3: BLOCKCHAIN-based revocation overhead.

Scope: compares the on-chain revocation cost of the three schemes that anchor
revocation on a blockchain — FLEX-DIAM, Ref [20] (Zeng), Ref [28] (Wang).
Ref [24]/SRAA is intentionally EXCLUDED here: it revokes OFF-chain (polynomial
broadcast, no consensus write), so its latency is not comparable on this axis
(pure local crypto vs the others' on-chain consensus). SRAA's performance is
reported in Fig 2 (authorization throughput). This exclusion is a stated scope
decision, disclosed in the paper's Fig 3 description.

Produces exp_fig3_revocation_overhead.csv:
  revoked_users,Ref [20],Ref [28],FLEX-DIAM              (cells = ms to revoke N)

Cost of revoking N users (each scheme's own architecture; chain-write counts in
cost_model.fig3_chain_writes):

  Ref [20]:  N x accumulator update (GM) + per-user membership-witness update
             across M users [Charm, composed] + 1 batched chain write (one new
             accumulator value anchored once).
  Ref [28]:  N x chameleon-hash forge [Charm, composed] + 1 batched chain write.
             No per-user update: revoked IDs live in the on-chain CRL and
             remaining users query it.
  FLEX-DIAM: ONE real RevokeBatch transaction carrying all N ids (RL update +
             epoch advance in a single submit->commit) — FULL real execution.

Composition validation at N=10: every baseline's composed estimate (GM/GW +
per-user x M) is checked against a full execution that actually runs all M
per-user updates (measure_revocation_cumulative).

Env: TRIALS (crypto samples, default 30), CHAIN_TRIALS (real FLEX txs per N,
     default 5), M_USERS (consortium size for per-user recomputation, default
     1000), PILOT, OUT (csv path).
Run via run_fig3.sh (sets Fabric env).
"""

import csv
import json
import os
import statistics
import subprocess
import sys
import time
import uuid

from baselines import wang, zeng
from flex_diam import chain_meter, cost_model

# Revoked-user sweep to 2000 (aligned with Fig 4 / exp3_driver). N>1000 exceeds
# the paper's 1000-professional population; read it as cumulative revocations
# over the system lifetime, or as a stress test beyond the active population.
N_VALUES = [10, 50, 100, 150, 200, 300, 400, 500, 600, 750, 900, 1000,
            1250, 1500, 1750, 2000]

# Blockchain-anchored-revocation schemes only (Ref [24]/SRAA revokes off-chain,
# excluded from this figure's scope — see module docstring).
SCHEME_MODS = {"Ref [20]": zeng, "Ref [28]": wang}
FIG3_SCHEMES = ["Ref [20]", "Ref [28]", "FLEX-DIAM"]

TN = os.environ["FLEX_TN"]
ORDERER_CA = f"{TN}/organizations/ordererOrganizations/example.com/orderers/orderer.example.com/msp/tlscacerts/tlsca.example.com-cert.pem"
ORG1_CA = f"{TN}/organizations/peerOrganizations/org1.example.com/peers/peer0.org1.example.com/tls/ca.crt"
ORG2_CA = f"{TN}/organizations/peerOrganizations/org2.example.com/peers/peer0.org2.example.com/tls/ca.crt"

_INVOKE = [
    "peer", "chaincode", "invoke",
    "-o", "localhost:7050", "--ordererTLSHostnameOverride", "orderer.example.com",
    "--channelID", "mychannel", "--name", "flex", "--tls", "--cafile", ORDERER_CA,
    "--peerAddresses", "localhost:7051", "--tlsRootCertFiles", ORG1_CA,
    "--peerAddresses", "localhost:9051", "--tlsRootCertFiles", ORG2_CA,
    "--waitForEvent",
]


def revoke_batch_real_ms(n: int) -> float:
    """ONE real RevokeBatch tx with n ids: submit -> commit, wall clock."""
    ids = [f"rev_{uuid.uuid4().hex[:8]}_{i}" for i in range(n)]
    c_arg = json.dumps({"function": "RevokeBatch", "Args": [json.dumps(ids)]})
    t0 = time.perf_counter_ns()
    r = subprocess.run(_INVOKE + ["-c", c_arg], capture_output=True, text=True, timeout=60)
    dt = (time.perf_counter_ns() - t0) / 1e6
    if "status:200" not in (r.stdout + r.stderr):
        raise RuntimeError(f"RevokeBatch({n}) failed: {r.stderr[:300]}")
    return dt


def unit_ms(fn, samples: int) -> float:
    fn()  # warm
    return statistics.mean(fn() / 1e6 for _ in range(samples))


def validate_composition(m_users: int) -> None:
    """Composed estimate vs FULL execution at N=10 for every baseline, on the
    record. `revocation_cost_ms` composes (per-user unit x M); this checks it
    against `measure_revocation_cumulative`, which actually RUNS all M per-user
    updates -- so the x M is real work the scheme does, not an applied weight."""
    print("Composition validation (composed vs full execution, N=10):")
    for scheme, mod in SCHEME_MODS.items():
        full = mod.measure_revocation_cumulative(10, M_users=m_users)["total_ms"]
        comp = mod.revocation_cost_ms(10, M_users=m_users, samples=30)
        delta = 100.0 * abs(comp - full) / full if full else 0.0
        flag = "OK" if delta < 15 else "CHECK"
        print(f"  {scheme:<10} full={full:9.1f}  composed={comp:9.1f}  "
              f"delta={delta:4.1f}%  [{flag}]")
    print()


def main() -> int:
    pilot = bool(os.environ.get("PILOT"))
    trials = int(os.environ.get("TRIALS", "5" if pilot else "30"))
    chain_trials = int(os.environ.get("CHAIN_TRIALS", "2" if pilot else "5"))
    m_users = int(os.environ.get("M_USERS", "1000"))  # consortium size (paper: 1000)
    n_values = [10, 100] if pilot else N_VALUES
    out_path = os.environ.get("OUT", "exp_fig3_revocation_overhead.csv")

    print(f"=== Fig 3 sweep (user revocation overhead): TRIALS={trials}, "
          f"CHAIN_TRIALS={chain_trials}, M_USERS={m_users}, pilot={pilot} ===\n")

    print("[1/3] Calibrating chain write unit (live Fabric)...")
    cal = chain_meter.calibrate(samples=5 if pilot else 20)
    t_write = cal["write_ms"]
    print(f"  T_BC write = {t_write:7.1f} ms (stdev {cal['write_stdev']:.1f})\n")

    if not pilot:
        validate_composition(m_users)

    print("[2/3] Sweeping N (baselines composed live; FLEX = real RevokeBatch tx)...")
    rows = []
    for n in n_values:
        row = {"revoked_users": n}
        # Each baseline's revocation_cost_ms encodes its own mechanism (every unit
        # measured live in Charm, composed x the M-user population where the scheme
        # requires per-user updates):
        #   Ref [20] = N accumulator updates (GM) + M membership-witness updates
        #   Ref [24] = GW polynomial build        + M polynomial recomputations
        #   Ref [28] = N chameleon forges (NO per-user: on-chain CRL, query only)
        # + a batched chain write (fig3_chain_writes): 1 for the on-chain schemes
        # [20]/[28], 0 for SRAA [24] (off-chain broadcast, no consortium chain).
        for scheme, mod in SCHEME_MODS.items():
            crypto = mod.revocation_cost_ms(n, M_users=m_users, samples=trials)
            row[scheme] = crypto + cost_model.fig3_chain_writes(scheme, n) * t_write
        # FLEX-DIAM: real end-to-end RevokeBatch tx (all N ids + epoch, one tx)
        flex_ts = [revoke_batch_real_ms(n) for _ in range(chain_trials)]
        row["FLEX-DIAM"] = statistics.mean(flex_ts)
        rows.append(row)
        print(f"  N={n:<5} [20]={row['Ref [20]']:10.1f}  "
              f"[28]={row['Ref [28]']:10.1f}  FLEX={row['FLEX-DIAM']:8.1f} ms "
              f"(FLEX stdev {statistics.pstdev(flex_ts):.0f})")

    print("\n[3/3] Writing CSV...")
    with open(out_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["revoked_users"] + FIG3_SCHEMES)
        for row in rows:
            w.writerow([row["revoked_users"]] + [f"{row[s]:.2f}" for s in FIG3_SCHEMES])
    print(f"Wrote {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
