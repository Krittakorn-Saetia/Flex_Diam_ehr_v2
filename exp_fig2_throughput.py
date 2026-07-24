#!/usr/bin/env python3
"""exp_fig2_throughput.py — new Fig 2 (authorization throughput) sweep.

Produces exp_fig2_authz_throughput.csv:
  concurrency,Ref [20],Ref [24],Ref [28],FLEX-DIAM        (cells = requests/second)

Model: a single-threaded authorization server drains a burst of R concurrent
authorization requests; throughput = R / (time to fully authorize all R).
The SAME single-threaded server model is applied to all four schemes.

Per-scheme cost of one window of R requests (every unit measured live):
  Ref [20]: R x (group-sig verify + accumulator check   [Charm, live]
                 + 1 on-chain read                      [chain_meter, live])
  Ref [24]: R x (poly-eval + chameleon + rev check      [Charm, live])   (no chain)
  Ref [28]: R x (certificateless verify                 [Charm, live]
                 + 1 on-chain read                      [chain_meter, live])
  FLEX-DIAM: BatchVerify(R)                             [real RLC Groth16 multi-
                                                         pairing, batch_verify.js]
             + R x ECDSA-P256 token sign (eq 24)        [pycryptodome, live]
             + 1 batch-commitment chain write (eq 25)   [chain_meter, live]

Chain-read/write counts per scheme come from cost_model (Table III grounding,
see fig2_* docstrings there). Proof GENERATION is requester-side (eq 19, each
device proves independently and concurrently) and does not gate server
throughput for any scheme — the same convention is applied to baselines, whose
signature/KA generation is also client-side.

Env: TRIALS (crypto samples, default 30), REPS_BATCH (node reps, default 3),
     PILOT (short sweep), OUT (csv path).
Run via run_fig2.sh (sets Fabric env + nvm node PATH).
"""

import csv
import json
import os
import statistics
import subprocess
import sys
import time

from baselines import li, wang, zeng
from flex_diam import chain_meter, cost_model

R_VALUES = [100, 250, 500, 750, 1000, 1500, 2000, 2500, 3000, 4000, 5000]
BASELINE_MODS = {"Ref [20]": zeng, "Ref [24]": li, "Ref [28]": wang}
ZKP_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "zkp")

# Batch/individual Groth16 verification backend:
#   "native" -> gnark-crypto Go (production BN254 pairings)   [default]
#   "node"   -> snarkjs/ffjavascript WASM (reference)
VERIFIER = os.environ.get("FLEX_VERIFIER", "native")
_NATIVE_BIN = os.path.join(ZKP_DIR, "batchverify_native", "batchverify_native")
_JS = os.path.join(ZKP_DIR, "batch_verify.js")


def _verify(mode: str, b: int, reps: int) -> dict:
    """One timed verification run (mode='batch'|'individual') via the selected
    backend. Both backends print the same JSON schema."""
    env = dict(os.environ)
    if VERIFIER == "native":
        env["FLEX_ZKP_BUILD"] = os.path.join(ZKP_DIR, "build")
        cmd = [_NATIVE_BIN, "bench", mode, str(b), str(reps)]
    else:
        cmd = ["node", _JS, "bench", mode, str(b), str(reps)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=1800, env=env)
    if r.returncode != 0:
        raise RuntimeError(f"verifier ({VERIFIER}) failed: {r.stderr[:400]}")
    return json.loads(r.stdout.strip().splitlines()[-1])


def token_sign_unit_ms(samples: int = 500) -> float:
    """Real ECDSA P-256 signature over the eq-24 token payload, OpenSSL-backed
    via `cryptography` (production-grade). Same algorithm as before; pycryptodome's
    pure implementation is ~20x slower and would penalize FLEX unfairly against
    the C-backed Charm baselines. The signing key models sk_SC (eq 24)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    payload = b"DID_D|DID_H|H(A*)|epoch=7|texp=1690000000"
    algo = ec.ECDSA(hashes.SHA256())
    key.sign(payload, algo)  # warm
    t0 = time.perf_counter_ns()
    for _ in range(samples):
        key.sign(payload, algo)
    return (time.perf_counter_ns() - t0) / samples / 1e6


def crypto_unit_ms(mod, samples: int) -> float:
    mod.auth_verify_one_ns()  # warm (group/param setup)
    return statistics.mean(mod.auth_verify_one_ns() / 1e6 for _ in range(samples))


def batch_verify_ms(b: int, reps: int) -> dict:
    """One real RLC batch verification of size b."""
    return _verify("batch", b, reps)


def individual_verify_ms(b: int, reps: int) -> dict:
    return _verify("individual", b, reps)


def main() -> int:
    pilot = bool(os.environ.get("PILOT"))
    trials = int(os.environ.get("TRIALS", "5" if pilot else "30"))
    reps_batch = int(os.environ.get("REPS_BATCH", "2" if pilot else "3"))
    r_values = [100, 500] if pilot else R_VALUES
    out_path = os.environ.get("OUT", "exp_fig2_authz_throughput.csv")

    print(f"=== Fig 2 sweep (authorization throughput): TRIALS={trials}, "
          f"REPS_BATCH={reps_batch}, VERIFIER={VERIFIER}, pilot={pilot} ===\n")

    print("[1/4] Calibrating chain unit costs (live Fabric)...")
    cal = chain_meter.calibrate(samples=5 if pilot else 20)
    t_write, t_read = cal["write_ms"], cal["read_ms"]
    print(f"  T_BC write = {t_write:7.1f} ms (stdev {cal['write_stdev']:.1f})")
    print(f"  T_BC read  = {t_read:7.1f} ms (stdev {cal['read_stdev']:.1f})\n")

    print("[2/4] Measuring live crypto units...")
    t_sign = token_sign_unit_ms()
    print(f"  FLEX token sign (ECDSA P-256)      = {t_sign:8.3f} ms")
    base_unit = {}
    for scheme, mod in BASELINE_MODS.items():
        base_unit[scheme] = crypto_unit_ms(mod, trials)
        print(f"  {scheme} server verify unit       = {base_unit[scheme]:8.3f} ms")
    ind = individual_verify_ms(32, reps_batch)
    print(f"  FLEX INDIVIDUAL Groth16 verify      = {ind['per_proof_ms']:8.3f} ms/proof "
          f"(reference: what per-request ZKP verification would cost)\n")

    print("[3/4] Sweeping concurrency (FLEX batch verify measured at every R)...")
    rows = []
    for R in r_values:
        row = {"concurrency": R}
        # baselines: R sequential per-request verifications
        for scheme in ("Ref [20]", "Ref [24]", "Ref [28]"):
            per_req = base_unit[scheme] + cost_model.fig2_chain_reads_per_auth(scheme) * t_read
            window_ms = R * per_req
            row[scheme] = R / (window_ms / 1000.0)
        # FLEX-DIAM: one real batch verification of size R + tokens + 1 anchor
        bv = batch_verify_ms(R, reps_batch)
        window_ms = (bv["median_ms"] + R * t_sign
                     + cost_model.fig2_chain_writes_per_window("FLEX-DIAM") * t_write)
        row["FLEX-DIAM"] = R / (window_ms / 1000.0)
        rows.append(row)
        print(f"  R={R:<5} "
              f"[20]={row['Ref [20]']:7.1f}  [24]={row['Ref [24]']:7.1f}  "
              f"[28]={row['Ref [28]']:7.1f}  FLEX={row['FLEX-DIAM']:7.1f} req/s "
              f"(batchverify {bv['median_ms']:8.1f} ms = {bv['per_proof_ms']:.2f} ms/proof)")

    print("\n[4/4] Writing CSV...")
    with open(out_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["concurrency"] + cost_model.SCHEMES)
        for row in rows:
            w.writerow([row["concurrency"]] + [f"{row[s]:.2f}" for s in cost_model.SCHEMES])
    print(f"Wrote {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
