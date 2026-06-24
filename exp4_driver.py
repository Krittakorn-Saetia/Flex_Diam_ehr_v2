#!/usr/bin/env python3
"""exp4_driver.py — Fig 5 (cross-domain EHR sharing latency) sweep.

Produces exp4_sharing_latency.csv:
  shared_records,Ref [20],Ref [24],Ref [28],FLEX-DIAM
Each cell = end-to-end latency in ms to share N records cross-domain.

Model (COST_MODEL=paper, Table III faithful):
  Baselines: N * (per-record cross-domain auth crypto + per-record chain READ).
             Chain read applies to Ref [20] & Ref [28] (Table III has T_BC);
             Ref [24] uses a local revocation check (no per-record chain).
  FLEX-DIAM: per-session setup [ZKP prove+verify + DAC sign/verify + 1 DAC chain
             WRITE], amortized once, then N * (ABPRE re-encrypt + cross-domain
             decrypt). This is the amortization the paper's Fig 5 is about.

All units measured live: crypto via Charm, ZKP via snarkjs, chain via Fabric.
Env: COST_MODEL (paper default), TRIALS (sample count, 30), PILOT.
Run via run_exp4.sh (sets Fabric env).
"""

import csv
import os
import statistics
import sys
import time

from baselines import li, wang, zeng
from flex_diam import chain_meter, cost_model, zkp_meter
from flex_diam import crypto as fd

# Denser (log-spaced) X sampling for smooth curves; all original template
# points retained: 10, 50, 100, 500, 1000, 5000, 10000.
N_VALUES = [10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 7500, 10000]
BASELINE_UNIT = {
    "Ref [20]": zeng.cross_domain_share_one_ns,
    "Ref [24]": li.cross_domain_share_one_ns,
    "Ref [28]": wang.cross_domain_verify_one_ns,
}


def baseline_per_record_ms(scheme: str, samples: int) -> float:
    fn = BASELINE_UNIT[scheme]
    return statistics.mean([fn() / 1e6 for _ in range(samples)])


def flex_per_record_ms(params, doctor_remote, rk, ct, samples: int) -> float:
    """ABPRE re-encrypt + cross-domain decrypt, per shared record."""
    ts = []
    for _ in range(samples):
        t0 = time.perf_counter_ns()
        ctp = fd.re_encrypt(params, rk, ct)
        fd.decrypt_cross_domain(params, doctor_remote, ctp)
        ts.append((time.perf_counter_ns() - t0) / 1e6)
    return statistics.mean(ts)


def main() -> int:
    pilot = bool(os.environ.get("PILOT"))
    trials = int(os.environ.get("TRIALS", "5" if pilot else "30"))
    n_values = [10, 100] if pilot else N_VALUES
    out_path = os.environ.get("OUT", "exp4_sharing_latency.csv")

    print(f"=== Fig 5 sweep: COST_MODEL={cost_model.COST_MODEL}, "
          f"TRIALS={trials}, pilot={pilot} ===\n")

    # --- live calibrations ---
    print("Calibrating chain units (live)...")
    cal = chain_meter.calibrate(samples=5 if pilot else 20)
    write_unit, read_unit = cal["write_ms"], cal["read_ms"]
    print(f"  T_BC write = {write_unit:.1f} ms, read = {read_unit:.1f} ms\n")

    print("Calibrating ZKP prove/verify (live, snarkjs)...")
    zk = zkp_meter.calibrate(samples=3 if pilot else 10)
    zkp_session = zk["prove_ms"] + zk["verify_ms"]
    print(f"  ZKP prove = {zk['prove_ms']:.1f} ms, verify = {zk['verify_ms']:.1f} ms "
          f"(includes Node startup)\n")

    # --- FLEX-DIAM one-time setup for per-record + DAC measurement ---
    print("Setting up FLEX-DIAM crypto context...")
    params = fd.setup()
    patient = fd.register_patient(params)
    doctor_remote = fd.register_doctor(params, ["DOCTOR", "CARDIOLOGY", "HOSPITAL_B"])
    ct = fd.encrypt_ehr(params, patient, b"EHR record payload", "(DOCTOR and CARDIOLOGY)", 1, "did:flex:hospital:A")
    rk = fd.rekey_gen(params, patient, doctor_remote)

    # DAC sign/verify (per-session), measured live
    import hashlib
    dac = fd.DAC(doctor_remote.did, "did:flex:hospital:B",
                 hashlib.sha256(ct.policy.encode()).hexdigest(), 1, int(time.time()) + 3600)
    dac_sign_ts, dac_verify_ts = [], []
    for _ in range(trials):
        t0 = time.perf_counter_ns(); signed = fd.dac_sign(params, dac); dac_sign_ts.append((time.perf_counter_ns()-t0)/1e6)
        t0 = time.perf_counter_ns(); fd.dac_verify(params, signed); dac_verify_ts.append((time.perf_counter_ns()-t0)/1e6)
    dac_ms = statistics.mean(dac_sign_ts) + statistics.mean(dac_verify_ts)

    # per-record units
    flex_unit = flex_per_record_ms(params, doctor_remote, rk, ct, trials)
    base_unit = {s: baseline_per_record_ms(s, trials) for s in BASELINE_UNIT}

    flex_session = zkp_session + dac_ms + write_unit  # ZKP + DAC sign/verify + DAC chain write
    print(f"  FLEX-DIAM per-session setup = {flex_session:.1f} ms "
          f"(ZKP {zkp_session:.1f} + DAC sign/verify {dac_ms:.2f} + DAC write {write_unit:.1f})")
    print(f"  FLEX-DIAM per-record = {flex_unit:.3f} ms")
    for s in BASELINE_UNIT:
        reads = cost_model.fig5_chain_reads(s, 1)
        print(f"  {s} per-record = crypto {base_unit[s]:.3f} ms"
              f"{' + 1 chain read ' + format(read_unit, '.1f') + ' ms' if reads else ' (no chain read)'}")
    print()

    # --- sweep ---
    rows = []
    for n in n_values:
        row = {"shared_records": n}
        # baselines
        for scheme in ["Ref [20]", "Ref [24]", "Ref [28]"]:
            reads = cost_model.fig5_chain_reads(scheme, n)
            cell = n * base_unit[scheme] + reads * read_unit
            row[scheme] = cell
        # FLEX-DIAM
        row["FLEX-DIAM"] = flex_session + n * flex_unit
        rows.append(row)
        print(f"  N={n:<6} " + "  ".join(f"{s}={row[s]:.0f}" for s in cost_model.SCHEMES))

    with open(out_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["shared_records"] + cost_model.SCHEMES)
        for row in rows:
            w.writerow([row["shared_records"]] + [f"{row[s]:.2f}" for s in cost_model.SCHEMES])
    print(f"\nWrote {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
