"""flex_diam.zkp_meter — live measurement of the FLEX-DIAM authorization proof.

Generates a valid witness for zkp/authz.circom (Poseidon credential commitment +
epoch binding), then times Groth16 prove and verify via snarkjs subprocess.
The wall-clock includes Node runtime startup, which is the real cost of invoking
the prover/verifier as a process; we report it honestly. The proof is per-session
in FLEX-DIAM (amortized over all shared records), so it sets the Fig 5 intercept.
"""

import json
import os
import secrets
import statistics
import subprocess
import tempfile
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
BUILD = os.path.abspath(os.path.join(_HERE, "..", "zkp", "build"))
WASM = os.path.join(BUILD, "authz_js", "authz.wasm")
WITNESS_GEN = os.path.join(BUILD, "authz_js", "generate_witness.js")
ZKEY = os.path.join(BUILD, "authz.zkey")
VK = os.path.join(BUILD, "authz_vk.json")

_FIELD_BITS = 250  # comfortably below the BN254 scalar field modulus


def _run(cmd, cwd=None):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed:\n{r.stderr[:500]}")
    return r


def measure_proof_ms(work_dir: str) -> tuple[float, float]:
    """One valid witness -> timed prove, timed verify. Returns (prove_ms, verify_ms)."""
    epoch = 7
    inp = {
        "cred_secret": str(secrets.randbelow(2 ** _FIELD_BITS)),
        "attr_hash": str(secrets.randbelow(2 ** _FIELD_BITS)),
        "committed_epoch": str(epoch),
        "epoch": str(epoch),  # epoch == committed_epoch -> satisfiable
    }
    ip = os.path.join(work_dir, "input.json")
    wt = os.path.join(work_dir, "wit.wtns")
    pf = os.path.join(work_dir, "proof.json")
    pub = os.path.join(work_dir, "public.json")
    with open(ip, "w") as f:
        json.dump(inp, f)

    _run(["node", WITNESS_GEN, WASM, ip, wt])

    t0 = time.perf_counter_ns()
    _run(["snarkjs", "groth16", "prove", ZKEY, wt, pf, pub])
    prove_ms = (time.perf_counter_ns() - t0) / 1e6

    t0 = time.perf_counter_ns()
    r = _run(["snarkjs", "groth16", "verify", VK, pub, pf])
    verify_ms = (time.perf_counter_ns() - t0) / 1e6
    if "OK" not in (r.stdout + r.stderr):
        raise RuntimeError(f"proof did not verify: {r.stdout} {r.stderr}")
    return prove_ms, verify_ms


def calibrate(samples: int = 10) -> dict:
    """Median prove/verify over `samples` proofs."""
    with tempfile.TemporaryDirectory() as td:
        proves, verifies = [], []
        for _ in range(samples):
            p, v = measure_proof_ms(td)
            proves.append(p)
            verifies.append(v)
    return {
        "prove_ms": statistics.median(proves),
        "verify_ms": statistics.median(verifies),
        "prove_stdev": statistics.pstdev(proves),
        "verify_stdev": statistics.pstdev(verifies),
        "samples": samples,
    }
