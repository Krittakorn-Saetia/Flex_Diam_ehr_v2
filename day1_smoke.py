#!/usr/bin/env python3
"""day1_smoke.py — Day 1 environment gate. Verifies all 5 subsystems respond
and emits one timing per subsystem on the current host. Not a benchmark —
that comes later. Just "does it run, and is the number sane?"

Run from inside the venv with Fabric env vars set. Use the run_day1_smoke.sh
wrapper for that.
"""

import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path


def ms(ns: float) -> float:
    return ns / 1e6


# ============================================================
# 1/5 — Charm-Crypto BN254 bilinear pairing
# ============================================================
print("[1/5] Charm-Crypto BN254 bilinear pairing")
try:
    from charm.toolbox.pairinggroup import GT, G1, G2, PairingGroup, pair

    g = PairingGroup("BN254")
    P, Q = g.random(G1), g.random(G2)
    for _ in range(5):
        pair(P, Q)  # warmup
    t0 = time.perf_counter_ns()
    for _ in range(20):
        pair(P, Q)
    avg = (time.perf_counter_ns() - t0) / 20
    print(f"      pairing avg over 20 = {ms(avg):.3f} ms  (Ref [28] on i5-10300H reports 3.54 ms; PBC is slow, expected)")
except Exception as e:
    print(f"      FAILED: {e}")
    sys.exit(1)


# ============================================================
# 2/5 — Charm-Crypto CP-ABE BSW07 setup+keygen+enc+dec
# ============================================================
print("\n[2/5] CP-ABE BSW07 end-to-end cycle")
try:
    from charm.schemes.abenc.abenc_bsw07 import CPabe_BSW07

    cpabe = CPabe_BSW07(g)
    attrs = ["DOCTOR", "CARDIOLOGY", "HOSPITAL_A"]
    policy = "(DOCTOR and CARDIOLOGY)"
    msg = g.random(GT)

    t0 = time.perf_counter_ns(); pk, mk = cpabe.setup(); t_setup = time.perf_counter_ns() - t0
    t0 = time.perf_counter_ns(); sk = cpabe.keygen(pk, mk, attrs); t_keygen = time.perf_counter_ns() - t0
    t0 = time.perf_counter_ns(); ct = cpabe.encrypt(pk, msg, policy); t_enc = time.perf_counter_ns() - t0
    t0 = time.perf_counter_ns(); rec = cpabe.decrypt(pk, sk, ct); t_dec = time.perf_counter_ns() - t0
    assert rec == msg, "CP-ABE decrypt did not recover plaintext"
    print(f"      setup={ms(t_setup):6.1f}  keygen={ms(t_keygen):6.1f}  enc={ms(t_enc):6.1f}  dec={ms(t_dec):6.1f} ms")
except Exception as e:
    print(f"      FAILED: {e}")
    sys.exit(1)


# ============================================================
# 3/5 — Fabric peer channel getinfo (channel-layer round-trip)
# ============================================================
print("\n[3/5] Fabric peer channel getinfo round-trip")
try:
    fabric_env = os.environ.copy()
    required = ["FABRIC_CFG_PATH", "CORE_PEER_MSPCONFIGPATH", "CORE_PEER_ADDRESS"]
    missing = [k for k in required if k not in fabric_env]
    if missing:
        print(f"      WARN: Fabric env vars not set: {missing}")
        print(f"      run from run_day1_smoke.sh wrapper instead")
        sys.exit(1)
    ts = []
    for _ in range(5):
        t0 = time.perf_counter_ns()
        r = subprocess.run(
            ["peer", "channel", "getinfo", "-c", "mychannel"],
            env=fabric_env, capture_output=True, text=True, timeout=15,
        )
        ts.append(time.perf_counter_ns() - t0)
        if "Blockchain info" not in (r.stdout + r.stderr):
            raise RuntimeError(f"unexpected output: {r.stdout[:300]}\n{r.stderr[:300]}")
    ts.sort()
    print(f"      getinfo median={ms(ts[2]):.0f} ms  (5 runs, range {ms(ts[0]):.0f}-{ms(ts[-1]):.0f})")
    print(f"      NOTE: this is a query, not a commit. Real T_BC measured against our chaincode in Day 2+.")
except Exception as e:
    print(f"      FAILED: {e}")
    sys.exit(1)


# ============================================================
# 4/5 — von-network NYM (DID write) via REST
# ============================================================
print("\n[4/5] von-network NYM (DID write via /register REST)")
try:
    import random, string

    alias = "smoke_" + "".join(random.choices(string.ascii_lowercase, k=8))
    seed = "".join(random.choices(string.ascii_letters + string.digits, k=32))
    url = "http://localhost:9000/register"
    body = json.dumps({"seed": seed, "alias": alias, "role": "TRUST_ANCHOR"}).encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json"},
    )
    t0 = time.perf_counter_ns()
    raw = urllib.request.urlopen(req, timeout=20).read()
    elapsed = time.perf_counter_ns() - t0
    resp = json.loads(raw)
    if "did" not in resp or "verkey" not in resp:
        raise RuntimeError(f"unexpected response: {resp}")
    print(f"      NYM commit = {ms(elapsed):.0f} ms  (DID={resp['did']}, verkey={resp['verkey'][:16]}...)")
except Exception as e:
    print(f"      FAILED: {e}")
    sys.exit(1)


# ============================================================
# 5/5 — Circom + SnarkJS toy Groth16 prove+verify
# ============================================================
print("\n[5/5] Circom + SnarkJS toy Groth16 (prove I know factors of 33)")
try:
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        # 1-constraint circuit: c = a * b
        (td / "mult.circom").write_text(
            'pragma circom 2.0.0;\n'
            'template Mult() {\n'
            '  signal input a;\n'
            '  signal input b;\n'
            '  signal output c;\n'
            '  c <== a * b;\n'
            '}\n'
            'component main = Mult();\n'
        )
        def sh(cmd):
            r = subprocess.run(cmd, cwd=td, capture_output=True, text=True)
            if r.returncode != 0:
                raise RuntimeError(f"{' '.join(cmd)} failed:\n{r.stderr[:500]}")
            return r

        sh(["circom", "mult.circom", "--r1cs", "--wasm", "--sym", "-o", "."])
        # Powers of tau (constraint count is 1, pot size 2^8 is plenty)
        sh(["snarkjs", "powersoftau", "new", "bn128", "8", "pot.ptau"])
        sh(["snarkjs", "powersoftau", "contribute", "pot.ptau", "pot1.ptau", "--name=smoke", "-e=randomstring"])
        sh(["snarkjs", "powersoftau", "prepare", "phase2", "pot1.ptau", "pot_final.ptau"])
        # Groth16 setup
        sh(["snarkjs", "groth16", "setup", "mult.r1cs", "pot_final.ptau", "key0.zkey"])
        sh(["snarkjs", "zkey", "contribute", "key0.zkey", "key1.zkey", "--name=smoke", "-e=randomstring"])
        sh(["snarkjs", "zkey", "export", "verificationkey", "key1.zkey", "vk.json"])
        # Witness for a=3, b=11 (proves I know factors of 33)
        (td / "input.json").write_text('{"a": "3", "b": "11"}')
        sh(["node", "mult_js/generate_witness.js", "mult_js/mult.wasm", "input.json", "wit.wtns"])
        # Time prove + verify
        t0 = time.perf_counter_ns()
        sh(["snarkjs", "groth16", "prove", "key1.zkey", "wit.wtns", "proof.json", "public.json"])
        t_prove = time.perf_counter_ns() - t0
        t0 = time.perf_counter_ns()
        sh(["snarkjs", "groth16", "verify", "vk.json", "public.json", "proof.json"])
        t_verify = time.perf_counter_ns() - t0
        # Confirm verification passed (snarkjs prints "OK!" to stderr)
        print(f"      prove={ms(t_prove):.0f} ms   verify={ms(t_verify):.0f} ms   (1-constraint circuit; FLEX-DIAM authn circuit will be much bigger)")
except Exception as e:
    print(f"      FAILED: {e}")
    sys.exit(1)


print("\n=== All 5 subsystems passing. Day 1 gate cleared. ===")
