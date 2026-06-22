#!/usr/bin/env python3
"""day2_smoke_crypto.py — Day 2 gate: every FLEX-DIAM crypto primitive
runs end-to-end on one record, with per-op timings printed.

Run from ~/flex-diam with venv active. No containers required for this file
(pure Charm + PyCryptodome). Indy and Fabric come in later days.
"""

import sys
from flex_diam import crypto


def line(label: str, t_ms: float) -> None:
    print(f"   {label:<30} {t_ms:>8.2f} ms")


def main() -> int:
    print(crypto.banner(), "\n")

    # Phase 1: System setup
    print("[1] System setup")
    with crypto.Timer() as t:
        params = crypto.setup()
    line("setup (CP-ABE + PRE init)", t.elapsed_ms)

    # Phase 1: Patient + Doctor registration
    print("\n[2] Identity registration")
    with crypto.Timer() as t:
        patient = crypto.register_patient(params)
    line("register_patient", t.elapsed_ms)

    with crypto.Timer() as t:
        doctor_local = crypto.register_doctor(
            params, ["DOCTOR", "CARDIOLOGY", "HOSPITAL_A"]
        )
    line("register_doctor (in-domain)", t.elapsed_ms)

    with crypto.Timer() as t:
        doctor_remote = crypto.register_doctor(
            params, ["DOCTOR", "CARDIOLOGY", "HOSPITAL_B"]
        )
    line("register_doctor (cross-domain)", t.elapsed_ms)

    # Phase 2: EHR encryption
    print("\n[3] EHR encryption")
    msg = b"Patient EHR. Heart rate 72 bpm. Diagnosis: NSTEMI. Treatment plan attached."
    policy = "(DOCTOR and CARDIOLOGY)"
    epoch = 1
    with crypto.Timer() as t:
        ct = crypto.encrypt_ehr(
            params, patient, msg, policy, epoch, "did:flex:hospital:A"
        )
    line(f"encrypt_ehr ({len(msg)} B msg)", t.elapsed_ms)
    print(f"   policy = {ct.policy}")

    # Phase 3: In-domain decryption (CP-ABE path)
    print("\n[4] In-domain decryption (CP-ABE path)")
    with crypto.Timer() as t:
        rec = crypto.decrypt_in_domain(params, doctor_local, ct)
    line("decrypt_in_domain", t.elapsed_ms)
    assert rec == msg, "in-domain decrypt mismatch"
    print(f"   recovered {len(rec)} B matches plaintext")

    # Phase 4 Steps 1-2: DAC issuance and verification
    print("\n[5] DAC issuance and verification")
    import hashlib, time as _t

    policy_hash = hashlib.sha256(ct.policy.encode()).hexdigest()
    dac = crypto.DAC(
        doctor_did=doctor_remote.did,
        hospital_did="did:flex:hospital:B",
        policy_hash=policy_hash,
        epoch=epoch,
        t_exp=int(_t.time()) + 3600,
    )
    with crypto.Timer() as t:
        signed = crypto.dac_sign(params, dac)
    line("dac_sign (ECDSA P-256)", t.elapsed_ms)

    with crypto.Timer() as t:
        ok = crypto.dac_verify(params, signed)
    line("dac_verify", t.elapsed_ms)
    assert ok, "DAC signature did not verify"
    assert crypto.dac_epoch_valid(signed, epoch), "epoch mismatch"

    # Phase 4 Step 3: ReKeyGen
    print("\n[6] Re-encryption key generation (KMS)")
    with crypto.Timer() as t:
        rk = crypto.rekey_gen(params, patient, doctor_remote)
    line("rekey_gen (PRE)", t.elapsed_ms)

    # Phase 4 Step 4: Re-encryption (PG)
    print("\n[7] Proxy re-encryption (PG transforms CT_k_pre)")
    with crypto.Timer() as t:
        ct_reenc = crypto.re_encrypt(params, rk, ct)
    line("re_encrypt (per record)", t.elapsed_ms)

    # Phase 4 Step 6: Cross-domain decryption (PRE path)
    print("\n[8] Cross-domain decryption (PRE path)")
    with crypto.Timer() as t:
        rec_remote = crypto.decrypt_cross_domain(params, doctor_remote, ct_reenc)
    line("decrypt_cross_domain", t.elapsed_ms)
    assert rec_remote == msg, "cross-domain decrypt mismatch"
    print(f"   recovered {len(rec_remote)} B matches plaintext")

    # Quick scaling sanity: ten back-to-back re_encrypts (Fig 5 per-record component)
    print("\n[9] Re-encryption scaling sanity (10x re_encrypt back-to-back)")
    ts = []
    for _ in range(10):
        with crypto.Timer() as t:
            crypto.re_encrypt(params, rk, ct)
        ts.append(t.elapsed_ms)
    ts.sort()
    print(f"   median {ts[5]:.2f} ms, p10 {ts[1]:.2f}, p90 {ts[9]:.2f} (n=10)")

    print("\n=== Day 2 crypto module smoke passing ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
