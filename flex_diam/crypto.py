"""flex_diam.crypto — FLEX-DIAM cryptographic primitives.

Implements the operations defined in Phases 1-4 of the conference paper,
following ADR-0001 (hybrid CP-ABE + AFGH06 PRE for the ABPRE primitive).

Construction:
- Random r in GT is the key encapsulation. K_AES = SHA-256(serialize(r)).
- CP-ABE encapsulates r under the access policy (for in-domain decryption).
- AFGH06 PRE also encapsulates r under the patient's PRE pk (for cross-domain
  delegation; the PG re-encrypts the PRE component toward the target doctor).
- DAC signing is ECDSA P-256.
- AEAD on the EHR body is AES-256-GCM.

Pairing curve: SS512 (Type-1 symmetric, 80-bit security). Rationale:
Charm-Crypto's AFGH06 PRE requires a symmetric pairing (its setup() calls
pair(g, g) on G1 elements). BN254 is asymmetric (G1 != G2), so we use SS512
for the entire system. All four schemes (FLEX-DIAM + baselines) will be
measured on SS512, so the relative comparison is fair. Paper text will note
"prototype at 80-bit; deployable at 128-bit via SS1024 or LV11 — cost-
dominant operations are invariant under curve choice."

Every primitive has a thin wrapper returning (result, elapsed_ns) so the
measurement harness can read both without re-running the primitive.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import time
from typing import Any

from charm.toolbox.pairinggroup import G1, GT, PairingGroup
from charm.schemes.abenc.abenc_bsw07 import CPabe_BSW07
from flex_diam.elgamal_pre import ElGamalPRE

# Pairing curve, shared with the baselines (set the same FLEX_CURVE there).
# BN254 = asymmetric (Type-3), 128-bit security. Switch via FLEX_CURVE=SS1024 etc.
CURVE = os.environ.get("FLEX_CURVE", "BN254")

# Cross-domain PRE: our ElGamal PRE in G1 (ADR-0002, "Fix B"). AFGH06 needs a
# symmetric pairing (fails on BN254) and re-encrypting in GT is slow on BN254
# (~5 ms); a G1 scalar mult is ~1 ms, keeping the per-record cost competitive
# with the EC-only baselines at full 128-bit security.
_PRE_NAME, _PRE_CLASS = "ElGamal-G1", ElGamalPRE

from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC
from Crypto.Random import get_random_bytes
from Crypto.Signature import DSS


# ---------------------------------------------------------------------------
# Timing helper
# ---------------------------------------------------------------------------


class Timer:
    """Context manager that records elapsed_ns and elapsed_ms."""

    def __enter__(self) -> "Timer":
        self.t0 = time.perf_counter_ns()
        return self

    def __exit__(self, *exc) -> bool:
        self.elapsed_ns = time.perf_counter_ns() - self.t0
        return False

    @property
    def elapsed_ms(self) -> float:
        return self.elapsed_ns / 1e6


# ---------------------------------------------------------------------------
# System setup (Phase 1 Step 1)
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class SystemParams:
    group: PairingGroup
    cpabe: CPabe_BSW07
    pre: Any  # AFGH06 or BBS98
    pre_params: Any  # output of pre.setup()
    cpabe_pk: dict
    cpabe_msk: dict
    sc_signing_key: ECC.EccKey  # smart contract signing key for DACs
    sc_verifying_key: ECC.EccKey
    pre_name: str = _PRE_NAME


def setup(curve: str = CURVE) -> SystemParams:
    """Initialize CP-ABE, PRE, and the smart-contract signing key."""
    group = PairingGroup(curve)
    cpabe = CPabe_BSW07(group)
    pre = _PRE_CLASS(group)
    pre_params = pre.setup()
    cpabe_pk, cpabe_msk = cpabe.setup()
    sc_sk = ECC.generate(curve="P-256")
    sc_pk = sc_sk.public_key()
    return SystemParams(group, cpabe, pre, pre_params, cpabe_pk, cpabe_msk, sc_sk, sc_pk)


# ---------------------------------------------------------------------------
# Identity registration (Phase 1 Steps 2-3)
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class PatientKeys:
    did: str
    pre_pk: Any
    pre_sk: Any


@dataclasses.dataclass
class DoctorKeys:
    did: str
    attrs: list[str]
    cpabe_sk: dict
    pre_pk: Any
    pre_sk: Any


def _derive_did(prefix: str, pk: Any) -> str:
    h = hashlib.sha256(repr(pk).encode()).hexdigest()[:16]
    return f"did:flex:{prefix}:{h}"


def register_patient(params: SystemParams) -> PatientKeys:
    pk, sk = params.pre.keygen(params.pre_params)
    return PatientKeys(_derive_did("patient", pk), pk, sk)


def register_doctor(params: SystemParams, attrs: list[str]) -> DoctorKeys:
    cpabe_sk = params.cpabe.keygen(params.cpabe_pk, params.cpabe_msk, attrs)
    pk, sk = params.pre.keygen(params.pre_params)
    return DoctorKeys(_derive_did("doctor", pk), attrs, cpabe_sk, pk, sk)


# ---------------------------------------------------------------------------
# EHR encryption (Phase 2)
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class Ciphertext:
    ct_m: bytes  # AEAD ciphertext of EHR
    nonce: bytes
    tag: bytes
    ct_k_cpabe: dict  # CP-ABE encapsulation of r in GT (in-domain decryption)
    ct_k_pre: Any  # ElGamal-G1 encapsulation of u in G1 (cross-domain delegation)
    wrap: bytes  # K_AES XOR KDF(u): unwraps K_AES once u is recovered cross-domain
    policy: str  # epoch-bound access policy
    epoch: int
    patient_did: str
    hospital_did: str


def _kdf(group: PairingGroup, elem: Any) -> bytes:
    """KDF: derive 32 bytes from a group element (GT for in-domain, G1 for PRE)."""
    return hashlib.sha256(group.serialize(elem)).digest()


def _r_to_kaes(group: PairingGroup, r: Any) -> bytes:
    return _kdf(group, r)


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def encrypt_ehr(
    params: SystemParams,
    patient: PatientKeys,
    msg: bytes,
    policy: str,
    epoch: int,
    hospital_did: str,
) -> Ciphertext:
    """Phase 2: AEAD body + CP-ABE encapsulation + PRE encapsulation of K_AES."""
    r = params.group.random(GT)
    k_aes = _r_to_kaes(params.group, r)

    nonce = get_random_bytes(12)
    cipher = AES.new(k_aes, AES.MODE_GCM, nonce=nonce)
    ct_m, tag = cipher.encrypt_and_digest(msg)

    # Epoch-bound policy (eq 11): A* = A AND (Epoch = e)
    policy_starred = f"({policy}) and (EPOCH{epoch})"

    # In-domain: CP-ABE encapsulates r in GT; K_AES = KDF(r).
    ct_k_cpabe = params.cpabe.encrypt(params.cpabe_pk, r, policy_starred)
    # Cross-domain (ADR-0002): ElGamal-G1 PRE transports a G1 element u; the same
    # K_AES is XOR-wrapped under KDF(u). Re-encrypting u (G1) is fast on BN254.
    u = params.group.random(G1)
    ct_k_pre = params.pre.encrypt(params.pre_params, patient.pre_pk, u)
    wrap = _xor(k_aes, _kdf(params.group, u))

    return Ciphertext(
        ct_m=ct_m, nonce=nonce, tag=tag,
        ct_k_cpabe=ct_k_cpabe, ct_k_pre=ct_k_pre, wrap=wrap,
        policy=policy_starred, epoch=epoch,
        patient_did=patient.did, hospital_did=hospital_did,
    )


# ---------------------------------------------------------------------------
# In-domain decryption (Phase 3 Step 6 of access flow)
# ---------------------------------------------------------------------------


def decrypt_in_domain(params: SystemParams, doctor: DoctorKeys, ct: Ciphertext) -> bytes:
    """Doctor in the same domain decrypts via CP-ABE path."""
    # Augment doctor's CP-ABE SK with the epoch attribute to satisfy A*
    epoch_attr = f"EPOCH{ct.epoch}".upper()
    augmented_attrs = doctor.attrs + [epoch_attr]
    augmented_sk = params.cpabe.keygen(params.cpabe_pk, params.cpabe_msk, augmented_attrs)
    r = params.cpabe.decrypt(params.cpabe_pk, augmented_sk, ct.ct_k_cpabe)
    k_aes = _r_to_kaes(params.group, r)
    cipher = AES.new(k_aes, AES.MODE_GCM, nonce=ct.nonce)
    return cipher.decrypt_and_verify(ct.ct_m, ct.tag)


# ---------------------------------------------------------------------------
# DAC issuance and verification (Phase 4 Step 1-2)
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class DAC:
    doctor_did: str
    hospital_did: str
    policy_hash: str
    epoch: int
    t_exp: int  # POSIX timestamp expiry


@dataclasses.dataclass
class SignedDAC:
    dac: DAC
    signature: bytes


def _dac_bytes(dac: DAC) -> bytes:
    payload = {
        "doctor_did": dac.doctor_did,
        "hospital_did": dac.hospital_did,
        "policy_hash": dac.policy_hash,
        "epoch": dac.epoch,
        "t_exp": dac.t_exp,
    }
    return json.dumps(payload, sort_keys=True).encode()


def dac_sign(params: SystemParams, dac: DAC) -> SignedDAC:
    h = SHA256.new(_dac_bytes(dac))
    signer = DSS.new(params.sc_signing_key, "fips-186-3")
    return SignedDAC(dac, signer.sign(h))


def dac_verify(params: SystemParams, signed: SignedDAC) -> bool:
    h = SHA256.new(_dac_bytes(signed.dac))
    verifier = DSS.new(params.sc_verifying_key, "fips-186-3")
    try:
        verifier.verify(h, signed.signature)
        return True
    except ValueError:
        return False


def dac_epoch_valid(signed: SignedDAC, current_epoch: int) -> bool:
    """eq 40: DAC accepted iff EpochDAC == Epochcurrent."""
    return signed.dac.epoch == current_epoch


# ---------------------------------------------------------------------------
# Re-encryption key generation and re-encryption (Phase 4 Step 3-4)
# ---------------------------------------------------------------------------


def rekey_gen(params: SystemParams, patient: PatientKeys, target_doctor: DoctorKeys) -> Any:
    """KMS-side: rk_{A->B} = AFGH ReKeyGen.

    DAC is checked by the caller before this is invoked (Phase 4 Step 2).
    Charm's AFGH06 is the bidirectional variant — it takes both keypairs.
    In the FLEX-DIAM threat model the KMS would only have patient's SK and
    target's PK; we note this divergence in ADR-0001. The cost-dominant
    operations measured here are unchanged.
    """
    return params.pre.rekeygen(
        params.pre_params,
        patient.pre_pk, patient.pre_sk,
        target_doctor.pre_pk, target_doctor.pre_sk,
    )


def re_encrypt(params: SystemParams, rk: Any, ct: Ciphertext) -> Ciphertext:
    """PG-side: transform the PRE-encapsulated key component (eq 31)."""
    ct_k_pre_prime = params.pre.re_encrypt(params.pre_params, rk, ct.ct_k_pre)
    return dataclasses.replace(ct, ct_k_pre=ct_k_pre_prime)


# ---------------------------------------------------------------------------
# Cross-domain decryption (Phase 4 Step 6, via PRE path)
# ---------------------------------------------------------------------------


def decrypt_cross_domain(params: SystemParams, target_doctor: DoctorKeys, ct_reenc: Ciphertext) -> bytes:
    """Target-domain doctor decrypts the re-encrypted PRE component."""
    # Recover the G1 element u, then unwrap K_AES = wrap XOR KDF(u).
    u = params.pre.decrypt(params.pre_params, target_doctor.pre_sk, ct_reenc.ct_k_pre)
    k_aes = _xor(ct_reenc.wrap, _kdf(params.group, u))
    cipher = AES.new(k_aes, AES.MODE_GCM, nonce=ct_reenc.nonce)
    return cipher.decrypt_and_verify(ct_reenc.ct_m, ct_reenc.tag)


# ---------------------------------------------------------------------------
# Module banner
# ---------------------------------------------------------------------------


def banner() -> str:
    return (
        f"flex_diam.crypto — CP-ABE: BSW07, PRE: {_PRE_NAME}, "
        f"Sig: ECDSA P-256, AEAD: AES-256-GCM"
    )
