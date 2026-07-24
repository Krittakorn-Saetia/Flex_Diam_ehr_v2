"""baselines.zeng — Ref [20] Zeng et al. 2025, TIFS.

"Efficient Revocable Cross-Domain Anonymous Authentication Scheme for IIoT",
IEEE TIFS, vol. 20, pp. 996-1010, 2025.

Cost-dominant operations identified from Zeng Section IV (group signature)
and Section V (cross-domain authentication):

- POST-REVOCATION UPDATE (Fig 4):
    Accumulator update by GM (per revocation):
        ACC_new = ACC_old ** (1/(s* + x))    [1 inversion + 1 G2 scalar mult]
    Witness redistribution (per remaining user, after N revocations):
        w = product_{j in S_1}(s_j + x)       [N field mults in ZR]
        W'_i = W_i ** w                       [1 G2 scalar mult]
    With M=1000 unrevoked users, this is the dominant cost: M * (N + 1) ops.

- CROSS-DOMAIN SHARING (Fig 5, per record):
    Group signature gen: T1, T2, T3, A1, A2, R1, R2, R3, R4 plus hash
        ~5-6 EC scalar mults + 2 pairings + 1 hash
    Group signature verify: reconstruct R1..R4 and compare hashes
        ~4 EC scalar mults + 3 pairings + 1 hash
    Plus 1 accumulator membership check (1 pairing) and 1 blockchain TX.

All operations on SS512 (Type-1 symmetric pairing) for fair comparison with
FLEX-DIAM and the other baselines.
"""

from __future__ import annotations

import hashlib
import os
import statistics
import time

from charm.toolbox.pairinggroup import G1, G2, GT, ZR, PairingGroup, pair

# Same curve as FLEX-DIAM (FLEX_CURVE env var, default BN254). Zeng's pairings
# are pair(G1, G2), valid on asymmetric BN254.
_CURVE = os.environ.get("FLEX_CURVE", "BN254")


_group: PairingGroup | None = None
_g1 = None
_g2 = None
_x = None  # accumulator secret (group manager's private key)


def _ensure_setup() -> None:
    global _group, _g1, _g2, _x
    if _group is None:
        _group = PairingGroup(_CURVE)
        _g1 = _group.random(G1)
        _g2 = _group.random(G2)
        _x = _group.random(ZR)


# ---------------------------------------------------------------------------
# Fig 4 cost-dominant op: GM accumulator update + per-user witness update
# ---------------------------------------------------------------------------


def _gm_revoke_one_ns() -> int:
    """One accumulator update by group manager."""
    _ensure_setup()
    s_star = _group.random(ZR)
    acc_old = _group.random(G2)

    t0 = time.perf_counter_ns()
    inv = (s_star + _x) ** -1
    _acc_new = acc_old ** inv
    return time.perf_counter_ns() - t0


def _witness_update_one_user_ns(N_revoked: int) -> int:
    """One user's witness update after N revocations.

    w = prod_{j=1..N} (s_j + x)  [N field mults]
    W'_i = W_i ** w               [1 G2 scalar mult]
    """
    _ensure_setup()
    sjs = [_group.random(ZR) for _ in range(N_revoked)]
    W_i = _group.random(G2)

    t0 = time.perf_counter_ns()
    w = sjs[0] + _x
    for j in range(1, N_revoked):
        w = w * (sjs[j] + _x)
    _W_new = W_i ** w
    return time.perf_counter_ns() - t0


def measure_revocation_cumulative(N: int, M_users: int = 1000) -> dict:
    """Total cost: N GM updates + M_users witness updates (FULL execution).

    Kept for validation against the composed estimate (revocation_cost_ms).
    """
    _ensure_setup()
    gm_total = sum(_gm_revoke_one_ns() for _ in range(N))
    user_total = sum(_witness_update_one_user_ns(N) for _ in range(M_users))
    total = gm_total + user_total
    return {
        "scheme": "Ref [20]",
        "N": N,
        "M_users": M_users,
        "gm_total_ms": gm_total / 1e6,
        "user_total_ms": user_total / 1e6,
        "total_ms": total / 1e6,
        "mean_per_user_ms": (user_total / M_users) / 1e6,
    }


def revocation_cost_ms(N: int, M_users: int = 1000, samples: int = 30) -> float:
    """Composed post-revocation maintenance: N GM accumulator updates (full) +
    per-user witness update measured over `samples` reps and composed x M_users.

    Per-user op is identical across users (same N), so sample-mean x M is an
    unbiased estimate of the full M-user total. Validated against
    measure_revocation_cumulative at small N.
    """
    _ensure_setup()
    gm_ms = sum(_gm_revoke_one_ns() for _ in range(N)) / 1e6
    per_user = statistics.mean(
        [_witness_update_one_user_ns(N) / 1e6 for _ in range(samples)]
    )
    return gm_ms + per_user * M_users


# ---------------------------------------------------------------------------
# Fig 5 cost-dominant op: group sig gen + verify per record
# ---------------------------------------------------------------------------


def _group_sig_gen_ns() -> int:
    """Approximate cost of Zeng's group signature generation.

    The published scheme produces sigma = {M, T1, T2, T3, A1, A2, c, su, ss}.
    Cost ~ 5 G1 scalar mults + 2 pairings + 1 hash.
    """
    _ensure_setup()
    si = _group.random(ZR)
    u = _group.random(ZR)
    ru = _group.random(ZR)
    rs = _group.random(ZR)
    W_i = _group.random(G2)
    C_i = _group.random(G2)

    t0 = time.perf_counter_ns()
    P_pub = _g1 ** _x
    T1 = _g1 ** u
    T2 = T1 ** u
    T3 = (_g1 ** si) * (P_pub ** u)
    A1 = W_i ** u
    A2 = C_i ** u
    R3 = (pair(P_pub, A1 * A2) ** ru) * (pair(T1, A1 * A2) ** rs)
    _c = hashlib.sha256(
        _group.serialize(T1)
        + _group.serialize(T2)
        + _group.serialize(T3)
        + _group.serialize(R3)
    ).digest()
    return time.perf_counter_ns() - t0


def _group_sig_verify_ns() -> int:
    """Approximate cost of Zeng's group signature verification.

    Cost ~ 4 G1 scalar mults + 3 pairings + 1 hash.
    """
    _ensure_setup()
    su = _group.random(ZR)
    ss = _group.random(ZR)
    c = _group.random(ZR)
    T1 = _g1 ** _group.random(ZR)
    T2 = _g1 ** _group.random(ZR)
    T3 = _g1 ** _group.random(ZR)
    A1 = _group.random(G2)
    A2 = _group.random(G2)
    ACC = _group.random(G2)

    t0 = time.perf_counter_ns()
    P_pub = _g1 ** _x
    R1_hat = (_g1 ** su) * (T1 ** (-c))
    R2_hat = (T1 ** su) * (T2 ** (-c))
    R3_hat = (
        (pair(P_pub, A1 * A2) ** su)
        * (pair(T1, A1 * A2) ** ss)
        * (pair(T2, ACC * _g2) ** (-c))
    )
    R4_hat = (_g1 ** ss) * (P_pub ** su) * (T3 ** (-c))
    _c_hat = hashlib.sha256(
        _group.serialize(R1_hat)
        + _group.serialize(R2_hat)
        + _group.serialize(R3_hat)
        + _group.serialize(R4_hat)
    ).digest()
    return time.perf_counter_ns() - t0


def cross_domain_share_one_ns() -> int:
    """Per-record cost: group sig gen + verify."""
    return _group_sig_gen_ns() + _group_sig_verify_ns()


def measure_share_cumulative(N: int) -> dict:
    _ensure_setup()
    ts = [cross_domain_share_one_ns() for _ in range(N)]
    total = sum(ts)
    return {
        "scheme": "Ref [20]",
        "N": N,
        "total_ns": total,
        "total_ms": total / 1e6,
        "mean_per_op_ms": (total / N) / 1e6,
    }


# ---------------------------------------------------------------------------
# Fig 2 (authorization throughput) — SERVER-SIDE verification per request.
# Table III auth row: T_GS^S + T_GS^V + T_ACC + T_BC. Proof generation (T_GS^S)
# runs on the requester's device; the server pays verification + accumulator
# membership check (the T_BC read is charged by the driver via chain_meter).
# ---------------------------------------------------------------------------


def _accumulator_check_ns() -> int:
    """T_ACC: bilinear-accumulator membership verification.

    Nguyen-style check e(W_i, g2^{s_i} * pk) == e(ACC, g2):
    1 G2 scalar mult + point add + 2 pairings + compare.
    """
    _ensure_setup()
    W_i = _group.random(G1)
    ACC = _group.random(G1)
    s_i = _group.random(ZR)

    t0 = time.perf_counter_ns()
    pk = _g2 ** _x
    lhs = pair(W_i, (_g2 ** s_i) * pk)
    rhs = pair(ACC, _g2)
    _ok = lhs == rhs
    return time.perf_counter_ns() - t0


def auth_verify_one_ns() -> int:
    """Server-side authorization verification for one request:
    group-signature verify + accumulator membership check."""
    return _group_sig_verify_ns() + _accumulator_check_ns()
