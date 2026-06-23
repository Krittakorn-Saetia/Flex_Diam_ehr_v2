"""baselines.li — Ref [24] Li et al. 2026, TII.

"SRAA: A Secure and Revocable Access Authentication Scheme in Cross-Domain
Vehicular Twin Networks", IEEE TII, May 2026.

Cost-dominant operations identified from Li Section IV.C.5 (DT Revocation
Phase) and Section VI.A (computation overhead):

- POST-REVOCATION UPDATE (Fig 4):
    GW side: build Phi(theta) = product of (theta - MID_i) [N poly mults]
             Psi(theta) = u*Phi(theta) + f(theta, Phi(theta)) [composition, deg-t f]
    Per DT (1000 of them):
        Compute Phi(PID)             [N field mults]
        Evaluate gi(Phi(PID))        [t field mults via Horner, t=100]
        Compute u via division       [1 subtract + 1 inverse + 1 mult]
        Update gi' = u * gi          [(t+1) field mults]

- CROSS-DOMAIN SHARING (Fig 5, per record):
    Li reports total cost = 11.71n + 0.77 ms on i7-11700X for n records.
    Cost-dominant ops: ~3-4 EC scalar mults + 2 hashes per record.

Bivariate polynomial degree t = 100, matching Li's paper (Section VI.A).
"""

from __future__ import annotations

import hashlib
import statistics
import time

from charm.toolbox.pairinggroup import G1, ZR, PairingGroup


_group: PairingGroup | None = None
_g = None
T_DEG = 100  # bivariate polynomial degree (Li Section VI.A)


def _ensure_setup() -> None:
    global _group, _g
    if _group is None:
        _group = PairingGroup("SS512")
        _g = _group.random(G1)


# ---------------------------------------------------------------------------
# Fig 4 cost-dominant op: per-DT authentication-function update
# ---------------------------------------------------------------------------


def _update_one_dt_ns(N_revoked: int) -> int:
    """One DT's authentication function update after N revocations.

    Cost breakdown:
        - Phi(PID) = product of (PID - MID_i)  [N-1 mults in ZR]
        - gi(Phi(PID)) via Horner               [t mults + t adds]
        - u = (Psi(PID) - gi_val) * inv(Phi(PID))  [1 inv + 1 mult]
        - gi_new = u * gi_coeffs                  [(t+1) mults]
    """
    _ensure_setup()
    # Pre-gen inputs outside timer
    pid = _group.random(ZR)
    mids = [_group.random(ZR) for _ in range(N_revoked)]
    gi_coeffs = [_group.random(ZR) for _ in range(T_DEG + 1)]
    psi_pid = _group.random(ZR)

    t0 = time.perf_counter_ns()
    # Phi(PID)
    phi_pid = pid - mids[0]
    for j in range(1, N_revoked):
        phi_pid = phi_pid * (pid - mids[j])
    # gi(Phi(PID)) by Horner
    gi_at_phi = gi_coeffs[-1]
    for c in reversed(gi_coeffs[:-1]):
        gi_at_phi = gi_at_phi * phi_pid + c
    # u
    u = (psi_pid - gi_at_phi) * (phi_pid ** -1)
    # gi_new
    _gi_new = [u * c for c in gi_coeffs]
    return time.perf_counter_ns() - t0


def _gw_polynomial_build_ns(N_revoked: int) -> int:
    """GW-side cost: build Phi(theta) and Psi(theta) once."""
    _ensure_setup()
    mids = [_group.random(ZR) for _ in range(N_revoked)]
    u = _group.random(ZR)

    t0 = time.perf_counter_ns()
    # Build Phi(theta) as expanded coefficient list, degree N
    phi_coeffs = [_group.init(ZR, 1)]
    for mid in mids:
        new_coeffs = [_group.init(ZR, 0)] * (len(phi_coeffs) + 1)
        for i, c in enumerate(phi_coeffs):
            new_coeffs[i + 1] = new_coeffs[i + 1] + c
            new_coeffs[i] = new_coeffs[i] - c * mid
        phi_coeffs = new_coeffs
    # Psi(theta) = u * Phi(theta) + f(theta, Phi(theta))
    # Simplified: u * Phi + a fresh degree-t poly evaluated trivially
    _psi_coeffs = [u * c for c in phi_coeffs]
    return time.perf_counter_ns() - t0


def measure_revocation_cumulative(N: int, M_users: int = 1000) -> dict:
    """Cumulative cost: GW polynomial build + M_users * per-DT update (FULL).

    Kept for validation against the composed estimate (revocation_cost_ms).
    """
    _ensure_setup()
    gw_ns = _gw_polynomial_build_ns(N)
    user_ts = [_update_one_dt_ns(N) for _ in range(M_users)]
    user_total = sum(user_ts)
    total = gw_ns + user_total
    return {
        "scheme": "Li [24]",
        "N": N,
        "M_users": M_users,
        "gw_total_ms": gw_ns / 1e6,
        "user_total_ms": user_total / 1e6,
        "total_ms": total / 1e6,
        "mean_per_user_ms": (user_total / M_users) / 1e6,
    }


def revocation_cost_ms(N: int, M_users: int = 1000, samples: int = 30) -> float:
    """Composed post-revocation maintenance: GW polynomial build (full, once) +
    per-DT authentication-function update over `samples` reps composed x M_users.
    """
    _ensure_setup()
    gw_ms = _gw_polynomial_build_ns(N) / 1e6
    per_user = statistics.mean(
        [_update_one_dt_ns(N) / 1e6 for _ in range(samples)]
    )
    return gw_ms + per_user * M_users


# ---------------------------------------------------------------------------
# Fig 5 cost-dominant op: per-record cross-domain authentication
# ---------------------------------------------------------------------------


def cross_domain_share_one_ns() -> int:
    """Per-record: ~3-4 EC scalar mults + 2 hashes (SRAA intradomain shape)."""
    _ensure_setup()
    a = _group.random(ZR)
    sk = _group.random(ZR)
    pk_target_exp = _group.random(ZR)
    b = _group.random(ZR)

    t0 = time.perf_counter_ns()
    A = _g ** a
    K_shared = (_g ** pk_target_exp) ** (a * sk)
    h1 = hashlib.sha256(_group.serialize(K_shared) + _group.serialize(A)).digest()
    # Second message direction
    B = _g ** b
    K_check = B ** (a * sk)
    _h2 = hashlib.sha256(_group.serialize(K_check) + h1).digest()
    return time.perf_counter_ns() - t0


def measure_share_cumulative(N: int) -> dict:
    _ensure_setup()
    ts = [cross_domain_share_one_ns() for _ in range(N)]
    total = sum(ts)
    return {
        "scheme": "Li [24]",
        "N": N,
        "total_ns": total,
        "total_ms": total / 1e6,
        "mean_per_op_ms": (total / N) / 1e6,
    }
