"""flex_diam.cost_model — parameterized blockchain-cost model for the sweeps.

Decision 2 (advisor) is encoded here as a switchable flag (COST_MODEL env var).
Three candidate models for how revocation/sharing blockchain ops are charged.
Pilot results (Day 5) showed the choice materially changes both figures, so we
produce each and let the advisor pick.

--- Fig 4 (post-revocation update) models ---

  "per_revocation"  Baselines pay N blockchain WRITEs (one per revocation),
                    FLEX-DIAM pays 1 (epoch advance). PROBLEM observed: at large
                    N the N*T_BC term swamps the crypto, all three baselines
                    collapse onto the same line (~N*T_BC), and magnitudes become
                    implausible (~18 min at N=1000). Degenerate; kept only to
                    document why we rejected it.

  "crypto_only"     Matches the paper's Table III literally: "Post-Revocation
                    Update" row is crypto maintenance for baselines (T_U^WIT,
                    T_U^POLY, T_V^CL) and T_Epoch (1 chain write) for FLEX-DIAM.
                    Baselines pay NO chain write here (their chain write is in
                    the separate "User Revocation" row = Fig 3). Distinguishable
                    baselines. Consequence: cheap-maintenance baselines (Li
                    polynomial) can stay BELOW FLEX-DIAM's constant ~1 s.

  "batched"         Every scheme commits its revocation update to the chain ONCE
                    per batch of N revocations (realistic: a bulk revocation is
                    one broadcast, not N). So all schemes pay 1*T_BC + their
                    crypto maintenance; FLEX-DIAM's maintenance is ~0 (epoch
                    only). Isolates the paper's actual claim (FLEX-DIAM removes
                    per-user crypto maintenance), keeps baselines distinguishable,
                    realistic magnitudes (~1-4 s), FLEX-DIAM lowest throughout.

--- Fig 5 (cross-domain sharing) models ---

  "per_revocation"/"batched": baselines pay 1 on-chain revocation-check READ per
                    record (~56 ms); FLEX-DIAM pays 1 DAC-issuance WRITE per
                    session then amortizes (no per-record chain).
  "crypto_only":    baselines pay no chain; FLEX-DIAM pays its 1 DAC write.
"""

import os

# "paper" = Table-III-faithful for both figures (the model the advisor asked for).
# Others kept for the Decision-2 discussion (see module docstring).
COST_MODEL = os.environ.get("COST_MODEL", "paper")

SCHEMES = ["Ref [20]", "Ref [24]", "Ref [28]", "FLEX-DIAM"]

# Table III "Cross-Domain Authentication" row carries a blockchain term (T_BC)
# for Ref [20] and Ref [28]; Ref [24] uses a LOCAL revocation check (T_REV,
# polynomial-side) with no per-auth on-chain read.
_FIG5_READ_SCHEMES = {"Ref [20]", "Ref [28]"}


def fig4_chain_writes(scheme: str, n: int) -> int:
    """Blockchain WRITE count for post-revocation update of N revocations."""
    if scheme == "FLEX-DIAM":
        return 1  # T_Epoch: single epoch advance invalidates all stale state (eq 39)
    if COST_MODEL == "per_revocation":
        return n  # one revocation-state write per revocation (degenerate; rejected)
    if COST_MODEL == "batched":
        return 1  # one batch broadcast of the updated revocation state
    # "paper" and "crypto_only": Table III Post-Revocation Update = crypto only
    return 0


def fig4_chain_reads(scheme: str, n: int) -> int:
    return 0  # Fig 4 maintenance is write-side only


def fig5_chain_writes(scheme: str, n: int) -> int:
    """Blockchain WRITE count for sharing N records."""
    if scheme == "FLEX-DIAM":
        return 1  # one DAC issuance per session, then amortized
    return 0


def fig5_chain_reads(scheme: str, n: int) -> int:
    """Blockchain READ count for sharing N records."""
    if scheme == "FLEX-DIAM":
        return 0  # context-bound DAC removes per-record on-chain checks
    if COST_MODEL == "crypto_only":
        return 0
    if COST_MODEL == "paper":
        return n if scheme in _FIG5_READ_SCHEMES else 0  # Table III: T_BC for [20],[28]
    # per_revocation / batched: charge every baseline a per-record read
    return n
