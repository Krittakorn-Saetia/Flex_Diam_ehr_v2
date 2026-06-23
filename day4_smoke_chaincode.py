#!/usr/bin/env python3
"""day4_smoke_chaincode.py — measure real T_BC against the FLEX-DIAM ccaas
chaincode.

Times three operations via `peer chaincode invoke/query` subprocess round-trips:
  - AdvanceEpoch  (write, full submit->order->commit)  = FLEX-DIAM Fig 4 cost
  - IssueDAC      (write, full submit->order->commit)  = FLEX-DIAM Fig 5 per-session cost
  - GetEpoch      (read query, no consensus)           = baseline for subprocess overhead

We also measure bare `peer version` to quantify subprocess/binary-startup
overhead so the T_BC numbers are reported honestly (overhead is included in the
raw number; we print it separately so it can be reasoned about).

Run via run_day4_smoke.sh (sets Fabric env vars).
"""

import json
import os
import statistics
import subprocess
import sys
import time

TN = os.environ["FLEX_TN"]
CHANNEL = "mychannel"
CC = "flex"

ORDERER_CA = f"{TN}/organizations/ordererOrganizations/example.com/orderers/orderer.example.com/msp/tlscacerts/tlsca.example.com-cert.pem"
ORG1_CA = f"{TN}/organizations/peerOrganizations/org1.example.com/peers/peer0.org1.example.com/tls/ca.crt"
ORG2_CA = f"{TN}/organizations/peerOrganizations/org2.example.com/peers/peer0.org2.example.com/tls/ca.crt"

INVOKE_BASE = [
    "peer", "chaincode", "invoke",
    "-o", "localhost:7050",
    "--ordererTLSHostnameOverride", "orderer.example.com",
    "--channelID", CHANNEL, "--name", CC,
    "--tls", "--cafile", ORDERER_CA,
    "--peerAddresses", "localhost:7051", "--tlsRootCertFiles", ORG1_CA,
    "--peerAddresses", "localhost:9051", "--tlsRootCertFiles", ORG2_CA,
    "--waitForEvent",  # CRITICAL: block until peer delivers commit event.
                       # Without this, invoke returns at broadcast-ack (~20ms)
                       # and we'd be undercounting T_BC by ~100x.
]


def timed(cmd: list[str], runs: int) -> list[float]:
    """Run cmd `runs` times, return list of elapsed ms. Raise on any failure."""
    out = []
    for i in range(runs):
        c = [tok.replace("{i}", str(i)) for tok in cmd]
        t0 = time.perf_counter_ns()
        r = subprocess.run(c, capture_output=True, text=True, timeout=30)
        dt = (time.perf_counter_ns() - t0) / 1e6
        combined = r.stdout + r.stderr
        if r.returncode != 0 or ("status:200" not in combined and "Query Result" not in combined and "result: status:200" not in combined):
            # GetEpoch query returns the value on stdout with no "status:200"
            if "Error" in combined or r.returncode != 0:
                raise RuntimeError(f"call failed (rc={r.returncode}):\n{combined[:400]}")
        out.append(dt)
    return out


def report(label: str, ts: list[float]) -> None:
    ts_sorted = sorted(ts)
    n = len(ts_sorted)
    print(f"  {label:<22} median={statistics.median(ts):.0f} ms  "
          f"p10={ts_sorted[max(0,n//10)]:.0f}  p90={ts_sorted[min(n-1,(n*9)//10)]:.0f}  "
          f"min={ts_sorted[0]:.0f}  max={ts_sorted[-1]:.0f}  (n={n})")


def main() -> int:
    runs = int(os.environ.get("RUNS", "30"))
    print(f"=== Day 4 T_BC measurement (n={runs} per op) ===\n")

    # Subprocess/binary-startup overhead baseline
    print("[0] Subprocess overhead baseline (peer version)")
    over = timed(["peer", "version"], min(runs, 10))
    report("peer version", over)
    overhead_median = statistics.median(over)
    print()

    # AdvanceEpoch — the FLEX-DIAM Fig 4 cost-dominant op
    print("[1] AdvanceEpoch (write, full consensus+commit) — Fig 4 FLEX-DIAM cost")
    adv = timed(INVOKE_BASE + ["-c", '{"function":"AdvanceEpoch","Args":[]}'], runs)
    report("AdvanceEpoch", adv)
    print()

    # IssueDAC — the FLEX-DIAM Fig 5 per-session cost
    print("[2] IssueDAC (write, full consensus+commit) — Fig 5 per-session cost")
    dac_cmd = INVOKE_BASE + [
        "-c",
        '{"function":"IssueDAC","Args":["dac_smoke_{i}","{\\"doctor\\":\\"did:flex:doctor:x\\",\\"epoch\\":1}"]}',
    ]
    dac = timed(dac_cmd, runs)
    report("IssueDAC", dac)
    print()

    # GetEpoch — read query, no consensus
    print("[3] GetEpoch (read query, no consensus)")
    q = timed(["peer", "chaincode", "query", "--channelID", CHANNEL, "--name", CC,
               "-c", '{"function":"GetEpoch","Args":[]}'], runs)
    report("GetEpoch", q)
    print()

    print("=== Interpretation ===")
    print(f"  Subprocess/binary overhead (median):  {overhead_median:.0f} ms (included in all numbers above)")
    print(f"  Net write consensus+commit (approx):  {statistics.median(adv) - overhead_median:.0f} ms")
    print(f"  Net read (approx):                    {statistics.median(q) - overhead_median:.0f} ms")
    print()
    print("  For Fig 4: FLEX-DIAM post-revocation cost = ONE AdvanceEpoch, independent of N.")
    print(f"  So FLEX-DIAM's Fig 4 line is flat at ~{statistics.median(adv):.0f} ms across all N.")
    print()
    print("=== Day 4 gate cleared: real T_BC measured ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
