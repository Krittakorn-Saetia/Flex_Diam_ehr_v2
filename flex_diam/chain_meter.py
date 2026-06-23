"""flex_diam.chain_meter — live calibration of blockchain unit costs.

Measures T_BC_write (AdvanceEpoch submit->commit) and T_BC_read (GetEpoch query)
against the running ccaas chaincode, using real `peer` invokes timed with
perf_counter. The drivers call calibrate() once per run and compose
count * unit for each scheme's chain cost (see cost_model). Nothing here is
hardcoded — every unit is a fresh live measurement.
"""

import os
import statistics
import subprocess
import time

TN = os.environ["FLEX_TN"]
CHANNEL = "mychannel"
CC = "flex"

ORDERER_CA = f"{TN}/organizations/ordererOrganizations/example.com/orderers/orderer.example.com/msp/tlscacerts/tlsca.example.com-cert.pem"
ORG1_CA = f"{TN}/organizations/peerOrganizations/org1.example.com/peers/peer0.org1.example.com/tls/ca.crt"
ORG2_CA = f"{TN}/organizations/peerOrganizations/org2.example.com/peers/peer0.org2.example.com/tls/ca.crt"

_INVOKE = [
    "peer", "chaincode", "invoke",
    "-o", "localhost:7050", "--ordererTLSHostnameOverride", "orderer.example.com",
    "--channelID", CHANNEL, "--name", CC, "--tls", "--cafile", ORDERER_CA,
    "--peerAddresses", "localhost:7051", "--tlsRootCertFiles", ORG1_CA,
    "--peerAddresses", "localhost:9051", "--tlsRootCertFiles", ORG2_CA,
    "--waitForEvent",
]
_QUERY = ["peer", "chaincode", "query", "--channelID", CHANNEL, "--name", CC]


def _one_write_ms() -> float:
    t0 = time.perf_counter_ns()
    r = subprocess.run(_INVOKE + ["-c", '{"function":"AdvanceEpoch","Args":[]}'],
                       capture_output=True, text=True, timeout=30)
    dt = (time.perf_counter_ns() - t0) / 1e6
    if "status:200" not in (r.stdout + r.stderr):
        raise RuntimeError(f"AdvanceEpoch failed: {r.stderr[:300]}")
    return dt


def _one_read_ms() -> float:
    t0 = time.perf_counter_ns()
    r = subprocess.run(_QUERY + ["-c", '{"function":"GetEpoch","Args":[]}'],
                       capture_output=True, text=True, timeout=30)
    dt = (time.perf_counter_ns() - t0) / 1e6
    if r.returncode != 0:
        raise RuntimeError(f"GetEpoch failed: {r.stderr[:300]}")
    return dt


def calibrate(samples: int = 20) -> dict:
    """Measure write/read unit costs live. Returns dict with means + stdev."""
    writes = [_one_write_ms() for _ in range(samples)]
    reads = [_one_read_ms() for _ in range(samples)]
    return {
        "write_ms": statistics.mean(writes),
        "write_stdev": statistics.pstdev(writes),
        "read_ms": statistics.mean(reads),
        "read_stdev": statistics.pstdev(reads),
        "samples": samples,
    }
