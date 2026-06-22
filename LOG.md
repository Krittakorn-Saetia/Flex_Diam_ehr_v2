# FLEX-DIAM experimental work — log

For Somchart's Friday check-ins. One paragraph per work day.

## 2026-06-22 (Monday) — Day 1: Environment + 5-subsystem smoke

All five subsystems are live on i5-10400F + 16 GB + WSL2 Ubuntu 22.04 / Win 11 host. Charm-Crypto installed via source-built PBC 0.5.14 (BN254 pairing ~21 ms — PBC implementation is known-slow; Wang [28] reports 3.5 ms on i5-10300H but uses BF-IBE on SS curves, a different curve family). CP-ABE BSW07 end-to-end cycle on BN254: setup 35 / keygen 7 / encrypt 12 / decrypt 140 ms. Hyperledger Fabric 2.5.9 test-network is up (channel `mychannel`, `peer channel getinfo` returns in 63 ms median); chaincode deploy via `network.sh` failed on the host-side docker-in-docker socket proxy (broken pipe during builder image creation) — deferred to Day 2 where we will package our own chaincode-as-a-service image, sidestepping the docker.sock proxy issue. Hyperledger Indy via `bcgov/von-network` is healthy (4 validator nodes + webserver, NYM commit 136 ms via REST). Circom 2.1.9 + SnarkJS 0.7.6 installed; toy Groth16 prove+verify ~600 ms on a 1-constraint circuit (dominated by Node startup, real FLEX-DIAM circuit will scale with R1CS size). Decisions ratified: full-fidelity stack matching the paper draft (Indy + Circom+SnarkJS, no convenience substitutions to Schnorr or ECDSA), and cost-dominant-ops-only implementation for baselines [20]/[24]/[28] as already scoped in the original handoff and documented in `NOTES_cost_dominant_ops.md`. Realistic schedule revised from 6 to 9–11 days (finish 12–14) given the full-fidelity stack choice. Day 1 ran long (single session); Day 2 starts fresh with the Charm-side FLEX-DIAM crypto module and the ccaas chaincode for the revocation registry.

**Status:** no blockers for Day 2 start.
