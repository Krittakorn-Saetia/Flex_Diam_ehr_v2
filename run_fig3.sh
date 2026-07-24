#!/usr/bin/env bash
# run_fig3.sh — set Fabric env (Org1 admin), run the Fig 3 revocation-overhead
# driver. Pass-through env: TRIALS, CHAIN_TRIALS, POLY_TRIALS, PILOT, OUT.
set -e

TN="$HOME/flex-diam/fabric-samples/test-network"
export FLEX_TN="$TN"
export PATH="$TN/../bin:$PATH"
export FABRIC_CFG_PATH="$TN/../config/"
export CORE_PEER_TLS_ENABLED=true
export CORE_PEER_LOCALMSPID="Org1MSP"
export CORE_PEER_TLS_ROOTCERT_FILE="$TN/organizations/peerOrganizations/org1.example.com/peers/peer0.org1.example.com/tls/ca.crt"
export CORE_PEER_MSPCONFIGPATH="$TN/organizations/peerOrganizations/org1.example.com/users/Admin@org1.example.com/msp"
export CORE_PEER_ADDRESS=localhost:7051

cd "$(dirname "$0")"
"$HOME/flex-diam/venv/bin/python" exp_fig3_revocation.py
