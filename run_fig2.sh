#!/usr/bin/env bash
# run_fig2.sh — set Fabric env (Org1 admin) + nvm node, run the Fig 2
# authorization-throughput driver. Pass-through env: TRIALS, REPS_BATCH,
# PILOT, OUT.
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

# node + snarkjs (nvm) for batch_verify.js
export NVM_DIR="$HOME/.nvm"
[ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh"
export NODE_PATH="$(npm root -g)"

cd "$(dirname "$0")"
"$HOME/flex-diam/venv/bin/python" exp_fig2_throughput.py
