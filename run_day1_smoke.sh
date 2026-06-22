#!/usr/bin/env bash
# run_day1_smoke.sh — wrapper that sources Fabric env vars and runs day1_smoke.py
# Run from inside ~/flex-diam with the venv already activated.

set -e

FABRIC_DIR="$HOME/flex-diam/fabric-samples/test-network"
if [[ ! -d "$FABRIC_DIR" ]]; then
    echo "FATAL: $FABRIC_DIR not found"; exit 1
fi

export PATH="$FABRIC_DIR/../bin:$PATH"
export FABRIC_CFG_PATH="$FABRIC_DIR/../config/"
export CORE_PEER_TLS_ENABLED=true
export CORE_PEER_LOCALMSPID="Org1MSP"
export CORE_PEER_TLS_ROOTCERT_FILE="$FABRIC_DIR/organizations/peerOrganizations/org1.example.com/peers/peer0.org1.example.com/tls/ca.crt"
export CORE_PEER_MSPCONFIGPATH="$FABRIC_DIR/organizations/peerOrganizations/org1.example.com/users/Admin@org1.example.com/msp"
export CORE_PEER_ADDRESS="localhost:7051"

# Verify the venv is active
if [[ -z "$VIRTUAL_ENV" ]]; then
    echo "FATAL: venv not active. Run 'source ~/flex-diam/venv/bin/activate' first."; exit 1
fi

python3 "$(dirname "$0")/day1_smoke.py"
