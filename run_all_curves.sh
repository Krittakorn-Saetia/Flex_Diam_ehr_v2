#!/usr/bin/env bash
# run_all_curves.sh — run exp3 (Fig 4) and exp4 (Fig 5) for SS512, SS1024, BN254.
# Produces exp3_<CURVE>.csv and exp4_<CURVE>.csv for each. Chain T_BC and ZKP are
# curve-independent (Fabric + snarkjs), but are re-calibrated live each run so
# every number is a fresh measurement.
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

HERE="$(dirname "$0")"
for CURVE in SS512 SS1024 BN254; do
  echo ""
  echo "############################################################"
  echo "#  CURVE = $CURVE"
  echo "############################################################"
  echo "--- Fig 4 (exp3) on $CURVE ---"
  FLEX_CURVE=$CURVE OUT="exp3_${CURVE}.csv" python3 "$HERE/exp3_driver.py" | tail -20
  echo "--- Fig 5 (exp4) on $CURVE ---"
  FLEX_CURVE=$CURVE OUT="exp4_${CURVE}.csv" python3 "$HERE/exp4_driver.py" | tail -20
done

echo ""
echo "=== All 6 sweeps done. CSVs: exp3_{SS512,SS1024,BN254}.csv, exp4_{...}.csv ==="
