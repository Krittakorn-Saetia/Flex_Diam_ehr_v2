#!/usr/bin/env bash
# deploy_ccaas.sh — package, install, start container, approve, commit, init the
# FLEX-DIAM chaincode as a chaincode-as-a-service (ccaas) on the running
# test-network. Run from ~/flex-diam/chaincode/.
#
# Prereqs: test-network up with channel 'mychannel', image flex-chaincode:latest
# built, jq installed.
set -euo pipefail

CC_NAME="flex"
CC_LABEL="flex_1.0"
CHANNEL="mychannel"
CC_PORT="9999"
CONTAINER_NAME="flex-chaincode"
IMAGE="flex-chaincode:latest"
FABRIC_NET="fabric_test"   # docker network created by test-network

TN="$HOME/flex-diam/fabric-samples/test-network"
export PATH="$TN/../bin:$PATH"
export FABRIC_CFG_PATH="$TN/../config/"

ORDERER_CA="$TN/organizations/ordererOrganizations/example.com/orderers/orderer.example.com/msp/tlscacerts/tlsca.example.com-cert.pem"
ORG1_CA="$TN/organizations/peerOrganizations/org1.example.com/peers/peer0.org1.example.com/tls/ca.crt"
ORG2_CA="$TN/organizations/peerOrganizations/org2.example.com/peers/peer0.org2.example.com/tls/ca.crt"

setOrg1() {
  export CORE_PEER_TLS_ENABLED=true
  export CORE_PEER_LOCALMSPID="Org1MSP"
  export CORE_PEER_TLS_ROOTCERT_FILE="$ORG1_CA"
  export CORE_PEER_MSPCONFIGPATH="$TN/organizations/peerOrganizations/org1.example.com/users/Admin@org1.example.com/msp"
  export CORE_PEER_ADDRESS=localhost:7051
}
setOrg2() {
  export CORE_PEER_TLS_ENABLED=true
  export CORE_PEER_LOCALMSPID="Org2MSP"
  export CORE_PEER_TLS_ROOTCERT_FILE="$ORG2_CA"
  export CORE_PEER_MSPCONFIGPATH="$TN/organizations/peerOrganizations/org2.example.com/users/Admin@org2.example.com/msp"
  export CORE_PEER_ADDRESS=localhost:9051
}

echo "=== [1/7] Build the ccaas package ==="
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cat > "$WORK/connection.json" <<EOF
{
  "address": "${CONTAINER_NAME}:${CC_PORT}",
  "dial_timeout": "10s",
  "tls_required": false
}
EOF
cat > "$WORK/metadata.json" <<EOF
{
  "type": "ccaas",
  "label": "${CC_LABEL}"
}
EOF
( cd "$WORK" && tar -czf code.tar.gz connection.json )
( cd "$WORK" && tar -czf "${CC_NAME}.tar.gz" metadata.json code.tar.gz )
PKG="$WORK/${CC_NAME}.tar.gz"
echo "package: $PKG"

echo "=== [2/7] Install on peer0.org1 and peer0.org2 ==="
setOrg1; peer lifecycle chaincode install "$PKG"
setOrg2; peer lifecycle chaincode install "$PKG"

echo "=== [3/7] Query package ID ==="
setOrg1
PKG_ID="$(peer lifecycle chaincode queryinstalled --output json \
  | jq -r ".installed_chaincodes[] | select(.label==\"${CC_LABEL}\") | .package_id")"
echo "PKG_ID=$PKG_ID"
if [[ -z "$PKG_ID" ]]; then echo "FATAL: could not resolve package id"; exit 1; fi

echo "=== [4/7] (Re)start the chaincode container ==="
docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
docker run -d \
  --name "$CONTAINER_NAME" \
  --network "$FABRIC_NET" \
  -e CHAINCODE_ID="$PKG_ID" \
  -e CHAINCODE_SERVER_ADDRESS="0.0.0.0:${CC_PORT}" \
  "$IMAGE"
sleep 3
docker ps --filter "name=$CONTAINER_NAME" --format "  {{.Names}}  {{.Status}}"

echo "=== [5/7] Approve for Org1 and Org2 ==="
approve() {
  peer lifecycle chaincode approveformyorg \
    -o localhost:7050 --ordererTLSHostnameOverride orderer.example.com \
    --channelID "$CHANNEL" --name "$CC_NAME" --version 1.0 \
    --package-id "$PKG_ID" --sequence 1 --tls --cafile "$ORDERER_CA"
}
setOrg1; approve
setOrg2; approve

echo "=== [6/7] Commit ==="
setOrg1
peer lifecycle chaincode commit \
  -o localhost:7050 --ordererTLSHostnameOverride orderer.example.com \
  --channelID "$CHANNEL" --name "$CC_NAME" --version 1.0 --sequence 1 \
  --tls --cafile "$ORDERER_CA" \
  --peerAddresses localhost:7051 --tlsRootCertFiles "$ORG1_CA" \
  --peerAddresses localhost:9051 --tlsRootCertFiles "$ORG2_CA"

echo "=== [7/7] Invoke Init ==="
peer chaincode invoke \
  -o localhost:7050 --ordererTLSHostnameOverride orderer.example.com \
  --channelID "$CHANNEL" --name "$CC_NAME" \
  --tls --cafile "$ORDERER_CA" \
  --peerAddresses localhost:7051 --tlsRootCertFiles "$ORG1_CA" \
  --peerAddresses localhost:9051 --tlsRootCertFiles "$ORG2_CA" \
  -c '{"function":"Init","Args":[]}'

sleep 2
echo "=== Smoke: GetEpoch should return 0 ==="
peer chaincode query --channelID "$CHANNEL" --name "$CC_NAME" -c '{"function":"GetEpoch","Args":[]}'
echo ""
echo "=== ccaas deploy complete ==="
