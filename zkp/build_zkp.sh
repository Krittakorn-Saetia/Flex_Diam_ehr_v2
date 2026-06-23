#!/usr/bin/env bash
# build_zkp.sh — compile the authz circuit and run the Groth16 trusted setup.
# One-time. Produces build/authz.zkey, build/authz_vk.json, and the wasm
# witness generator used by exp4_driver.py to time prove+verify live.
set -e
cd "$(dirname "$0")"

# circomlib provides the Poseidon hash gadget
if [ ! -d node_modules/circomlib ]; then
  echo "Installing circomlib..."
  npm install circomlib
fi

mkdir -p build
echo "=== Compiling authz.circom ==="
circom authz.circom --r1cs --wasm --sym -l node_modules -o build

echo "=== Constraint count ==="
snarkjs r1cs info build/authz.r1cs

echo "=== Powers of tau (2^12 is ample for ~240 constraints) ==="
cd build
snarkjs powersoftau new bn128 12 pot12_0.ptau -v
snarkjs powersoftau contribute pot12_0.ptau pot12_1.ptau --name="flex-diam" -e="entropy-string-1"
snarkjs powersoftau prepare phase2 pot12_1.ptau pot12_final.ptau -v

echo "=== Groth16 setup ==="
snarkjs groth16 setup authz.r1cs pot12_final.ptau authz_0.zkey
snarkjs zkey contribute authz_0.zkey authz.zkey --name="flex-diam" -e="entropy-string-2"
snarkjs zkey export verificationkey authz.zkey authz_vk.json

echo ""
echo "=== ZKP circuit ready ==="
echo "  build/authz.zkey      (proving key)"
echo "  build/authz_vk.json   (verification key)"
echo "  build/authz_js/       (wasm witness generator)"
