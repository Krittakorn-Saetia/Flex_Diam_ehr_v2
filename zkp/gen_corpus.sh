#!/usr/bin/env bash
# zkp/gen_corpus.sh — generate K distinct REAL Groth16 proofs for the batch
# throughput experiment (Fig 2). Each proof: fresh random credential secret +
# attribute hash, all bound to the same current epoch (matching eq. 21: one
# verification window shares one Epoch).
#
# Usage:  ./gen_corpus.sh [K]      (default K=32; needs zkp/build from build_zkp.sh)
set -e
cd "$(dirname "$0")"
K="${1:-32}"
EPOCH=7

command -v node >/dev/null || { echo "node not on PATH (source nvm)"; exit 1; }
command -v snarkjs >/dev/null || { echo "snarkjs not on PATH"; exit 1; }
[ -f build/authz.zkey ] || { echo "build/authz.zkey missing — run build_zkp.sh"; exit 1; }

mkdir -p build/corpus
for i in $(seq 0 $((K - 1))); do
  # 250-bit randoms, comfortably below the BN254 scalar field modulus
  CS=$(python3 -c "import secrets; print(secrets.randbelow(2**250))")
  AH=$(python3 -c "import secrets; print(secrets.randbelow(2**250))")
  cat > build/corpus/input_$i.json <<EOF
{"cred_secret": "$CS", "attr_hash": "$AH", "committed_epoch": "$EPOCH", "epoch": "$EPOCH"}
EOF
  node build/authz_js/generate_witness.js build/authz_js/authz.wasm \
       build/corpus/input_$i.json build/corpus/wit_$i.wtns
  snarkjs groth16 prove build/authz.zkey build/corpus/wit_$i.wtns \
       build/corpus/proof_$i.json build/corpus/public_$i.json >/dev/null
  rm -f build/corpus/wit_$i.wtns build/corpus/input_$i.json
  echo "proof_$i done"
done
echo "corpus: $K proofs in build/corpus/"
