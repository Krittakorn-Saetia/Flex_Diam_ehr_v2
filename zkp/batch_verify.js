/* zkp/batch_verify.js — real Groth16 batch verification for FLEX-DIAM Fig 2.
 *
 * Implements eq. 21-22 of the BatchZKP paper: the authorization server
 * aggregates b proofs (all under the common verification key PK_zk) and runs
 * one BatchVerify instead of b independent verifications.
 *
 * BatchVerify = standard random-linear-combination (RLC) batching of the
 * Groth16 pairing check. Per-proof check (as snarkjs verifies it):
 *     e(-A_i, B_i) * e(L_i, gamma) * e(C_i, delta) * e(alpha, beta) == 1
 * Batched with fresh 128-bit random coefficients r_i (r_0 = 1):
 *     prod_i e(-r_i*A_i, B_i)                    [b pairs]
 *   * e(sum_i r_i*L_i,  gamma)                   [1 pair]
 *   * e(sum_i r_i*C_i,  delta)                   [1 pair]
 *   * e((sum_i r_i)*alpha, beta)  == 1           [1 pair]
 * so one multi-pairing of b+3 pairs (ONE final exponentiation) replaces b
 * separate 4-pair checks (b final exponentiations). Soundness error <= 2^-128
 * per standard batching arguments; a single invalid proof makes the combined
 * check fail with overwhelming probability (demonstrated by `selftest`).
 *
 * Modes:
 *   node batch_verify.js selftest
 *   node batch_verify.js bench individual <b> <reps>   # b x snarkjs.groth16.verify (warm server)
 *   node batch_verify.js bench batch      <b> <reps>   # one RLC batch of size b
 * Prints one JSON line with median/mean ms. Timing is done in-process
 * (process.hrtime), so Node startup is excluded — the authorization server is
 * a long-running service.
 *
 * Corpus: zkp/build/corpus/{proof_N.json,public_N.json} (gen_corpus.sh).
 * Batches cycle through the corpus; verification cost per proof is identical
 * for distinct valid proofs, and RLC coefficients are fresh randomness each run.
 */
"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

// Resolve snarkjs (global install) and its own ffjavascript dependency, so the
// exact curve implementation snarkjs verifies with is the one we batch with.
const snarkjs = require("snarkjs");
const ffPath = require.resolve("ffjavascript", {
  paths: [path.dirname(require.resolve("snarkjs"))],
});
const { getCurveFromName, utils: ffutils } = require(ffPath);

const BUILD = path.join(__dirname, "build");
const VK_PATH = path.join(BUILD, "authz_vk.json");
const CORPUS = path.join(BUILD, "corpus");

function loadCorpus() {
  const entries = [];
  for (let i = 0; ; i++) {
    const p = path.join(CORPUS, `proof_${i}.json`);
    const s = path.join(CORPUS, `public_${i}.json`);
    if (!fs.existsSync(p) || !fs.existsSync(s)) break;
    entries.push({
      proof: JSON.parse(fs.readFileSync(p, "utf8")),
      publicSignals: JSON.parse(fs.readFileSync(s, "utf8")),
    });
  }
  if (entries.length === 0) {
    throw new Error(`no corpus in ${CORPUS} — run gen_corpus.sh first`);
  }
  return entries;
}

function randScalar128() {
  // 128-bit random RLC coefficient (standard batching soundness bound).
  return BigInt("0x" + crypto.randomBytes(16).toString("hex"));
}

// ---------------------------------------------------------------------------
// Batch verifier
// ---------------------------------------------------------------------------

async function prepareVk(curve, vkJson) {
  const vk = ffutils.unstringifyBigInts(vkJson);
  return {
    alpha: curve.G1.fromObject(vk.vk_alpha_1),
    beta: curve.G2.fromObject(vk.vk_beta_2),
    gamma: curve.G2.fromObject(vk.vk_gamma_2),
    delta: curve.G2.fromObject(vk.vk_delta_2),
    IC: vk.IC.map((p) => curve.G1.fromObject(p)),
  };
}

function computeL(curve, vk, publicSignals) {
  // L_i = IC[0] + sum_j pub_j * IC[j+1]  (tiny MSM; our circuit has few publics)
  let acc = vk.IC[0];
  for (let j = 0; j < publicSignals.length; j++) {
    const term = curve.G1.timesScalar(vk.IC[j + 1], BigInt(publicSignals[j]));
    acc = curve.G1.add(acc, term);
  }
  return acc;
}

// The wasm multi-pairing buffer caps out somewhere above ~4000 pairs, so very
// large batches are split into chunks; each chunk is an independent RLC check
// (fresh random coefficients — soundness unchanged; every chunk must pass).
// Amortization is preserved: at b=5000 with 2000-proof chunks the verifier
// still performs only 3 final exponentiations instead of 5000.
const CHUNK = parseInt(process.env.FLEX_BATCH_CHUNK || "2000", 10);

async function batchVerify(curve, vk, batch, chunkSize = CHUNK) {
  for (let i = 0; i < batch.length; i += chunkSize) {
    const ok = await batchVerifyChunk(curve, vk, batch.slice(i, i + chunkSize));
    if (!ok) return false;
  }
  return true;
}

async function batchVerifyChunk(curve, vk, batch) {
  const r = curve.r; // group order
  const pairs = []; // flat [g1, g2, g1, g2, ...]
  let sumR = 0n;
  let sumL = null;
  let sumC = null;

  for (let i = 0; i < batch.length; i++) {
    const e = batch[i];
    const proof = ffutils.unstringifyBigInts(e.proof);
    const pubs = ffutils.unstringifyBigInts(e.publicSignals);
    const ri = i === 0 ? 1n : randScalar128();
    sumR = (sumR + ri) % r;

    const A = curve.G1.fromObject(proof.pi_a);
    const B = curve.G2.fromObject(proof.pi_b);
    const C = curve.G1.fromObject(proof.pi_c);
    const L = computeL(curve, vk, pubs);

    // e(-r_i * A_i, B_i)
    const negA = curve.G1.neg(A);
    const rNegA = ri === 1n ? negA : curve.G1.timesScalar(negA, ri);
    pairs.push(rNegA, B);

    const rL = ri === 1n ? L : curve.G1.timesScalar(L, ri);
    sumL = sumL === null ? rL : curve.G1.add(sumL, rL);
    const rC = ri === 1n ? C : curve.G1.timesScalar(C, ri);
    sumC = sumC === null ? rC : curve.G1.add(sumC, rC);
  }

  pairs.push(sumL, vk.gamma);
  pairs.push(sumC, vk.delta);
  pairs.push(curve.G1.timesScalar(vk.alpha, sumR), vk.beta);

  // One multi-pairing: b+3 Miller loops, a single final exponentiation.
  return await curve.pairingEq(...pairs);
}

// ---------------------------------------------------------------------------
// Modes
// ---------------------------------------------------------------------------

function cycle(corpus, b) {
  const out = [];
  for (let i = 0; i < b; i++) out.push(corpus[i % corpus.length]);
  return out;
}

async function selftest(curve, vkPrepared, vkJson, corpus) {
  // 1. every corpus proof verifies individually (snarkjs reference verifier)
  for (const e of corpus) {
    const ok = await snarkjs.groth16.verify(vkJson, e.publicSignals, e.proof);
    if (!ok) throw new Error("corpus proof failed snarkjs individual verify");
  }
  // 2. valid batches pass at several sizes
  for (const b of [1, 2, 8, corpus.length, 3 * corpus.length]) {
    const ok = await batchVerify(curve, vkPrepared, cycle(corpus, b));
    if (!ok) throw new Error(`valid batch of size ${b} REJECTED`);
  }
  // 2b. chunked path: valid multi-chunk batch passes; corruption in a LATER
  // chunk is still caught (chunk size 8 forces several chunks).
  if (!(await batchVerify(curve, vkPrepared, cycle(corpus, 20), 8))) {
    throw new Error("valid CHUNKED batch rejected");
  }
  const badChunk = cycle(corpus, 20).map((e) => ({ ...e }));
  badChunk[17] = {
    proof: badChunk[17].proof,
    publicSignals: badChunk[17].publicSignals.map((s, i) =>
      i === 0 ? (BigInt(s) + 1n).toString() : s
    ),
  };
  if (await batchVerify(curve, vkPrepared, badChunk, 8)) {
    throw new Error("CHUNKED batch with corrupted proof accepted — UNSOUND");
  }
  // 3. corrupted public signal (wrong epoch) must fail
  const badPub = cycle(corpus, 8).map((e) => ({ ...e }));
  badPub[5] = {
    proof: badPub[5].proof,
    publicSignals: badPub[5].publicSignals.map((s, i) =>
      i === 0 ? (BigInt(s) + 1n).toString() : s
    ),
  };
  if (await batchVerify(curve, vkPrepared, badPub)) {
    throw new Error("batch with corrupted PUBLIC SIGNAL accepted — UNSOUND");
  }
  // 4. mismatched proof parts (pi_a from another proof) must fail
  const badProof = cycle(corpus, 8).map((e) => ({ ...e }));
  badProof[3] = {
    proof: { ...badProof[3].proof, pi_a: corpus[(3 + 1) % corpus.length].proof.pi_a },
    publicSignals: badProof[3].publicSignals,
  };
  if (await batchVerify(curve, vkPrepared, badProof)) {
    throw new Error("batch with corrupted PROOF accepted — UNSOUND");
  }
  return {
    selftest: "PASS",
    corpus: corpus.length,
    checks: ["individual-all-valid", "batch-valid-sizes", "reject-bad-public", "reject-bad-proof"],
  };
}

async function benchIndividual(vkJson, corpus, b, reps) {
  const batch = cycle(corpus, b);
  // warm-up (curve init, wasm compile)
  await snarkjs.groth16.verify(vkJson, batch[0].publicSignals, batch[0].proof);
  const times = [];
  for (let rIdx = 0; rIdx < reps; rIdx++) {
    const t0 = process.hrtime.bigint();
    for (const e of batch) {
      const ok = await snarkjs.groth16.verify(vkJson, e.publicSignals, e.proof);
      if (!ok) throw new Error("individual verify returned false");
    }
    times.push(Number(process.hrtime.bigint() - t0) / 1e6);
  }
  return times;
}

async function benchBatch(curve, vkPrepared, corpus, b, reps) {
  const batch = cycle(corpus, b);
  await batchVerify(curve, vkPrepared, cycle(corpus, Math.min(b, 4))); // warm-up
  const times = [];
  for (let rIdx = 0; rIdx < reps; rIdx++) {
    const t0 = process.hrtime.bigint();
    const ok = await batchVerify(curve, vkPrepared, batch);
    if (!ok) throw new Error("batch verify returned false");
    times.push(Number(process.hrtime.bigint() - t0) / 1e6);
  }
  return times;
}

function stats(times) {
  const sorted = [...times].sort((a, b) => a - b);
  const median = sorted[Math.floor(sorted.length / 2)];
  const mean = times.reduce((a, b) => a + b, 0) / times.length;
  return { median_ms: median, mean_ms: mean, all_ms: times.map((t) => +t.toFixed(2)) };
}

async function main() {
  const [mode, sub, bArg, repsArg] = process.argv.slice(2);
  const vkJson = JSON.parse(fs.readFileSync(VK_PATH, "utf8"));
  const corpus = loadCorpus();
  const curve = await getCurveFromName("bn128");
  const vkPrepared = await prepareVk(curve, vkJson);

  let out;
  if (mode === "selftest") {
    out = await selftest(curve, vkPrepared, vkJson, corpus);
  } else if (mode === "bench" && (sub === "individual" || sub === "batch")) {
    const b = parseInt(bArg, 10);
    const reps = parseInt(repsArg || "3", 10);
    if (!(b > 0)) throw new Error("bench needs a positive batch size");
    const times =
      sub === "individual"
        ? await benchIndividual(vkJson, corpus, b, reps)
        : await benchBatch(curve, vkPrepared, corpus, b, reps);
    const s = stats(times);
    out = { mode: sub, b, reps, ...s, per_proof_ms: +(s.median_ms / b).toFixed(4) };
  } else {
    throw new Error(
      "usage: node batch_verify.js selftest | bench individual <b> <reps> | bench batch <b> <reps>"
    );
  }
  console.log(JSON.stringify(out));
  await curve.terminate();
  process.exit(0);
}

main().catch((e) => {
  console.error("ERROR:", e.message);
  process.exit(1);
});
