// batchverify_native — native (gnark-crypto) Groth16 batch verification for
// FLEX-DIAM Fig 2. Same random-linear-combination batching as zkp/batch_verify.js
// (eq. 21-22 of the BatchZKP paper), but the pairing runs in Consensys
// gnark-crypto's optimized BN254 instead of ffjavascript's WASM.
//
// One BatchVerify of b proofs = one gnark PairingCheck over b+3 pairs (a single
// final exponentiation), replacing b independent 4-pair checks.
//
// Reads the exact same artifacts snarkjs produced: build/authz_vk.json and
// build/corpus/{proof_N,public_N}.json (decimal-coordinate G1/G2 points). The
// Fq2 coordinate ordering between snarkjs and gnark is auto-detected at startup
// by requiring corpus proof 0 to verify; if it doesn't under one ordering we
// flip and retry, and error out if neither works (so a silent mis-parse can
// never masquerade as a fast-but-wrong verifier).
//
// Modes (mirror batch_verify.js so the Python driver is backend-agnostic):
//   batchverify_native selftest
//   batchverify_native bench individual <b> <reps>
//   batchverify_native bench batch      <b> <reps>
// Prints one JSON line. FLEX_ZKP_BUILD overrides the build dir (default zkp/build).
package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
)

var swapFp2 = false

type vkJSON struct {
	VkAlpha1 []string   `json:"vk_alpha_1"`
	VkBeta2  [][]string `json:"vk_beta_2"`
	VkGamma2 [][]string `json:"vk_gamma_2"`
	VkDelta2 [][]string `json:"vk_delta_2"`
	IC       [][]string `json:"IC"`
}

type proofJSON struct {
	PiA []string   `json:"pi_a"`
	PiB [][]string `json:"pi_b"`
	PiC []string   `json:"pi_c"`
}

type VK struct {
	Alpha bn254.G1Affine
	Beta  bn254.G2Affine
	Gamma bn254.G2Affine
	Delta bn254.G2Affine
	IC    []bn254.G1Affine
}

type entryRaw struct {
	proof proofJSON
	pubs  []string
}

// Entry is a parsed proof.
type Entry struct {
	A    bn254.G1Affine
	B    bn254.G2Affine
	C    bn254.G1Affine
	Pubs []string
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "ERROR:", msg)
	os.Exit(1)
}

func fe(s string) fp.Element {
	b, ok := new(big.Int).SetString(s, 10)
	if !ok {
		fail("bad field element: " + s)
	}
	var e fp.Element
	e.SetBigInt(b)
	return e
}

func g1From(s []string) bn254.G1Affine {
	return bn254.G1Affine{X: fe(s[0]), Y: fe(s[1])}
}

func g2From(s [][]string) bn254.G2Affine {
	var p bn254.G2Affine
	if !swapFp2 {
		p.X.A0 = fe(s[0][0])
		p.X.A1 = fe(s[0][1])
		p.Y.A0 = fe(s[1][0])
		p.Y.A1 = fe(s[1][1])
	} else {
		p.X.A0 = fe(s[0][1])
		p.X.A1 = fe(s[0][0])
		p.Y.A0 = fe(s[1][1])
		p.Y.A1 = fe(s[1][0])
	}
	return p
}

func buildVK(j vkJSON) *VK {
	vk := &VK{
		Alpha: g1From(j.VkAlpha1),
		Beta:  g2From(j.VkBeta2),
		Gamma: g2From(j.VkGamma2),
		Delta: g2From(j.VkDelta2),
	}
	for _, ic := range j.IC {
		vk.IC = append(vk.IC, g1From(ic))
	}
	return vk
}

func buildEntry(r entryRaw) Entry {
	return Entry{
		A:    g1From(r.proof.PiA),
		B:    g2From(r.proof.PiB),
		C:    g1From(r.proof.PiC),
		Pubs: r.pubs,
	}
}

func computeL(ic []bn254.G1Affine, pubs []string) bn254.G1Affine {
	var acc bn254.G1Affine
	acc.Set(&ic[0])
	for j, ps := range pubs {
		b, ok := new(big.Int).SetString(ps, 10)
		if !ok {
			fail("bad public signal: " + ps)
		}
		var term bn254.G1Affine
		term.ScalarMultiplication(&ic[j+1], b)
		acc.Add(&acc, &term)
	}
	return acc
}

// validPoints does the soundness-required membership checks a real verifier
// performs (G1 has cofactor 1 on BN254, so on-curve => in prime-order subgroup;
// G2 needs an explicit subgroup check).
func validPoints(e *Entry) bool {
	return e.A.IsOnCurve() && e.C.IsOnCurve() && e.B.IsInSubGroup()
}

func rand128() *big.Int {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		fail("rand: " + err.Error())
	}
	return new(big.Int).SetBytes(b[:])
}

func verifyOne(vk *VK, e *Entry) bool {
	L := computeL(vk.IC, e.Pubs)
	var negA bn254.G1Affine
	negA.Neg(&e.A)
	ok, err := bn254.PairingCheck(
		[]bn254.G1Affine{negA, vk.Alpha, L, e.C},
		[]bn254.G2Affine{e.B, vk.Beta, vk.Gamma, vk.Delta},
	)
	return err == nil && ok
}

func batchVerify(vk *VK, batch []Entry) bool {
	g1s := make([]bn254.G1Affine, 0, len(batch)+3)
	g2s := make([]bn254.G2Affine, 0, len(batch)+3)
	sumR := big.NewInt(0)
	var sumL, sumC bn254.G1Affine
	for i := range batch {
		e := &batch[i]
		if !validPoints(e) {
			return false
		}
		var ri *big.Int
		if i == 0 {
			ri = big.NewInt(1)
		} else {
			ri = rand128()
		}
		sumR.Add(sumR, ri)

		L := computeL(vk.IC, e.Pubs)
		var negA bn254.G1Affine
		negA.Neg(&e.A)

		var rNegA, rL, rC bn254.G1Affine
		if i == 0 {
			rNegA.Set(&negA)
			rL.Set(&L)
			rC.Set(&e.C)
		} else {
			rNegA.ScalarMultiplication(&negA, ri)
			rL.ScalarMultiplication(&L, ri)
			rC.ScalarMultiplication(&e.C, ri)
		}
		g1s = append(g1s, rNegA)
		g2s = append(g2s, e.B)
		if i == 0 {
			sumL.Set(&rL)
			sumC.Set(&rC)
		} else {
			sumL.Add(&sumL, &rL)
			sumC.Add(&sumC, &rC)
		}
	}
	var rAlpha bn254.G1Affine
	rAlpha.ScalarMultiplication(&vk.Alpha, sumR)
	g1s = append(g1s, sumL, sumC, rAlpha)
	g2s = append(g2s, vk.Gamma, vk.Delta, vk.Beta)

	ok, err := bn254.PairingCheck(g1s, g2s)
	return err == nil && ok
}

func cycle(corpus []Entry, b int) []Entry {
	out := make([]Entry, b)
	for i := 0; i < b; i++ {
		// copy so callers can mutate Pubs without touching the corpus
		e := corpus[i%len(corpus)]
		out[i] = e
	}
	return out
}

func loadRaw(build string) (vkJSON, []entryRaw) {
	var vk vkJSON
	raw, err := os.ReadFile(filepath.Join(build, "authz_vk.json"))
	if err != nil {
		fail("read vk: " + err.Error())
	}
	if err := json.Unmarshal(raw, &vk); err != nil {
		fail("parse vk: " + err.Error())
	}
	var corpus []entryRaw
	dir := filepath.Join(build, "corpus")
	for i := 0; ; i++ {
		pb, e1 := os.ReadFile(filepath.Join(dir, fmt.Sprintf("proof_%d.json", i)))
		sb, e2 := os.ReadFile(filepath.Join(dir, fmt.Sprintf("public_%d.json", i)))
		if e1 != nil || e2 != nil {
			break
		}
		var pr proofJSON
		var pubs []string
		if err := json.Unmarshal(pb, &pr); err != nil {
			fail("parse proof: " + err.Error())
		}
		if err := json.Unmarshal(sb, &pubs); err != nil {
			fail("parse public: " + err.Error())
		}
		corpus = append(corpus, entryRaw{pr, pubs})
	}
	if len(corpus) == 0 {
		fail("empty corpus in " + dir)
	}
	return vk, corpus
}

func buildAll(vkRaw vkJSON, corpusRaw []entryRaw) (*VK, []Entry) {
	vk := buildVK(vkRaw)
	es := make([]Entry, len(corpusRaw))
	for i, r := range corpusRaw {
		es[i] = buildEntry(r)
	}
	return vk, es
}

func printJSON(m map[string]interface{}) {
	b, _ := json.Marshal(m)
	fmt.Println(string(b))
}

func stats(times []float64, b int) map[string]interface{} {
	sorted := append([]float64(nil), times...)
	sort.Float64s(sorted)
	median := sorted[len(sorted)/2]
	var sum float64
	for _, t := range times {
		sum += t
	}
	return map[string]interface{}{
		"median_ms":    median,
		"mean_ms":      sum / float64(len(times)),
		"per_proof_ms": median / float64(b),
	}
}

func selftest(vk *VK, corpus []Entry) {
	for i := range corpus {
		if !verifyOne(vk, &corpus[i]) {
			fail("individual verify failed on corpus proof")
		}
	}
	for _, b := range []int{1, 2, 8, len(corpus), 3 * len(corpus)} {
		if !batchVerify(vk, cycle(corpus, b)) {
			fail(fmt.Sprintf("valid batch of size %d rejected", b))
		}
	}
	// corrupt one public signal -> must fail
	bad := cycle(corpus, 8)
	bad[5].Pubs = append([]string(nil), bad[5].Pubs...)
	v, _ := new(big.Int).SetString(bad[5].Pubs[0], 10)
	bad[5].Pubs[0] = new(big.Int).Add(v, big.NewInt(1)).String()
	if batchVerify(vk, bad) {
		fail("batch with corrupted PUBLIC accepted — UNSOUND")
	}
	// corrupt one proof point -> must fail
	bad2 := cycle(corpus, 8)
	bad2[3].A = corpus[(3+1)%len(corpus)].A
	if batchVerify(vk, bad2) {
		fail("batch with corrupted PROOF accepted — UNSOUND")
	}
	printJSON(map[string]interface{}{
		"selftest": "PASS", "backend": "gnark-native",
		"corpus": len(corpus), "swapFp2": swapFp2,
	})
}

func benchIndividual(vk *VK, corpus []Entry, b, reps int) []float64 {
	batch := cycle(corpus, b)
	verifyOne(vk, &batch[0]) // warm
	var times []float64
	for r := 0; r < reps; r++ {
		t0 := time.Now()
		for i := range batch {
			if !verifyOne(vk, &batch[i]) {
				fail("individual verify returned false")
			}
		}
		times = append(times, float64(time.Since(t0).Nanoseconds())/1e6)
	}
	return times
}

func benchBatch(vk *VK, corpus []Entry, b, reps int) []float64 {
	batch := cycle(corpus, b)
	batchVerify(vk, cycle(corpus, min(b, 4))) // warm
	var times []float64
	for r := 0; r < reps; r++ {
		t0 := time.Now()
		if !batchVerify(vk, batch) {
			fail("batch verify returned false")
		}
		times = append(times, float64(time.Since(t0).Nanoseconds())/1e6)
	}
	return times
}

func main() {
	build := os.Getenv("FLEX_ZKP_BUILD")
	if build == "" {
		build = "zkp/build"
	}
	vkRaw, corpusRaw := loadRaw(build)

	vk, corpus := buildAll(vkRaw, corpusRaw)
	if !verifyOne(vk, &corpus[0]) {
		swapFp2 = true
		vk, corpus = buildAll(vkRaw, corpusRaw)
		if !verifyOne(vk, &corpus[0]) {
			fail("corpus proof does not verify under either Fq2 ordering — snarkjs/gnark encoding mismatch")
		}
	}

	args := os.Args[1:]
	if len(args) >= 1 && args[0] == "selftest" {
		selftest(vk, corpus)
		return
	}
	if len(args) == 4 && args[0] == "bench" && (args[1] == "individual" || args[1] == "batch") {
		var b, reps int
		fmt.Sscan(args[2], &b)
		fmt.Sscan(args[3], &reps)
		if b <= 0 || reps <= 0 {
			fail("bench needs positive b and reps")
		}
		var times []float64
		if args[1] == "individual" {
			times = benchIndividual(vk, corpus, b, reps)
		} else {
			times = benchBatch(vk, corpus, b, reps)
		}
		out := stats(times, b)
		out["mode"] = args[1]
		out["b"] = b
		out["reps"] = reps
		out["backend"] = "gnark-native"
		printJSON(out)
		return
	}
	fail("usage: selftest | bench individual <b> <reps> | bench batch <b> <reps>")
}
