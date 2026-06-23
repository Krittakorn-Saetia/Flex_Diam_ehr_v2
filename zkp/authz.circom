pragma circom 2.0.0;

include "circomlib/circuits/poseidon.circom";

// Revocation-bound credential authorization (FLEX-DIAM Phase 3, eqs 18-19).
//
// Proves, in zero knowledge, that the prover holds a credential whose
// commitment is recorded on-chain, and that the credential is bound to the
// CURRENT revocation epoch -- without revealing the credential secret or the
// attribute set. After a revocation event advances the epoch, a credential
// minted under an old epoch fails the final constraint, so stale credentials
// can no longer authorize. This is the cost-dominant authn proof measured for
// FLEX-DIAM's per-session setup in Fig 5.
template Authz() {
    signal input cred_secret;       // private: credential secret
    signal input attr_hash;         // private: hash of the doctor's attribute set
    signal input committed_epoch;   // private: epoch the credential was bound to
    signal input epoch;             // public:  current revocation epoch
    signal output commitment;       // output:  credential commitment (verifier
                                    //          checks this equals the on-chain value)

    // Credential commitment: C = Poseidon(secret, attr_hash, committed_epoch)
    component H = Poseidon(3);
    H.inputs[0] <== cred_secret;
    H.inputs[1] <== attr_hash;
    H.inputs[2] <== committed_epoch;
    commitment <== H.out;

    // Epoch binding (revocation soundness): only credentials bound to the
    // current epoch authorize. Stale (revoked) credentials fail here.
    epoch === committed_epoch;
}

component main {public [epoch]} = Authz();
