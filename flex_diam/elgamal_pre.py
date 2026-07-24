"""flex_diam.elgamal_pre — minimal bidirectional ElGamal proxy re-encryption in G1.

Why G1 (not GT): on BN254 the target group GT lives in GF(p^12) and PBC computes
GT exponentiation slowly (~5 ms), while a G1 scalar multiplication is a fast
254-bit elliptic-curve op (~1 ms). Per ADR-0002 (Fix B) the cross-domain PRE
therefore operates on a G1 element u, and flex_diam.crypto XOR-wraps the AES key
under KDF(u). This keeps the per-record re-encryption cost in the same class as
the EC-only baselines (SRAA/CAMS) at full 128-bit security, instead of paying
GT-exponentiation per record.

This replaces both AFGH06 (needs a symmetric pairing; fails on BN254) and Charm's
BBS98 (broken setup()). Classic Blaze-Bleumer-Strauss (1998) construction.

Correctness (a = sk_A, b = sk_B, g a G1 generator, u in G1 the wrapped element):
    Enc(pk_A, u):   c1 = g^k,  c2 = u * pk_A^k = u * g^{a k}
    ReKeyGen(A->B): rk = a * b^{-1}
    ReEnc(rk, c):   c1' = c1^rk = g^{k a / b},  c2 unchanged
    Dec(sk_B, c'):  c2 * (c1')^{-b} = u g^{a k} * g^{-k a} = u

Security rests on DLOG hardness in G1 (~128-bit on BN254). Bidirectional:
ReKeyGen needs both endpoints' secret keys. API matches Charm's PRE classes.
"""

from charm.toolbox.pairinggroup import G1, ZR


class ElGamalPRE:
    def __init__(self, group):
        self.group = group

    def setup(self, secparam: int = 0) -> dict:
        return {"g": self.group.random(G1)}

    def keygen(self, params: dict):
        sk = self.group.random(ZR)
        pk = params["g"] ** sk
        return pk, sk

    def encrypt(self, params: dict, pk, u):
        # u is a G1 element to be transported to the delegatee.
        k = self.group.random(ZR)
        return {"c1": params["g"] ** k, "c2": u * (pk ** k)}

    def rekeygen(self, params: dict, pk_a, sk_a, pk_b, sk_b):
        # Bidirectional BBS98 re-encryption key: rk = sk_a / sk_b.
        return sk_a * (sk_b ** -1)

    def re_encrypt(self, params: dict, rk, c: dict) -> dict:
        return {"c1": c["c1"] ** rk, "c2": c["c2"]}

    def decrypt(self, params: dict, sk, c: dict):
        # u = c2 / c1^sk = c2 * c1^{-sk}
        return c["c2"] * (c["c1"] ** (-sk))
