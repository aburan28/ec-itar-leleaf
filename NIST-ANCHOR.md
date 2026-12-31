# NIST-Anchored Cross-Curve Escrow SETUP

**Companion to:** [`SPEC.md`](SPEC.md)  
**Anchor:** Ed25519 (the Edwards form of Curve25519, approved for EdDSA in FIPS 186-5, but **not a NIST P-curve**)  
**NIST P-curve signing:** P-256, P-384, P-521 (plus SEC 2 `secp256k1` for compatibility)  
**Reference code:** [`ec_leleaf/anchor.py`](ec_leleaf/anchor.py), [`ec_leleaf/ed25519.py`](ec_leleaf/ed25519.py)  
**Vectors:** [`vectors/nist_anchor_vectors.json`](vectors/nist_anchor_vectors.json)  
**Standards separation and comparison:** [`STANDARDS.md`](STANDARDS.md)

> **Standards note.** Ed25519 is FIPS 186-5 approved but is not NIST-defined and is not SEC 2. For a strict NIST-P-curves-only cross-curve instance, use P-256 signing with a P-384 anchor, implemented in [`ec_leleaf/anchor_weierstrass.py`](ec_leleaf/anchor_weierstrass.py) and documented in [`STANDARDS.md`](STANDARDS.md). The Ed25519-anchor scheme below is the Curve25519-NOBUS variant.

## Abstract

Rick Mark’s *ITAR Escrow Postulate* proposes that a rigid, twist-secure curve such as Curve25519 could have served as a separate asymmetric “Nobody But Us” (NOBUS) anchor during the pre-2000 export-control period. The same work proves that this anchor cannot act on NIST prime-order keys through a curve-to-curve group homomorphism: the characteristics and prime group orders differ. Any bridge must cross at the integer or bit-encoding layer.

This document turns that boundary into a concrete scheme. The NIST signature stays exactly a standard FIPS 186-5 ECDSA signature on P-256, P-384, or P-521. The escrow trapdoor lives on a separate Ed25519 anchor. A previous NIST signature’s public `r`-value is hashed into an Ed25519 scalar `h`; the anchor public key is `U = [k]B`; the device computes `S = [h]U`; the escrow agencies compute the same `S = [k]R` from `R = [h]B` and a threshold sharing of `k`; the next NIST nonce is derived from `S`. Two consecutive signatures recover the NIST private key. There is no curve isomorphism, no changed NIST parameter, and no extra signature bytes.

A one-signature variant adds a single public Ed25519 “shadow” key `R_Q = [d]B` to the signer’s certificate and derives the NIST nonce from `S = [d]U = [k]R_Q`.

The trapdoor is therefore **the Ed25519 anchor scalar `k`** (or any `t` of its Shamir shares), not a hidden weakness in the NIST curve. That matches the Young–Yung requirement that the lock remain hard even if the construction and the public anchor are fully known.

---

## 1. What the Rick Mark work contributes

Two of Mark’s results are load-bearing here.

1. **The historical/provenance hypothesis.** The SEC 2 `k1` half-points share a 152-bit block `B` and an identical 166-bit `T166`; the unified paper organizes these through a 1,014-bit master integer `S★` and a 1,024-bit parent curve. A Curve25519 scalar held during the ITAR era could have generated the undocumented NIST/SEC 2 seeds or generator tweaks one-way, hiding the provenance while leaving the curves themselves secure.
2. **The algebraic boundary.** Because `p_NIST ≠ 2²⁵⁵−19` and the NIST prime orders are coprime to the Curve25519 subgroup orders, there is no non-trivial group homomorphism from a NIST curve group to Curve25519. A shared generator provenance does not transfer a static NIST public key `Q = [d]G` onto Curve25519.

Therefore the viable key-escrow design is **Mechanism B** of the postulate: implementation-level nonce escrow, with the anchor at Curve25519/Ed25519 and the bridge in the byte encoding.

The “trapdoor” has two distinct meanings, and it is worth keeping them apart:

| Question | Trapdoor | What it recovers |
|---|---|---|
| How were the NIST/SEC 2 seeds or generator tweaks chosen? | A Curve25519 scalar used as a one-way provenance root | The seed/tweak history, not a user’s static private key |
| How does an ITAR-style authority recover a user’s signing key from signatures? | The Ed25519 anchor scalar `k` (or `t` shares) | The NIST signing key `d` from a signature transcript |

EC-LEAF-NIST uses the second trapdoor. It does not require the historical `S★` construction to be true; Mark’s `S★` work is the inspiration and the proof that the bridge must be at the bit layer.

---

## 2. Design goals and NIST posture

### 2.1 Goals

- **Standard NIST output.** Every emitted signature verifies under unmodified ECDSA on P-256/P-384/P-521 with the usual SHA-256/SHA-384/SHA-512 message hash.
- **Separate anchor.** The escrow lock is an Ed25519 public key `U = [k]B`, independent of the NIST curve. The NIST curve’s ECDLP and the anchor’s ECDLP are separate problems.
- **No homomorphism.** The only cross-curve objects are fixed-width byte strings: `r` from the NIST signature is hashed to an Ed25519 scalar, and the anchor point `S` is encoded and hashed into the NIST nonce.
- **Threshold.** The anchor scalar `k` is Shamir-shared over the Ed25519 scalar field `Z_L`; any `t` agencies can compute `S` from `R = [h]B` without reconstructing `k`.
- **No extra signature bytes (chained variant).** The chained scheme signs with standard `(r, s)` and uses only the previous public `r` as state.
- **No secret state (chained variant).** The state is public; a state leak or rollback is not a key-recovery event, unlike secret-nonce chaining.

### 2.2 NIST posture

The scheme separates two standards statuses that are easy to blur:

- **Signing layer:** ECDSA on P-256/P-384/P-521 and SHA-256/SHA-384/SHA-512 — FIPS 186-5, SP 800-186, FIPS 180-4. These are NIST-defined P-curves.
- **Anchor layer:** Ed25519 group and base point — approved for EdDSA in FIPS 186-5, but **not a NIST P-curve and not SEC 2**. It is the Edwards form of Curve25519.
- **KDF:** SHAKE256 — FIPS 202.
- **Sharing:** Shamir sharing over the anchor order; a standard construction, not a primitive approval.

The escrow composition itself is not a NIST standard, and the Ed25519 anchor is used as an offline escrow group rather than as an Ed25519 signature. The claim is that **the exposed NIST signature is standard and the anchor group is FIPS 186-5 approved**, not that the whole SETUP is a FIPS mode of operation and not that Ed25519 is a NIST P-curve. `secp256k1` is SEC 2, included for compatibility with the first EC-LEAF document, not as a NIST curve. For the strict NIST-P-curve-only variant see P-256 → P-384 in [`STANDARDS.md`](STANDARDS.md).

---

## 3. Preliminaries

### 3.1 NIST curve notation

For the signing curve `E_N`: generator `G` of prime order `n`, private key `d ∈ {1, …, n−1}`, public key `Q = [d]G`. For a message `m`, let `z = H_E(m) mod n` and let `nbytes = ⌈log₂ n⌉/8`. The standard ECDSA signature with nonce `k` is

```text
R_N = [k]G,   r = x(R_N) mod n,   s = k⁻¹ (z + r d) mod n.
```

A known nonce immediately gives

```text
d = (s k − z) r⁻¹ mod n.                                  (1)
```

`secp256k1` and P-256 have 32-byte `r` values, P-384 has 48 bytes, P-521 has 66 bytes. All widths are handled by the KDF.

### 3.2 Ed25519 anchor notation

Let `B` be the standard Ed25519 base point on `−x² + y² = 1 + d₀x²y²` over `F_P`, `P = 2²⁵⁵−19`, with prime group order

```text
L = 2²⁵² + 27742317777372353535851937790883648493.
```

`Ed25519` is the Edwards form of Curve25519, birationally equivalent to the Montgomery curve used by X25519; the Edwards form is the one standardized for Ed25519 in FIPS 186-5. Point encoding `enc_ed(Pt)` is the standard 32-byte little-endian `y` with the sign of `x` in bit 255. The identity is `(0, 1)`.

The anchor private scalar is `k ∈ {1, …, L−1}`; the public anchor is

```text
U = [k]B,   U_enc = enc_ed(U).
```

### 3.3 Scalar-from-bytes and nonce KDF

Let `LP(x)` be the two-byte big-endian length prefix followed by `x`.

**Anchor scalar from a previous NIST `r`.**

```text
r_prev_bytes = r_prev in exactly nbytes big-endian bytes
h = 1 + OS2IP( SHAKE256(
        LP("EC-LEAF-NIST-v1/anchor-h") || LP(id(E_N)) ||
        LP("Ed25519") || LP(U_enc) || LP(r_prev_bytes),
        96 bytes) ) mod (L − 1)
```

`h ∈ {1, …, L−1}`. It is a deterministic public function of the previous signature’s `r`, the NIST curve identifier, and the anchor public key. Anyone can compute `h`.

**Chained NIST nonce.**

```text
k_N = 1 + OS2IP( SHAKE256(
          LP("EC-LEAF-NIST-v1/anchor-chained") || LP(id(E_N)) ||
          LP("Ed25519") || LP(U_enc) || LP(z_bytes) ||
          LP(r_prev_bytes) || LP(S_enc) || ctr₄,
          96 bytes) ) mod (n − 1)
```

where `z_bytes` is `z` in exactly `nbytes` big-endian bytes, `S_enc = enc_ed(S)`, and `ctr₄` is a four-byte big-endian counter. The result is in `{1, …, n−1}`; the 96-byte SHAKE output makes the reduction bias below `2⁻²⁴⁷` even for P-521.

The shadow variant uses a separate tag `EC-LEAF-NIST-v1/anchor-shadow` and omits `r_prev_bytes`; its inputs are `U_enc, z_bytes, S_enc, ctr₄`.

All tags and curve identifiers are ASCII. The counter starts at 0 and advances only if `r = 0` or `s = 0` in ECDSA.

---

## 4. Threshold anchor setup

### 4.1 Sharing the anchor

The escrow policy fixes `(t, k)` and distinct agency identifiers `i ∈ {1, …, k}`. Choose a degree-`(t−1)` polynomial over `Z_L`:

```text
f(X) = a + a₁X + … + a_{t−1}X^{t−1} mod L,   a ≠ 0.
```

The dealer (or DKG) outputs

```text
a_i = f(i) mod L                       anchor share i
U_i = [a_i]B                           public commitment i
U   = [a]B = Σ_i μ_i U_i               anchor public key
```

where `μ_i` are the Lagrange coefficients at zero for the full set. Each agency receives `(i, a_i)`; the device receives `U_enc` (and may receive the `U_i` to authenticate it).

### 4.2 Threshold shared point

For `T` with `|T| = t`, define the same Lagrange coefficients as in the main specification:

```text
λ_i = ∏_{j∈T, j≠i} (−j)/(i−j) mod L.
```

Given a public anchor point `R`, the agencies compute

```text
S = Σ_{i∈T} λ_i [a_i]R = [a]R.
```

When `R = [h]B`, this is `S = [a h]B = [h]U`. The device computes `S` directly as `[h]U`. No agency reveals its share to the device, and the device never needs a share.

The `t = 2, k = 2` Clipper-style specialization is `a = 2a₁ − a₂` over `Z_L`. `t = 1` is single-agency escrow.

### 4.3 Why Ed25519 rather than raw X25519?

The anchor needs scalar multiplication and threshold interpolation in the exponent. Ed25519’s group is the same Curve25519 group in Edwards form, the scalar order `L` is prime, and its base point and point encoding are standardized in FIPS 186-5. X25519 applies clamping and uses a Montgomery `u`-coordinate; it works for a single-anchor variant, but the Edwards form is cleaner for threshold shares and for a NIST-approved anchor. No X25519 shared-secret KDF is used.

---

## 5. Chained scheme: two NIST signatures, no extra bytes

### 5.1 Device state

The signer stores the previous NIST signature’s `r` value, `r_prev`. That value is public. After signing a new message, the state becomes the new signature’s `r`. No secret scalar is stored.

The first signature after provisioning (or after a state reset) uses a fresh uniform NIST nonce and embeds nothing. The next signature embeds the anchor relation.

### 5.2 Signing

**Input:** `d`, `U`, message `m`, state `r_prev` (possibly empty).  
**Output:** standard ECDSA `(r, s)` and updated state `r`.

```text
1.  z ← H_E(m) mod n
2.  if r_prev is empty:
3.      sample k_N ∈ {1, …, n−1} uniformly at random
4.      sign (r, s) with nonce k_N; state ← r; return (r, s)
5.  h ← AnchorScalar(E_N, U_enc, r_prev)          // public
6.  R ← [h]B                                      // Ed25519
7.  S ← [h]U = [h k]B                             // Ed25519
8.  for ctr ← 0, 1, …, 15:
9.      k_N ← AnchorNonce(E_N, U_enc, z, r_prev, enc_ed(S), ctr)
10.     R_N ← [k_N]G
11.     r ← x(R_N) mod n
12.     s ← k_N⁻¹ (z + r d) mod n
13.     if r ≠ 0 and s ≠ 0:
14.         state ← r
15.         return (r, s)
```

The output is an ordinary ECDSA signature. The Ed25519 work is one hash-to-scalar and two scalar multiplications (`[h]B`, `[h]U`); `R = [h]B` may be cached alongside `h` but is recomputed cheaply.

### 5.3 Extraction

Let signature `i` be `(r_i, s_i)` on `m_i`, and signature `i+1` be `(r_{i+1}, s_{i+1})` on `m_{i+1}`.

**Input:** `U`, `Q`, `r_i`, `m_{i+1}`, `(r_{i+1}, s_{i+1})`, and `t` anchor shares `a_j`.  
**Output:** `d` or `⊥`.

```text
1.  h ← AnchorScalar(E_N, U_enc, r_i)
2.  R ← [h]B
3.  S ← Σ_{j∈T} λ_j [a_j]R
4.  z ← H_E(m_{i+1}) mod n
5.  for ctr ← 0, 1, …, 15:
6.      k_N ← AnchorNonce(E_N, U_enc, z, r_i, enc_ed(S), ctr)
7.      if x([k_N]G) mod n = r_{i+1}:
8.          d ← (s_{i+1} k_N − z) r_{i+1}⁻¹ mod n
9.          if [d]G = Q: return d
10. return ⊥
```

The previous signature’s `s_i` and message `m_i` are not needed; `r_i` is enough. Any two consecutive signatures work. The first signature of a chain is not escrowed.

### 5.4 Why this crosses at the bit layer

The NIST curve provides `r_i` (an integer modulo `n`). The scheme serializes it to fixed-width bytes, hashes those bytes to `h ∈ Z_L`, and uses `h` as an Ed25519 scalar. On the way back, the Ed25519 point `S` is compressed to 32 bytes and hashed by SHAKE256 into `k_N ∈ Z_n`. No point on the NIST curve is mapped to a point on Ed25519, and no scalar is assumed to have the same meaning on both curves except as a hash input.

---

## 6. Shadow variant: one NIST signature, one certificate point

The chained scheme needs two signatures and a previous `r`. If the enrollment format can carry one extra 32-byte point, one signature suffices.

### 6.1 Shadow public key

For a victim key `d`, define

```text
R_Q = [d mod L]B.
```

`R_Q` is an Ed25519 public point, published once per signing key (for example as a certificate extension or enrollment field). It is a “shadow” of the NIST public key: the same integer `d` is used as an Ed25519 scalar modulo `L`. The NIST public key `Q = [d]G` is unchanged.

The device knows `d` and `U`, so it can compute

```text
S = [d]U = [d k]B.
```

Any `t` agencies know `R_Q` and their shares of `k`, so they compute

```text
S = Σ_{i∈T} λ_i [a_i]R_Q = [k d]B.
```

### 6.2 Signing

```text
1.  z ← H_E(m) mod n
2.  S ← [d]U                                       // Ed25519
3.  for ctr ← 0, 1, …, 15:
4.      k_N ← ShadowNonce(E_N, U_enc, z, enc_ed(S), ctr)
5.      R_N ← [k_N]G; r ← x(R_N) mod n
6.      s ← k_N⁻¹ (z + r d) mod n
7.      if r ≠ 0 and s ≠ 0: return (r, s)
```

### 6.3 Extraction

```text
1.  S ← Σ_{i∈T} λ_i [a_i]R_Q
2.  z ← H_E(m) mod n
3.  for ctr ← 0, 1, …, 15:
4.      k_N ← ShadowNonce(E_N, U_enc, z, enc_ed(S), ctr)
5.      if x([k_N]G) mod n = r:
6.          d ← (s k_N − z) r⁻¹ mod n
7.          if [d]G = Q: return d
8.  return ⊥
```

### 6.4 Cost and caveats

- **Cost:** one Ed25519 scalar multiplication on the device (`[d]U`) and one `[a_i]R_Q` per agency. No NIST state.
- **Extra public data:** 32 bytes for `R_Q` per signing key, in addition to `Q`.
- **Deterministic:** for a fixed `(d, U, z)` the nonce is fixed. This matches deterministic ECDSA; use the chained scheme when randomized signatures are required.
- **Cross-curve exponent exposure:** `Q = [d]G_N` and `R_Q = [d mod L]B` publish the same integer exponent on two different groups. No known attack exploits this beyond the ECDLP on either group; it is an additional cross-group relation and should be treated as a modeling assumption rather than a theorem about standard ECDSA. For P-256, `d` has ~256 bits while `R_Q` only sees `d mod L` (~252 bits); `Q` still binds all of `d`.

---

## 7. Security analysis

The arguments are in the random-oracle model for SHAKE256 and the ideal-group/CDH model on Ed25519; the NIST curve is assumed to satisfy standard ECDSA security. The anchor and signing groups are independent.

### 7.1 Correctness

**Chained.** The device computes `S = [h]U = [h k]B`. Agencies compute `Σ λ_i [a_i]R` with `R = [h]B`, which is `[k h]B`. The KDF inputs, including `enc_ed(S)`, the previous `r`, and `z`, match, so `k_N` is recovered. Equation (1) then returns `d`; the final curve check accepts. The first signature is a fresh nonce and need not satisfy any escrow relation.

**Shadow.** `[d]U = [d k]B` and `Σ λ_i [a_i]R_Q = [k d]B` are the same point. The same KDF/equation argument applies.

### 7.2 Indistinguishability

**Chained.** The first nonce is uniform. For signature `i+1`, `r_i` is public, so `h` and `R = [h]B` are public, but

```text
S = [h]U = [k]R
```

is the CDH challenge for `(U, R)` on Ed25519. Without `t` shares of `k`, `enc_ed(S)` is unpredictable; in the random-oracle model `k_N` is uniform in `{1, …, n−1}`. Thus every later signature is distributed like ECDSA with an independent random nonce, including when message representatives repeat: `r_i` changes with the chain. The NIST signature contains no field that depends on `S` except through the ordinary ECDSA equations.

**Shadow.** `S = [k]R_Q = [d]U` is the CDH challenge for `(U, R_Q)` on Ed25519. With `R_Q` public, the same argument gives a uniform nonce. Without `R_Q`, an attacker still sees only `Q` and `U`; `S` is the shared-secret point between the anchor and the shadow key.

**Random-oracle caveat.** The KDF input includes `r_prev`, `S`, `z`, `U`, and the curve identifier. An attacker who learns `S` can recover the key from one signature; that is the escrow capability. An attacker without `S` sees a random-oracle output.

### 7.3 Threshold security

With fewer than `t` shares, a degree-`(t−1)` polynomial over `Z_L` is underdetermined; every candidate `k` is consistent with the known shares. The public anchor `U = [k]B` hides `k` under ECDLP on Ed25519. Therefore a coalition of fewer than `t` agencies cannot compute `S = [k]R` from `R` (CDH), and cannot break escrow. The device never holds any share, so device seizure alone does not unlock other users.

### 7.4 Universal protection and NOBUS

If an adversary knows the full scheme, the curve identifiers, `U`, `Q`, and any number of signatures, extracting a key requires either breaking ECDLP/CDH on Ed25519 or breaking ECDSA on the NIST curve. Reverse engineering the device does not yield `k`; it holds only `U`, `d`, and public state. This is exactly the NOBUS property: the lock can be public and still only the holder of `k` (or `t` shares) can use the escrow.

The separation from the NIST curve also avoids the `Dual_EC_DRBG` circularity noted by Mark: if the anchor and the signing curve were the same group, a weakness in the signing curve could expose the escrow scalar. Here the anchor is a different prime-characteristic curve, and the trapdoor remains independent.

### 7.5 State and reuse

The chained state is public `r_prev`, not a nonce scalar. A state leak reveals nothing beyond the transcript. A rollback to an old `r_prev` produces:

- the same nonce if the same message representative `z` is signed again — the same signature, which is harmless;
- a fresh pseudorandom nonce if a different `z` is signed — both signatures are recoverable by the agencies, and neither is publicly linked by nonce reuse.

This is a genuine improvement over secret-state chaining: there is no catastrophic public nonce-reuse attack from state rollback. The cost is that recovery needs two consecutive signatures and the first is never escrowed.

---

## 8. Instantiations and vectors

`scripts/gen_anchor_vectors.py` generates `vectors/nist_anchor_vectors.json` for `secp256k1`, P-256, P-384, and P-521. Each entry contains:

- a 2-of-3 threshold anchor `U`, shares, and public commitments;
- a victim key `Q`;
- three chained signatures (including a repeated message to show fresh `r`) and extraction for pairs `(0,1)` and `(1,2)`;
- a shadow public key `R_Q`, a one-signature transcript, and extraction.

The test suite checks the Ed25519 base-point encoding, group order, all `2`-of-`3` anchor subsets, all four NIST curves, wrong-message rejection, non-consecutive-pair rejection, insufficient-share rejection, state rollback, and invalid anchor inputs.

```bash
python3 -m unittest discover -s tests -v
```

The earlier EC-LEAF tests remain in the same suite. The anchor code is pure Python and not constant-time; the Ed25519 arithmetic is a reference implementation, not a hardened library.

---

## 9. How this relates to the “trapdoor for key escrow”

A compact answer to the question “what was the trapdoor?” is:

1. **Not a hidden isogeny, weak curve, or special prime.** P-256/P-384/P-521 remain the standard curves. Mark’s cross-field checks found no sub-Minkowski lattice vector or GLV shortcut; the anchor cannot map NIST points to Curve25519.
2. **A separate Curve25519/Ed25519 NOBUS root.** A scalar `k` held by the escrow authority is the trapdoor; `U = [k]B` is public. It locks the ECDH point `S` that seeds the NIST nonce.
3. **Provenance vs. key recovery.** If a historical Curve25519 scalar was used to generate the NIST/SEC 2 seeds or generator tweaks, that fact hides *how the parameters were chosen* but does not recover static user keys. Key escrow requires the nonce-level anchor above; this is the only route consistent with Mark’s group-theoretic boundary.
4. **Threshold, not a single point of trust.** `k` can be Shamir-shared over `Z_L`; any `t` agencies compute `S` directly in the exponent, while any `t−1` learn nothing.

This is a construction, not a proof of history. The historical postulate remains a postulate; the escrow scheme is independently testable and does not depend on it being true.

---

## References

1. R. Mark-Penwell, *The ITAR Escrow Postulate: Curve25519, Asymmetric NOBUS Anchors, and a Cross-Curve Audit of S★*, 2026. <https://rickmark.me/blog/itar-escrow-postulate-curve25519-and-cross-curve-s-audit>
2. R. Mark-Penwell, *A Unified 1,024-Bit Generative Model for the SEC 2 Prime-Field Koblitz Curves*, 2026. <https://rickmark.me/research/unified-1024-bit-koblitz-construction/>
3. D. J. Bernstein, “Curve25519: new Diffie-Hellman speed records,” PKC 2006.
4. A. Young and M. Yung, “Kleptography: Using Cryptography Against Cryptography,” EUROCRYPT 1997.
5. NIST, FIPS 186-5, *Digital Signature Standard (DSS)*, 2023.
6. NIST, SP 800-186, *Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters*, 2023.
7. NIST, FIPS 202, *SHA-3 Standard*, 2015.
8. NIST, FIPS 180-4, *Secure Hash Standard*, 2015.
9. A. Shamir, “How to Share a Secret,” *Communications of the ACM* 22(11), 1979.
