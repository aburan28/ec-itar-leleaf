# EC-LEAF: Threshold Young–Yung Escrow SETUPs for ECDSA on SEC 2 and NIST P Curves

**Version:** 1.0  
**Status:** Reference specification; not a standards document.  
**Reference implementation:** [`ec_leleaf/`](ec_leleaf/)  
**Test vectors:** [`vectors/vectors.json`](vectors/vectors.json)  
**Cross-curve companions:** [`NIST-ANCHOR.md`](NIST-ANCHOR.md) — Ed25519/Curve25519 NOBUS-anchored variants; [`STANDARDS.md`](STANDARDS.md) — NIST vs SEC 2 vs Ed25519 separation and comparison.

## Abstract

We specify **EC-LEAF**, a family of key-escrow SETUP constructions in the Young–Yung model for ECDSA over the standardized prime-order curves SEC 2 `secp256k1` and NIST P-256, P-384, and P-521. The escrow field is not appended to the signature: it is the ECDSA nonce. The signing device holds only an escrow public key `A = [a]G`; a threshold of escrow agencies holds Shamir shares of `a`. The device computes an ECDH shared point with `A`, derives the nonce from that point and the message representative, and emits a perfectly ordinary ECDSA signature. Any `t` agencies recompute the same shared point from the victim public key `Q = [d]G` and recover the private key `d` from one signature in the deterministic scheme, or from two consecutive signatures in the randomized chained scheme. We give the algorithms, threshold interpolation in the exponent, curve-specific encodings, security arguments, test vectors, and a discussion of prior art and limitations.

The construction adds no bytes to the signature, changes no verification equation, and uses only the standard curve arithmetic already present in an ECDSA implementation. “ITAR-style” is used in the policy sense of a Clipper-era law-enforcement access field: a fixed escrow public key is built into the device and authorized agencies can recover session or signing secrets. It is not a claim of legal compliance with any export-control regime.

---

## 1. Model and requirements

### 1.1 The escrow setting

Let `E` be a prime-order short-Weierstrass curve with generator `G` of prime order `n`, and let ECDSA use a hash-to-integer function `H_E`. A signer has private key `d ∈ {1, …, n−1}` and public key `Q = [d]G`.

An **ITAR-style escrow authority** is provisioned with a public key `A = [a]G` and a `(t, k)` threshold sharing of `a`. The signing device is provisioned only with `A` (and the public parameters), never with `a` or any share. Every signature is a normal ECDSA signature `(r, s)`.

We call the escrow information **implicit** because no separate LEAF, ciphertext, or key-encapsulation block is transmitted. The nonce itself is chosen so that it is a function of a secret shared point `[a d]G` that the device can compute as `[d]A` and the agencies can compute as `[a]Q`.

### 1.2 Parties

| Party | Holds | Can do |
|---|---|---|
| Signer / device | `d`, `Q`, `A` | Produce ordinary ECDSA signatures |
| Escrow agency `i` | Share `a_i` of `a` | Provide `a_i` to an authorized reconstruction |
| Extractor | Transcript + any `t` shares | Recover `d`, then verify `[d]G = Q` |
| Public auditor | Curve parameters, `A`, `Q`, signatures | Verify signatures; should learn nothing else |
| Device manufacturer / kleptographer | `A` at manufacture; agencies later | Has the capability to extract; does not need `d` in the device |

### 1.3 Requirements

**R1 — Halting correctness.** Every output is a valid ECDSA signature under `Q`, for every message, except with negligible probability.

**R2 — Escrow correctness.** Any `t` agencies recover `d` from the stated transcript: one signature for Scheme D, two consecutive signatures for Scheme R, or a public key plus hint for Scheme K. Fewer than `t` shares do not.

**R3 — Output indistinguishability.** The transcript distribution is computationally indistinguishable from the matched reference distribution:

- Scheme D matches deterministic ECDSA (the same nonce for the same message representative, as in RFC 6979-style implementations).
- Scheme R matches randomized ECDSA, including for repeated messages.
- Scheme K matches an escrow-enabled enrollment format; its hint is a separate public field and is discussed in §6.

**R4 — Universal protection.** The device code, curve parameters, `A`, `Q`, and any number of signatures do not reveal `d` to anyone without `t` shares. For Scheme R, the stored chaining state consists of public-curve points from which the previous nonce scalar cannot be recovered without either a discrete logarithm or the escrow trapdoor.

**R5 — Threshold authorization.** No coalition of fewer than `t` agencies can reconstruct `[a]Q` from public data. A single agency is not a single point of trust.

These are the classical Young–Yung properties, adapted to an explicit threshold escrow public key and standard curves.

---

## 2. Preliminaries

### 2.1 Curves and encodings

We write `[k]P` for scalar multiplication, `O` for the point at infinity, and `x(P)`, `y(P)` for affine coordinates. The field size is `p`, the curve equation is `y² = x³ + a₀x + b₀ (mod p)` (the subscript avoids conflict with the escrow scalar `a`), and `n` is prime.

The four tested instantiations are:

| Identifier | Origin | `⌈log₂ n⌉` | ECDSA hash `H_E` | `⌈log₂ p⌉/8` |
|---|---|---:|---|---:|
| `secp256k1` | SEC 2 v2.0 | 256 | SHA-256 | 32 |
| `P-256` | NIST FIPS 186 / SEC 2 `secp256r1` | 256 | SHA-256 | 32 |
| `P-384` | NIST FIPS 186 / SEC 2 `secp384r1` | 384 | SHA-384 | 48 |
| `P-521` | NIST FIPS 186 / SEC 2 `secp521r1` | 521 | SHA-512 | 66 |

All four have cofactor `h = 1`, prime `n`, `p < 2n`, and `p ≡ 3 (mod 4)`. The last fact makes square roots in the reference code simple; it is not required by the construction. Other prime-order short-Weierstrass curves are instantiated identically by assigning a distinct curve identifier and matching the hash output to the curve’s ECDSA definition.

The **compressed point encoding** `enc(P)` is the SEC 1 form:

```text
enc(P) = 0x02 || x(P)          if y(P) is even
         0x03 || x(P)          if y(P) is odd
```

with `x(P)` encoded in exactly `xbytes = ⌈log₂ p⌉/8` big-endian bytes. `enc(O)` is undefined and never passed to the KDF.

For a message `m`, the ECDSA message representative `z` is the integer formed from the leftmost `min(⌈log₂ n⌉, |H_E|)` bits of `H_E(m)`; in this specification `z` is then reduced modulo `n` before use in the signing equation and before fixed-width encoding. For all four curves `|H_E| ≤ ⌈log₂ n⌉`, so no truncation occurs except the ordinary reduction modulo `n`; P-521 uses a 512-bit representative, which is the standard ECDSA behavior for SHA-512 on P-521.

### 2.2 ECDSA

A signature on `m` with nonce `k ∈ {1, …, n−1}` is:

```text
R = [k]G
r = x(R) mod n
s = k⁻¹ (z + r d) mod n
```

and `(r, s)` is accepted when `r, s ∈ {1, …, n−1}` and

```text
x( [s⁻¹ z]G + [s⁻¹ r]Q ) mod n = r.
```

If `r = 0` or `s = 0`, the signer retries with the next KDF counter. The probability of either event is negligible for these curves.

If a nonce `k` is known for a valid signature, the private key follows by the linear recovery equation

```text
d = (s k − z) r⁻¹ mod n.                                  (1)
```

The entire construction is an exercise in making `k` recoverable by the escrow agencies and unpredictable to everyone else.

### 2.3 Length-prefixed KDF

Let `LP(x)` encode a byte string `x` as a two-byte big-endian length followed by `x`. Define, for a curve `E`, escrow public key `A`, ASCII tag `T`, list of byte-string items `(x₁, …, x_m)`, and a 32-bit counter `c`:

```text
KDF(T, E, A, x₁, …, x_m, c)
    = 1 + ( OS2IP(
          SHAKE256( LP(T) || LP(id(E)) || LP(enc(A)) ||
                    LP(x₁) || … || LP(x_m) || c₄,
                    96 bytes )
        ) mod (n − 1) )
```

where `c₄` is the four-byte big-endian encoding of `c`. The result lies in `{1, …, n−1}`. With 96 bytes (768 bits) of SHAKE256 output, the modular-reduction bias for a 521-bit `n` is below `2⁻²⁴⁷`.

The domain tags are:

| Tag | Scheme | Items in order |
|---|---|---|
| `EC-LEAF-v1-deterministic` | D | `z` fixed-width, `enc(S)` |
| `EC-LEAF-v1-chained` | R | `z` fixed-width, `enc(R_prev)`, `enc(S₁)`, `enc(S₂)` |
| `EC-LEAF-v1-keygen` | K | `enc(R)`, `enc(S)` |

`z` is encoded in exactly `nbytes = ⌈log₂ n⌉/8` big-endian bytes. The counter runs `0, 1, …, 15` in the reference implementation; it is incremented only when a candidate nonce gives `r = 0` or `s = 0`. The message itself is not passed to the KDF; `z` is sufficient because ECDSA only signs `z`, and including `z` automatically domain-separates the hash-to-integer result from the curve and escrow key.

---

## 3. Threshold escrow key

### 3.1 Setup

The escrow policy fixes:

- curve identifier `id(E)`;
- threshold `t` and number of agencies `k`, with `1 ≤ t ≤ k`;
- distinct agency identifiers `i ∈ {1, …, k}` (any distinct nonzero integers modulo `n` work);
- a polynomial `f(X) = a + a₁X + … + a_{t−1}X^{t−1} (mod n)` of degree `t−1` with `a ≠ 0`.

A trusted dealer or a verifiable DKG produces:

```text
a_i = f(i) mod n                         for i = 1, …, k
A_i = [a_i]G                             public commitment to share i
A   = [a]G = Σ_{i=1..k} μ_i A_i          aggregate escrow public key
```

where the `μ_i` are the Lagrange coefficients at zero for the full set `{1, …, k}`. Each agency receives `(i, a_i)`; the device receives the curve, `t`, `k`, the public commitments `A_i`, and `A`. If a trusted dealer is replaced by a DKG, the commitments must come with proofs of possession and the usual rogue-key checks.

The device can verify `A` from any `t` commitments `A_i` with the coefficients in §3.2. A device that is provisioned only with `A` can also verify `A` is a non-identity point on `E`.

### 3.2 Reconstruction in the exponent

For `T ⊆ {1, …, k}` with `|T| = t`, define

```text
λ_i = ∏_{j∈T, j≠i} (0 − j)/(i − j)  mod n        for i ∈ T.
```

Then

```text
a = Σ_{i∈T} λ_i a_i mod n
[a]Q = Σ_{i∈T} λ_i [a_i]Q.
```

The second identity is the one used by the extractor: each agency computes the point `[a_i]Q = [a_i d]G`; the sum of the scaled points is `[a d]G = [d]A`, the same ECDH shared point the device computes from `d` and `A`. No agency needs to reveal `a_i` to the device, and the device never needs any share.

The `t = 2, k = 2` Clipper-style specialization uses `λ₁ = 2`, `λ₂ = −1`, so `a = 2a₁ − a₂`. The `t = 1` specialization is ordinary single-agency escrow.

### 3.3 Why the device needs only `A`

The device's entire escrow input is the curve identifier and the point `A`. It computes shared points by scalar multiplication with its own private key `d` (Schemes D and R) or with a fresh enrollment nonce (Scheme K). Public commitments `A_i` are needed only to authenticate `A` and to allow agencies to verify one another; they are not needed for signing. This is what makes the escrow compatible with an existing ECDSA device that can be given one extra 33/49/66-byte public key.

---

## 4. Scheme D — deterministic, one-signature implicit LEAF

Scheme D is stateless and needs exactly one signature and any `t` shares to recover `d`. It matches deterministic ECDSA, because for a fixed message representative `z` the nonce is a deterministic function of the message and the escrow key.

### 4.1 Signing

**Input:** `d`, `A`, message `m`; curve parameters.  
**Output:** `(r, s)`.

```text
1.  z ← H_E(m) mod n
2.  S ← [d]A                               // = [a d]G = [a]Q
3.  for c ← 0, 1, …, 15:
4.      k ← KDF("EC-LEAF-v1-deterministic", E, A,
                 z_bytes, enc(S), c)
5.      R ← [k]G
6.      r ← x(R) mod n
7.      s ← k⁻¹ (z + r d) mod n
8.      if r ≠ 0 and s ≠ 0: return (r, s)
```

The signing device may cache `S` for a given `(d, A)`. One extra scalar multiplication is needed, no extra signature bytes are produced, and the output is verified by unmodified ECDSA.

### 4.2 Extraction

**Input:** public `A` and `Q`, message `m`, signature `(r, s)`, and shares `{a_i : i ∈ T}` with `|T| = t ≥ 1`.  
**Output:** `d` or `⊥`.

```text
1.  z ← H_E(m) mod n
2.  S ← Σ_{i∈T} λ_i [a_i]Q                // = [a d]G
3.  for c ← 0, 1, …, 15:
4.      k ← KDF("EC-LEAF-v1-deterministic", E, A,
                 z_bytes, enc(S), c)
5.      if x([k]G) mod n = r:
6.          d ← (s k − z) r⁻¹ mod n
7.          if [d]G = Q: return d
8.  return ⊥
```

The loop over `c` is needed only when the signer skipped a `(r = 0)` or `(s = 0)` candidate. In normal operation `c = 0`. The check `x([k]G) mod n = r` rejects a wrong message or wrong shares before the final public-key check.

### 4.3 Properties

- **One signature.** Step 2 of extraction uses only `Q`, not a previous transcript. A single signed message suffices.
- **No state.** The signer keeps no chaining state. Re-signing the same `z` gives the same signature, exactly as deterministic ECDSA.
- **Matching reference.** Against deterministic ECDSA, the output distribution is identical if the reference uses a pseudorandom function of `z` and a secret key. For distinct message representatives, each individual signature is also distributed like randomized ECDSA. If the reference is randomized and a message representative is repeated, the repeated `r` makes the determinism visible; use Scheme R when randomized behavior under repeats is required.
- **Escrow threshold.** A single agency sees `[a_i]Q`; `S` is the CDH point for `(A, Q)` and requires `t` shares to interpolate.

---

## 5. Scheme R — randomized, chained implicit LEAF

Scheme R needs no per-key deterministic nonce. It is randomized and stateful. Its nonce is derived from the previous nonce through two ECDH points, and the signer state stores only two curve points, not the previous nonce scalar.

### 5.1 State

After signing a message with nonce `c`, the device stores

```text
state = (R_prev, S_prev) = ([c]G, [c]A).
```

The scalar `c` is discarded. The point `R_prev` is public after the signature; `S_prev` is the ECDH shared point between the previous nonce and the escrow key. The per-key point

```text
S₂ = [d]A = [a]Q
```

is computed once and cached. Storing `(R_prev, S_prev)` rather than `c` means a one-time memory disclosure gives two CDH-related points but not the scalar nonce needed in equation (1).

### 5.2 Signing

**Input:** `d`, `A`, message `m`, current state (possibly empty).  
**Output:** `(r, s)` and updated state.

```text
1.  z ← H_E(m) mod n
2.  if state is empty:
3.      sample c ∈ {1, …, n−1} uniformly at random
4.      R_prev ← [c]G
5.      S_prev ← [c]A
6.      k ← c
7.  else:
8.      (R_prev, S_prev) ← state
9.      for ctr ← 0, 1, …, 15:
10.         k ← KDF("EC-LEAF-v1-chained", E, A,
                  z_bytes, enc(R_prev), enc(S_prev), enc(S₂), ctr)
11.         R ← [k]G
12.         r ← x(R) mod n
13.         s ← k⁻¹ (z + r d) mod n
14.         if r ≠ 0 and s ≠ 0: break
15. R_new ← [k]G
16. S_new ← [k]A
17. state ← (R_new, S_new)
18. return (r, s), state
```

For the first signature the nonce is uniform random, so no escrow information is embedded in signature 1. Every later signature embeds the previous nonce through `(R_prev, S_prev)`.

### 5.3 Extraction from two consecutive signatures

Let signature `i` on `m_i` be `(r_i, s_i)` and signature `i+1` on `m_{i+1}` be `(r_{i+1}, s_{i+1})`.

**Input:** `A`, `Q`, both messages/signatures, and shares for a set `T` of size `t`.  
**Output:** `d` or `⊥`.

```text
1.  z ← H_E(m_{i+1}) mod n
2.  S₂ ← Σ_{j∈T} λ_j [a_j]Q              // = [a d]G
3.  for each R_prev ∈ Lift(r_i):
4.      S_prev ← Σ_{j∈T} λ_j [a_j]R_prev  // = [a c]G = [c]A
5.      for ctr ← 0, 1, …, 15:
6.          k ← KDF("EC-LEAF-v1-chained", E, A,
                  z_bytes, enc(R_prev), enc(S_prev), enc(S₂), ctr)
7.          if x([k]G) mod n = r_{i+1}:
8.              d ← (s_{i+1} k − z) r_{i+1}⁻¹ mod n
9.              if [d]G = Q: return d
10. return ⊥
```

`Lift(r)` is the set of all curve points `R` with `x(R) mod n = r`; it is the standard ECDSA public-key/recovery lift. Because `r = x(R) mod n` hides both the `y` sign and the possible `x = r + n` representative, `|Lift(r)| ≤ 4` on all four curves (`p < 2n`). The extractor tries at most four candidates; a wrong candidate produces an unrelated KDF output and is rejected by the `r_{i+1}` check.

### 5.4 Why two points in the KDF

- `R_prev` is the public commitment to the previous nonce; it is already visible in signature `i`.
- `S_prev = [c]A` makes the next nonce depend on the previous nonce and the escrow key; this is the randomized chain.
- `S₂ = [d]A` binds the nonce to the victim key. It also prevents two keys on one device from deriving the same next nonce if a global chain is accidentally used: different `d` gives different `S₂`.

The state does not contain a scalar nonce. If the device state leaks, the attacker obtains `R_prev` and `S_prev`; recovering the previous scalar `c` from them is a discrete-log/CDH problem, not an immediate key recovery. After the next signature, the pair `(R_prev, S_prev)` would let an attacker with the escrow trapdoor recover the next nonce, but that attacker could already run the escrow extraction.

### 5.5 State handling

- **First signature after provisioning:** random; no extraction from it alone.
- **Every later signature:** recoverable from its predecessor; an extractor can scan all consecutive pairs and verify each candidate with `[d]G = Q`.
- **State reset / restore:** the next signature is a fresh first signature and leaks nothing; the following one resumes the chain.
- **Cloning or rollback of state:** duplicates the next nonce across two signatures, which is the ordinary catastrophic ECDSA nonce-reuse failure and is publicly exploitable. State must therefore be stored atomically, as in any deterministic or hedged ECDSA implementation.
- **Mode separation:** do not mix Scheme D and Scheme R signatures in one chain; the domain tags already differ, but the state model assumes consecutive Scheme R signatures.

---

## 6. Scheme K — optional enrollment escrow

Schemes D and R recover the signing key only after the device produces a signature. If an enrollment format can carry one extra public point, Scheme K adds direct public-key escrow. It is optional and should not be confused with the no-extra-bytes property of D and R.

### 6.1 Key generation with hint

**Input:** `A`; optional fresh nonce `r`.  
**Output:** `(d, Q, R)`.

```text
1.  sample r ∈ {1, …, n−1} uniformly at random
2.  R ← [r]G                              // public escrow hint
3.  S ← [r]A                              // = [a r]G
4.  d ← KDF("EC-LEAF-v1-keygen", E, A, enc(R), enc(S), 0)
5.  Q ← [d]G
6.  return (d, Q, R)
```

`Q` is the ordinary signing public key. `R` is published as an escrow hint, for example in a certificate extension or an enrollment record. The enrollment transcript is `(Q, R)`.

### 6.2 Extraction

```text
1.  S ← Σ_{i∈T} λ_i [a_i]R
2.  for ctr ← 0, 1, …, 15:
3.      d ← KDF("EC-LEAF-v1-keygen", E, A, enc(R), enc(S), ctr)
4.      if [d]G = Q: return d
5.  return ⊥
```

The signing device never needs to retain `r` after enrollment. A random `r` is essential: reusing `r` with the same `A` yields the same hint `R`, the same shared point `S`, and hence the same private key `d`. With different escrow keys the hints still collide and reveal that the same enrollment nonce was used.

Scheme K is essentially an ECDH-encapsulated key seed with a public hint. It is included for completeness of the escrow lifecycle; the novel no-overhead part of this specification is Schemes D and R.

---

## 7. Instantiations

### 7.1 Curve-specific parameters

The reference implementation pins `p`, `a₀`, `b₀`, `G`, `n`, and `H_E` for all four curves in `ec_leleaf/curves.py`. The values are taken from SEC 2 v2.0 and NIST FIPS 186-5. The only curve-specific choices in EC-LEAF are:

1. the curve identifier string used in the KDF;
2. the ECDSA hash `H_E`;
3. the field-element width `xbytes` and scalar width `nbytes`;
4. the square-root routine used by `Lift` (all four curves use `(p+1)/4`).

No curve parameter, generator, or hash is regenerated or modified. A deployment that uses P-192, P-224, `secp224r1`, or another prime-order short-Weierstrass curve instantiates the same formulas with that curve’s identifier and standard ECDSA hash.

### 7.2 Deterministic test vectors

`vectors/vectors.json` contains, for each curve:

- a `(t = 2, k = 3)` escrow sharing with all three public commitments and `A`;
- a victim key `d` and public key `Q`;
- a Scheme D signature and its repeated signature (equality check);
- three Scheme R signatures, including a repeated message (`m0` signed twice) to show fresh nonces, and extraction for pairs `(0,1)` and `(1,2)`;
- a Scheme K enrollment `(Q, R)` and extraction.

The vectors are generated by `scripts/gen_vectors.py` and checked by `tests/test_leleaf.py`. The tests cover every 2-subset of the three agencies, all four curves, the four-point lift branch, wrong-message rejection, duplicate-share rejection, invalid signatures, and state updates.

---

## 8. Security analysis

The analysis is in the random-oracle model for SHAKE256, with the standard CDH/DDH and ECDLP assumptions on the prime-order curve. The ECDSA hash `H_E` is modeled as a random oracle for `z`; this is the usual idealization for signature-hash arguments and is not a claim about SHA-256/SHA-384/SHA-512 as concrete primitives.

### 8.1 Recovery correctness

**Proposition 1 (Schemes D, R, K).** If a signature was produced by the honest algorithm, extraction with any `t` shares returns `d`.

*Proof.* Let `c` be the nonce used in signature `i+1` (Scheme R) or the single nonce (Scheme D), and let `S` be the shared point used by the signer. In Scheme D, `S = [d]A = [a d]G`. By §3.2, the agencies compute `Σ λ_i [a_i]Q = [a d]G = S`. The KDF inputs and counter therefore match, so the signer's `k` is reproduced. In Scheme R, `S_prev = [c_i]A = [a c_i]G`; the extractor tries the true `R_prev = [c_i]G ∈ Lift(r_i)` and computes `S_prev = Σ λ_i [a_i]R_prev`. The two static points `S₂` also agree. Hence `k = c` is recovered; step 6 of extraction is equation (1), and the final check `[d]G = Q` accepts. Scheme K is identical with `R = [r]G` and `S = [a r]G`. ∎

### 8.2 Indistinguishability

**Proposition 2 (Scheme D).** In the random-oracle model, no PPT distinguisher given `(E, G, n, A, Q)` and polynomially many signatures can distinguish Scheme D from deterministic ECDSA that derives `k` from `(z, seed)` with a uniform secret seed, assuming CDH on `E`.

*Proof sketch.* The only non-standard input to the nonce KDF is `enc(S)` with `S = [a]Q = [d]A`. Given `G, A = [a]G, Q = [d]G`, computing `S` is the CDH problem. If `S` were swapped for an independent random point, the random oracle outputs for distinct `z` are independent uniform scalars; for the same `z` they are equal, which is exactly deterministic ECDSA. The same argument applies to any polynomial number of signatures; a distinguisher that notices a difference would yield a CDH solver. ∎

**Proposition 3 (Scheme R).** In the random-oracle model, the transcript of Scheme R is indistinguishable from randomized ECDSA, even when the same message is signed repeatedly, assuming CDH on `E`.

*Proof sketch.* The first nonce is uniform. For `i ≥ 1`, the nonce is `RO(z_i, R_{i−1}, S_{i−1}, S₂, ctr)` where `S_{i−1} = [c_i]A` and `c_i` is the previous nonce. The transcript reveals `R_{i−1} = [c_i]G`, but not `S_{i−1}`; computing `S_{i−1}` from `G, A, R_{i−1}` is CDH. Even if `S₂` were known, the fresh CDH challenge `S_{i−1}` keeps the oracle input unpredictable and the output uniform. For repeated messages, `R_{i−1}` changes with the chain, so the nonce is fresh. Hence every signature is distributed as ECDSA with an independent uniform nonce. ∎

**Remark (deterministic vs. randomized reference).** Scheme D is deliberately deterministic. If the deployment’s reference implementation uses fresh randomness, signing the same message twice produces different `r` in the reference and equal `r` in Scheme D; an auditor who repeats a message can tell them apart. Scheme R is the matching construction for randomized ECDSA. This is a property of the reference distribution, not a break of escrow secrecy.

### 8.3 Threshold secrecy and universal protection

**Proposition 4 (fewer than `t` shares).** Any coalition of fewer than `t` agencies, given the public transcript, `A`, and `Q`, cannot compute `S` or `d` in the random-oracle/CDH model.

*Proof sketch.* A degree-`(t−1)` polynomial is underdetermined by fewer than `t` evaluations: for every candidate `a′` there is a polynomial consistent with the known shares. Publicly, `A = [a]G` hides `a` under ECDLP; even if `a` were replaced by an arbitrary candidate, the coalition must compute `[a]Q`, a CDH problem. In Scheme R, the same applies to every `S_{i−1}`. ∎

**Proposition 5 (universal protection).** The public data `(E, A, Q, transcript)` and the device algorithm do not determine `d` without `t` shares. In Scheme R, the stored state `(R_prev, S_prev)` does not contain the previous nonce scalar; recovering it from the state and public points is a discrete-log/CDH problem.

*Proof sketch.* By Propositions 2–3, the nonce used in any signature is uniform and independent of the public transcript without `S` or `S_{i−1}`. Equation (1) then makes `d` uniform from the public view. For Scheme R state, `R_prev = [c]G` and `S_prev = [c]A`; extracting `c` from `R_prev` is ECDLP, and extracting it from `S_prev` without `a` is CDH. ∎

**Remark (state leakage and cloning).** If an attacker obtains the state after signature `i` and can also solve ECDLP or CDH, they may recover the previous nonce and then `d`; the point-storage design only removes the trivial scalar leak. If the state is cloned or rolled back, the next nonce is reused across two signatures, which recovers `d` publicly by the ordinary ECDSA nonce-reuse attack. This is a state-integrity requirement, not a threshold breach.

### 8.4 What is not claimed

- No proof is given against side channels in a physical signer; the reference implementation is not constant-time.
- No proof is given that the escrow agencies follow the legal process. The threshold is a cryptographic authorization mechanism.
- Scheme K adds a public hint `R` and therefore matches only an enrollment format that includes such a hint.
- The security arguments are reductions in the random-oracle/CDH model; they are not machine-checked formal proofs.

---

## 9. Prior art and novelty

Young and Yung introduced kleptography and the SETUP model, including attacks on discrete-log-based cryptosystems and bandwidth-optimal DSA attacks. Their DSA construction uses non-volatile state and a hidden pseudorandom generator; the escrow-capable ECDSA example by Verbücheln uses a stateful chain of curve points and a PRNG, and needs two signatures. Clipper-era escrow used an explicit LEAF encrypted under an escrow key. Subsequent work has given ECDSA/ECDH-specific SETUP attacks and analyses.

EC-LEAF differs from these in the following construction-level choices:

1. **Escrow-keyed ECDH nonce for standard prime-order ECDSA.** Scheme D derives `k` directly from the shared point `[d]A = [a]Q`. The device needs only the public point `A`; no ciphertext, nonce prefix, or signature-format extension is used.
2. **Threshold shares in the exponent.** The escrow key is a Shamir sharing of `a`; signing devices use only `A`, while any `t` agencies interpolate `[a]Q = Σ λ_i [a_i]Q`. This gives a two-agency Clipper-style split without changing the signer.
3. **Chained nonce with point-only state.** Scheme R stores `([c]G, [c]A)` rather than the scalar `c`, and binds the next nonce to the victim key through `[d]A`. The signature distribution is randomized, and repeated messages get fresh nonces.
4. **Standard-curve instantiation and transcript lift.** The specification pins `secp256k1`, P-256, P-384, and P-521, gives an explicit length-prefixed SHAKE256 KDF, and handles the ECDSA `r = x(R) mod n` lift (up to four candidate points) in extraction.

We describe the constructions as **novel in the Young–Yung model** in the sense of this explicit combination and specification. We do not claim that ECDSA-based kleptography itself is new, nor that no other ECDH-based escrow construction could have appeared in unpublished or non-indexed work. The contribution is a complete, testable family and a threshold escrow interface, not a new hardness assumption.

---

## 10. Operational notes and limitations

### 10.1 Provisioning

- Authenticate `A` and the commitments `A_i` out of band. A rogue `A` gives the manufacturer a different trapdoor, not the intended agencies.
- Use a fresh escrow key per policy epoch; the KDF binds `A`, so a rotation cleanly separates nonces. Retain old shares for old signatures.
- Use a DKG if no single dealer should know `a`. The interpolation formulas are unchanged.
- For a two-agency policy, `t = 2`, `k = 2`, both agencies are required; `t = 2, k = 3` tolerates one unavailable agency while keeping any single agency blind.

### 10.2 Signing device

- Scheme D: cache `S` per `(d, A)` and per curve. It is deterministic and stateless.
- Scheme R: store `(R_prev, S_prev)` in non-volatile, integrity-protected memory and commit the updated state atomically with each signature. Losing the state is safe (a fresh chain starts); cloning or rolling it back is not.
- Do not reuse one Scheme R chain across different private keys unless the intended semantics and the `S₂` binding are well understood. Per-key state is simplest.
- The extra work is one scalar multiplication to compute `S` in Scheme D, and in Scheme R one cached `S₂` plus two scalar multiplications for the next state `([k]G, [k]A)` (the implementation may reuse `[k]G` from signing). Signature size and verification cost are unchanged.

### 10.3 Auditing and defensive use

- An auditor who knows the scheme and sees `A` can verify that signatures are valid, but cannot test the nonce derivation without `a`. This is the intended SETUP indistinguishability.
- A deployment that wants to *detect* deterministic escrow can ask for signatures on the same message from two independently implemented devices, or verify a zero-knowledge proof of RFC 6979 nonce generation; EC-LEAF is not detectable from valid signatures alone.
- A deployment that wants to *prevent* the escrow can use hedged/randomized nonces whose extra entropy is not escrowed. Scheme R is randomized but its chain is still deterministic given the previous state and `A`; a verifier with a supervising random challenge (§5 of Verbücheln) is the standard defense.

### 10.4 Limitations

- Scheme D is only indistinguishable from deterministic ECDSA; use Scheme R against randomized ECDSA.
- Scheme K's hint `R` is visible and adds bytes to enrollment.
- State must be protected against rollback and cloning.
- The reference code uses affine coordinates and is not constant-time; it is a specification aid, not production key-management code.
- Threshold agencies are trusted to reconstruct only under policy. The scheme does not implement warrants, logging, or revocation; those are policy layers.

---

## 11. Reference implementation and validation

```bash
python3 -m unittest discover -s tests -v
# or
make test
```

The test suite covers:

- generator order and compressed-point round trips for all four curves;
- every `2`-of-`3` escrow subset reconstructing `a` and `A`;
- Scheme D repeated-message equality, verification, extraction, wrong-message rejection, and every `2`-of-`3` subset;
- Scheme R verification, repeated-message freshness, extraction from consecutive pairs, non-consecutive-pair rejection, state-point updates, and randomized smoke tests;
- Scheme K enrollment and extraction;
- the four-candidate `Lift(r)` branch where both `r` and `r + n` are valid abscissae;
- invalid-input handling and unit tests for nonce edge cases.

The vectors are test-only material generated from public labels; none of the scalars in `vectors/vectors.json` are secret or intended for operational use.

---

## References

1. A. Young and M. Yung, “Kleptography: Using Cryptography Against Cryptography,” *EUROCRYPT 1997*, LNCS 1233, 1997.
2. A. Young and M. Yung, “The Prevalence of Kleptographic Attacks on Discrete-Log Based Cryptosystems,” *CRYPTO 1997*, LNCS 1294, 1997.
3. A. Young and M. Yung, “Bandwidth-Optimal Kleptographic Attacks,” *CHES 2001*, LNCS 2162, pp. 235–250, 2001.
4. S. Verbücheln, “How Perfect Offline Wallets Can Still Leak Bitcoin Private Keys,” arXiv:1501.00447, 2015.
5. A. Sajjad, M. Afzal, M. M. W. Iqbal, H. Abbas, R. Latif, and R. A. Raza, “Kleptographic Attack on Elliptic Curve Based Cryptographic Protocols,” *IEEE Access* 8, 139903–139917, 2020.
6. Certicom Research, “SEC 2: Recommended Elliptic Curve Domain Parameters,” Version 2.0, 2010.
7. NIST, “Digital Signature Standard (DSS),” FIPS 186-5, 2023.
8. NIST, “SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions,” FIPS 202, 2015.
9. T. Pornin, “Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA),” RFC 6979, 2013.
10. A. Shamir, “How to Share a Secret,” *Communications of the ACM* 22(11), 612–613, 1979.
11. NIST, “Escrowed Encryption Standard (EES),” FIPS 185, 1994 (Clipper LEAF model).
