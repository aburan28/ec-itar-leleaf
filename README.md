# EC-LEAF

**EC-LEAF** is a threshold **Young–Yung escrow SETUP** for ECDSA on the SEC 2 and NIST prime-order curves. It embeds a law-enforcement-style access field (LEAF) in the ECDSA nonce itself, so the signature format, verification equation, and curve parameters do not change.

The full construction, security arguments, and deployment notes are in [`SPEC.md`](SPEC.md).

The cross-curve follow-up, **[NIST-Anchored Cross-Curve Escrow](NIST-ANCHOR.md)**, keeps the NIST P-curve signature standard and moves the trapdoor to a separate Ed25519/Curve25519 NOBUS anchor. It uses no cross-curve homomorphism: the previous NIST signature’s public `r` is hashed to an Ed25519 scalar, and the anchor shared point seeds the next NIST nonce.

## NIST-anchored variants

| Variant | NIST signatures | Extra public data | State | Anchor |
|---|---:|---|---|---|
| **NACE-C** — chained | 2 consecutive | none | public `r_prev` only | Ed25519 `U=[k]B` |
| **NACE-S** — shadow | 1 | 32-byte `R_Q=[d]B` per key | none | Ed25519 `U=[k]B` |

The anchor scalar `k` is threshold-shared over the Ed25519 group order `L`; any `t` agencies compute `S=[k]R` by interpolation in the exponent. See [`NIST-ANCHOR.md`](NIST-ANCHOR.md) for the algorithms, security analysis, and the “what was the trapdoor?” discussion.

## Schemes

| Scheme | Signatures needed | State | Reference distribution |
|---|---:|---|---|
| **D** — deterministic implicit LEAF | 1 | none | deterministic ECDSA (RFC 6979-style) |
| **R** — chained randomized implicit LEAF | 2 consecutive | `(R_prev, S_prev)` points only | randomized ECDSA |
| **K** — optional enrollment escrow | public key + hint `R` | none | escrow-enabled public key |

All three use the same threshold escrow key: a dealer (or DKG) gives each agency a Shamir share of the escrow scalar `a`; the device is provisioned only with the public key `A = aG`. Any `t` of `k` agencies can recover `[a]Q`, and therefore the victim key, from the transcript.

Core idea of scheme D: the device computes the ECDH point `S = [d]A`; the escrow agencies compute the same point as `[a]Q`. The nonce is

```text
k = KDF("EC-LEAF-v1-deterministic", curve, A, z, enc(S), counter)
```

where `z` is the ECDSA message representative. One signature with known `k` gives `d = (s·k − z)·r⁻¹ mod n`.

## Quick start

No third-party dependencies; Python 3.9+.

```bash
python3 -m unittest discover -s tests -v
# or
make test
```

Generate the pinned deterministic vectors:

```bash
python3 scripts/gen_vectors.py
python3 scripts/gen_anchor_vectors.py
# or
make vectors
```

Small API example:

```python
from ec_leleaf import CURVES, sign_deterministic, verify

curve = CURVES["secp256k1"]
# A = escrow aggregate public key (point)
# d = victim private key; Q = [d]G
sig = sign_deterministic(curve, d, A, b"message")
assert verify(curve, Q, b"message", sig)
```

## Files

- [`SPEC.md`](SPEC.md) — same-curve EC-LEAF specification, algorithms, security analysis, prior-art notes.
- [`NIST-ANCHOR.md`](NIST-ANCHOR.md) — Ed25519/Curve25519 NOBUS-anchored cross-curve follow-up.
- [`ec_leleaf/`](ec_leleaf/) — reference implementation (not constant-time; research code).
  - `ec_leleaf/anchor.py`, `ec_leleaf/ed25519.py` — NIST-anchored schemes and Ed25519 group arithmetic.
- [`vectors/vectors.json`](vectors/vectors.json) — EC-LEAF vectors for secp256k1, P-256, P-384, P-521.
- [`vectors/nist_anchor_vectors.json`](vectors/nist_anchor_vectors.json) — NIST-anchored vectors.
- [`tests/`](tests/) — vector, threshold, recovery, anchor, and branch tests.
- [`scripts/gen_vectors.py`](scripts/gen_vectors.py), [`scripts/gen_anchor_vectors.py`](scripts/gen_anchor_vectors.py) — regenerate vectors.

## Scope note

“ITAR-style” here means an escrow public key provisioned into a signing device and an access field carried implicitly by every signature, as in the Clipper-era LEAF model. It is not a claim of legal compliance with the ITAR or with any specific export-control regime.
