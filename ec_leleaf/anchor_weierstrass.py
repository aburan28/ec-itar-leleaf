"""Cross-curve escrow with a short-Weierstrass anchor.

This is the pure-NIST / mixed-standard counterpart to the Ed25519 anchor:
the anchor can be another NIST P-curve (for example P-384 anchoring a P-256
signature), secp256k1, or any other prime-order short-Weierstrass curve.
The bridge is still only at the byte/integer layer.
"""

from __future__ import annotations

import hashlib
from typing import List, Optional, Sequence, Tuple

from .anchor import KDF_BYTES, MAX_COUNTER, _recover_d
from .curves import Curve, Point, add, compress, is_on_curve, mul, random_scalar
from .ecdsa import RetryNonce, hash_to_int, sign_with_k
from .leleaf import _lp, lagrange_coefficients

TAG_W_H = "EC-LEAF-NIST-v1/weierstrass-h"
TAG_W_CHAINED = "EC-LEAF-NIST-v1/weierstrass-chained"


def _shake_scalar(fields: Sequence[bytes], modulus: int) -> int:
    h = hashlib.shake_256()
    for f in fields:
        h.update(_lp(f))
    return 1 + int.from_bytes(h.digest(KDF_BYTES), "big") % (modulus - 1)


def _counter_scalar(fields: Sequence[bytes], modulus: int, counter: int) -> int:
    if not (0 <= counter < 2**32):
        raise ValueError("counter out of range")
    h = hashlib.shake_256()
    for f in fields:
        h.update(_lp(f))
    h.update(counter.to_bytes(4, "big"))
    return 1 + int.from_bytes(h.digest(KDF_BYTES), "big") % (modulus - 1)


def _validate_anchor_point(anchor: Curve, U: Point) -> bytes:
    if U is None or not is_on_curve(anchor, U):
        raise ValueError("invalid Weierstrass anchor public key")
    return compress(U, anchor.xbytes)


def weierstrass_anchor_h(sign_curve: Curve, anchor: Curve, U: Point, r_prev: int) -> int:
    """Map a previous NIST/SEC 2 signing-curve r-value to an anchor scalar."""
    if not (1 <= r_prev < sign_curve.n):
        raise ValueError("r_prev out of range")
    U_enc = _validate_anchor_point(anchor, U)
    rbytes = r_prev.to_bytes(sign_curve.nbytes, "big")
    return _shake_scalar(
        [TAG_W_H.encode(), sign_curve.id.encode(), anchor.id.encode(), U_enc, rbytes],
        anchor.n,
    )


def weierstrass_anchor_nonce(
    sign_curve: Curve,
    anchor: Curve,
    U: Point,
    zbytes: bytes,
    r_prev: int,
    S: Point,
    counter: int = 0,
) -> int:
    U_enc = _validate_anchor_point(anchor, U)
    S_enc = compress(S, anchor.xbytes)
    rbytes = r_prev.to_bytes(sign_curve.nbytes, "big")
    fields = [
        TAG_W_CHAINED.encode(),
        sign_curve.id.encode(),
        anchor.id.encode(),
        U_enc,
        zbytes,
        rbytes,
        S_enc,
    ]
    return _counter_scalar(fields, sign_curve.n, counter)


def _eval_poly(coeffs: Sequence[int], x: int, modulus: int) -> int:
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % modulus
    return acc


def setup_weierstrass_anchor(
    anchor: Curve,
    coefficients: Sequence[int],
    ids: Sequence[int],
) -> Tuple[int, List[int], Point, List[Point]]:
    """Trusted-dealer anchor setup over Z_{n_anchor}."""
    if not coefficients or coefficients[0] % anchor.n == 0:
        raise ValueError("constant term must be nonzero")
    a = coefficients[0] % anchor.n
    shares = [_eval_poly(coefficients, i, anchor.n) for i in ids]
    if any(s == 0 for s in shares):
        raise ValueError("zero anchor share; resample the polynomial")
    U = mul(anchor, a, anchor.G)
    commitments = [mul(anchor, s, anchor.G) for s in shares]
    return a, shares, U, commitments


def combine_weierstrass_anchor_point(
    anchor: Curve,
    shares: Sequence[int],
    ids: Sequence[int],
    R: Point,
) -> Point:
    if R is None:
        raise ValueError("anchor point at infinity")
    if len(shares) != len(ids):
        raise ValueError("shares and ids must have equal length")
    out: Point = None
    for lam, share in zip(lagrange_coefficients(ids, anchor.n), shares):
        out = add(anchor, out, mul(anchor, lam * share % anchor.n, R))
    return out


class WeierstrassAnchorSigner:
    """Chained signer using a short-Weierstrass anchor (NIST or SEC 2).

    State is only the previous signing-curve r value (public).
    """

    def __init__(self, sign_curve: Curve, d: int, anchor: Curve, U: Point, state_r: Optional[int] = None):
        if not (1 <= d < sign_curve.n):
            raise ValueError("signing scalar out of range")
        if state_r is not None and not (1 <= state_r < sign_curve.n):
            raise ValueError("state r out of range")
        self.sign_curve = sign_curve
        self.d = d
        self.anchor = anchor
        self.U = U
        self.U_enc = _validate_anchor_point(anchor, U)
        self.state_r = state_r

    def sign(self, msg: bytes, first_nonce: Optional[int] = None) -> Tuple[int, int]:
        sign_curve = self.sign_curve
        if self.state_r is None:
            if first_nonce is not None:
                if not (1 <= first_nonce < sign_curve.n):
                    raise ValueError("first nonce out of range")
                sig = sign_with_k(sign_curve, self.d, msg, first_nonce)
                self.state_r = sig[0]
                return sig
            for _ in range(MAX_COUNTER):
                k = random_scalar(sign_curve)
                try:
                    sig = sign_with_k(sign_curve, self.d, msg, k)
                except RetryNonce:
                    continue
                self.state_r = sig[0]
                return sig
            raise RuntimeError("could not sample first nonce")

        rprev = self.state_r
        h = weierstrass_anchor_h(sign_curve, self.anchor, self.U, rprev)
        S = mul(self.anchor, h, self.U)
        if S is None:
            raise ValueError("degenerate anchor shared point")
        z = hash_to_int(sign_curve, msg) % sign_curve.n
        zbytes = z.to_bytes(sign_curve.nbytes, "big")
        for counter in range(MAX_COUNTER):
            k = weierstrass_anchor_nonce(sign_curve, self.anchor, self.U, zbytes, rprev, S, counter)
            try:
                sig = sign_with_k(sign_curve, self.d, msg, k)
            except RetryNonce:
                continue
            self.state_r = sig[0]
            return sig
        raise RuntimeError("anchor nonce derivation exhausted")


def extract_weierstrass_anchored(
    sign_curve: Curve,
    anchor: Curve,
    U: Point,
    Q: Point,
    r_prev: int,
    msg: bytes,
    sig: Tuple[int, int],
    anchor_shares: Sequence[int],
    ids: Sequence[int],
) -> Optional[int]:
    if not (1 <= r_prev < sign_curve.n):
        return None
    r, s = sig
    if not (1 <= r < sign_curve.n and 1 <= s < sign_curve.n):
        return None
    h = weierstrass_anchor_h(sign_curve, anchor, U, r_prev)
    R = mul(anchor, h, anchor.G)
    S = combine_weierstrass_anchor_point(anchor, anchor_shares, ids, R)
    if S is None:
        return None
    z = hash_to_int(sign_curve, msg) % sign_curve.n
    zbytes = z.to_bytes(sign_curve.nbytes, "big")
    for counter in range(MAX_COUNTER):
        k = weierstrass_anchor_nonce(sign_curve, anchor, U, zbytes, r_prev, S, counter)
        Rk = mul(sign_curve, k, sign_curve.G)
        if Rk is not None and Rk[0] % sign_curve.n == r:
            d = _recover_d(sign_curve, Q, msg, sig, k)
            if d is not None:
                return d
    return None
