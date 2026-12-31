"""NIST-anchored cross-curve escrow SETUP.

The NIST signing curve is unchanged.  The escrow trapdoor lives on a
separate Ed25519 (Curve25519) NOBUS anchor.  The bridge is at the byte /
integer encoding layer only: no curve-to-curve homomorphism is used.
"""

from __future__ import annotations

import hashlib
from typing import List, Optional, Sequence, Tuple

from . import ed25519 as ed
from .curves import Curve, Point
from .ecdsa import RetryNonce, hash_to_int, sign_with_k
from .leleaf import _lp, lagrange_coefficients

TAG_ANCHOR_H = "EC-LEAF-NIST-v1/anchor-h"
TAG_ANCHOR_CHAINED = "EC-LEAF-NIST-v1/anchor-chained"
TAG_ANCHOR_SHADOW = "EC-LEAF-NIST-v1/anchor-shadow"
ANCHOR_ID = "Ed25519"
MAX_COUNTER = 16
KDF_BYTES = 96


def _shake_scalar(fields: Sequence[bytes], modulus: int) -> int:
    h = hashlib.shake_256()
    for f in fields:
        h.update(_lp(f))
    return 1 + int.from_bytes(h.digest(KDF_BYTES), "big") % (modulus - 1)


def anchor_h(curve: Curve, U_enc: bytes, r_prev: int) -> int:
    """Map a previous NIST ECDSA r-value to an Ed25519 scalar in [1,L-1]."""
    rbytes = r_prev.to_bytes(curve.nbytes, "big")
    return _shake_scalar([TAG_ANCHOR_H.encode(), curve.id.encode(), ANCHOR_ID.encode(), U_enc, rbytes], ed.L)


def anchor_nonce(
    curve: Curve,
    U_enc: bytes,
    zbytes: bytes,
    r_prev: int,
    S_enc: bytes,
    counter: int = 0,
) -> int:
    rbytes = r_prev.to_bytes(curve.nbytes, "big")
    fields = [
        TAG_ANCHOR_CHAINED.encode(),
        curve.id.encode(),
        ANCHOR_ID.encode(),
        U_enc,
        zbytes,
        rbytes,
        S_enc,
    ]
    return _anchor_counter_scalar(fields, curve.n, counter)


def shadow_nonce(curve: Curve, U_enc: bytes, zbytes: bytes, S_enc: bytes, counter: int = 0) -> int:
    fields = [
        TAG_ANCHOR_SHADOW.encode(),
        curve.id.encode(),
        ANCHOR_ID.encode(),
        U_enc,
        zbytes,
        S_enc,
    ]
    return _anchor_counter_scalar(fields, curve.n, counter)


def _anchor_counter_scalar(fields: Sequence[bytes], modulus: int, counter: int) -> int:
    if not (0 <= counter < 2**32):
        raise ValueError("counter out of range")
    h = hashlib.shake_256()
    for f in fields:
        h.update(_lp(f))
    h.update(counter.to_bytes(4, "big"))
    return 1 + int.from_bytes(h.digest(KDF_BYTES), "big") % (modulus - 1)


def _eval_poly(coeffs: Sequence[int], x: int, modulus: int) -> int:
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % modulus
    return acc


def setup_anchor(coefficients: Sequence[int], ids: Sequence[int]) -> Tuple[int, List[int], Tuple[int, int], List[Tuple[int, int]]]:
    """Trusted-dealer anchor setup over the Ed25519 scalar field Z_L."""
    if not coefficients or coefficients[0] % ed.L == 0:
        raise ValueError("constant term must be nonzero")
    a = coefficients[0] % ed.L
    shares = [_eval_poly(coefficients, i, ed.L) for i in ids]
    if any(s == 0 for s in shares):
        raise ValueError("zero anchor share; resample the polynomial")
    U = ed.mul(a, ed.B)
    commitments = [ed.mul(s, ed.B) for s in shares]
    return a, shares, U, commitments


def combine_anchor_point(shares: Sequence[int], ids: Sequence[int], R: ed.Point) -> ed.Point:
    """Compute [a]R from t anchor shares a_i and ids (interpolation in the exponent)."""
    if R is None:
        raise ValueError("anchor point at infinity")
    if len(shares) != len(ids):
        raise ValueError("shares and ids must have equal length")
    out: ed.Point = None
    for lam, share in zip(lagrange_coefficients(ids, ed.L), shares):
        out = ed.add(out, ed.mul(lam * share % ed.L, R))
    return out


def _validate_anchor(U: ed.Point) -> bytes:
    if U is None or U == ed.IDENTITY or not ed.is_on_curve(U):
        raise ValueError("invalid Ed25519 anchor public key")
    return ed.compress(U)


def _recover_d(curve: Curve, Q: Point, msg: bytes, sig: Tuple[int, int], k: int) -> Optional[int]:
    r, s = sig
    if not (1 <= r < curve.n and 1 <= s < curve.n) or not (1 <= k < curve.n):
        return None
    z = hash_to_int(curve, msg) % curve.n
    d = (s * k - z) % curve.n * pow(r, -1, curve.n) % curve.n
    if d == 0:
        return None
    from .curves import mul as nist_mul

    return d if nist_mul(curve, d, curve.G) == Q else None


class NistAnchorSigner:
    """Chained NIST-ECDSA signer with no secret state.

    State is the previous signature's public r-value.  The first signature
    uses a fresh random NIST nonce; every later signature derives its nonce
    from the Ed25519 anchor shared point gated by that public r-value.
    """

    def __init__(self, curve: Curve, d: int, U: ed.Point, state_r: Optional[int] = None):
        if not (1 <= d < curve.n):
            raise ValueError("victim scalar out of range")
        if state_r is not None and not (1 <= state_r < curve.n):
            raise ValueError("state r out of range")
        self.curve = curve
        self.d = d
        self.U = U
        self.U_enc = _validate_anchor(U)
        self.state_r = state_r

    def sign(self, msg: bytes, first_nonce: Optional[int] = None) -> Tuple[int, int]:
        from .curves import random_scalar

        curve = self.curve
        if self.state_r is None:
            if first_nonce is not None:
                if not (1 <= first_nonce < curve.n):
                    raise ValueError("first nonce out of range")
                sig = sign_with_k(curve, self.d, msg, first_nonce)
                self.state_r = sig[0]
                return sig
            for _ in range(MAX_COUNTER):
                k = random_scalar(curve)
                try:
                    sig = sign_with_k(curve, self.d, msg, k)
                except RetryNonce:
                    continue
                self.state_r = sig[0]
                return sig
            raise RuntimeError("could not sample first NIST nonce")

        rprev = self.state_r
        h = anchor_h(curve, self.U_enc, rprev)
        R = ed.mul(h, ed.B)
        S = ed.mul(h, self.U)
        if R is None or S is None:
            raise ValueError("degenerate anchor shared point")
        z = hash_to_int(curve, msg) % curve.n
        zbytes = z.to_bytes(curve.nbytes, "big")
        S_enc = ed.compress(S)
        for counter in range(MAX_COUNTER):
            k = anchor_nonce(curve, self.U_enc, zbytes, rprev, S_enc, counter)
            try:
                sig = sign_with_k(curve, self.d, msg, k)
            except RetryNonce:
                continue
            self.state_r = sig[0]
            return sig
        raise RuntimeError("anchor nonce derivation exhausted")


def extract_nist_anchored(
    curve: Curve,
    U: ed.Point,
    Q: Point,
    r_prev: int,
    msg: bytes,
    sig: Tuple[int, int],
    anchor_shares: Sequence[int],
    ids: Sequence[int],
) -> Optional[int]:
    """Recover d from a chained NIST-anchored signature and its predecessor's r."""
    if not (1 <= r_prev < curve.n):
        return None
    r, s = sig
    if not (1 <= r < curve.n and 1 <= s < curve.n):
        return None
    U_enc = _validate_anchor(U)
    h = anchor_h(curve, U_enc, r_prev)
    R = ed.mul(h, ed.B)
    S = combine_anchor_point(anchor_shares, ids, R)
    if S is None or S == ed.IDENTITY:
        return None
    z = hash_to_int(curve, msg) % curve.n
    zbytes = z.to_bytes(curve.nbytes, "big")
    S_enc = ed.compress(S)
    from .curves import mul as nist_mul

    for counter in range(MAX_COUNTER):
        k = anchor_nonce(curve, U_enc, zbytes, r_prev, S_enc, counter)
        Rk = nist_mul(curve, k, curve.G)
        if Rk is not None and Rk[0] % curve.n == r:
            d = _recover_d(curve, Q, msg, sig, k)
            if d is not None:
                return d
    return None


# ---------------------------------------------------------------------------
# One-signature shadow variant: publish R_Q = [d]B once in the certificate
# ---------------------------------------------------------------------------

def shadow_public(d: int) -> ed.Point:
    """Public Ed25519 shadow key R_Q = [d]B for the one-signature variant."""
    if not (1 <= d < ed.L):
        # d is a NIST scalar; use d mod L and reject the negligible zero case.
        d %= ed.L
    if d == 0:
        raise ValueError("d is zero modulo the Ed25519 group order")
    return ed.mul(d, ed.B)


def sign_shadow_deterministic(curve: Curve, d: int, U: ed.Point, msg: bytes) -> Tuple[int, int]:
    """One-signature variant; requires R_Q=[d]B to be published out of band."""
    if not (1 <= d < curve.n):
        raise ValueError("victim scalar out of range")
    U_enc = _validate_anchor(U)
    S = ed.mul(d, U)
    if S is None:
        raise ValueError("degenerate anchor shared point")
    S_enc = ed.compress(S)
    z = hash_to_int(curve, msg) % curve.n
    zbytes = z.to_bytes(curve.nbytes, "big")
    for counter in range(MAX_COUNTER):
        k = shadow_nonce(curve, U_enc, zbytes, S_enc, counter)
        try:
            return sign_with_k(curve, d, msg, k)
        except RetryNonce:
            continue
    raise RuntimeError("shadow nonce derivation exhausted")


def extract_shadow(
    curve: Curve,
    U: ed.Point,
    Q: Point,
    RQ: ed.Point,
    msg: bytes,
    sig: Tuple[int, int],
    anchor_shares: Sequence[int],
    ids: Sequence[int],
) -> Optional[int]:
    U_enc = _validate_anchor(U)
    if RQ is None or RQ == ed.IDENTITY or not ed.is_on_curve(RQ):
        return None
    S = combine_anchor_point(anchor_shares, ids, RQ)
    if S is None or S == ed.IDENTITY:
        return None
    S_enc = ed.compress(S)
    z = hash_to_int(curve, msg) % curve.n
    zbytes = z.to_bytes(curve.nbytes, "big")
    r, s = sig
    if not (1 <= r < curve.n and 1 <= s < curve.n):
        return None
    from .curves import mul as nist_mul

    for counter in range(MAX_COUNTER):
        k = shadow_nonce(curve, U_enc, zbytes, S_enc, counter)
        Rk = nist_mul(curve, k, curve.G)
        if Rk is not None and Rk[0] % curve.n == r:
            d = _recover_d(curve, Q, msg, sig, k)
            if d is not None:
                return d
    return None
