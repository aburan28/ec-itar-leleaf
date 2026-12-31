"""Minimal ECDSA over the curves in curves.py."""

from __future__ import annotations

import hashlib
from typing import Optional, Tuple

from .curves import Curve, Point, add, is_on_curve, mul


class RetryNonce(Exception):
    """Raised when a candidate nonce gives r == 0 or s == 0."""


def hash_to_int(curve: Curve, msg: bytes) -> int:
    """ECDSA hash-to-integer: leftmost min(bitlen(n), hashlen) bits."""
    digest = hashlib.new(curve.hash_name, msg).digest()
    z = int.from_bytes(digest, "big")
    excess = 8 * len(digest) - curve.nbits
    if excess > 0:
        z >>= excess
    return z


def sign_with_k(curve: Curve, d: int, msg: bytes, k: int) -> Tuple[int, int]:
    if not (1 <= d < curve.n) or not (1 <= k < curve.n):
        raise ValueError("scalar out of range")
    R = mul(curve, k, curve.G)
    if R is None:
        raise RetryNonce
    r = R[0] % curve.n
    if r == 0:
        raise RetryNonce
    z = hash_to_int(curve, msg) % curve.n
    s = pow(k, -1, curve.n) * (z + r * d) % curve.n
    if s == 0:
        raise RetryNonce
    return (r, s)


def verify(curve: Curve, Q: Point, msg: bytes, sig: Tuple[int, int]) -> bool:
    if Q is None or not is_on_curve(curve, Q):
        return False
    r, s = sig
    if not (1 <= r < curve.n and 1 <= s < curve.n):
        return False
    z = hash_to_int(curve, msg) % curve.n
    w = pow(s, -1, curve.n)
    u1 = z * w % curve.n
    u2 = r * w % curve.n
    R = add(curve, mul(curve, u1, curve.G), mul(curve, u2, Q))
    if R is None:
        return False
    return R[0] % curve.n == r
