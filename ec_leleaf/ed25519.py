"""Minimal pure-Python Ed25519 group arithmetic for the anchor curve.

Only the group operations needed by the NIST-anchored escrow scheme are
implemented.  The curve is the Edwards form of Curve25519, as standardized
for Ed25519 in FIPS 186-5.
"""

from __future__ import annotations

from typing import Optional, Tuple

P = 2**255 - 19
D = (-121665 * pow(121666, -1, P)) % P
L = 2**252 + 27742317777372353535851937790883648493

# Standard Ed25519 base point B.
BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960

Point = Optional[Tuple[int, int]]
IDENTITY: Tuple[int, int] = (0, 1)
B: Tuple[int, int] = (BX, BY)


def is_on_curve(Pt: Point) -> bool:
    if Pt is None:
        return True
    x, y = Pt
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (-x * x + y * y - 1 - D * x * x * y * y) % P == 0


def add(Pt: Point, Qt: Point) -> Point:
    if Pt is None:
        return Qt
    if Qt is None:
        return Pt
    x1, y1 = Pt
    x2, y2 = Qt
    t = D * x1 * x2 * y1 * y2 % P
    x3 = (x1 * y2 + y1 * x2) * pow((1 + t) % P, -1, P) % P
    y3 = (y1 * y2 + x1 * x2) * pow((1 - t) % P, -1, P) % P
    return (x3, y3)


def neg(Pt: Point) -> Point:
    if Pt is None:
        return None
    x, y = Pt
    return ((-x) % P, y)


def mul(k: int, Pt: Point) -> Point:
    k %= L
    if k == 0 or Pt is None:
        return None
    R: Point = None
    Q: Point = Pt
    while k:
        if k & 1:
            R = add(R, Q)
        Q = add(Q, Q)
        k >>= 1
    return R


def compress(Pt: Point) -> bytes:
    if Pt is None:
        raise ValueError("cannot compress the identity")
    x, y = Pt
    enc = bytearray(y.to_bytes(32, "little"))
    enc[31] |= (x & 1) << 7
    return bytes(enc)


def decompress(enc: bytes) -> Point:
    if len(enc) != 32:
        raise ValueError("Ed25519 encodings are 32 bytes")
    b = bytearray(enc)
    sign = (b[31] >> 7) & 1
    b[31] &= 0x7F
    y = int.from_bytes(b, "little")
    if y >= P:
        raise ValueError("y out of range")
    # x^2 = (y^2 - 1) / (d y^2 + 1)
    y2 = y * y % P
    x2 = (y2 - 1) * pow((D * y2 + 1) % P, -1, P) % P
    # p == 5 mod 8: square root as a^((p+3)/8), adjust by sqrt(-1).
    x = pow(x2, (P + 3) // 8, P)
    if x * x % P != x2:
        sqrt_m1 = pow(2, (P - 1) // 4, P)
        x = x * sqrt_m1 % P
    if x * x % P != x2:
        raise ValueError("not a valid Ed25519 encoding")
    if (x & 1) != sign:
        x = (-x) % P
    Pt = (x, y)
    if not is_on_curve(Pt):
        raise ValueError("not on Ed25519")
    return Pt
