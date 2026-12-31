"""Short-Weierstrass prime-order curves used by the EC-LEAF specification.

This is a deliberately small reference implementation.  It is not
constant-time and must not be used to protect real keys without a hardened
implementation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional, Tuple
import secrets

Point = Optional[Tuple[int, int]]


@dataclass(frozen=True)
class Curve:
    id: str
    p: int
    a: int
    b: int
    gx: int
    gy: int
    n: int
    hash_name: str

    @property
    def G(self) -> Tuple[int, int]:
        return (self.gx, self.gy)

    @property
    def nbits(self) -> int:
        return self.n.bit_length()

    @property
    def nbytes(self) -> int:
        return (self.nbits + 7) // 8

    @property
    def xbytes(self) -> int:
        return (self.p.bit_length() + 7) // 8


CURVES: Dict[str, Curve] = {
    "secp256k1": Curve(
        id="secp256k1",
        p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
        a=0,
        b=7,
        gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
        n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
        hash_name="sha256",
    ),
    "P-256": Curve(
        id="P-256",
        p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
        b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
        n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        hash_name="sha256",
    ),
    "P-384": Curve(
        id="P-384",
        p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
        a=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
        b=0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
        gx=0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        gy=0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
        n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
        hash_name="sha384",
    ),
    "P-521": Curve(
        id="P-521",
        p=0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF,
        a=0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC,
        b=0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00,
        gx=0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
        gy=0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650,
        n=0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409,
        hash_name="sha512",
    ),
}


def is_on_curve(curve: Curve, P: Point) -> bool:
    if P is None:
        return True
    x, y = P
    return 0 <= x < curve.p and 0 <= y < curve.p and (y * y - (x * x * x + curve.a * x + curve.b)) % curve.p == 0


def neg(curve: Curve, P: Point) -> Point:
    if P is None:
        return None
    return (P[0], (-P[1]) % curve.p)


def add(curve: Curve, P: Point, Q: Point) -> Point:
    if P is None:
        return Q
    if Q is None:
        return P
    p = curve.p
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = (3 * x1 * x1 + curve.a) * pow(2 * y1 % p, -1, p) % p
    else:
        lam = (y2 - y1) * pow((x2 - x1) % p, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


def mul(curve: Curve, k: int, P: Point) -> Point:
    k %= curve.n
    if k == 0 or P is None:
        return None
    R: Point = None
    Q: Point = P
    while k:
        if k & 1:
            R = add(curve, R, Q)
        Q = add(curve, Q, Q)
        k >>= 1
    return R


def compress(P: Point, xbytes: int) -> bytes:
    if P is None:
        raise ValueError("cannot compress the point at infinity")
    x, y = P
    prefix = b"\x02" if y % 2 == 0 else b"\x03"
    return prefix + x.to_bytes(xbytes, "big")


def decompress(curve: Curve, enc: bytes) -> Point:
    if len(enc) != curve.xbytes + 1 or enc[0] not in (2, 3):
        raise ValueError("invalid compressed point")
    x = int.from_bytes(enc[1:], "big")
    if x >= curve.p:
        raise ValueError("x out of range")
    rhs = (x * x * x + curve.a * x + curve.b) % curve.p
    # All four curves have p == 3 (mod 4).
    if curve.p % 4 != 3:
        raise ValueError("curve does not support this square-root routine")
    y = pow(rhs, (curve.p + 1) // 4, curve.p)
    if y * y % curve.p != rhs:
        raise ValueError("x is not on the curve")
    if (y & 1) != (enc[0] & 1):
        y = (-y) % curve.p
    return (x, y)


def lift_x(curve: Curve, r: int) -> Tuple[Tuple[int, int], ...]:
    """Return every curve point R with x(R) mod n == r."""
    r %= curve.n
    out = []
    seen = set()
    x = r
    while x < curve.p:
        rhs = (x * x * x + curve.a * x + curve.b) % curve.p
        y = pow(rhs, (curve.p + 1) // 4, curve.p)
        if y * y % curve.p == rhs:
            for yy in ((y, (-y) % curve.p) if y else (0,)):
                P = (x, yy)
                if P not in seen and P[0] % curve.n == r and is_on_curve(curve, P):
                    seen.add(P)
                    out.append(P)
        x += curve.n
    return tuple(out)


def random_scalar(curve: Curve) -> int:
    return secrets.randbelow(curve.n - 1) + 1
