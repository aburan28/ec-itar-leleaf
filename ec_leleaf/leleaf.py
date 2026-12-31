"""EC-LEAF constructions: deterministic, chained, and key-generation escrow."""

from __future__ import annotations

import hashlib
from typing import Iterable, List, Optional, Sequence, Tuple

from .curves import Curve, Point, add, compress, is_on_curve, lift_x, mul, random_scalar
from .ecdsa import RetryNonce, hash_to_int, sign_with_k

TAG_D = "EC-LEAF-v1-deterministic"
TAG_R = "EC-LEAF-v1-chained"
TAG_K = "EC-LEAF-v1-keygen"

MAX_COUNTER = 16
KDF_BYTES = 96  # 768 bits; covers P-521 plus >128 bits of modular-reduction slack.


def _lp(data: bytes) -> bytes:
    if len(data) > 0xFFFF:
        raise ValueError("KDF item too long")
    return len(data).to_bytes(2, "big") + data


def derive_scalar(curve: Curve, A: Point, tag: str, items: Sequence[bytes], counter: int = 0) -> int:
    """Derive a scalar in [1, n-1] with SHAKE256 over unambiguous fields."""
    if not (0 <= counter < 2**32):
        raise ValueError("counter out of range")
    h = hashlib.shake_256()
    fields = [tag.encode("ascii"), curve.id.encode("ascii"), compress(A, curve.xbytes), *items]
    for field in fields:
        h.update(_lp(field))
    h.update(counter.to_bytes(4, "big"))
    return 1 + int.from_bytes(h.digest(KDF_BYTES), "big") % (curve.n - 1)


def _zbytes(curve: Curve, msg: bytes) -> bytes:
    return (hash_to_int(curve, msg) % curve.n).to_bytes(curve.nbytes, "big")


def _check_scalar(curve: Curve, x: int) -> None:
    if not (1 <= x < curve.n):
        raise ValueError("scalar out of range")


def lagrange_coefficients(ids: Sequence[int], n: int) -> List[int]:
    """Lagrange coefficients at x=0 for the given nonzero evaluation points."""
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate share ids")
    for i in ids:
        if not (1 <= i < n):
            raise ValueError("share id out of range")
    out = []
    for i in ids:
        num = 1
        den = 1
        for j in ids:
            if j == i:
                continue
            num = num * (-j) % n
            den = den * (i - j) % n
        out.append(num * pow(den, -1, n) % n)
    return out


def combine_scalar(shares: Sequence[int], ids: Sequence[int], n: int) -> int:
    if len(shares) != len(ids):
        raise ValueError("shares and ids must have equal length")
    return sum(lam * share for lam, share in zip(lagrange_coefficients(ids, n), shares)) % n


def combine_point(curve: Curve, P: Point, shares: Sequence[int], ids: Sequence[int]) -> Point:
    """Compute a*P from t share scalars a_i and their ids."""
    if P is None:
        raise ValueError("point at infinity")
    if len(shares) != len(ids):
        raise ValueError("shares and ids must have equal length")
    R: Point = None
    for lam, share in zip(lagrange_coefficients(ids, curve.n), shares):
        R = add(curve, R, mul(curve, lam * share % curve.n, P))
    return R


def _eval_poly(coeffs: Sequence[int], x: int, n: int) -> int:
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % n
    return acc


def setup_threshold(curve: Curve, coefficients: Sequence[int], ids: Sequence[int]) -> Tuple[int, List[int], Point, List[Point]]:
    """Trusted-dealer helper: f(x)=sum coefficients[j] x^j, shares f(id_i).

    A production ceremony should replace this helper with a verifiable DKG.
    """
    if not coefficients or coefficients[0] % curve.n == 0:
        raise ValueError("constant term must be nonzero")
    a = coefficients[0] % curve.n
    shares = [_eval_poly(coefficients, i, curve.n) for i in ids]
    if any(s == 0 for s in shares):
        raise ValueError("zero share; resample the polynomial")
    A = mul(curve, a, curve.G)
    commitments = [mul(curve, s, curve.G) for s in shares]
    return a, shares, A, commitments


def _recover_d_from_k(curve: Curve, Q: Point, msg: bytes, sig: Tuple[int, int], k: int) -> Optional[int]:
    r, s = sig
    if not (1 <= r < curve.n and 1 <= s < curve.n) or not (1 <= k < curve.n):
        return None
    z = hash_to_int(curve, msg) % curve.n
    d = (s * k - z) % curve.n * pow(r, -1, curve.n) % curve.n
    if d == 0:
        return None
    return d if mul(curve, d, curve.G) == Q else None


# ---------------------------------------------------------------------------
# Scheme D: deterministic, one-signature, stateless
# ---------------------------------------------------------------------------

def sign_deterministic(curve: Curve, d: int, A: Point, msg: bytes) -> Tuple[int, int]:
    _check_scalar(curve, d)
    if A is None or not is_on_curve(curve, A) or mul(curve, curve.n, A) is not None:
        raise ValueError("invalid escrow public key")
    S = mul(curve, d, A)
    if S is None:
        raise ValueError("degenerate shared point")
    z = _zbytes(curve, msg)
    encS = compress(S, curve.xbytes)
    for counter in range(MAX_COUNTER):
        k = derive_scalar(curve, A, TAG_D, [z, encS], counter)
        try:
            return sign_with_k(curve, d, msg, k)
        except RetryNonce:
            continue
    raise RuntimeError("nonce derivation exhausted")


def extract_deterministic(
    curve: Curve,
    A: Point,
    Q: Point,
    msg: bytes,
    sig: Tuple[int, int],
    shares: Sequence[int],
    ids: Sequence[int],
) -> Optional[int]:
    S = combine_point(curve, Q, shares, ids)
    if S is None:
        return None
    z = _zbytes(curve, msg)
    encS = compress(S, curve.xbytes)
    r, s = sig
    if not (1 <= r < curve.n and 1 <= s < curve.n):
        return None
    for counter in range(MAX_COUNTER):
        k = derive_scalar(curve, A, TAG_D, [z, encS], counter)
        R = mul(curve, k, curve.G)
        if R is not None and R[0] % curve.n == r:
            d = _recover_d_from_k(curve, Q, msg, sig, k)
            if d is not None:
                return d
    return None


# ---------------------------------------------------------------------------
# Scheme R: randomized, chained, stateful
# ---------------------------------------------------------------------------

class ChainedSigner:
    """Stateful signer.

    State is the pair (R_prev, S1_prev) = ([c]G, [c]A) for the previous
    nonce c.  The scalar c is discarded after signing; the next nonce depends
    on the pair and on the static per-key point S2 = [d]A.
    """

    def __init__(self, curve: Curve, d: int, A: Point, state: Optional[Tuple[Point, Point]] = None):
        _check_scalar(curve, d)
        if A is None or not is_on_curve(curve, A) or mul(curve, curve.n, A) is not None:
            raise ValueError("invalid escrow public key")
        if state is not None:
            if not (isinstance(state, tuple) and len(state) == 2):
                raise ValueError("state must be (R_prev, S1_prev)")
            Rprev, S1prev = state
            if Rprev is None or S1prev is None or not is_on_curve(curve, Rprev) or not is_on_curve(curve, S1prev):
                raise ValueError("invalid chaining state")
        self.curve = curve
        self.d = d
        self.A = A
        self.state = state
        self._S2 = mul(curve, d, A)
        if self._S2 is None:
            raise ValueError("degenerate shared point")

    def sign(self, msg: bytes, first_nonce: Optional[int] = None) -> Tuple[int, int]:
        curve = self.curve
        if self.state is None:
            if first_nonce is not None:
                _check_scalar(curve, first_nonce)
                sig = sign_with_k(curve, self.d, msg, first_nonce)
                self.state = (mul(curve, first_nonce, curve.G), mul(curve, first_nonce, self.A))
                return sig
            for _ in range(MAX_COUNTER):
                k = random_scalar(curve)
                try:
                    sig = sign_with_k(curve, self.d, msg, k)
                except RetryNonce:
                    continue
                self.state = (mul(curve, k, curve.G), mul(curve, k, self.A))
                return sig
            raise RuntimeError("could not sample first nonce")

        Rprev, S1 = self.state
        if Rprev is None or S1 is None:
            raise ValueError("degenerate chaining state")
        z = _zbytes(curve, msg)
        items = [
            z,
            compress(Rprev, curve.xbytes),
            compress(S1, curve.xbytes),
            compress(self._S2, curve.xbytes),
        ]
        for counter in range(MAX_COUNTER):
            k = derive_scalar(curve, self.A, TAG_R, items, counter)
            try:
                sig = sign_with_k(curve, self.d, msg, k)
            except RetryNonce:
                continue
            self.state = (mul(curve, k, curve.G), mul(curve, k, self.A))
            return sig
        raise RuntimeError("nonce derivation exhausted")


def extract_chained(
    curve: Curve,
    A: Point,
    Q: Point,
    prev_msg: bytes,
    prev_sig: Tuple[int, int],
    msg: bytes,
    sig: Tuple[int, int],
    shares: Sequence[int],
    ids: Sequence[int],
) -> Optional[int]:
    """Recover d from two consecutive signatures of Scheme R.

    prev_msg is accepted for API symmetry with the transcript; only prev_sig.r
    is needed to lift the previous ephemeral point R_prev.
    """
    del prev_msg
    S2 = combine_point(curve, Q, shares, ids)
    if S2 is None:
        return None
    r_prev, s_prev = prev_sig
    if not (1 <= r_prev < curve.n and 1 <= s_prev < curve.n):
        return None
    r, s = sig
    if not (1 <= r < curve.n and 1 <= s < curve.n):
        return None
    z = _zbytes(curve, msg)
    for Rprev in lift_x(curve, r_prev):
        S1 = combine_point(curve, Rprev, shares, ids)
        if S1 is None:
            continue
        items = [
            z,
            compress(Rprev, curve.xbytes),
            compress(S1, curve.xbytes),
            compress(S2, curve.xbytes),
        ]
        for counter in range(MAX_COUNTER):
            k = derive_scalar(curve, A, TAG_R, items, counter)
            R = mul(curve, k, curve.G)
            if R is not None and R[0] % curve.n == r:
                d = _recover_d_from_k(curve, Q, msg, sig, k)
                if d is not None:
                    return d
    return None


# ---------------------------------------------------------------------------
# Scheme K: optional key-generation escrow with a public hint R
# ---------------------------------------------------------------------------

def keygen_escrowed(curve: Curve, A: Point, r: Optional[int] = None) -> Tuple[int, Point, Point]:
    """Return (d, Q, R).  Publish Q as the signing key and R as the escrow hint."""
    if A is None or not is_on_curve(curve, A) or mul(curve, curve.n, A) is not None:
        raise ValueError("invalid escrow public key")
    for _ in range(MAX_COUNTER):
        rr = random_scalar(curve) if r is None else r
        _check_scalar(curve, rr)
        R = mul(curve, rr, curve.G)
        S = mul(curve, rr, A)
        if R is None or S is None:
            if r is not None:
                raise ValueError("degenerate hint nonce")
            continue
        d = derive_scalar(curve, A, TAG_K, [compress(R, curve.xbytes), compress(S, curve.xbytes)], 0)
        Q = mul(curve, d, curve.G)
        if Q is not None:
            return d, Q, R
    raise RuntimeError("key generation exhausted")


def extract_keygen(
    curve: Curve,
    A: Point,
    Q: Point,
    R: Point,
    shares: Sequence[int],
    ids: Sequence[int],
) -> Optional[int]:
    if R is None or Q is None:
        return None
    S = combine_point(curve, R, shares, ids)
    if S is None:
        return None
    for counter in range(MAX_COUNTER):
        d = derive_scalar(curve, A, TAG_K, [compress(R, curve.xbytes), compress(S, curve.xbytes)], counter)
        if mul(curve, d, curve.G) == Q:
            return d
    return None
