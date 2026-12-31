#!/usr/bin/env python3
"""Generate deterministic vectors for the NIST-anchored cross-curve scheme."""

from __future__ import annotations

import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from ec_leleaf import (  # noqa: E402
    CURVES,
    NistAnchorSigner,
    compress,
    extract_nist_anchored,
    extract_shadow,
    mul,
    setup_anchor,
    shadow_public,
    sign_shadow_deterministic,
    verify,
)
from ec_leleaf import ed25519 as ed  # noqa: E402


def scalar_mod(label: str, modulus: int) -> int:
    raw = hashlib.shake_256(label.encode("ascii")).digest(96)
    return 1 + int.from_bytes(raw, "big") % (modulus - 1)


def hex_int(x: int, nbytes: int) -> str:
    return x.to_bytes(nbytes, "big").hex()


def hex_nist_point(curve, P) -> str:
    return compress(P, curve.xbytes).hex()


def build() -> dict:
    out = {
        "spec": "EC-LEAF NIST-anchor v1",
        "generated_by": "scripts/gen_anchor_vectors.py",
        "anchor_curve": {
            "id": "Ed25519",
            "base_point": ed.compress(ed.B).hex(),
            "order": hex_int(ed.L, 32),
        },
        "curves": {},
    }
    for name, curve in CURVES.items():
        ids = [1, 2, 3]
        coeffs = [
            scalar_mod(f"EC-LEAF-NIST-v1-vector/{name}/anchor-a", ed.L),
            scalar_mod(f"EC-LEAF-NIST-v1-vector/{name}/anchor-b", ed.L),
        ]
        a, shares, U, commitments = setup_anchor(coeffs, ids)
        d = scalar_mod(f"EC-LEAF-NIST-v1-vector/{name}/victim-d", curve.n)
        Q = mul(curve, d, curve.G)
        m0 = f"EC-LEAF NIST-anchor v1 | {name} | message 0".encode("ascii")
        m1 = f"EC-LEAF NIST-anchor v1 | {name} | message 1".encode("ascii")
        first_nonce = scalar_mod(f"EC-LEAF-NIST-v1-vector/{name}/first-nonce", curve.n)

        signer = NistAnchorSigner(curve, d, U)
        sigs = [
            signer.sign(m0, first_nonce=first_nonce),
            signer.sign(m1),
            signer.sign(m0),
        ]
        assert all(verify(curve, Q, msg, sig) for msg, sig in zip((m0, m1, m0), sigs))
        assert sigs[0][0] != sigs[2][0]
        assert extract_nist_anchored(curve, U, Q, sigs[0][0], m1, sigs[1], [shares[0], shares[2]], [1, 3]) == d
        assert extract_nist_anchored(curve, U, Q, sigs[1][0], m0, sigs[2], [shares[1], shares[2]], [2, 3]) == d
        assert extract_nist_anchored(curve, U, Q, sigs[0][0], m0, sigs[2], [shares[0], shares[1]], [1, 2]) is None

        RQ = shadow_public(d)
        sig_shadow = sign_shadow_deterministic(curve, d, U, m0)
        assert verify(curve, Q, m0, sig_shadow)
        assert extract_shadow(curve, U, Q, RQ, m0, sig_shadow, [shares[0], shares[1]], [1, 2]) == d
        assert extract_shadow(curve, U, Q, RQ, m1, sig_shadow, [shares[0], shares[1]], [1, 2]) is None

        out["curves"][name] = {
            "anchor": {
                "threshold": 2,
                "agencies": 3,
                "ids": ids,
                "shares": [hex_int(s, 32) for s in shares],
                "commitments": [ed.compress(C).hex() for C in commitments],
                "U": ed.compress(U).hex(),
            },
            "victim": {"d": hex_int(d, curve.nbytes), "Q": hex_nist_point(curve, Q)},
            "messages": {"m0": m0.hex(), "m1": m1.hex()},
            "chained": {
                "first_nonce": hex_int(first_nonce, curve.nbytes),
                "signatures": [
                    {"message": label, "r": hex_int(sig[0], curve.nbytes), "s": hex_int(sig[1], curve.nbytes)}
                    for label, sig in zip(("m0", "m1", "m0"), sigs)
                ],
                "extract_pairs": [[0, 1, [1, 3]], [1, 2, [2, 3]]],
                "recovered_d": hex_int(d, curve.nbytes),
            },
            "shadow": {
                "RQ": ed.compress(RQ).hex(),
                "signature": {"r": hex_int(sig_shadow[0], curve.nbytes), "s": hex_int(sig_shadow[1], curve.nbytes)},
                "extract_ids": [1, 2],
                "recovered_d": hex_int(d, curve.nbytes),
            },
        }
    return out


if __name__ == "__main__":
    path = os.path.join(ROOT, "vectors", "nist_anchor_vectors.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(build(), fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(f"wrote {path}")
