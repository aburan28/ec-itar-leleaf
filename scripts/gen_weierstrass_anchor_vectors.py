#!/usr/bin/env python3
"""Generate deterministic vectors for short-Weierstrass anchored escrow pairs."""

from __future__ import annotations

import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from ec_leleaf import (  # noqa: E402
    CURVES,
    WeierstrassAnchorSigner,
    compress,
    extract_weierstrass_anchored,
    mul,
    setup_weierstrass_anchor,
    verify,
)

PAIRS = [
    ("P-256", "P-384"),
    ("P-384", "P-521"),
    ("P-256", "secp256k1"),
    ("secp256k1", "P-256"),
    ("secp256k1", "secp256k1"),
]


def scalar_mod(label: str, modulus: int) -> int:
    raw = hashlib.shake_256(label.encode("ascii")).digest(96)
    return 1 + int.from_bytes(raw, "big") % (modulus - 1)


def hex_scalar(x: int, nbytes: int) -> str:
    return x.to_bytes(nbytes, "big").hex()


def hex_point(curve, P) -> str:
    return compress(P, curve.xbytes).hex()


def build() -> dict:
    out = {"spec": "EC-LEAF Weierstrass-anchor v1", "generated_by": "scripts/gen_weierstrass_anchor_vectors.py", "pairs": {}}
    for sign_name, anchor_name in PAIRS:
        sign = CURVES[sign_name]
        anchor = CURVES[anchor_name]
        key = f"{sign_name}->{anchor_name}"
        ids = [1, 2, 3]
        coeffs = [
            scalar_mod(f"EC-LEAF-W-vector/{key}/anchor-a", anchor.n),
            scalar_mod(f"EC-LEAF-W-vector/{key}/anchor-b", anchor.n),
        ]
        a, shares, U, commitments = setup_weierstrass_anchor(anchor, coeffs, ids)
        d = scalar_mod(f"EC-LEAF-W-vector/{key}/victim-d", sign.n)
        Q = mul(sign, d, sign.G)
        m0 = f"EC-LEAF Weierstrass-anchor v1 | {key} | message 0".encode("ascii")
        m1 = f"EC-LEAF Weierstrass-anchor v1 | {key} | message 1".encode("ascii")
        first_nonce = scalar_mod(f"EC-LEAF-W-vector/{key}/first-nonce", sign.n)

        signer = WeierstrassAnchorSigner(sign, d, anchor, U)
        sigs = [
            signer.sign(m0, first_nonce=first_nonce),
            signer.sign(m1),
            signer.sign(m0),
        ]
        assert all(verify(sign, Q, msg, sig) for msg, sig in zip((m0, m1, m0), sigs))
        assert sigs[0][0] != sigs[2][0]
        assert extract_weierstrass_anchored(sign, anchor, U, Q, sigs[0][0], m1, sigs[1], [shares[0], shares[2]], [1, 3]) == d
        assert extract_weierstrass_anchored(sign, anchor, U, Q, sigs[1][0], m0, sigs[2], [shares[1], shares[2]], [2, 3]) == d
        assert extract_weierstrass_anchored(sign, anchor, U, Q, sigs[0][0], m0, sigs[2], [shares[0], shares[1]], [1, 2]) is None

        out["pairs"][key] = {
            "sign_curve": sign_name,
            "anchor_curve": anchor_name,
            "anchor": {
                "threshold": 2,
                "agencies": 3,
                "ids": ids,
                "shares": [hex_scalar(s, anchor.nbytes) for s in shares],
                "commitments": [hex_point(anchor, C) for C in commitments],
                "U": hex_point(anchor, U),
            },
            "victim": {"d": hex_scalar(d, sign.nbytes), "Q": hex_point(sign, Q)},
            "messages": {"m0": m0.hex(), "m1": m1.hex()},
            "chained": {
                "first_nonce": hex_scalar(first_nonce, sign.nbytes),
                "signatures": [
                    {"message": label, "r": hex_scalar(sig[0], sign.nbytes), "s": hex_scalar(sig[1], sign.nbytes)}
                    for label, sig in zip(("m0", "m1", "m0"), sigs)
                ],
                "extract_pairs": [[0, 1, [1, 3]], [1, 2, [2, 3]]],
                "recovered_d": hex_scalar(d, sign.nbytes),
            },
        }
    return out


if __name__ == "__main__":
    path = os.path.join(ROOT, "vectors", "weierstrass_anchor_vectors.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(build(), fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(f"wrote {path}")
