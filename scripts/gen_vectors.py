#!/usr/bin/env python3
"""Generate deterministic EC-LEAF test vectors for all four curves."""

from __future__ import annotations

import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from ec_leleaf import (  # noqa: E402
    CURVES,
    ChainedSigner,
    compress,
    extract_chained,
    extract_deterministic,
    extract_keygen,
    keygen_escrowed,
    mul,
    setup_threshold,
    sign_deterministic,
    verify,
)


def scalar(curve, label: str) -> int:
    raw = hashlib.shake_256(f"EC-LEAF-v1-vector/{curve.id}/{label}".encode("ascii")).digest(96)
    return 1 + int.from_bytes(raw, "big") % (curve.n - 1)


def hex_scalar(curve, x: int) -> str:
    return x.to_bytes(curve.nbytes, "big").hex()


def hex_point(curve, P) -> str:
    return compress(P, curve.xbytes).hex()


def build() -> dict:
    out = {"spec": "EC-LEAF v1", "generated_by": "scripts/gen_vectors.py", "curves": {}}
    for name, curve in CURVES.items():
        ids = [1, 2, 3]
        coeffs = [scalar(curve, "escrow-a"), scalar(curve, "escrow-b")]
        a, shares, A, commitments = setup_threshold(curve, coeffs, ids)
        victim_d = scalar(curve, "victim-d")
        Q = mul(curve, victim_d, curve.G)
        m0 = f"EC-LEAF v1 vector | {name} | message 0".encode("ascii")
        m1 = f"EC-LEAF v1 vector | {name} | message 1".encode("ascii")

        sig_d = sign_deterministic(curve, victim_d, A, m0)
        sig_d2 = sign_deterministic(curve, victim_d, A, m0)
        assert sig_d == sig_d2 and verify(curve, Q, m0, sig_d)
        assert extract_deterministic(curve, A, Q, m0, sig_d, [shares[1], shares[2]], [2, 3]) == victim_d

        signer = ChainedSigner(curve, victim_d, A)
        first_nonce = scalar(curve, "first-nonce")
        r_sigs = [
            signer.sign(m0, first_nonce=first_nonce),
            signer.sign(m1),
            signer.sign(m0),
        ]
        assert all(verify(curve, Q, msg, sig) for msg, sig in zip((m0, m1, m0), r_sigs))
        assert r_sigs[0][0] != r_sigs[2][0]
        assert extract_chained(curve, A, Q, m0, r_sigs[0], m1, r_sigs[1], [shares[0], shares[2]], [1, 3]) == victim_d
        assert extract_chained(curve, A, Q, m1, r_sigs[1], m0, r_sigs[2], [shares[1], shares[2]], [2, 3]) == victim_d

        kr = scalar(curve, "keygen-nonce")
        kd, kQ, kR = keygen_escrowed(curve, A, kr)
        assert kQ == mul(curve, kd, curve.G)
        assert extract_keygen(curve, A, kQ, kR, [shares[0], shares[1]], [1, 2]) == kd

        out["curves"][name] = {
            "escrow": {
                "threshold": 2,
                "agencies": 3,
                "ids": ids,
                "shares": [hex_scalar(curve, s) for s in shares],
                "commitments": [hex_point(curve, C) for C in commitments],
                "A": hex_point(curve, A),
            },
            "victim": {"d": hex_scalar(curve, victim_d), "Q": hex_point(curve, Q)},
            "messages": {"m0": m0.hex(), "m1": m1.hex()},
            "deterministic": {
                "signature": {"r": hex_scalar(curve, sig_d[0]), "s": hex_scalar(curve, sig_d[1])},
                "signature_repeat": {"r": hex_scalar(curve, sig_d2[0]), "s": hex_scalar(curve, sig_d2[1])},
                "extract_ids": [2, 3],
                "recovered_d": hex_scalar(curve, victim_d),
            },
            "chained": {
                "first_nonce": hex_scalar(curve, first_nonce),
                "signatures": [
                    {"message": label, "r": hex_scalar(curve, sig[0]), "s": hex_scalar(curve, sig[1])}
                    for label, sig in zip(("m0", "m1", "m0"), r_sigs)
                ],
                "extract_pairs": [[0, 1, [1, 3]], [1, 2, [2, 3]]],
                "recovered_d": hex_scalar(curve, victim_d),
            },
            "keygen": {
                "hint_nonce": hex_scalar(curve, kr),
                "d": hex_scalar(curve, kd),
                "Q": hex_point(curve, kQ),
                "R": hex_point(curve, kR),
                "extract_ids": [1, 2],
                "recovered_d": hex_scalar(curve, kd),
            },
        }
    return out


if __name__ == "__main__":
    path = os.path.join(ROOT, "vectors", "vectors.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(build(), fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(f"wrote {path}")
