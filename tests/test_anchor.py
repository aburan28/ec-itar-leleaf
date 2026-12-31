from __future__ import annotations

import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from ec_leleaf import (  # noqa: E402
    CURVES,
    NistAnchorSigner,
    add,
    combine_anchor_point,
    compress,
    decompress,
    ed25519 as ed,
    extract_nist_anchored,
    extract_shadow,
    is_on_curve,
    lagrange_coefficients,
    mul,
    setup_anchor,
    shadow_public,
    sign_shadow_deterministic,
    verify,
)

VECTORS_PATH = os.path.join(ROOT, "vectors", "nist_anchor_vectors.json")


def nist_point(curve, text: str):
    return decompress(curve, bytes.fromhex(text))


class TestNistAnchor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(VECTORS_PATH, encoding="utf-8") as fh:
            cls.vectors = json.load(fh)

    def each_curve(self):
        for name, curve in CURVES.items():
            with self.subTest(curve=name):
                yield name, curve, self.vectors["curves"][name]

    def test_ed25519_anchor_group(self):
        self.assertEqual(ed.compress(ed.B).hex(), "58" + "66" * 31)
        self.assertIsNone(ed.mul(ed.L, ed.B))
        self.assertTrue(ed.is_on_curve(ed.B))
        self.assertEqual(ed.decompress(ed.compress(ed.B)), ed.B)
        self.assertEqual(ed.mul(2, ed.B), ed.add(ed.B, ed.B))
        self.assertEqual(ed.mul(1, ed.B), ed.B)
        self.assertTrue(ed.is_on_curve(ed.IDENTITY))

    def test_anchor_threshold_all_subsets(self):
        for name, curve, vec in self.each_curve():
            anchor = vec["anchor"]
            ids = anchor["ids"]
            shares = [int(x, 16) for x in anchor["shares"]]
            commitments = [ed.decompress(bytes.fromhex(x)) for x in anchor["commitments"]]
            U = ed.decompress(bytes.fromhex(anchor["U"]))
            self.assertNotEqual(U, ed.IDENTITY)
            self.assertTrue(ed.is_on_curve(U))

            for i in range(3):
                for j in range(i + 1, 3):
                    sub_ids = [ids[i], ids[j]]
                    lam = lagrange_coefficients(sub_ids, ed.L)
                    interp_U = None
                    for coeff, C in zip(lam, [commitments[i], commitments[j]]):
                        interp_U = ed.add(interp_U, ed.mul(coeff, C))
                    self.assertEqual(interp_U, U)
                    self.assertEqual(combine_anchor_point([shares[i], shares[j]], sub_ids, ed.B), U)

            with self.assertRaises(ValueError):
                lagrange_coefficients([1, 1], ed.L)

    def test_chained_anchor_scheme_vectors(self):
        for name, curve, vec in self.each_curve():
            U = ed.decompress(bytes.fromhex(vec["anchor"]["U"]))
            Q = nist_point(curve, vec["victim"]["Q"])
            d = int(vec["victim"]["d"], 16)
            ids = vec["anchor"]["ids"]
            shares = [int(x, 16) for x in vec["anchor"]["shares"]]
            messages = {
                "m0": bytes.fromhex(vec["messages"]["m0"]),
                "m1": bytes.fromhex(vec["messages"]["m1"]),
            }
            sigs = [
                (int(s["r"], 16), int(s["s"], 16))
                for s in vec["chained"]["signatures"]
            ]
            labels = [s["message"] for s in vec["chained"]["signatures"]]

            for label, sig in zip(labels, sigs):
                self.assertTrue(verify(curve, Q, messages[label], sig), name)

            # First signature is the fresh-nonce signature.
            n0 = int(vec["chained"]["first_nonce"], 16)
            R0 = mul(curve, n0, curve.G)
            self.assertEqual(R0[0] % curve.n, sigs[0][0])
            self.assertEqual(labels[0], labels[2])
            self.assertNotEqual(sigs[0][0], sigs[2][0])

            for prev_idx, cur_idx, sub in vec["chained"]["extract_pairs"]:
                sub_shares = [shares[ids.index(i)] for i in sub]
                got = extract_nist_anchored(
                    curve,
                    U,
                    Q,
                    sigs[prev_idx][0],
                    messages[labels[cur_idx]],
                    sigs[cur_idx],
                    sub_shares,
                    sub,
                )
                self.assertEqual(got, d, name)

            # Non-consecutive pair (0,2) must fail.
            sub = [1, 2]
            self.assertIsNone(
                extract_nist_anchored(
                    curve,
                    U,
                    Q,
                    sigs[0][0],
                    messages[labels[2]],
                    sigs[2],
                    [shares[ids.index(i)] for i in sub],
                    sub,
                )
            )
            # One share is not enough.
            self.assertIsNone(
                extract_nist_anchored(
                    curve,
                    U,
                    Q,
                    sigs[0][0],
                    messages[labels[1]],
                    sigs[1],
                    [shares[ids.index(1)]],
                    [1],
                )
            )

    def test_shadow_one_signature_vectors(self):
        for name, curve, vec in self.each_curve():
            U = ed.decompress(bytes.fromhex(vec["anchor"]["U"]))
            Q = nist_point(curve, vec["victim"]["Q"])
            d = int(vec["victim"]["d"], 16)
            ids = vec["anchor"]["ids"]
            shares = [int(x, 16) for x in vec["anchor"]["shares"]]
            m0 = bytes.fromhex(vec["messages"]["m0"])
            m1 = bytes.fromhex(vec["messages"]["m1"])
            RQ = ed.decompress(bytes.fromhex(vec["shadow"]["RQ"]))
            self.assertEqual(RQ, shadow_public(d))
            sig = vec["shadow"]["signature"]
            sig = (int(sig["r"], 16), int(sig["s"], 16))
            self.assertTrue(verify(curve, Q, m0, sig), name)
            self.assertFalse(verify(curve, Q, m1, sig), name)
            sub = vec["shadow"]["extract_ids"]
            sub_shares = [shares[ids.index(i)] for i in sub]
            self.assertEqual(extract_shadow(curve, U, Q, RQ, m0, sig, sub_shares, sub), d, name)
            self.assertIsNone(extract_shadow(curve, U, Q, RQ, m1, sig, sub_shares, sub))
            # A different shadow point fails.
            self.assertIsNone(extract_shadow(curve, U, Q, ed.mul(2, ed.B), m0, sig, sub_shares, sub))

    def test_public_state_rollback_is_benign(self):
        name = "P-256"
        curve = CURVES[name]
        vec = self.vectors["curves"][name]
        U = ed.decompress(bytes.fromhex(vec["anchor"]["U"]))
        Q = nist_point(curve, vec["victim"]["Q"])
        d = int(vec["victim"]["d"], 16)
        ids = vec["anchor"]["ids"]
        shares = [int(x, 16) for x in vec["anchor"]["shares"]]

        signer = NistAnchorSigner(curve, d, U, state_r=12345)
        a1 = signer.sign(b"rollback message A")
        # Simulate a rollback: same public r state, different message.
        signer2 = NistAnchorSigner(curve, d, U, state_r=12345)
        a2 = signer2.sign(b"rollback message B")
        self.assertTrue(verify(curve, Q, b"rollback message A", a1))
        self.assertTrue(verify(curve, Q, b"rollback message B", a2))
        self.assertNotEqual(a1[0], a2[0])
        sub = [1, 2]
        sub_shares = [shares[ids.index(i)] for i in sub]
        self.assertEqual(extract_nist_anchored(curve, U, Q, 12345, b"rollback message A", a1, sub_shares, sub), d)
        self.assertEqual(extract_nist_anchored(curve, U, Q, 12345, b"rollback message B", a2, sub_shares, sub), d)

    def test_invalid_anchor_inputs(self):
        curve = CURVES["P-256"]
        d = 12345
        with self.assertRaises(ValueError):
            NistAnchorSigner(curve, d, ed.IDENTITY)
        with self.assertRaises(ValueError):
            sign_shadow_deterministic(curve, d, ed.IDENTITY, b"x")
        with self.assertRaises(ValueError):
            ed.decompress(b"\x00" * 31)
        with self.assertRaises(ValueError):
            ed.decompress(b"\xff" * 32)

    def test_shadow_errors(self):
        curve = CURVES["P-256"]
        ids = [1, 2]
        a, shares, U, _ = setup_anchor([123456789, 987654321], ids)
        d = 77777
        Q = mul(curve, d, curve.G)
        RQ = shadow_public(d)
        sig = sign_shadow_deterministic(curve, d, U, b"x")
        self.assertEqual(extract_shadow(curve, U, Q, RQ, b"x", sig, shares, ids), d)
        self.assertIsNone(extract_shadow(curve, U, Q, ed.IDENTITY, b"x", sig, shares, ids))


if __name__ == "__main__":
    unittest.main()
