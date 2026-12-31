from __future__ import annotations

import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from ec_leleaf import (  # noqa: E402
    CURVES,
    WeierstrassAnchorSigner,
    add,
    combine_weierstrass_anchor_point,
    compress,
    decompress,
    extract_weierstrass_anchored,
    is_on_curve,
    lagrange_coefficients,
    mul,
    setup_weierstrass_anchor,
    verify,
)

VECTORS_PATH = os.path.join(ROOT, "vectors", "weierstrass_anchor_vectors.json")


def point(curve, text: str):
    return decompress(curve, bytes.fromhex(text))


class TestWeierstrassAnchor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(VECTORS_PATH, encoding="utf-8") as fh:
            cls.vectors = json.load(fh)

    def each_pair(self):
        for key, vec in self.vectors["pairs"].items():
            with self.subTest(pair=key):
                sign = CURVES[vec["sign_curve"]]
                anchor = CURVES[vec["anchor_curve"]]
                yield key, sign, anchor, vec

    def test_pure_nist_and_mixed_pairs_present(self):
        keys = set(self.vectors["pairs"])
        self.assertIn("P-256->P-384", keys)          # both NIST P-curves
        self.assertIn("P-384->P-521", keys)          # both NIST P-curves
        self.assertIn("P-256->secp256k1", keys)      # NIST signer, SEC 2 anchor
        self.assertIn("secp256k1->P-256", keys)      # SEC 2 signer, NIST anchor
        self.assertIn("secp256k1->secp256k1", keys)  # SEC 2 only

    def test_anchor_threshold_all_subsets(self):
        for key, sign, anchor, vec in self.each_pair():
            data = vec["anchor"]
            ids = data["ids"]
            shares = [int(x, 16) for x in data["shares"]]
            commitments = [point(anchor, x) for x in data["commitments"]]
            U = point(anchor, data["U"])
            self.assertTrue(is_on_curve(anchor, U))

            for i in range(3):
                for j in range(i + 1, 3):
                    sub_ids = [ids[i], ids[j]]
                    lam = lagrange_coefficients(sub_ids, anchor.n)
                    interp_U = None
                    for coeff, C in zip(lam, [commitments[i], commitments[j]]):
                        interp_U = add(anchor, interp_U, mul(anchor, coeff, C))
                    self.assertEqual(interp_U, U)
                    self.assertEqual(combine_weierstrass_anchor_point(anchor, [shares[i], shares[j]], sub_ids, anchor.G), U)

    def test_chained_vectors_and_extraction(self):
        for key, sign, anchor, vec in self.each_pair():
            U = point(anchor, vec["anchor"]["U"])
            Q = point(sign, vec["victim"]["Q"])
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
                self.assertTrue(verify(sign, Q, messages[label], sig), key)

            n0 = int(vec["chained"]["first_nonce"], 16)
            R0 = mul(sign, n0, sign.G)
            self.assertEqual(R0[0] % sign.n, sigs[0][0])
            self.assertEqual(labels[0], labels[2])
            self.assertNotEqual(sigs[0][0], sigs[2][0])

            for prev_idx, cur_idx, sub in vec["chained"]["extract_pairs"]:
                sub_shares = [shares[ids.index(i)] for i in sub]
                got = extract_weierstrass_anchored(
                    sign,
                    anchor,
                    U,
                    Q,
                    sigs[prev_idx][0],
                    messages[labels[cur_idx]],
                    sigs[cur_idx],
                    sub_shares,
                    sub,
                )
                self.assertEqual(got, d, key)

            # Non-consecutive pair (0,2) fails.
            sub = [1, 2]
            self.assertIsNone(
                extract_weierstrass_anchored(
                    sign,
                    anchor,
                    U,
                    Q,
                    sigs[0][0],
                    messages[labels[2]],
                    sigs[2],
                    [shares[ids.index(i)] for i in sub],
                    sub,
                )
            )
            # One share is insufficient.
            self.assertIsNone(
                extract_weierstrass_anchored(
                    sign,
                    anchor,
                    U,
                    Q,
                    sigs[0][0],
                    messages[labels[1]],
                    sigs[1],
                    [shares[ids.index(1)]],
                    [1],
                )
            )

    def test_public_state_rollback_for_nist_pair(self):
        key = "P-256->P-384"
        sign = CURVES["P-256"]
        anchor = CURVES["P-384"]
        vec = self.vectors["pairs"][key]
        U = point(anchor, vec["anchor"]["U"])
        Q = point(sign, vec["victim"]["Q"])
        d = int(vec["victim"]["d"], 16)
        ids = vec["anchor"]["ids"]
        shares = [int(x, 16) for x in vec["anchor"]["shares"]]

        a1 = WeierstrassAnchorSigner(sign, d, anchor, U, state_r=12345).sign(b"rollback A")
        a2 = WeierstrassAnchorSigner(sign, d, anchor, U, state_r=12345).sign(b"rollback B")
        self.assertTrue(verify(sign, Q, b"rollback A", a1))
        self.assertTrue(verify(sign, Q, b"rollback B", a2))
        self.assertNotEqual(a1[0], a2[0])
        sub = [1, 2]
        sub_shares = [shares[ids.index(i)] for i in sub]
        self.assertEqual(extract_weierstrass_anchored(sign, anchor, U, Q, 12345, b"rollback A", a1, sub_shares, sub), d)
        self.assertEqual(extract_weierstrass_anchored(sign, anchor, U, Q, 12345, b"rollback B", a2, sub_shares, sub), d)

    def test_invalid_inputs(self):
        sign = CURVES["P-256"]
        anchor = CURVES["P-384"]
        with self.assertRaises(ValueError):
            WeierstrassAnchorSigner(sign, 123, anchor, None)
        with self.assertRaises(ValueError):
            setup_weierstrass_anchor(anchor, [0, 1], [1, 2])
        with self.assertRaises(ValueError):
            lagrange_coefficients([1, 1], anchor.n)


if __name__ == "__main__":
    unittest.main()
