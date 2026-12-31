from __future__ import annotations

import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from ec_leleaf import (  # noqa: E402
    CURVES,
    ChainedSigner,
    add,
    combine_point,
    combine_scalar,
    compress,
    decompress,
    extract_chained,
    extract_deterministic,
    extract_keygen,
    is_on_curve,
    lagrange_coefficients,
    lift_x,
    mul,
    sign_deterministic,
    sign_with_k,
    verify,
)

VECTORS_PATH = os.path.join(ROOT, "vectors", "vectors.json")


def scalar(curve, text: str) -> int:
    return int(text, 16)


def point(curve, text: str):
    return decompress(curve, bytes.fromhex(text))


class TestECLeaf(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(VECTORS_PATH, encoding="utf-8") as fh:
            cls.vectors = json.load(fh)

    def each_curve(self):
        for name, curve in CURVES.items():
            with self.subTest(curve=name):
                yield name, curve, self.vectors["curves"][name]

    def test_curve_parameters_and_encodings(self):
        for name, curve, _ in self.each_curve():
            self.assertTrue(is_on_curve(curve, curve.G))
            self.assertIsNone(mul(curve, curve.n, curve.G))
            self.assertIsNotNone(mul(curve, curve.n - 1, curve.G))
            enc = compress(curve.G, curve.xbytes)
            self.assertEqual(decompress(curve, enc), curve.G)
            self.assertEqual(len(enc), curve.xbytes + 1)

    def test_threshold_interpolation_all_subsets(self):
        for name, curve, vec in self.each_curve():
            esc = vec["escrow"]
            ids = esc["ids"]
            shares = [scalar(curve, x) for x in esc["shares"]]
            commitments = [point(curve, x) for x in esc["commitments"]]
            A = point(curve, esc["A"])
            self.assertTrue(all(is_on_curve(curve, C) for C in commitments))

            t = esc["threshold"]
            k = esc["agencies"]
            self.assertEqual(t, 2)
            self.assertEqual(k, 3)
            # Every t-subset reconstructs both a and A.
            expected_a = combine_scalar(shares, ids, curve.n)
            for i in range(k):
                for j in range(i + 1, k):
                    sub_ids = [ids[i], ids[j]]
                    sub_shares = [shares[i], shares[j]]
                    coeffs = lagrange_coefficients(sub_ids, curve.n)
                    sub_commitments = [commitments[i], commitments[j]]
                    interp_A = None
                    for lam, C in zip(coeffs, sub_commitments):
                        interp_A = add(curve, interp_A, mul(curve, lam, C))
                    self.assertEqual(interp_A, A)
                    self.assertEqual(combine_point(curve, curve.G, sub_shares, sub_ids), A)
                    self.assertEqual(combine_scalar(sub_shares, sub_ids, curve.n), expected_a)

            # Fewer than t shares do not reconstruct A.
            coeffs1 = lagrange_coefficients([ids[0]], curve.n)
            self.assertEqual(coeffs1, [1])
            self.assertNotEqual(combine_scalar([shares[0]], [ids[0]], curve.n), expected_a)

    def test_deterministic_scheme_from_vectors(self):
        for name, curve, vec in self.each_curve():
            A = point(curve, vec["escrow"]["A"])
            d = scalar(curve, vec["victim"]["d"])
            Q = point(curve, vec["victim"]["Q"])
            m0 = bytes.fromhex(vec["messages"]["m0"])
            m1 = bytes.fromhex(vec["messages"]["m1"])
            shares = [scalar(curve, x) for x in vec["escrow"]["shares"]]
            ids = vec["escrow"]["ids"]

            sig = vec["deterministic"]["signature"]
            sig = (scalar(curve, sig["r"]), scalar(curve, sig["s"]))
            repeat = vec["deterministic"]["signature_repeat"]
            repeat = (scalar(curve, repeat["r"]), scalar(curve, repeat["s"]))

            self.assertEqual(sig, repeat)
            self.assertTrue(verify(curve, Q, m0, sig))
            self.assertFalse(verify(curve, Q, m1, sig))
            self.assertFalse(verify(curve, Q, m0, (sig[0], (sig[1] + 1) % curve.n)))

            # Extraction with the vector's 2-of-3 subset.
            sub_ids = vec["deterministic"]["extract_ids"]
            sub_shares = [shares[ids.index(i)] for i in sub_ids]
            recovered = extract_deterministic(curve, A, Q, m0, sig, sub_shares, sub_ids)
            self.assertEqual(recovered, d)
            self.assertEqual(f"{recovered:0{curve.nbytes * 2}x}", vec["deterministic"]["recovered_d"])

            # Every other 2-subset works too.
            for sub in ([1, 2], [1, 3], [2, 3]):
                if sub == sub_ids:
                    continue
                got = extract_deterministic(curve, A, Q, m0, sig, [shares[ids.index(i)] for i in sub], sub)
                self.assertEqual(got, d)

            # Wrong message does not produce the key.
            self.assertIsNone(extract_deterministic(curve, A, Q, m1, sig, sub_shares, sub_ids))

    def test_chained_scheme_from_vectors(self):
        for name, curve, vec in self.each_curve():
            A = point(curve, vec["escrow"]["A"])
            d = scalar(curve, vec["victim"]["d"])
            Q = point(curve, vec["victim"]["Q"])
            ids = vec["escrow"]["ids"]
            shares = [scalar(curve, x) for x in vec["escrow"]["shares"]]
            messages = {
                "m0": bytes.fromhex(vec["messages"]["m0"]),
                "m1": bytes.fromhex(vec["messages"]["m1"]),
            }
            sigs = [
                (scalar(curve, s["r"]), scalar(curve, s["s"]))
                for s in vec["chained"]["signatures"]
            ]
            labels = [s["message"] for s in vec["chained"]["signatures"]]

            for label, sig in zip(labels, sigs):
                self.assertTrue(verify(curve, Q, messages[label], sig))

            # First nonce is the supplied nonce; lift_x recovers R_0 and -R_0.
            n0 = scalar(curve, vec["chained"]["first_nonce"])
            R0 = mul(curve, n0, curve.G)
            self.assertEqual(R0[0] % curve.n, sigs[0][0])
            lifted = lift_x(curve, sigs[0][0])
            self.assertIn(R0, lifted)
            self.assertIn((R0[0], (-R0[1]) % curve.p), lifted)

            # Repeated message m0 gets a fresh r in the chained mode.
            self.assertEqual(labels[0], labels[2])
            self.assertNotEqual(sigs[0][0], sigs[2][0])

            for prev_idx, cur_idx, sub in vec["chained"]["extract_pairs"]:
                sub_shares = [shares[ids.index(i)] for i in sub]
                got = extract_chained(
                    curve,
                    A,
                    Q,
                    messages[labels[prev_idx]],
                    sigs[prev_idx],
                    messages[labels[cur_idx]],
                    sigs[cur_idx],
                    sub_shares,
                    sub,
                )
                self.assertEqual(got, d)

            # Non-consecutive pair (0,2) must not recover the key.
            sub = [1, 2]
            self.assertIsNone(
                extract_chained(
                    curve,
                    A,
                    Q,
                    messages["m0"],
                    sigs[0],
                    messages["m0"],
                    sigs[2],
                    [shares[ids.index(i)] for i in sub],
                    sub,
                )
            )

    def test_chained_signer_state_and_recovery(self):
        for name, curve, vec in self.each_curve():
            A = point(curve, vec["escrow"]["A"])
            d = scalar(curve, vec["victim"]["d"])
            Q = point(curve, vec["victim"]["Q"])
            ids = vec["escrow"]["ids"]
            shares = [scalar(curve, x) for x in vec["escrow"]["shares"]]
            sub = [1, 2]
            sub_shares = [shares[ids.index(i)] for i in sub]
            signer = ChainedSigner(curve, d, A)
            n0 = scalar(curve, vec["chained"]["first_nonce"])
            s0 = signer.sign(b"state test 0", first_nonce=n0)
            self.assertEqual(signer.state, (mul(curve, n0, curve.G), mul(curve, n0, A)))
            s1 = signer.sign(b"state test 1")
            self.assertEqual(verify(curve, Q, b"state test 1", s1), True)
            # The state holds the previous nonce's public points, not the scalar.
            from ec_leleaf import hash_to_int

            z = hash_to_int(curve, b"state test 1") % curve.n
            k1 = (z + d * s1[0]) % curve.n * pow(s1[1], -1, curve.n) % curve.n
            self.assertEqual(signer.state, (mul(curve, k1, curve.G), mul(curve, k1, A)))
            self.assertEqual(extract_chained(curve, A, Q, b"state test 0", s0, b"state test 1", s1, sub_shares, sub), d)

    def test_keygen_scheme_from_vectors(self):
        for name, curve, vec in self.each_curve():
            A = point(curve, vec["escrow"]["A"])
            ids = vec["escrow"]["ids"]
            shares = [scalar(curve, x) for x in vec["escrow"]["shares"]]
            kg = vec["keygen"]
            Q = point(curve, kg["Q"])
            R = point(curve, kg["R"])
            d = scalar(curve, kg["d"])
            self.assertTrue(is_on_curve(curve, Q))
            self.assertTrue(is_on_curve(curve, R))
            self.assertEqual(mul(curve, d, curve.G), Q)
            sub = kg["extract_ids"]
            got = extract_keygen(curve, A, Q, R, [shares[ids.index(i)] for i in sub], sub)
            self.assertEqual(got, d)
            self.assertEqual(f"{got:0{curve.nbytes * 2}x}", kg["recovered_d"])
            # A different hint point fails.
            self.assertIsNone(extract_keygen(curve, A, Q, mul(curve, 2, R), [shares[ids.index(i)] for i in sub], sub))

    def test_duplicate_r_branch(self):
        """Exercise lift_x on an r where both r and r+n are valid x-coordinates."""
        for name, curve, _ in self.each_curve():
            found = None
            for r in range(1, 5000):
                if r + curve.n >= curve.p:
                    break
                if len(lift_x(curve, r)) == 4:
                    found = r
                    break
            self.assertIsNotNone(found, f"no four-root r found for {name}")
            pts = lift_x(curve, found)
            self.assertEqual(len(pts), 4)
            self.assertEqual(len({p[0] for p in pts}), 2)

    def test_invalid_inputs(self):
        curve = CURVES["secp256k1"]
        d = 123456789
        Q = mul(curve, d, curve.G)
        with self.assertRaises(ValueError):
            sign_with_k(curve, d, b"x", 0)
        with self.assertRaises(ValueError):
            sign_with_k(curve, 0, b"x", 1)
        with self.assertRaises(ValueError):
            decompress(curve, b"\x04" + b"\x00" * 32)
        with self.assertRaises(ValueError):
            lagrange_coefficients([1, 1], curve.n)
        sig = sign_with_k(curve, d, b"msg", 7)
        self.assertTrue(verify(curve, Q, b"msg", sig))
        self.assertFalse(verify(curve, Q, b"msg", (sig[0], 0)))
        self.assertFalse(verify(curve, Q, b"msg", (0, sig[1])))
        self.assertFalse(verify(curve, None, b"msg", sig))

    def test_randomized_signing_loop_smoke(self):
        for name, curve, vec in self.each_curve():
            A = point(curve, vec["escrow"]["A"])
            d = scalar(curve, vec["victim"]["d"])
            Q = point(curve, vec["victim"]["Q"])
            signer = ChainedSigner(curve, d, A)
            sigs = []
            msgs = []
            for i in range(3):
                msg = f"random smoke {name} {i}".encode()
                sig = signer.sign(msg)
                self.assertTrue(verify(curve, Q, msg, sig))
                sigs.append(sig)
                msgs.append(msg)
            ids = vec["escrow"]["ids"]
            shares = [scalar(curve, x) for x in vec["escrow"]["shares"]]
            sub = [1, 2]
            got = extract_chained(curve, A, Q, msgs[1], sigs[1], msgs[2], sigs[2], [shares[ids.index(i)] for i in sub], sub)
            self.assertEqual(got, d)


if __name__ == "__main__":
    unittest.main()
