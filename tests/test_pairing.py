#!/usr/bin/env python3
"""
Type-III 非對稱雙線性配對群單元測試 (Unit tests for Type-III Pairing Group)
"""

import unittest
from FABEO.core.pairing_group import PairingGroup, Zp, G1Element, G2Element, GTElement


class TestPairingGroup(unittest.TestCase):
    """驗證雙線性性質、雜湊決定性與元素序列化功能。"""

    def setUp(self):
        self.group = PairingGroup()

    def test_bilinearity(self):
        """測試雙線性等式：e(g1^a, g2^b) == e(g1, g2)^(a*b)。"""
        a = self.group.random()
        b = self.group.random()

        p = self.group.g1 ** a
        q = self.group.g2 ** b

        pair_ab = self.group.pair(p, q)
        base_pair = self.group.pair(self.group.g1, self.group.g2)
        expected = base_pair ** (a * b)

        self.assertEqual(pair_ab, expected)

    def test_hash_to_g1_deterministic(self):
        """測試隨機預言機 hash_to_g1 對相同輸入具有決定性且對不同輸入具區別性。"""
        h1 = self.group.hash_to_g1("USER:ALICE")
        h2 = self.group.hash_to_g1("USER:ALICE")
        h3 = self.group.hash_to_g1("USER:BOB")

        self.assertEqual(h1, h2)
        self.assertNotEqual(h1, h3)

    def test_serialization(self):
        """測試群元素序列化為字典及反序列化還原的一致性。"""
        r = self.group.random()
        g1_elem = self.group.g1 ** r
        d = self.group.serialize_element(g1_elem)
        recovered = self.group.deserialize_element(d)
        self.assertEqual(g1_elem, recovered)


if __name__ == "__main__":
    unittest.main()
