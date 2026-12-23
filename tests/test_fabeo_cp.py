#!/usr/bin/env python3
"""
FABEO CP-ABE 方案單元測試 (Unit tests for FABEO CP-ABE Scheme)
"""

import unittest
from FABEO.core.pairing_group import PairingGroup
from FABEO.schemes.fabeo_cp import FabeoCP


class TestFabeoCP(unittest.TestCase):
    """驗證 FABEO 密文策略屬性基加密之加解密正確性與未授權阻擋機制。"""

    def setUp(self):
        self.group = PairingGroup()
        self.scheme = FabeoCP(self.group)
        self.mpk, self.msk = self.scheme.setup()

    def test_single_attribute(self):
        """測試單一屬性策略之正確解密與未授權屬性拒絕。"""
        policy = "ATTR1"
        ct, d_enc = self.scheme.encrypt(self.mpk, policy)

        sk_auth = self.scheme.keygen(self.msk, {"ATTR1"})
        d_dec = self.scheme.decrypt(self.mpk, ct, sk_auth)
        self.assertEqual(d_enc, d_dec)

        sk_unauth = self.scheme.keygen(self.msk, {"ATTR2"})
        with self.assertRaises(ValueError):
            self.scheme.decrypt(self.mpk, ct, sk_unauth)

    def test_complex_formula_and_multi_use(self):
        """測試包含巢狀括號與屬性多重複用 (A 重複出現) 的複雜布林策略。"""
        policy = "((A AND B) OR (A AND C)) AND (D OR E)"
        ct, d_enc = self.scheme.encrypt(self.mpk, policy)

        # 滿足集合：{A, B, D}
        sk1 = self.scheme.keygen(self.msk, {"A", "B", "D"})
        self.assertEqual(d_enc, self.scheme.decrypt(self.mpk, ct, sk1))

        # 滿足集合：{A, C, E}
        sk2 = self.scheme.keygen(self.msk, {"A", "C", "E"})
        self.assertEqual(d_enc, self.scheme.decrypt(self.mpk, ct, sk2))

        # 不滿足集合：{B, C, D, E}（缺少 A）
        sk_no_a = self.scheme.keygen(self.msk, {"B", "C", "D", "E"})
        with self.assertRaises(ValueError):
            self.scheme.decrypt(self.mpk, ct, sk_no_a)

        # 不滿足集合：{A, B}（缺少 D 或 E）
        sk_no_de = self.scheme.keygen(self.msk, {"A", "B"})
        with self.assertRaises(ValueError):
            self.scheme.decrypt(self.mpk, ct, sk_no_de)


if __name__ == "__main__":
    unittest.main()
