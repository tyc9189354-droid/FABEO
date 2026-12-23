#!/usr/bin/env python3
"""
FABEO KP-ABE 方案單元測試 (Unit tests for FABEO KP-ABE Scheme)
"""

import unittest
from FABEO.core.pairing_group import PairingGroup
from FABEO.schemes.fabeo_kp import FabeoKP


class TestFabeoKP(unittest.TestCase):
    """驗證 FABEO 金鑰策略屬性基加密之加解密正確性與屬性多重複用支援。"""

    def setUp(self):
        self.group = PairingGroup()
        self.scheme = FabeoKP(self.group)
        self.mpk, self.msk = self.scheme.setup()

    def test_single_attribute(self):
        """測試單一屬性金鑰策略之加密與解密。"""
        sk = self.scheme.keygen(self.msk, "ATTR1")

        ct_auth, d_enc = self.scheme.encrypt(self.mpk, {"ATTR1"})
        d_dec = self.scheme.decrypt(self.mpk, ct_auth, sk)
        self.assertEqual(d_enc, d_dec)

        ct_unauth, _ = self.scheme.encrypt(self.mpk, {"ATTR2"})
        with self.assertRaises(ValueError):
            self.scheme.decrypt(self.mpk, ct_unauth, sk)

    def test_multi_use_key_policy(self):
        """測試私鑰策略含屬性複用 (A 出現兩次) 時的正確解密與拒絕判定。"""
        policy = "(A AND B) OR (A AND C)"
        sk = self.scheme.keygen(self.msk, policy)

        # 密文屬性 {A, C} 符合策略
        ct1, d1 = self.scheme.encrypt(self.mpk, {"A", "C"})
        self.assertEqual(d1, self.scheme.decrypt(self.mpk, ct1, sk))

        # 密文屬性 {A, B} 符合策略
        ct2, d2 = self.scheme.encrypt(self.mpk, {"A", "B"})
        self.assertEqual(d2, self.scheme.decrypt(self.mpk, ct2, sk))

        # 密文屬性 {B, C} 不符合策略，應拋出例外
        ct3, _ = self.scheme.encrypt(self.mpk, {"B", "C"})
        with self.assertRaises(ValueError):
            self.scheme.decrypt(self.mpk, ct3, sk)


if __name__ == "__main__":
    unittest.main()
