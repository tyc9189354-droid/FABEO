#!/usr/bin/env python3
"""
FABEO DFA KP-ABE 方案單元測試 (Unit tests for FABEO DFA KP-ABE Scheme)
"""

import unittest
from FABEO.core.pairing_group import PairingGroup
from FABEO.core.dfa import DFA
from FABEO.schemes.fabeo_dfa import FabeoDFA


class TestFabeoDFA(unittest.TestCase):
    """驗證基於確定性有限自動機 (DFA) 的正規語言加密與字串匹配解密。"""

    def setUp(self):
        self.group = PairingGroup()
        self.scheme = FabeoDFA(self.group)
        self.alphabet = {"0", "1"}
        self.mpk, self.msk = self.scheme.setup(self.alphabet)

    def test_dfa_substring_pattern(self):
        """測試辨識包含子字串 '101' 之 DFA 私鑰的接受與拒絕行為。"""
        dfa = DFA.from_pattern_substring("101", self.alphabet)
        sk = self.scheme.keygen(self.msk, dfa)

        # 合法字串："001010"（包含 '101'）
        x_valid = list("001010")
        ct_valid, d_enc = self.scheme.encrypt(self.mpk, x_valid)
        d_dec = self.scheme.decrypt(self.mpk, ct_valid, sk)
        self.assertEqual(d_enc, d_dec)

        # 不合法字串："000000"（未包含 '101'）
        x_invalid = list("000000")
        ct_invalid, _ = self.scheme.encrypt(self.mpk, x_invalid)
        with self.assertRaises(ValueError):
            self.scheme.decrypt(self.mpk, ct_invalid, sk)


if __name__ == "__main__":
    unittest.main()
