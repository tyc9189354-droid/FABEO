#!/usr/bin/env python3
"""
單調跨度程式 (MSP) 與 Lewko-Waters 策略編譯器單元測試
"""

import unittest
from FABEO.core.pairing_group import PairingGroup
from FABEO.core.msp import MSP, PolicyParser


class TestMSP(unittest.TestCase):
    """驗證布林邏輯閘、屬性多重複用與 k-of-n 門檻閘的矩陣編譯與求解。"""

    def setUp(self):
        self.group = PairingGroup()

    def test_basic_and_or(self):
        """測試基礎 AND/OR 組合策略之授權滿足與拒絕判定。"""
        policy = "(A AND B) OR C"
        msp = MSP.from_policy_string(self.group, policy)
        self.assertEqual(msp.tau, 1)

        # 滿足條件：{A, B}
        sol1 = msp.solve_reconstruction_coefficients({"A", "B"})
        self.assertIsNotNone(sol1)

        # 滿足條件：{C}
        sol2 = msp.solve_reconstruction_coefficients({"C"})
        self.assertIsNotNone(sol2)

        # 不滿足條件：{A}
        sol3 = msp.solve_reconstruction_coefficients({"A"})
        self.assertIsNone(sol3)

    def test_multi_use_attribute(self):
        """測試同一屬性出現兩次時的複用度計算 (tau = 2) 與重構求解。"""
        policy = "(A AND B) OR (A AND C)"
        msp = MSP.from_policy_string(self.group, policy)
        self.assertEqual(msp.tau, 2)

        # 滿足條件：{A, C}
        sol = msp.solve_reconstruction_coefficients({"A", "C"})
        self.assertIsNotNone(sol)

        # 不滿足條件：{B, C}（缺少共同必要屬性 A）
        sol_no = msp.solve_reconstruction_coefficients({"B", "C"})
        self.assertIsNone(sol_no)

    def test_threshold_gate(self):
        """測試 2-of-3 門檻閘語法的秘密分享矩陣建構與求解。"""
        policy = "2 OF (A, B, C)"
        msp = MSP.from_policy_string(self.group, policy)

        sol_ab = msp.solve_reconstruction_coefficients({"A", "B"})
        self.assertIsNotNone(sol_ab)

        sol_ac = msp.solve_reconstruction_coefficients({"A", "C"})
        self.assertIsNotNone(sol_ac)

        sol_a = msp.solve_reconstruction_coefficients({"A"})
        self.assertIsNone(sol_a)


if __name__ == "__main__":
    unittest.main()
