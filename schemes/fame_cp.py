#!/usr/bin/env python3
"""
================================================================================
對照基準方案：FAME CP-ABE 方案 (Agrawal & Chase, ACM CCS 2017)
官方論文參考實作 (AC17 CP-ABE, k=2 DLIN 假設)
================================================================================
"""

from typing import Set, Dict, List, Tuple, Any, Optional
from ..core.pairing_group import PairingGroup, Zp, G1Element, G2Element, GTElement
from ..core.msp import MSP
from .base_abe import BaseABE


class FameCP(BaseABE):
    """
    AC17 / FAME CP-ABE 方案（基於 k-linear / DLIN 假設，預設 k=2）。
    解密僅需常數 2*(k+1) = 6 次雙線性配對，且安全性可規約至標準假設。
    """

    def __init__(self, group: PairingGroup, assump_size: int = 2):
        super().__init__(group)
        self.assump_size = assump_size  # 線性假設參數 k（預設 k=2）

    def setup(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """系統初始化：生成對偶基底向量 A, B 與主金鑰指數 k_vec。"""
        k = self.assump_size
        A = [self.group.random() for _ in range(k)]
        B = [self.group.random() for _ in range(k)]
        k_vec = [self.group.random() for _ in range(k + 1)]

        g = self.group.g1
        h = self.group.g2
        e_gh = self.group.pair(g, h)

        h_A = [h ** A[i] for i in range(k)] + [h]
        g_k = [g ** k_vec[i] for i in range(k + 1)]
        e_gh_kA = [e_gh ** (k_vec[i] * A[i] + k_vec[k]) for i in range(k)]

        mpk = {
            "type": "FAME_CP_MPK",
            "assump_size": k,
            "h_A": h_A,
            "e_gh_kA": e_gh_kA,
        }
        msk = {
            "type": "FAME_CP_MSK",
            "assump_size": k,
            "g": g,
            "h": h,
            "g_k": g_k,
            "A": A,
            "B": B,
        }
        return mpk, msk

    def keygen(self, msk: Dict[str, Any], attributes: Set[str]) -> Dict[str, Any]:
        """私鑰核發：為每個屬性產生長度為 k+1 的 G1 向量 K[u]，並生成全域部件 Kp 與 K_0。"""
        k = self.assump_size
        p = self.group.order
        r = [self.group.random() for _ in range(k)]
        r_sum = sum(int(x) for x in r) % p

        Br = [(int(msk["B"][i]) * int(r[i])) % p for i in range(k)] + [r_sum]
        K_0 = [msk["h"] ** Br[i] for i in range(k + 1)]

        K = {}
        for attr in attributes:
            u_clean = attr.strip().upper()
            key_i = []
            sigma_attr = self.group.random()
            for t in range(k):
                prod = self.group.g1 ** 0
                a_t = msk["A"][t]
                inv_at = pow(int(a_t), -1, p)
                for l in range(k + 1):
                    h_val = self.group.hash_to_g1(f"{u_clean}{l}{t}")
                    exp = (Br[l] * inv_at) % p
                    prod = prod * (h_val ** exp)
                prod = prod * (msk["g"] ** ((int(sigma_attr) * inv_at) % p))
                key_i.append(prod)
            key_i.append(msk["g"] ** (-int(sigma_attr)))
            K[u_clean] = key_i

        # 產生對應主密鑰向量 k_vec 的 Kp 部件
        Kp = []
        sigma = self.group.random()
        for t in range(k):
            prod = msk["g_k"][t]
            inv_at = pow(int(msk["A"][t]), -1, p)
            for l in range(k + 1):
                h_val = self.group.hash_to_g1(f"01{l}{t}")
                exp = (Br[l] * inv_at) % p
                prod = prod * (h_val ** exp)
            prod = prod * (msk["g"] ** ((int(sigma) * inv_at) % p))
            Kp.append(prod)
        Kp.append(msk["g_k"][k] * (msk["g"] ** (-int(sigma))))

        return {
            "type": "FAME_CP_SK",
            "attributes": list(K.keys()),
            "K_0": K_0,
            "K": K,
            "Kp": Kp,
        }

    def encrypt(self, mpk: Dict[str, Any], policy_or_msp: Any) -> Tuple[Dict[str, Any], GTElement]:
        """策略加密：預計算 MSP 行標籤雜湊表並對每列生成 3 個 G1 密文元件。"""
        if isinstance(policy_or_msp, str):
            msp = MSP.from_policy_string(self.group, policy_or_msp)
        elif isinstance(policy_or_msp, MSP):
            msp = policy_or_msp
        else:
            raise TypeError("Expected policy string or MSP object")

        k = self.assump_size
        p = self.group.order
        s = [self.group.random() for _ in range(k)]
        s_sum = sum(int(x) for x in s) % p

        C_0 = [mpk["h_A"][i] ** s[i] for i in range(k)] + [mpk["h_A"][k] ** s_sum]

        # 預先計算 MSP 矩陣各行維度對應的隨機預言機雜湊表
        hash_table = []
        for j in range(msp.n2):
            x_l = []
            for l in range(k + 1):
                y_t = []
                for t in range(k):
                    y_t.append(self.group.hash_to_g1(f"0{j+1}{l}{t}"))
                x_l.append(y_t)
            hash_table.append(x_l)

        C = {}
        for row_idx in range(msp.n1):
            attr = msp.pi[row_idx]
            row = msp.matrix[row_idx]
            ct_row = []
            for l in range(k + 1):
                prod = self.group.g1 ** 0
                for t in range(k):
                    prod1 = self.group.hash_to_g1(f"{attr}{l}{t}")
                    for j in range(len(row)):
                        if row[j] != 0:
                            prod1 = prod1 * (hash_table[j][l][t] ** row[j])
                    prod = prod * (prod1 ** s[t])
                ct_row.append(prod)
            C[row_idx] = ct_row

        d = self.group.gt ** 0
        for i in range(k):
            d = d * (mpk["e_gh_kA"][i] ** s[i])

        ct = {
            "type": "FAME_CP_CT",
            "msp": msp,
            "C_0": C_0,
            "C": C,
        }
        return ct, d

    def decrypt(self, mpk: Dict[str, Any], ct: Dict[str, Any], sk: Dict[str, Any]) -> GTElement:
        """解密還原：在 l=0..k 上累加群乘積後，執行常數 6 次雙線性配對還原 d。"""
        msp: MSP = ct["msp"]
        sk_attrs = set(sk["attributes"])
        coeff_map = msp.solve_reconstruction_coefficients(sk_attrs)
        if coeff_map is None:
            raise ValueError("Attributes do not satisfy access policy!")

        k = self.assump_size
        prod1_GT = self.group.gt ** 0
        prod2_GT = self.group.gt ** 0

        for l in range(k + 1):
            prod_H = self.group.g1 ** 0
            prod_G = self.group.g1 ** 0
            for row_idx, gamma in coeff_map.items():
                attr = msp.pi[row_idx]
                prod_H = prod_H * (sk["K"][attr][l] ** gamma)
                prod_G = prod_G * (ct["C"][row_idx][l] ** gamma)
            prod1_GT = prod1_GT * self.group.pair(sk["Kp"][l] * prod_H, ct["C_0"][l])
            prod2_GT = prod2_GT * self.group.pair(prod_G, sk["K_0"][l])

        d = prod1_GT / prod2_GT
        return d
