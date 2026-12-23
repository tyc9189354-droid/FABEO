#!/usr/bin/env python3
"""
================================================================================
FABEO: Fast Attribute-Based Encryption with Optimal Security
密文策略屬性基加密 (Ciphertext-Policy Attribute-Based Encryption, CP-ABE)
論文參考：Figure 1 (左圖) 與 Section 6.1
================================================================================
"""

from typing import Set, Dict, List, Tuple, Any, Optional
from ..core.pairing_group import PairingGroup, Zp, G1Element, G2Element, GTElement
from ..core.msp import MSP, PolicyParser
from .base_abe import BaseABE


class FabeoCP(BaseABE):
    """
    FABEO CP-ABE 方案（支援單調跨度程式 MSP）。
    特點：支援無界屬性宇集 (Unbounded Universe)、屬性多重複用 (Multi-use) 與常數次配對解密。
    """
    # 保留作為根雜湊 H(|U|+1) 的域分離識別字串，避免與一般使用者屬性衝突
    RESERVED_ROOT = "__FABEO_CP_ROOT_ATTR__"

    def __init__(self, group: PairingGroup):
        super().__init__(group)

    def setup(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """
        Setup(1^lambda) 系統初始化：
          隨機抽樣 alpha <-$ Z_p
          主公鑰 mpk := (G, H, e(g1, g2)^alpha)
          主私鑰 msk := alpha
        """
        alpha = self.group.random()
        eg1g2_alpha = self.group.pair(self.group.g1, self.group.g2) ** alpha

        mpk = {
            "type": "FABEO_CP_MPK",
            "eg1g2_alpha": eg1g2_alpha,
        }
        msk = {
            "type": "FABEO_CP_MSK",
            "alpha": alpha,
        }
        return mpk, msk

    def keygen(self, msk: Dict[str, Any], attributes: Set[str]) -> Dict[str, Any]:
        """
        KeyGen(msk, S) 私鑰核發（S 為使用者屬性集合）：
          隨機抽樣 r <-$ Z_p
          sk1 := g1^alpha * H(|U|+1)^r
          sk2,u := H(u)^r （針對每個屬性 u 屬於 S）
          sk3 := g2^r
          輸出私鑰 sk := (sk1, {sk2,u}_{u in S}, sk3)
        """
        alpha = msk["alpha"]
        r = self.group.random()

        # 計算根屬性雜湊項 H(|U|+1) 並生成 sk1
        h_root = self.group.hash_to_g1(self.RESERVED_ROOT)
        sk1 = (self.group.g1 ** alpha) * (h_root ** r)

        # 為每個持有屬性雜湊並盲化生成 sk2,u
        sk2 = {}
        for attr in attributes:
            u_clean = attr.strip().upper()
            sk2[u_clean] = self.group.hash_to_g1(u_clean) ** r

        sk3 = self.group.g2 ** r

        return {
            "type": "FABEO_CP_SK",
            "attributes": list(sk2.keys()),
            "sk1": sk1,
            "sk2": sk2,
            "sk3": sk3,
        }

    def encrypt(self, mpk: Dict[str, Any], policy_or_msp: Any) -> Tuple[Dict[str, Any], GTElement]:
        """
        Enc(mpk, (M, pi)) 策略加密：
          隨機抽樣 s1 <-$ Z_p, v <-$ Z_p^(n2-1), s' <-$ Z_p^tau
          ct1 := g2^s1
          ct2,j := g2^(s'[j]) （j = 1..tau）
          ct3,i := H(|U|+1)^(M_i (s1 || v)^T) * H(pi(i))^(s'[rho(i)])
          封裝會話金鑰 d := e(g1, g2)^(alpha * s1)
        """
        if isinstance(policy_or_msp, str):
            msp = MSP.from_policy_string(self.group, policy_or_msp)
        elif isinstance(policy_or_msp, MSP):
            msp = policy_or_msp
        else:
            raise TypeError("Expected policy string or MSP object")

        n1, n2 = msp.n1, msp.n2
        tau = msp.tau

        s1 = self.group.random()
        # 秘密分享隨機向量 v 屬於 Z_p^(n2-1)
        v = [self.group.random() for _ in range(n2 - 1)]
        # 完整秘密向量 s = (s1 || v)
        s_vec = [s1] + v

        # 針對屬性多重出現次數的隨機數向量 s' 屬於 Z_p^tau
        s_prime = [self.group.random() for _ in range(tau)]

        ct1 = self.group.g2 ** s1

        # 生成 ct2,j (j = 1..tau)
        ct2 = [self.group.g2 ** s_prime[j] for j in range(tau)]

        h_root = self.group.hash_to_g1(self.RESERVED_ROOT)

        # 針對 MSP 矩陣每一列 i = 0..n1-1 計算密文元件 ct3,i
        ct3 = []
        p = self.group.order
        for i in range(n1):
            # 計算內積 lambda_i = M_i * (s1 || v)^T mod p
            dot_val = 0
            for k in range(n2):
                if msp.matrix[i][k] != 0:
                    dot_val = (dot_val + msp.matrix[i][k] * int(s_vec[k])) % p

            # rho(i) 為第 i 列屬性累計出現次數（1-indexed）
            rho_i = msp.rho[i]
            s_prime_rho = s_prime[rho_i - 1]

            h_pi = self.group.hash_to_g1(msp.pi[i])
            term1 = h_root ** dot_val
            term2 = h_pi ** s_prime_rho
            ct3.append(term1 * term2)

        # 封裝金鑰 d = e(g1, g2)^(alpha * s1)
        d = mpk["eg1g2_alpha"] ** s1

        ct = {
            "type": "FABEO_CP_CT",
            "msp": msp,
            "tau": tau,
            "ct1": ct1,
            "ct2": ct2,
            "ct3": ct3,
        }
        return ct, d

    def decrypt(self, mpk: Dict[str, Any], ct: Dict[str, Any], sk: Dict[str, Any]) -> GTElement:
        """
        Dec(mpk, (M, pi), S, ct, sk) 解密還原：
          若 S 滿足 (M, pi)，求取重構係數 gamma_i 使得 sum_{i in I} gamma_i M_i = (1, 0, ..., 0)。
          透過批次群乘法將配對次數壓縮至 tau + 2 次：
            d = [ e(sk1, ct1) * prod_{j in [tau]} e( prod_{i in I, rho(i)=j} (sk2,pi(i))^gamma_i, ct2,j ) ]
                / e( prod_{i in I} (ct3,i)^gamma_i, sk3 )
        """
        msp: MSP = ct["msp"]
        sk_attributes = set(sk["attributes"])

        # 檢查屬性是否滿足存取策略並求解重構係數 gamma_i
        coeff_map = msp.solve_reconstruction_coefficients(sk_attributes)
        if coeff_map is None:
            raise ValueError("Attributes do not satisfy the ciphertext access policy!")

        # 第一項配對：e(sk1, ct1)
        term1 = self.group.pair(sk["sk1"], ct["ct1"])

        # 第二項配對：依複用層數 j=1..tau 分組累加 G1 元素後，每層僅執行 1 次配對
        term2 = self.group.gt ** 0  # GT 群乘法單位元
        tau = ct["tau"]
        for j in range(1, tau + 1):
            # 篩選出 rho(i) == j 的滿足列索引
            rows_j = [i for i in coeff_map if msp.rho[i] == j]
            if not rows_j:
                continue

            # 在 G1 群內先完成多重指數乘積
            acc_g1 = self.group.g1 ** 0
            for i in rows_j:
                gamma_i = coeff_map[i]
                attr = msp.pi[i]
                acc_g1 = acc_g1 * (sk["sk2"][attr] ** gamma_i)

            e_j = self.group.pair(acc_g1, ct["ct2"][j - 1])
            term2 = term2 * e_j

        # 第三項配對：先在 G1 聚合所有 ct3,i^gamma_i，再與 sk3 執行單次配對
        acc_ct3 = self.group.g1 ** 0
        for i, gamma_i in coeff_map.items():
            acc_ct3 = acc_ct3 * (ct["ct3"][i] ** gamma_i)

        term3 = self.group.pair(acc_ct3, sk["sk3"])

        # 抵銷盲化項還原會話金鑰 d = (term1 * term2) / term3
        d = (term1 * term2) / term3
        return d
