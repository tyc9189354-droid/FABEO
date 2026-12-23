#!/usr/bin/env python3
"""
================================================================================
FABEO: Fast Attribute-Based Encryption with Optimal Security
確定性有限自動機金鑰策略加密 (KP-ABE for Deterministic Finite Automata, DFA)
論文參考：Figure 4 與 Section 8.2
================================================================================
"""

from typing import Set, Dict, List, Tuple, Any, Optional
from ..core.pairing_group import PairingGroup, Zp, G1Element, G2Element, GTElement
from ..core.dfa import DFA
from .base_abe import BaseABE


class FabeoDFA(BaseABE):
    """
    FABEO 正規語言／確定性有限自動機 (DFA) KP-ABE 方案。
    透過狀態隨機數復用機制，在通用群模型 (GGM) 下達成最佳適應性安全性 (Adaptive Security)。
    """

    def __init__(self, group: PairingGroup):
        super().__init__(group)

    def setup(self, alphabet: Set[str]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """
        Setup(1^lambda) 系統初始化：
          隨機抽樣 alpha, w_start, w_end, z <-$ Z_p
          針對字母表每個符號抽樣 {w_sigma}_{sigma in Sigma} <-$ Z_p^|Sigma|
          主公鑰 mpk := (G, g1^w_start, g1^w_end, g1^z, {g1^w_sigma}, e(g1, g2)^alpha)
          主私鑰 msk := (alpha, w_start, w_end, z, {w_sigma})
        """
        alpha = self.group.random()
        w_start = self.group.random()
        w_end = self.group.random()
        z = self.group.random()

        w_sigma = {}
        g1_w_sigma = {}
        for sym in alphabet:
            w_s = self.group.random()
            w_sigma[sym] = w_s
            g1_w_sigma[sym] = self.group.g1 ** w_s

        g1_wstart = self.group.g1 ** w_start
        g1_wend = self.group.g1 ** w_end
        g1_z = self.group.g1 ** z
        eg1g2_alpha = self.group.pair(self.group.g1, self.group.g2) ** alpha

        mpk = {
            "type": "FABEO_DFA_MPK",
            "alphabet": list(alphabet),
            "g1_wstart": g1_wstart,
            "g1_wend": g1_wend,
            "g1_z": g1_z,
            "g1_w_sigma": g1_w_sigma,
            "eg1g2_alpha": eg1g2_alpha,
        }
        msk = {
            "type": "FABEO_DFA_MSK",
            "alpha": alpha,
            "w_start": w_start,
            "w_end": w_end,
            "z": z,
            "w_sigma": w_sigma,
        }
        return mpk, msk

    def keygen(self, msk: Dict[str, Any], dfa: DFA) -> Dict[str, Any]:
        """
        KeyGen(msk, (Q, Sigma, delta, F)) DFA 私鑰核發：
          為每個狀態 u in [Q] 抽樣 ru, du <-$ Z_p（僅需一組狀態隨機數，大幅減少 G2 元素）
          sk0 := g2^(d1 + w_start * r1)
          sk1,u := g2^ru （所有狀態 u）
          sk2,u := g2^(-du + z * ru) （所有狀態 u）
          sk3,u,sigma := g2^(dv + w_sigma * ru) （所有轉移邊 (u, sigma) -> v = delta(u, sigma)）
          sk4,u := g2^(alpha - du + w_end * ru) （所有接受狀態 u 屬於 F）
        """
        alpha = msk["alpha"]
        w_start = msk["w_start"]
        w_end = msk["w_end"]
        z = msk["z"]
        w_sigma = msk["w_sigma"]

        Q = dfa.num_states
        ru = {u: self.group.random() for u in range(1, Q + 1)}
        du = {u: self.group.random() for u in range(1, Q + 1)}

        # 起始狀態連結項 sk0 = g2^(d1 + w_start * r1)
        exp_sk0 = du[1] + (w_start * ru[1])
        sk0 = self.group.g2 ** exp_sk0

        # 狀態隨機數載體 sk1,u = g2^ru
        sk1 = {u: self.group.g2 ** ru[u] for u in range(1, Q + 1)}

        # 狀態串接項 sk2,u = g2^(-du + z * ru)
        sk2 = {}
        for u in range(1, Q + 1):
            exp_sk2 = -du[u] + (z * ru[u])
            sk2[u] = self.group.g2 ** exp_sk2

        # 轉移邊驗證項 sk3,u,sigma = g2^(dv + w_sigma * ru)
        sk3 = {}
        for (u, sym), v in dfa.transitions.items():
            exp_sk3 = du[v] + (w_sigma[sym] * ru[u])
            sk3[(u, sym)] = self.group.g2 ** exp_sk3

        # 接受狀態終止項 sk4,u = g2^(alpha - du + w_end * ru)
        sk4 = {}
        for u in dfa.accept_states:
            exp_sk4 = alpha - du[u] + (w_end * ru[u])
            sk4[u] = self.group.g2 ** exp_sk4

        return {
            "type": "FABEO_DFA_SK",
            "dfa": dfa,
            "sk0": sk0,
            "sk1": sk1,
            "sk2": sk2,
            "sk3": sk3,
            "sk4": sk4,
        }

    def encrypt(self, mpk: Dict[str, Any], x: List[str]) -> Tuple[Dict[str, Any], GTElement]:
        """
        Enc(mpk, x) 字串加密（l = |x|）：
          抽樣 (sl, s0, s1, ..., sl-1) <-$ Z_p^(l+1)
          ct0 := g1^s0
          ct1 := (g1_wstart)^s0
          ct2,i := g1^si （i = 1..l）
          ct3,i := (g1_z)^s_{i-1} * (g1_w_{xi})^si （i = 1..l）
          ct4 := (g1_wend)^sl
          封裝會話金鑰 d := e(g1, g2)^(alpha * sl)
        """
        l = len(x)
        if l == 0:
            raise ValueError("Input string x cannot be empty")

        # 抽樣鏈結隨機數序列：s_seq = [s0, s1, ..., s_{l-1}, s_l]
        s_l = self.group.random()
        s_arr = [self.group.random() for _ in range(l)]
        s_seq = s_arr + [s_l]

        # 起始密文元件 ct0 與 ct1
        ct0 = self.group.g1 ** s_seq[0]
        ct1 = mpk["g1_wstart"] ** s_seq[0]

        # 逐字元生成 ct2,i 與 ct3,i (i = 1..l)
        ct2 = {}
        ct3 = {}
        for i in range(1, l + 1):
            sym = x[i - 1]
            s_i = s_seq[i]
            s_prev = s_seq[i - 1]

            ct2[i] = self.group.g1 ** s_i
            term_z = mpk["g1_z"] ** s_prev
            term_w = mpk["g1_w_sigma"][sym] ** s_i
            ct3[i] = term_z * term_w

        # 終止密文元件 ct4 與會話金鑰 d
        ct4 = mpk["g1_wend"] ** s_l
        d = mpk["eg1g2_alpha"] ** s_l

        ct = {
            "type": "FABEO_DFA_CT",
            "x": x,
            "ct0": ct0,
            "ct1": ct1,
            "ct2": ct2,
            "ct3": ct3,
            "ct4": ct4,
        }
        return ct, d

    def decrypt(self, mpk: Dict[str, Any], ct: Dict[str, Any], sk: Dict[str, Any]) -> GTElement:
        """
        Dec(mpk, x, (Q, Sigma, delta, F), ct, sk) 解密還原：
          驗證 DFA 是否接受字串 x，並取得狀態轉移路徑 u1, ..., ul, fin。
          逐節點抵銷狀態遮罩值 du 與隨機數 ru，最終透過雙線性配對還原 e(g1, g2)^(alpha * sl)。
        """
        dfa: DFA = sk["dfa"]
        x: List[str] = ct["x"]
        l = len(x)

        path_info = dfa.get_execution_path(x)
        if path_info is None:
            raise ValueError(f"DFA does not accept string: {''.join(x)}")

        states, fin = path_info
        # states 為長度 l 的狀態序列 [u1, u2, ..., ul]，且 fin = delta(ul, xl) 屬於 F

        # 第一階段（起始狀態）：e(ct0, sk0) / e(ct1, sk1,1) = e(g1, g2)^(s0 * d1)
        p1_num = self.group.pair(ct["ct0"], sk["sk0"])
        p1_den = self.group.pair(ct["ct1"], sk["sk1"][1])
        b_val = p1_num / p1_den

        # 第二階段（狀態轉移鏈 i = 1..l）：依序傳遞並抵銷各步狀態秘密因子
        for i in range(1, l + 1):
            sym = x[i - 1]
            u_i = states[i - 1]
            ct2_prev = ct["ct0"] if i == 1 else ct["ct2"][i - 1]
            ct2_curr = ct["ct2"][i]

            t_a = self.group.pair(ct2_prev, sk["sk2"][u_i])
            t_b = self.group.pair(ct2_curr, sk["sk3"][(u_i, sym)])
            t_c = self.group.pair(ct["ct3"][i], sk["sk1"][u_i])

            step_val = (t_a * t_b) / t_c
            b_val = b_val * step_val

        # 第三階段（接受狀態終結）：e(ct2_l, sk4_fin) / e(ct4, sk1_fin)
        p3_num = self.group.pair(ct["ct2"][l], sk["sk4"][fin])
        p3_den = self.group.pair(ct["ct4"], sk["sk1"][fin])
        p3_val = p3_num / p3_den

        d = b_val * p3_val
        return d
