#!/usr/bin/env python3
"""
================================================================================
FABEO: Fast Attribute-Based Encryption with Optimal Security
確定性有限自動機 (Deterministic Finite Automata, DFA) 引擎
================================================================================

本模組實作：
  1. DFA 數學模型 (Q, Sigma, delta, F)：
       - 狀態空間：[Q] = {1, 2, ..., Q}
       - 起始狀態：1
       - 接受狀態集合：F (屬於 [Q] 的子集)
       - 狀態轉移函數：delta(u, sigma) -> v (屬於 [Q])
  2. DFA 字串接受判定、執行路徑追蹤器，以及子字串/精確字串正規樣式建構器。
"""

from typing import List, Dict, Set, Tuple, Optional, Any


class DFA:
    """
    確定性有限自動機 (Q, Sigma, delta, F)。
    狀態空間編號為 1..Q，固定由狀態 1 作為起始狀態。
    """
    def __init__(
        self,
        num_states: int,
        alphabet: Set[str],
        transitions: Dict[Tuple[int, str], int],
        accept_states: Set[int],
    ):
        self.num_states = num_states            # 總狀態數 Q
        self.alphabet = set(alphabet)           # 字母表 Sigma
        self.transitions = transitions          # 轉移表：(目前狀態, 輸入符號) -> 下一狀態
        self.accept_states = set(accept_states) # 接受狀態集合 F

        # 驗證轉移函數與接受狀態的編號範圍及符號合法性
        for (u, s), v in transitions.items():
            if u < 1 or u > num_states:
                raise ValueError(f"Source state {u} out of range [1, {num_states}]")
            if v < 1 or v > num_states:
                raise ValueError(f"Target state {v} out of range [1, {num_states}]")
            if s not in self.alphabet:
                raise ValueError(f"Symbol {s} not in alphabet {self.alphabet}")

        for f in self.accept_states:
            if f < 1 or f > num_states:
                raise ValueError(f"Accept state {f} out of range [1, {num_states}]")

    def delta(self, u: int, sigma: str) -> Optional[int]:
        """查詢狀態 u 讀取字元 sigma 後的轉移目標狀態。"""
        return self.transitions.get((u, sigma))

    def accepts(self, x: List[str]) -> bool:
        """評估輸入字串 x = [x1, ..., xl] 是否被此自動機接受。"""
        curr = 1  # 從起始狀態 1 開始
        for sym in x:
            nxt = self.delta(curr, sym)
            if nxt is None:
                return False
            curr = nxt
        return curr in self.accept_states

    def get_execution_path(self, x: List[str]) -> Optional[Tuple[List[int], int]]:
        """
        追蹤輸入字串的完整狀態轉移軌跡：
        回傳 (狀態序列 [u_1, ..., u_l], 最終狀態 final_state)，
        其中 u_1 = 1，u_{i+1} = delta(u_i, x_i)，且 final_state = delta(u_l, x_l) 屬於 F。
        若字串不被接受或轉移中斷，則回傳 None。
        """
        l = len(x)
        if l == 0:
            return None

        states = []
        curr = 1
        for i in range(l):
            states.append(curr)
            nxt = self.delta(curr, x[i])
            if nxt is None:
                return None
            curr = nxt

        final_state = curr
        if final_state not in self.accept_states:
            return None

        return states, final_state

    @classmethod
    def from_pattern_substring(cls, pattern: str, alphabet: Optional[Set[str]] = None) -> "DFA":
        """
        建構「包含特定子字串 pattern」的 DFA 自動機。
        採用類似 KMP 演算法的前綴最長後綴匹配邏輯建立轉移表。
        """
        m = len(pattern)
        if m == 0:
            raise ValueError("Pattern cannot be empty")

        if alphabet is None:
            alphabet = set(pattern) | {"a", "b", "c", "0", "1"}

        num_states = m + 1
        accept_states = {num_states}
        transitions = {}

        # 建立 KMP 狀態轉移表：
        # 狀態 1..m+1 分別代表已匹配 0..m 個字元（狀態 1 為空前綴，狀態 m+1 為完整匹配）
        for u in range(1, m + 1):
            curr_pref = pattern[: u - 1]
            for sym in alphabet:
                cand = curr_pref + sym
                # 尋找同時屬於 cand 後綴與 pattern 前綴的最長長度 k
                nxt_len = 0
                for k in range(min(len(cand), m), 0, -1):
                    if cand.endswith(pattern[:k]):
                        nxt_len = k
                        break
                transitions[(u, sym)] = nxt_len + 1

        # 到達接受狀態後成為吸收態（無論後續讀入任何字元皆維持在接受狀態）
        for sym in alphabet:
            transitions[(num_states, sym)] = num_states

        return cls(num_states, alphabet, transitions, accept_states)

    @classmethod
    def from_exact_word(cls, word: str, alphabet: Optional[Set[str]] = None) -> "DFA":
        """
        建構「僅精確匹配單一字串 word」的 DFA 自動機。
        """
        m = len(word)
        if m == 0:
            raise ValueError("Word cannot be empty")

        if alphabet is None:
            alphabet = set(word) | {"a", "b", "c", "0", "1", "A", "C", "G", "T"}

        num_states = m + 1
        accept_states = {num_states}
        transitions = {}

        # 僅沿著 word 的字元序列建立線性轉移路徑
        for idx, ch in enumerate(word):
            transitions[(idx + 1, ch)] = idx + 2

        return cls(num_states, alphabet, transitions, accept_states)
