#!/usr/bin/env python3
"""
================================================================================
FABEO: 基準測試執行器 (Benchmark Runner)
重現論文第 7 節與第 8 節實驗（Figure 3 與 Tables 3-7）
支援 FABEO (CP/KP/DFA) 與對照基準方案 (ABGW, BSW, FAME/AC17, Waters DFA)
================================================================================
"""

import time
from typing import List, Dict, Any, Set
from ..core.pairing_group import PairingGroup
from ..core.msp import MSP
from ..core.dfa import DFA
from ..core.metrics import SchemeMetrics, Timer
from ..schemes.fabeo_cp import FabeoCP
from ..schemes.fabeo_kp import FabeoKP
from ..schemes.fabeo_dfa import FabeoDFA
from ..schemes.abgw_cp import AbgwCP
from ..schemes.abgw_kp import AbgwKP
from ..schemes.bsw_cp import BswCP
from ..schemes.fame_cp import FameCP
from ..schemes.fame_kp import FameKP
from ..schemes.waters_dfa import WatersDFA


class BenchmarkRunner:
    """跨屬性規模與多密碼方案的自動化效能與儲存開銷評測執行器。"""

    def __init__(self, curve_name: str = "BLS12-381"):
        self.group = PairingGroup(curve_name=curve_name)

    def run_cp_benchmark(
        self,
        attribute_counts: List[int] = [10, 20, 50, 100],
        schemes: List[str] = ["FABEO_CP", "ABGW_CP", "BSW_CP", "FAME_CP"],
        trials: int = 5,
    ) -> List[SchemeMetrics]:
        """執行 CP-ABE 方案在不同屬性數量 N 下的 Setup/KeyGen/Encrypt/Decrypt 實測評測。"""
        results = []

        for N in attribute_counts:
            # 建構最壞情況全交集策略：ATTR_1 AND ATTR_2 AND ... AND ATTR_N
            attrs = [f"ATTR_{i}" for i in range(1, N + 1)]
            policy_str = " AND ".join(attrs)
            attr_set = set(attrs)

            for s_name in schemes:
                if s_name == "FABEO_CP":
                    scheme = FabeoCP(self.group)
                elif s_name == "ABGW_CP":
                    scheme = AbgwCP(self.group)
                elif s_name == "BSW_CP":
                    scheme = BswCP(self.group)
                elif s_name == "FAME_CP":
                    scheme = FameCP(self.group)
                else:
                    continue

                # 量測 Setup 階段平均耗時
                setup_times = []
                for _ in range(trials):
                    with Timer() as t:
                        mpk, msk = scheme.setup()
                    setup_times.append(t.elapsed_ms)
                setup_ms = sum(setup_times) / trials

                # 量測 KeyGen 階段平均耗時與群運算統計
                self.group.profiler.reset()
                keygen_times = []
                for _ in range(trials):
                    with Timer() as t:
                        sk = scheme.keygen(msk, attr_set)
                    keygen_times.append(t.elapsed_ms)
                keygen_ms = sum(keygen_times) / trials
                ops_keygen = self.group.profiler.snapshot()

                # 量測 Encrypt 階段平均耗時與群運算統計
                self.group.profiler.reset()
                enc_times = []
                for _ in range(trials):
                    with Timer() as t:
                        ct, d_enc = scheme.encrypt(mpk, policy_str)
                    enc_times.append(t.elapsed_ms)
                enc_ms = sum(enc_times) / trials
                ops_enc = self.group.profiler.snapshot()

                # 量測 Decrypt 階段平均耗時、正確性與群運算統計
                self.group.profiler.reset()
                dec_times = []
                correct = True
                for _ in range(trials):
                    with Timer() as t:
                        d_dec = scheme.decrypt(mpk, ct, sk)
                    dec_times.append(t.elapsed_ms)
                    if d_enc != d_dec:
                        correct = False
                dec_ms = sum(dec_times) / trials
                ops_dec = self.group.profiler.snapshot()

                # 統計各方案私鑰與密文的 G1 / G2 / GT 群元素數量
                if s_name == "FABEO_CP":
                    sk_g1 = 1 + len(sk["sk2"])
                    sk_g2 = 1
                    ct_g1 = len(ct["ct3"])
                    ct_g2 = 1 + len(ct["ct2"])
                    ct_gt = 1
                    tau = ct["tau"]
                elif s_name == "ABGW_CP":
                    sk_g1 = 0
                    sk_g2 = 2 + len(sk["sk3"])
                    ct_g1 = len(ct["ct1"]) + len(ct["ct2"]) + len(ct["ct3"])
                    ct_g2 = 0
                    ct_gt = 1
                    tau = 1
                elif s_name == "BSW_CP":
                    sk_g1 = 1 + len(sk["sk1"])
                    sk_g2 = len(sk["sk2"])
                    ct_g1 = len(ct["ct2"])
                    ct_g2 = 1 + len(ct["ct1"])
                    ct_gt = 1
                    tau = 1
                elif s_name == "FAME_CP":
                    sk_g1 = len(sk["Kp"]) + sum(len(v) for v in sk["K"].values())
                    sk_g2 = len(sk["K_0"])
                    ct_g1 = sum(len(v) for v in ct["C"].values())
                    ct_g2 = len(ct["C_0"])
                    ct_gt = 1
                    tau = 1

                metric = SchemeMetrics(
                    scheme_name=s_name,
                    num_attributes=N,
                    policy_str=f"{N}-clause AND",
                    tau=tau,
                    setup_time_ms=setup_ms,
                    keygen_time_ms=keygen_ms,
                    enc_time_ms=enc_ms,
                    dec_time_ms=dec_ms,
                    sk_g1_elements=sk_g1,
                    sk_g2_elements=sk_g2,
                    ct_g1_elements=ct_g1,
                    ct_g2_elements=ct_g2,
                    ct_gt_elements=ct_gt,
                    group_ops_keygen=ops_keygen,
                    group_ops_enc=ops_enc,
                    group_ops_dec=ops_dec,
                    correctness=correct,
                )
                results.append(metric)

        return results

    def run_kp_benchmark(
        self,
        attribute_counts: List[int] = [10, 20, 50, 100],
        schemes: List[str] = ["FABEO_KP", "ABGW_KP", "FAME_KP"],
        trials: int = 5,
    ) -> List[SchemeMetrics]:
        """執行 KP-ABE 方案在不同屬性數量 N 下的基準評測。"""
        results = []

        for N in attribute_counts:
            attrs = [f"ATTR_{i}" for i in range(1, N + 1)]
            policy_str = " AND ".join(attrs)
            attr_set = set(attrs)

            for s_name in schemes:
                if s_name == "FABEO_KP":
                    scheme = FabeoKP(self.group)
                elif s_name == "ABGW_KP":
                    scheme = AbgwKP(self.group)
                elif s_name == "FAME_KP":
                    scheme = FameKP(self.group)
                else:
                    continue

                # 量測 Setup
                setup_times = []
                for _ in range(trials):
                    with Timer() as t:
                        mpk, msk = scheme.setup()
                    setup_times.append(t.elapsed_ms)
                setup_ms = sum(setup_times) / trials

                # 量測 KeyGen
                self.group.profiler.reset()
                keygen_times = []
                for _ in range(trials):
                    with Timer() as t:
                        sk = scheme.keygen(msk, policy_str)
                    keygen_times.append(t.elapsed_ms)
                keygen_ms = sum(keygen_times) / trials
                ops_keygen = self.group.profiler.snapshot()

                # 量測 Encrypt
                self.group.profiler.reset()
                enc_times = []
                for _ in range(trials):
                    with Timer() as t:
                        ct, d_enc = scheme.encrypt(mpk, attr_set)
                    enc_times.append(t.elapsed_ms)
                enc_ms = sum(enc_times) / trials
                ops_enc = self.group.profiler.snapshot()

                # 量測 Decrypt
                self.group.profiler.reset()
                dec_times = []
                correct = True
                for _ in range(trials):
                    with Timer() as t:
                        d_dec = scheme.decrypt(mpk, ct, sk)
                    dec_times.append(t.elapsed_ms)
                    if d_enc != d_dec:
                        correct = False
                dec_ms = sum(dec_times) / trials
                ops_dec = self.group.profiler.snapshot()

                # 統計群元素數量
                if s_name == "FABEO_KP":
                    sk_g1 = len(sk["sk2"])
                    sk_g2 = len(sk["sk1"])
                    ct_g1 = len(ct["ct1"])
                    ct_g2 = 1
                    ct_gt = 1
                    tau = sk["tau"]
                elif s_name == "ABGW_KP":
                    sk_g1 = 0
                    sk_g2 = len(sk["sk1"]) + len(sk["sk2"])
                    ct_g1 = len(ct["ct1"]) + len(ct["ct2"])
                    ct_g2 = 0
                    ct_gt = 1
                    tau = 1
                elif s_name == "FAME_KP":
                    sk_g1 = sum(len(v) for v in sk["K"].values())
                    sk_g2 = len(sk["K_0"])
                    ct_g1 = sum(len(v) for v in ct["C"].values())
                    ct_g2 = len(ct["C_0"])
                    ct_gt = 1
                    tau = 1

                metric = SchemeMetrics(
                    scheme_name=s_name,
                    num_attributes=N,
                    policy_str=f"{N}-clause AND",
                    tau=tau,
                    setup_time_ms=setup_ms,
                    keygen_time_ms=keygen_ms,
                    enc_time_ms=enc_ms,
                    dec_time_ms=dec_ms,
                    sk_g1_elements=sk_g1,
                    sk_g2_elements=sk_g2,
                    ct_g1_elements=ct_g1,
                    ct_g2_elements=ct_g2,
                    ct_gt_elements=ct_gt,
                    group_ops_keygen=ops_keygen,
                    group_ops_enc=ops_enc,
                    group_ops_dec=ops_dec,
                    correctness=correct,
                )
                results.append(metric)

        return results

    def run_dfa_benchmark(
        self,
        string_lengths: List[int] = [10, 20, 50, 100],
        schemes: List[str] = ["FABEO_DFA", "WATERS_DFA"],
        trials: int = 5,
    ) -> List[Dict[str, Any]]:
        """執行 DFA-ABE 方案在不同輸入字串長度 l 下的基準評測。"""
        results = []
        alphabet = {"0", "1"}
        dfa = DFA.from_pattern_substring("101", alphabet)

        for l in string_lengths:
            # 產生以 '101' 結尾的測試二元字串
            x = ["0"] * (l - 3) + ["1", "0", "1"]

            for s_name in schemes:
                if s_name == "FABEO_DFA":
                    scheme = FabeoDFA(self.group)
                elif s_name == "WATERS_DFA":
                    scheme = WatersDFA(self.group)
                else:
                    continue

                # Setup
                with Timer() as t:
                    mpk, msk = scheme.setup(alphabet)
                setup_ms = t.elapsed_ms

                # KeyGen
                with Timer() as t:
                    sk = scheme.keygen(msk, dfa)
                keygen_ms = t.elapsed_ms

                # Encrypt
                self.group.profiler.reset()
                with Timer() as t:
                    ct, d_enc = scheme.encrypt(mpk, x)
                enc_ms = t.elapsed_ms

                # Decrypt
                self.group.profiler.reset()
                with Timer() as t:
                    d_dec = scheme.decrypt(mpk, ct, sk)
                dec_ms = t.elapsed_ms

                ops_dec = self.group.profiler.snapshot()
                correct = (d_enc == d_dec)

                results.append({
                    "scheme_name": s_name,
                    "string_length": l,
                    "setup_time_ms": setup_ms,
                    "keygen_time_ms": keygen_ms,
                    "enc_time_ms": enc_ms,
                    "dec_time_ms": dec_ms,
                    "pairings_dec": ops_dec.get("pairings", 0),
                    "correctness": correct,
                })

        return results
