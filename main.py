#!/usr/bin/env python3
"""
================================================================================
FABEO: Fast Attribute-Based Encryption with Optimal Security
命令列主程式進入點 (Main CLI Entrypoint)
論文參考：Doreen Riepel & Hoeteck Wee (CCS / ePrint 2022)
================================================================================
"""

import sys
import os
import argparse
from typing import List

# 確保專案根目錄與上層目錄皆已加入 sys.path 以便正確解析套件
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PARENT_DIR = os.path.dirname(SCRIPT_DIR)
if PARENT_DIR not in sys.path:
    sys.path.insert(0, PARENT_DIR)
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

# 若以獨立腳本方式執行，手動註冊 FABEO 套件命名空間以支援相對/絕對匯入
if "FABEO" not in sys.modules:
    import types
    pkg = types.ModuleType("FABEO")
    pkg.__path__ = [SCRIPT_DIR]
    pkg.__file__ = os.path.join(SCRIPT_DIR, "__init__.py")
    sys.modules["FABEO"] = pkg

from FABEO.core.pairing_group import PairingGroup
from FABEO.core.msp import MSP, PolicyParser
from FABEO.core.dfa import DFA
from FABEO.tool import FabeoTool
from FABEO.runner.benchmark_runner import BenchmarkRunner
from FABEO.analysis.exporter import BenchmarkExporter
from FABEO.analysis.plotter import BenchmarkPlotter


def cmd_demo(args):
    """執行端對端密碼學示範：依序展示 CP-ABE、屬性複用、KP-ABE 與 DFA-ABE。"""
    print("=" * 80)
    print("           FABEO: Fast Attribute-Based Encryption with Optimal Security")
    print("               Demonstration: CP-ABE, KP-ABE, and DFA Schemes")
    print("=" * 80)

    tool = FabeoTool()

    # 1. CP-ABE 密文策略屬性基加密示範
    print("\n--- [1] Ciphertext-Policy ABE (CP-ABE) ---")
    mpk_cp, msk_cp = tool.cp_setup()
    policy = "(MEDICINE:DOCTOR AND DEPT:CARDIOLOGY) OR ROLE:CHIEF_OF_MEDICINE"
    print(f"Access Policy: {policy}")

    # 模擬加密病患機密病歷資料
    patient_data = b"CONFIDENTIAL MEDICAL RECORD: Patient #4092 - Normal ECG, Troponin I normal."
    pkg_cp = tool.cp_encrypt_message(mpk_cp, policy, patient_data)
    print(f"Encrypted message size: {len(pkg_cp['dem_payload']['ciphertext'])} hex chars")

    # 金鑰 1：授權通過（心臟科醫師）
    sk1 = tool.cp_keygen(msk_cp, {"MEDICINE:DOCTOR", "DEPT:CARDIOLOGY"})
    dec1 = tool.cp_decrypt_message(mpk_cp, pkg_cp, sk1)
    print(f"[Authorized Key 1] Decrypted: {dec1.decode()}")

    # 金鑰 2：權限不足（心臟科護理師），應正確拒絕解密
    sk2 = tool.cp_keygen(msk_cp, {"MEDICINE:NURSE", "DEPT:CARDIOLOGY"})
    try:
        tool.cp_decrypt_message(mpk_cp, pkg_cp, sk2)
        print("ERROR: Unauthorized key decrypted!")
    except ValueError as e:
        print(f"[Unauthorized Key 2] Correctly rejected: {e}")

    # 2. 屬性多重複用 (tau > 1) CP-ABE 示範
    print("\n--- [2] CP-ABE Multi-Use Attributes (tau > 1) ---")
    multi_policy = "(ATTR_A AND ATTR_B) OR (ATTR_A AND ATTR_C)"
    print(f"Policy with attribute reuse: {multi_policy}")
    pkg_multi = tool.cp_encrypt_message(mpk_cp, multi_policy, b"Shared sensitive payload")
    sk_multi = tool.cp_keygen(msk_cp, {"ATTR_A", "ATTR_C"})
    dec_multi = tool.cp_decrypt_message(mpk_cp, pkg_multi, sk_multi)
    print(f"Decrypted successfully with multi-use key: {dec_multi.decode()}")

    # 3. KP-ABE 金鑰策略屬性基加密示範
    print("\n--- [3] Key-Policy ABE (KP-ABE) ---")
    mpk_kp, msk_kp = tool.kp_setup()
    key_policy = "FACILITY:LAB_A AND CLEARANCE:LEVEL_3"
    print(f"Secret Key Access Policy: {key_policy}")
    sk_kp = tool.kp_keygen(msk_kp, key_policy)

    # 使用屬性標籤加密基因研究資料
    ct_attrs = {"FACILITY:LAB_A", "CLEARANCE:LEVEL_3", "PROJECT:GENOME"}
    pkg_kp = tool.kp_encrypt_message(mpk_kp, ct_attrs, b"Genomic Research Sequence XYZ-99")
    dec_kp = tool.kp_decrypt_message(mpk_kp, pkg_kp, sk_kp)
    print(f"Decrypted KP-ABE payload: {dec_kp.decode()}")

    # 4. DFA KP-ABE 正規語言狀態機加密示範
    print("\n--- [4] DFA KP-ABE for Regular Languages ---")
    alphabet = set("ACGT")
    # 建構辨識包含病毒特徵序列 'CGTA' 的 DFA 自動機
    pattern = "CGTA"
    dfa = DFA.from_pattern_substring(pattern, alphabet)
    mpk_dfa, msk_dfa = tool.dfa_setup(alphabet)
    sk_dfa = tool.dfa_keygen(msk_dfa, dfa)

    dna_stream = "AACGTAGGCT"
    print(f"DFA searching for signature: {pattern}")
    print(f"Testing DNA Stream: {dna_stream}")
    pkg_dfa = tool.dfa_encrypt_message(mpk_dfa, dna_stream, b"Threat Detected: Bio-Marker Alpha Identified")
    dec_dfa = tool.dfa_decrypt_message(mpk_dfa, pkg_dfa, sk_dfa)
    print(f"DFA Decrypted Alert: {dec_dfa.decode()}")

    print("\n" + "=" * 80)
    print("                  Demonstration Completed Successfully!")
    print("=" * 80)


def cmd_benchmark(args):
    """執行跨論文比較基準評測，並匯出 JSON 與 CSV 實驗數據報表。"""
    print("=" * 80)
    print("       Running FABEO Cross-Paper Empirical Benchmarks (Section 7)")
    print("=" * 80)

    runner = BenchmarkRunner(curve_name="BLS12-381")
    attr_counts = [int(x) for x in args.attributes.split(",")]
    trials = args.trials

    print(f"Target Attributes: {attr_counts}")
    print(f"Number of Trials: {trials}")

    # CP-ABE 方案比較評測
    print("\nExecuting CP-ABE Benchmark (FABEO vs ABGW vs BSW)...")
    cp_metrics = runner.run_cp_benchmark(attribute_counts=attr_counts, trials=trials)
    BenchmarkPlotter.print_summary_table(cp_metrics)
    BenchmarkPlotter.print_speedup_analysis(cp_metrics)

    # KP-ABE 方案比較評測
    print("\nExecuting KP-ABE Benchmark (FABEO vs ABGW)...")
    kp_metrics = runner.run_kp_benchmark(attribute_counts=attr_counts, trials=trials)
    BenchmarkPlotter.print_summary_table(kp_metrics)

    # DFA 狀態機方案比較評測
    print("\nExecuting DFA KP-ABE Benchmark...")
    dfa_results = runner.run_dfa_benchmark(string_lengths=attr_counts, trials=trials)
    print("\n" + "-" * 85)
    print(f"{'Scheme':<15} | {'String Length':<15} | {'Enc Time(ms)':<15} | {'Dec Time(ms)':<15} | {'Pairings':<10}")
    print("-" * 85)
    for r in dfa_results:
        print(f"{r['scheme_name']:<15} | {r['string_length']:<15} | {r['enc_time_ms']:<15.2f} | {r['dec_time_ms']:<15.2f} | {r['pairings_dec']:<10}")
    print("-" * 85 + "\n")

    # 匯出評測結果至 results 目錄
    results_dir = os.path.join(SCRIPT_DIR, "results")
    BenchmarkExporter.export_to_json(cp_metrics + kp_metrics, os.path.join(results_dir, "benchmark_summary.json"))
    BenchmarkExporter.export_to_csv(cp_metrics + kp_metrics, os.path.join(results_dir, "benchmark_summary.csv"))
    print(f"Results exported to {results_dir}/benchmark_summary.csv and .json")


def cmd_test(args):
    """探索並執行 tests/ 目錄下的所有單元測試案例。"""
    print("=" * 80)
    print("               Running Complete FABEO Test Suite")
    print("=" * 80)

    import unittest
    tests_dir = os.path.join(SCRIPT_DIR, "tests")
    loader = unittest.TestLoader()
    suite = loader.discover(tests_dir, pattern="test_*.py")
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    if not result.wasSuccessful():
        sys.exit(1)


def cmd_web(args):
    """啟動網頁評測儀表板與 REST API 伺服器。"""
    from web_server import start_server
    start_server(port=args.port)


def main():
    """命令列參數解析與子指令分派主函數。"""
    parser = argparse.ArgumentParser(
        description="FABEO: Fast Attribute-Based Encryption with Optimal Security (CCS 2022)"
    )
    subparsers = parser.add_subparsers(dest="subcommand", help="Subcommand to execute")

    # demo 子指令
    p_demo = subparsers.add_parser("demo", help="Run end-to-end demonstration")
    p_demo.set_defaults(func=cmd_demo)

    # benchmark 子指令
    p_bench = subparsers.add_parser("benchmark", help="Run comparative benchmark suite")
    p_bench.add_argument("--attributes", default="10,20,50,100", help="Comma-separated attribute counts")
    p_bench.add_argument("--trials", type=int, default=3, help="Number of repetitions per test")
    p_bench.set_defaults(func=cmd_benchmark)

    # test 子指令
    p_test = subparsers.add_parser("test", help="Run unit test suite")
    p_test.set_defaults(func=cmd_test)

    # web 子指令
    p_web = subparsers.add_parser("web", help="Start web evaluation dashboard server")
    p_web.add_argument("--port", type=int, default=8080, help="Web server port (default: 8080)")
    p_web.set_defaults(func=cmd_web)

    args = parser.parse_args()
    if not args.subcommand:
        parser.print_help()
        sys.exit(0)

    args.func(args)


if __name__ == "__main__":
    main()
