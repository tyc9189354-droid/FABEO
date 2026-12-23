#!/usr/bin/env python3
"""
================================================================================
FABEO: 效能指標與高精度計時器模組 (Metrics and Profiler)
定義評測結果資料結構與奈秒級計時工具。
================================================================================
"""

import time
from typing import Dict, Any, Optional
from dataclasses import dataclass, asdict


@dataclass
class SchemeMetrics:
    """儲存單一密碼方案評測數據的資料類別。"""
    scheme_name: str               # 方案名稱（例如 FABEO_CP、FAME_CP）
    num_attributes: int            # 測試屬性數量或字串長度
    policy_str: str                # 存取策略描述字串
    tau: int                       # 屬性複用度參數 (tau)
    setup_time_ms: float           # Setup 階段平均耗時（毫秒）
    keygen_time_ms: float          # KeyGen 階段平均耗時（毫秒）
    enc_time_ms: float             # Encrypt 階段平均耗時（毫秒）
    dec_time_ms: float             # Decrypt 階段平均耗時（毫秒）
    sk_g1_elements: int            # 私鑰包含的 G1 群元素數量
    sk_g2_elements: int            # 私鑰包含的 G2 群元素數量
    ct_g1_elements: int            # 密文包含的 G1 群元素數量
    ct_g2_elements: int            # 密文包含的 G2 群元素數量
    ct_gt_elements: int            # 密文包含的 GT 群元素數量
    group_ops_keygen: Dict[str, int]  # KeyGen 階段群運算統計
    group_ops_enc: Dict[str, int]     # Encrypt 階段群運算統計
    group_ops_dec: Dict[str, int]     # Decrypt 階段群運算統計
    correctness: bool              # 加解密正確性驗證結果

    def to_dict(self) -> Dict[str, Any]:
        """將評測指標物件轉換為可序列化為 JSON 的字典格式。"""
        return asdict(self)


class Timer:
    """高精度奈秒級碼表（支援 Python with 上下文管理器）。"""
    def __enter__(self):
        # 進入區塊時記錄高精度單調時鐘（奈秒）
        self.start = time.perf_counter_ns()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        # 離開區塊時計算經過時間並換算為毫秒 (ms)
        self.end = time.perf_counter_ns()
        self.elapsed_ms = (self.end - self.start) / 1_000_000.0
