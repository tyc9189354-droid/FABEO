#!/usr/bin/env python3
"""
================================================================================
FABEO: Fast Attribute-Based Encryption with Optimal Security
資料封裝機制 (Data Encapsulation Mechanism, DEM) 與混合式公開金鑰加密
================================================================================

實作金鑰衍生函數 (HKDF-SHA256) 與認證對稱加密 (CTR + HMAC-SHA256)，
用以搭配 ABE 的金鑰封裝機制 (KEM)，構成完整可加密任意長度明文的混合式密碼系統。
"""

import os
import hmac
import hashlib
import secrets
from typing import Tuple, Dict, Any
from .pairing_group import GTElement


def hkdf_extract_and_expand(salt: bytes, ikm: bytes, info: bytes, length: int = 32) -> bytes:
    """標準 RFC 5869 HKDF-SHA256 金鑰衍生函數（包含 Extract 與 Expand 兩階段）。"""
    if not salt:
        salt = bytes([0] * 32)
    # 階段一 (Extract)：使用 salt 對輸入金鑰材料 (IKM) 萃取固定長度的偽隨機金鑰 (PRK)
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()

    # 階段二 (Expand)：利用 PRK 展開為指定位元組長度的輸出金鑰材料 (OKM)
    okm = b""
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm += t
        counter += 1
    return okm[:length]


class DEM:
    """針對任意明文負載提供認證加密保護的資料封裝機制 (DEM)。"""

    @staticmethod
    def derive_key(d: GTElement, info: bytes = b"FABEO-HYBRID-DEM-KEY") -> Tuple[bytes, bytes]:
        """從 GT 群封裝金鑰 d 衍生對稱加密金鑰 (enc_key) 與訊息鑑別碼金鑰 (mac_key)。"""
        ikm = d.to_bytes(32)
        key_material = hkdf_extract_and_expand(salt=b"FABEO_DEM_SALT", ikm=ikm, info=info, length=64)
        return key_material[:32], key_material[32:]

    @classmethod
    def encrypt(cls, d: GTElement, plaintext: bytes) -> Dict[str, Any]:
        """使用認證加密對任意位元組明文進行加密與完整性保護。"""
        enc_key, mac_key = cls.derive_key(d)
        # 產生 128-bit 隨機初始向量 (IV)
        iv = secrets.token_bytes(16)

        # 透過 SHA-256 計數器區塊展開產生 CTR 模式金鑰流，並與明文進行 XOR 運算
        ciphertext = bytearray(len(plaintext))
        block_len = 32
        for idx, offset in enumerate(range(0, len(plaintext), block_len)):
            counter_bytes = idx.to_bytes(8, "big")
            stream_block = hmac.new(enc_key, iv + counter_bytes, hashlib.sha256).digest()
            chunk = plaintext[offset : offset + block_len]
            for b_i in range(len(chunk)):
                ciphertext[offset + b_i] = chunk[b_i] ^ stream_block[b_i]

        # 採用 Encrypt-then-MAC：針對 IV 與密文計算 HMAC-SHA256 驗證標籤
        tag = hmac.new(mac_key, iv + bytes(ciphertext), hashlib.sha256).digest()
        return {
            "iv": iv.hex(),
            "ciphertext": bytes(ciphertext).hex(),
            "tag": tag.hex(),
        }

    @classmethod
    def decrypt(cls, d: GTElement, payload: Dict[str, Any]) -> bytes:
        """驗證訊息鑑別碼標籤並解密還原原始明文。"""
        enc_key, mac_key = cls.derive_key(d)
        iv = bytes.fromhex(payload["iv"])
        ciphertext = bytes.fromhex(payload["ciphertext"])
        tag = bytes.fromhex(payload["tag"])

        # 先使用常數時間比較驗證 HMAC 標籤，防止時序攻擊與竄改密文
        expected_tag = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            raise ValueError("Decryption failed: Authentication tag verification error!")

        # 標籤驗證通過後，重新產生相同金鑰流進行 XOR 解密
        plaintext = bytearray(len(ciphertext))
        block_len = 32
        for idx, offset in enumerate(range(0, len(ciphertext), block_len)):
            counter_bytes = idx.to_bytes(8, "big")
            stream_block = hmac.new(enc_key, iv + counter_bytes, hashlib.sha256).digest()
            chunk = ciphertext[offset : offset + block_len]
            for b_i in range(len(chunk)):
                plaintext[offset + b_i] = chunk[b_i] ^ stream_block[b_i]

        return bytes(plaintext)
