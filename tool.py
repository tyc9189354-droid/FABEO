#!/usr/bin/env python3
"""
================================================================================
FABEO: 整合工具與高階應用程式介面 (Unified Tool & CLI API)
Fast Attribute-Based Encryption with Optimal Security
================================================================================

本模組提供混合式加密 (KEM 金鑰封裝 + DEM 資料封裝) 的高階 API：
  - 支援 CP-ABE、KP-ABE 與 DFA KP-ABE 之 Setup、KeyGen、Encrypt、Decrypt 四階段操作。
  - 提供金鑰、密文與憑證的透明 JSON 序列化與反序列化包裝。
  - 透過認證對稱加密 (DEM) 支援任意長度位元組明文負載的端對端保護。
"""

import os
import json
from typing import Dict, Any, List, Set, Tuple, Optional
from .core.pairing_group import PairingGroup, GTElement
from .core.msp import MSP, PolicyParser
from .core.dfa import DFA
from .core.dem import DEM
from .schemes.fabeo_cp import FabeoCP
from .schemes.fabeo_kp import FabeoKP
from .schemes.fabeo_dfa import FabeoDFA


class FabeoTool:
    """FABEO 屬性基加密系統之統一操作介面。"""

    def __init__(self, curve_name: str = "BLS12-381"):
        self.group = PairingGroup(curve_name=curve_name)
        self.cp = FabeoCP(self.group)
        self.kp = FabeoKP(self.group)
        self.dfa = FabeoDFA(self.group)

    # --------------------------------------------------------------------------
    # CP-ABE (密文策略屬性基加密) 混合式加密介面
    # --------------------------------------------------------------------------

    def cp_setup(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """執行 CP-ABE 系統初始化。"""
        return self.cp.setup()

    def cp_keygen(self, msk: Dict[str, Any], attributes: Set[str]) -> Dict[str, Any]:
        """依據使用者屬性集合核發 CP-ABE 私鑰。"""
        return self.cp.keygen(msk, attributes)

    def cp_encrypt_message(
        self, mpk: Dict[str, Any], policy_str: str, plaintext: bytes
    ) -> Dict[str, Any]:
        """混合式加密：以 KEM 封裝隨機群金鑰 d，再以 DEM 對明文進行認證加密並序列化打包。"""
        ct, d = self.cp.encrypt(mpk, policy_str)
        payload = DEM.encrypt(d, plaintext)
        return {
            "scheme": "FABEO_CP",
            "policy": policy_str,
            "kem_ct": {
                "tau": ct["tau"],
                "ct1": self.group.serialize_element(ct["ct1"]),
                "ct2": [self.group.serialize_element(x) for x in ct["ct2"]],
                "ct3": [self.group.serialize_element(x) for x in ct["ct3"]],
            },
            "dem_payload": payload,
        }

    def cp_decrypt_message(
        self, mpk: Dict[str, Any], package: Dict[str, Any], sk: Dict[str, Any]
    ) -> bytes:
        """混合式解密：反序列化密文後以 KEM 還原金鑰 d，再以 DEM 驗章並解密明文。"""
        policy_str = package["policy"]
        msp = MSP.from_policy_string(self.group, policy_str)
        kem_dict = package["kem_ct"]

        ct = {
            "msp": msp,
            "tau": kem_dict["tau"],
            "ct1": self.group.deserialize_element(kem_dict["ct1"]),
            "ct2": [self.group.deserialize_element(x) for x in kem_dict["ct2"]],
            "ct3": [self.group.deserialize_element(x) for x in kem_dict["ct3"]],
        }

        d = self.cp.decrypt(mpk, ct, sk)
        return DEM.decrypt(d, package["dem_payload"])

    # --------------------------------------------------------------------------
    # KP-ABE (金鑰策略屬性基加密) 混合式加密介面
    # --------------------------------------------------------------------------

    def kp_setup(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """執行 KP-ABE 系統初始化。"""
        return self.kp.setup()

    def kp_keygen(self, msk: Dict[str, Any], policy_str: str) -> Dict[str, Any]:
        """依據存取策略公式核發 KP-ABE 私鑰。"""
        return self.kp.keygen(msk, policy_str)

    def kp_encrypt_message(
        self, mpk: Dict[str, Any], attributes: Set[str], plaintext: bytes
    ) -> Dict[str, Any]:
        """KP-ABE 混合式加密：將密文綁定屬性集合並加密明文負載。"""
        ct, d = self.kp.encrypt(mpk, attributes)
        payload = DEM.encrypt(d, plaintext)
        return {
            "scheme": "FABEO_KP",
            "attributes": list(attributes),
            "kem_ct": {
                "ct1": {k: self.group.serialize_element(v) for k, v in ct["ct1"].items()},
                "ct2": self.group.serialize_element(ct["ct2"]),
            },
            "dem_payload": payload,
        }

    def kp_decrypt_message(
        self, mpk: Dict[str, Any], package: Dict[str, Any], sk: Dict[str, Any]
    ) -> bytes:
        """KP-ABE 混合式解密：還原會話金鑰並解開 DEM 封裝明文。"""
        kem_dict = package["kem_ct"]
        ct = {
            "attributes": package["attributes"],
            "ct1": {k: self.group.deserialize_element(v) for k, v in kem_dict["ct1"].items()},
            "ct2": self.group.deserialize_element(kem_dict["ct2"]),
        }
        d = self.kp.decrypt(mpk, ct, sk)
        return DEM.decrypt(d, package["dem_payload"])

    # --------------------------------------------------------------------------
    # DFA KP-ABE (確定性有限自動機金鑰策略加密) 混合式加密介面
    # --------------------------------------------------------------------------

    def dfa_setup(self, alphabet: Set[str]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """執行 DFA KP-ABE 系統初始化（需指定字元字母表）。"""
        return self.dfa.setup(alphabet)

    def dfa_keygen(self, msk: Dict[str, Any], dfa: DFA) -> Dict[str, Any]:
        """依據 DFA 狀態機自動機結構核發私鑰。"""
        return self.dfa.keygen(msk, dfa)

    def dfa_encrypt_message(
        self, mpk: Dict[str, Any], word: str, plaintext: bytes
    ) -> Dict[str, Any]:
        """DFA KP-ABE 混合式加密：將密文綁定輸入字串序列 word 並封裝明文。"""
        ct, d = self.dfa.encrypt(mpk, list(word))
        payload = DEM.encrypt(d, plaintext)
        return {
            "scheme": "FABEO_DFA",
            "word": word,
            "kem_ct": {
                "ct0": self.group.serialize_element(ct["ct0"]),
                "ct1": self.group.serialize_element(ct["ct1"]),
                "ct2": {str(k): self.group.serialize_element(v) for k, v in ct["ct2"].items()},
                "ct3": {str(k): self.group.serialize_element(v) for k, v in ct["ct3"].items()},
                "ct4": self.group.serialize_element(ct["ct4"]),
            },
            "dem_payload": payload,
        }

    def dfa_decrypt_message(
        self, mpk: Dict[str, Any], package: Dict[str, Any], sk: Dict[str, Any]
    ) -> bytes:
        """DFA KP-ABE 混合式解密：若 DFA 接受該字串則還原會話金鑰並解密明文。"""
        word = package["word"]
        kem_dict = package["kem_ct"]
        ct = {
            "x": list(word),
            "ct0": self.group.deserialize_element(kem_dict["ct0"]),
            "ct1": self.group.deserialize_element(kem_dict["ct1"]),
            "ct2": {int(k): self.group.deserialize_element(v) for k, v in kem_dict["ct2"].items()},
            "ct3": {int(k): self.group.deserialize_element(v) for k, v in kem_dict["ct3"].items()},
            "ct4": self.group.deserialize_element(kem_dict["ct4"]),
        }
        d = self.dfa.decrypt(mpk, ct, sk)
        return DEM.decrypt(d, package["dem_payload"])
