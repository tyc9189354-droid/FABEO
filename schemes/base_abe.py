#!/usr/bin/env python3
"""
================================================================================
FABEO: 屬性基加密方案抽象基底介面 (Base ABE Interface)
規範所有 CP-ABE、KP-ABE 與 DFA-ABE 方案必須實作的標準密碼學四階段 API。
================================================================================
"""

from abc import ABC, abstractmethod
from typing import Any, Dict, Tuple
from ..core.pairing_group import PairingGroup, GTElement


class BaseABE(ABC):
    """所有屬性基加密 (ABE) 方案的抽象基底類別。"""

    def __init__(self, group: PairingGroup):
        # 綁定 Type-III 雙線性配對群實例
        self.group = group

    @abstractmethod
    def setup(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """系統初始化階段：產生並回傳主公鑰與主私鑰 (mpk, msk)。"""
        pass

    @abstractmethod
    def keygen(self, msk: Dict[str, Any], predicate: Any) -> Dict[str, Any]:
        """私鑰核發階段：依據屬性集合或存取策略產生使用者私鑰 sk。"""
        pass

    @abstractmethod
    def encrypt(self, mpk: Dict[str, Any], policy_or_attrs: Any) -> Tuple[Dict[str, Any], GTElement]:
        """加密封裝階段：回傳密文與封裝會話金鑰 (ciphertext ct, encapsulated key d)。"""
        pass

    @abstractmethod
    def decrypt(self, mpk: Dict[str, Any], ct: Dict[str, Any], sk: Dict[str, Any], **kwargs) -> GTElement:
        """解密還原階段：驗證授權並還原 GT 群上的封裝金鑰 d。"""
        pass
