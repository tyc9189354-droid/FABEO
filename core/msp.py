#!/usr/bin/env python3
"""
================================================================================
FABEO: Fast Attribute-Based Encryption with Optimal Security
單調跨度程式 (Monotone Span Program, MSP) 與 Lewko-Waters 策略編譯器
================================================================================

本模組實作：
  1. 支援 AND、OR、括號與 k-of-n 門檻閘的布林存取策略詞法分析與語法剖析器。
  2. Lewko-Waters MSP 產生演算法 (EUROCRYPT 2011)，可將語法樹編譯為
     矩陣 M (元素落於 {0, 1, -1}^(n1 x n2)) 及列標籤映射 pi: [n1] -> U。
  3. 屬性複用度 (Multi-use) 參數計算：
       rho(i) = |{z <= i : pi(z) == pi(i)}|
       tau = max_i rho(i)
  4. 有限域 Z_p 上的線性重構係數求解器：
       尋找 gamma_i 使 sum_{i in I} gamma_i * M_i = (1, 0, ..., 0)。
"""

import re
from typing import List, Dict, Tuple, Optional, Set, Any
from .pairing_group import PairingGroup, Zp


class ASTNode:
    """存取控制策略抽象語法樹 (AST) 的節點基底類別。"""
    pass


class LeafNode(ASTNode):
    """葉節點：代表單一屬性條件（自動標準化為大寫）。"""
    def __init__(self, attribute: str):
        self.attribute = attribute.strip().upper()

    def __repr__(self):
        return f"Leaf({self.attribute})"


class GateNode(ASTNode):
    """邏輯閘節點：支援 AND、OR 以及 k-of-n 門檻閘 (THRESHOLD)。"""
    def __init__(self, op: str, children: List[ASTNode], threshold: Optional[int] = None):
        self.op = op.upper()          # 運算子類型：'AND'、'OR' 或 'THRESHOLD'
        self.children = children      # 子節點串列
        self.threshold = threshold    # k-of-n 門檻閘所需的最小滿足子節點數 k

    def __repr__(self):
        if self.op == "THRESHOLD":
            return f"Threshold({self.threshold}-of-{len(self.children)}, {self.children})"
        return f"{self.op}({self.children})"


class PolicyParser:
    """將布林存取策略字串解析為抽象語法樹 (AST)。"""

    @staticmethod
    def tokenize(policy_str: str) -> List[str]:
        """將策略字串切分為運算子、括號、逗號與屬性名稱 Token。"""
        # 支援 AND、OR、OF、&、|、() 與逗號
        cleaned = re.sub(r"\s+", " ", policy_str.strip())
        pattern = r"(\(|\)|\bAND\b|\bOR\b|\bOF\b|&|\||,|[A-Za-z0-9_:\.\-]+)"
        tokens = re.findall(pattern, cleaned, re.IGNORECASE)
        res = []
        for t in tokens:
            t_clean = t.strip()
            if not t_clean:
                continue
            if t_clean in ("&", "AND", "and"):
                res.append("AND")
            elif t_clean in ("|", "OR", "or"):
                res.append("OR")
            elif t_clean in ("OF", "of"):
                res.append("OF")
            elif t_clean == ",":
                res.append(",")
            elif t_clean in ("(", ")"):
                res.append(t_clean)
            else:
                res.append(t_clean)
        return res

    def __init__(self, tokens: List[str]):
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> Optional[str]:
        """檢視目前指標位置的 Token 但不消耗。"""
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def consume(self, expected: Optional[str] = None) -> str:
        """消耗目前 Token 並推進指標；若指定 expected 則驗證是否相符。"""
        tok = self.peek()
        if tok is None:
            raise ValueError(f"Unexpected end of input, expected: {expected}")
        if expected and tok.upper() != expected.upper():
            raise ValueError(f"Expected '{expected}', got '{tok}' at token {self.pos}")
        self.pos += 1
        return tok

    def parse(self) -> ASTNode:
        """遞迴下降剖析完整策略表達式並回傳根節點。"""
        node = self.parse_or()
        if self.pos < len(self.tokens):
            raise ValueError(f"Unexpected extra tokens starting at '{self.tokens[self.pos]}'")
        return node

    def parse_or(self) -> ASTNode:
        """解析低優先權的 OR 運算。"""
        node = self.parse_and()
        while self.peek() == "OR":
            self.consume("OR")
            right = self.parse_and()
            node = GateNode("OR", [node, right])
        return node

    def parse_and(self) -> ASTNode:
        """解析較高優先權的 AND 運算。"""
        node = self.parse_primary()
        while self.peek() == "AND":
            self.consume("AND")
            right = self.parse_primary()
            node = GateNode("AND", [node, right])
        return node

    def parse_primary(self) -> ASTNode:
        """解析基本單元：k OF (...) 門檻閘、括號子表達式或屬性葉節點。"""
        tok = self.peek()
        if tok is None:
            raise ValueError("Unexpected end of expression")

        # 檢查是否為 k OF (child1, child2, ...) 門檻語法
        if tok.isdigit() and self.pos + 1 < len(self.tokens) and self.tokens[self.pos + 1].upper() == "OF":
            k = int(self.consume())
            self.consume("OF")
            self.consume("(")
            children = [self.parse_or()]
            while self.peek() == ",":
                self.consume(",")
                children.append(self.parse_or())
            self.consume(")")
            return GateNode("THRESHOLD", children, threshold=k)

        if tok == "(":
            self.consume("(")
            node = self.parse_or()
            self.consume(")")
            return node

        # 單一屬性葉節點
        attr = self.consume()
        return LeafNode(attr)

    @classmethod
    def parse_string(cls, policy_str: str) -> ASTNode:
        """將原始策略字串直接解析為 AST 樹狀結構。"""
        tokens = cls.tokenize(policy_str)
        if not tokens:
            raise ValueError("Empty access policy")
        return cls(tokens).parse()


class MSP:
    """
    單調跨度程式 (Monotone Span Program): (M, pi) 定義於 Z_p 之上。
    M: n1 列 x n2 行的矩陣（Lewko-Waters 建構產生 0, 1, -1 元素）。
    pi: 長度為 n1 的串列，將每一列 i 對應至屬性字串。
    """
    def __init__(self, group: PairingGroup, matrix: List[List[int]], pi: List[str]):
        self.group = group
        self.matrix = matrix  # n1 列, n2 行
        self.n1 = len(matrix)
        self.n2 = len(matrix[0]) if self.n1 > 0 else 0
        self.pi = [p.upper() for p in pi]

        # 計算每個列索引 i 的屬性累計出現次數 rho(i) 與最大複用度 tau
        self.rho: List[int] = []
        counts: Dict[str, int] = {}
        for attr in self.pi:
            counts[attr] = counts.get(attr, 0) + 1
            self.rho.append(counts[attr])

        self.tau = max(self.rho) if self.rho else 1

    @classmethod
    def from_ast(cls, group: PairingGroup, ast: ASTNode) -> "MSP":
        """
        Lewko-Waters MSP 產生演算法 (EUROCRYPT 2011)。
        將策略 AST 轉換為單調跨度矩陣 M 與屬性映射列表 pi。
        """
        c = 1  # 全域向量維度計數器
        root_vec = [1]
        leaves: List[Tuple[str, List[int]]] = []

        def traverse(node: ASTNode, vec: List[int]):
            nonlocal c
            # 將目前向量補零至目前全域維度 c
            v_curr = vec + [0] * (c - len(vec))

            if isinstance(node, LeafNode):
                leaves.append((node.attribute, v_curr))
                return

            if isinstance(node, GateNode):
                if node.op == "OR":
                    # OR 閘：所有子節點直接繼承相同的分享向量 v_curr
                    for child in node.children:
                        traverse(child, v_curr)

                elif node.op == "AND":
                    # AND 閘：左子節點取得 (v || 1)，右子節點取得 (0 || -1)
                    # 兩者相加恰好抵銷新增維度：(v || 1) + (0 || -1) = (v || 0)
                    c += 1
                    child1_vec = v_curr + [1]
                    child2_vec = [0] * (c - 1) + [-1]
                    traverse(node.children[0], child1_vec)
                    traverse(node.children[1], child2_vec)

                elif node.op == "THRESHOLD":
                    # k-of-n 門檻閘：採用 Shamir 秘密分享多項式展開表示
                    k = node.threshold if node.threshold else len(node.children)
                    n = len(node.children)
                    if k == 1:
                        # k=1 等價於 OR 閘
                        for child in node.children:
                            traverse(child, v_curr)
                    elif k == n:
                        # k=n 等價於多輸入 AND 閘
                        curr_v = v_curr
                        for idx, child in enumerate(node.children):
                            if idx == n - 1:
                                traverse(child, curr_v)
                            else:
                                c += 1
                                c_v = [0] * (c - 1) + [-1]
                                curr_v = curr_v + [1]
                                traverse(child, c_v)
                    else:
                        # 一般 k-of-n：建立次數為 k-1 的秘密多項式 q(x)
                        # q(0) = v_curr，q(x) = v_curr + sum_{j=1}^{k-1} a_j * x^j
                        # 每個多項式係數 a_j 對應新增一個行維度
                        base_c = c
                        new_cols = k - 1
                        c += new_cols
                        for i, child in enumerate(node.children, start=1):
                            # 子節點於 x = i 處的份額向量：[1, i, i^2, ..., i^(k-1)]
                            share_vec = v_curr + [pow(i, j, group.order) for j in range(1, k)]
                            traverse(child, share_vec)

        traverse(ast, root_vec)

        # 將所有葉節點向量右側補零至最終維度 c
        matrix = []
        pi = []
        for attr, vec in leaves:
            padded = vec + [0] * (c - len(vec))
            matrix.append(padded)
            pi.append(attr)

        return cls(group, matrix, pi)

    @classmethod
    def from_policy_string(cls, group: PairingGroup, policy_str: str) -> "MSP":
        """直接從布林策略字串編譯並建立 MSP 物件。"""
        ast = PolicyParser.parse_string(policy_str)
        return cls.from_ast(group, ast)

    def solve_reconstruction_coefficients(self, attributes: Set[str]) -> Optional[Dict[int, int]]:
        """
        在有限域 Z_p 上求解線性重構係數 gamma_i (i 屬於滿足屬性對應之列索引集合 I)，使得：
          sum_{i in I} gamma_i * M_i = (1, 0, ..., 0)
        若滿足授權則回傳 {列索引 i: gamma_i (mod p)} 字典；若不滿足則回傳 None。
        """
        upper_attrs = {a.upper() for a in attributes}
        I = [i for i, attr in enumerate(self.pi) if attr in upper_attrs]
        if not I:
            return None

        p = self.group.order
        num_rows = len(I)
        num_cols = self.n2

        # 建構增廣矩陣 [A^T | target]：包含 num_cols 條線性方程式與 num_rows 個未知數
        # 其中 A_T[j][k] = M[I[k]][j]
        target = [1] + [0] * (num_cols - 1)
        aug = [[self.matrix[I[k]][j] % p for k in range(num_rows)] + [target[j] % p] for j in range(num_cols)]

        # 執行有限域 Z_p 上的高斯消去法 (Gaussian Elimination)
        lead = 0
        pivot_rows = {}
        for r in range(num_cols):
            if lead >= num_rows:
                break
            # 在第 lead 行尋找非零主元 (Pivot)
            pivot = None
            for i in range(r, num_cols):
                if aug[i][lead] != 0:
                    pivot = i
                    break
            if pivot is None:
                continue

            aug[r], aug[pivot] = aug[pivot], aug[r]
            inv_piv = pow(aug[r][lead], -1, p)
            aug[r] = [(val * inv_piv) % p for val in aug[r]]

            for i in range(num_cols):
                if i != r and aug[i][lead] != 0:
                    factor = aug[i][lead]
                    aug[i] = [(aug[i][c_idx] - factor * aug[r][c_idx]) % p for c_idx in range(num_rows + 1)]

            pivot_rows[lead] = r
            lead += 1

        # 檢查是否存在「左邊全為 0 但右邊非 0」的無解矛盾列
        for r in range(num_cols):
            lhs_zeros = all(aug[r][c_idx] == 0 for c_idx in range(num_rows))
            if lhs_zeros and aug[r][-1] != 0:
                return None  # 方程式無解：無法張成目標向量 (1, 0, ..., 0)

        # 萃取線性重構係數解
        gamma_sol = [0] * num_rows
        for col_idx, r_idx in pivot_rows.items():
            gamma_sol[col_idx] = aug[r_idx][-1] % p

        # 二次驗算線性組合是否精確等於 (1, 0, ..., 0)
        recon = [0] * num_cols
        for k in range(num_rows):
            if gamma_sol[k] != 0:
                row_vec = self.matrix[I[k]]
                for j in range(num_cols):
                    recon[j] = (recon[j] + gamma_sol[k] * row_vec[j]) % p

        if recon[0] != 1 or any(v != 0 for v in recon[1:]):
            return None

        return {I[k]: gamma_sol[k] for k in range(num_rows) if gamma_sol[k] != 0}
