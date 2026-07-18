"""动态 Few-Shot 检索 — 存储成功解题轨迹，检索相似题目示例注入 Prompt。

存储: 成功解题后自动采集轨迹 → LLM 摘要 → embed → ChromaDB
检索: 解题开始时根据题目描述检索 → 格式化 → 注入 think_next prompt
"""

import hashlib
import logging
from typing import Dict, List, Optional, Tuple

from rag.memory_base import MemorySystem
from utils.llm_request import LLMRequest

logger = logging.getLogger(__name__)

# 每种题型预置的种子示例 (problem_desc, problem_type, trajectory_summary, flag)
_SEED_EXAMPLES: List[Tuple[str, str, str, str]] = [
    # ── Web ──
    (
        "SQL注入登录绕过，目标有一个登录页面，需要以admin身份登录获取flag",
        "web",
        "1. 访问登录页面，测试用户名admin' OR '1'='1，发现万能密码绕过\n"
        "2. 使用sqlmap扫描登录参数 → 发现 UNION 注入点\n"
        "3. UNION SELECT 查询 information_schema → 发现 flags 表\n"
        "4. 提取 flag 列 → 获得 flag{...}\n"
        "关键工具: curl_request, sqlmap_test, file_read\n"
        "关键教训: 先手工测试再自动化；注意WAF绕过（/**/替代空格）",
        "flag{sqli_union_bypass}",
    ),
    (
        "PHP文件包含漏洞，URL中有?file=参数，需要读取flag文件",
        "web",
        "1. 测试 ?file=/etc/passwd → 确认 LFI 存在\n"
        "2. 尝试 ?file=php://filter/convert.base64-encode/resource=index → 读取源码\n"
        "3. 源码中发现 include($_GET['file']) 无过滤\n"
        "4. 尝试 ?file=/flag → 直接读到 flag\n"
        "关键工具: curl_request, file_read\n"
        "关键教训: PHP 伪协议是 LFI 首选；先读源码找 flag 路径",
        "flag{lfi_php_wrapper}",
    ),
    # ── Crypto ──
    (
        "RSA解密挑战，给定n、e、c，需要解密得到flag",
        "crypto",
        "1. 解析题目附件得到 n, e, c\n"
        "2. 使用 factordb 查询 n 的小因子 → n 可分解\n"
        "3. 计算 φ(n) → 私钥 d → 解密 m = pow(c, d, n)\n"
        "4. long_to_bytes(m) → flag\n"
        "关键工具: python_exec (crypto), file_read\n"
        "关键教训: 先查 factordb；RSA 基本攻击：小e/共模/维纳/p-1光滑",
        "flag{rsa_factordb_solve}",
    ),
    (
        "Base64多层编码+异或加密，需要逆向解码逻辑",
        "crypto",
        "1. 分析密文 → 看起来像 base64 → 解码得到乱码\n"
        "2. 检查题目提示 → 提到 XOR key\n"
        "3. 尝试常见 XOR key → 发现 key=0x55\n"
        "4. base64解码后 XOR 0x55 → 再 base64 解码 → flag\n"
        "关键工具: python_exec (crypto), file_read\n"
        "关键教训: 多层编码常见模式：base64→xor→base64；先暴力尝试单字节XOR",
        "flag{xor_base64_chain}",
    ),
    # ── Reverse ──
    (
        "ELF逆向，需要分析二进制文件找到隐藏的flag验证逻辑",
        "reverse",
        "1. file 命令确认 ELF 64-bit\n"
        "2. strings 输出中发现 \"Correct!\" 和 \"Wrong!\" 字符串\n"
        "3. IDA/Ghidra 反编译 → 找到 strcmp 比较逻辑\n"
        "4. 提取硬编码的比较字符串 → 就是 flag\n"
        "关键工具: file_read, python_exec (re), command_exec\n"
        "关键教训: 先用 strings + grep flag；简单题 flag 可能硬编码在二进制中",
        "flag{rev_strings_easy}",
    ),
    (
        "Python字节码逆向，给了.pyc文件需要反编译",
        "reverse",
        "1. 使用 uncompyle6/pycdc 反编译 .pyc\n"
        "2. 得到混淆后的 Python 源码\n"
        "3. 分析加密逻辑：自定义 base64 表 + XOR\n"
        "4. 编写逆向脚本 → flag\n"
        "关键工具: python_exec (re), command_exec, file_read\n"
        "关键教训: .pyc→uncompyle6；自定义编码先找码表；Python逆向注意marshal loads",
        "flag{pyc_decompile_xor}",
    ),
]


class FewShotRetriever:
    """动态 Few-Shot 检索器 — 检索相似成功轨迹，注入 Prompt 辅助决策。"""

    def __init__(self, memory_system: MemorySystem,
                 llm_config_name: str = "solve_agent"):
        self.ms = memory_system
        self.llm = LLMRequest(llm_config_name)
        self._seeded = False

    # ── 种子数据 ──

    def ensure_seeded(self):
        """确保种子示例已存入向量数据库（幂等 — 通过内容哈希去重）。"""
        if self._seeded:
            return
        try:
            existing = self.ms.search_few_shot_examples("", n_results=100)
            existing_hashes = set()
            for ex in existing:
                content = ex.get("content", "")
                existing_hashes.add(hashlib.md5(content.encode()).hexdigest()[:12])

            for problem_desc, problem_type, trajectory, flag in _SEED_EXAMPLES:
                content = f"[{problem_type}] {problem_desc}\n\n{trajectory}"
                ch = hashlib.md5(content.encode()).hexdigest()[:12]
                if ch in existing_hashes:
                    continue
                self.ms.add_few_shot_example(
                    problem_desc, problem_type, trajectory, flag,
                )

            self._seeded = True
            logger.info("Few-Shot 种子数据初始化完成")
        except Exception as e:
            logger.warning("Few-Shot 种子数据初始化失败 (不影响核心流程): %s", e)

    # ── 存储（自动采集） ──

    def add_trajectory(self, problem_desc: str, problem_type: str,
                       history_summary: str, flag: str) -> Optional[str]:
        """存储成功解题轨迹（自动采集）。

        用 LLM 将完整历史摘要为结构化轨迹后再存储。
        """
        try:
            summary = self._summarize_trajectory(history_summary, flag)
            doc_id = self.ms.add_few_shot_example(
                problem_desc, problem_type, summary, flag,
            )
            return doc_id
        except Exception as e:
            logger.warning("FewShotRetriever.add_trajectory() failed: %s", e)
            return None

    def _summarize_trajectory(self, history: str, flag: str) -> str:
        """LLM 将解题历史摘要为结构化 Few-Shot 轨迹。"""
        prompt = (
            "Summarize the following CTF solve history into a concise, "
            "structured trajectory (max 200 tokens). Include:\n"
            "1. Key steps taken (numbered)\n"
            "2. Key tools used\n"
            "3. Key lesson learned\n\n"
            f"History:\n{history[:1500]}\n\n"
            f"Flag found: {flag}\n\n"
            "Structured trajectory:"
        )
        try:
            response = self.llm.text_completion(
                prompt=prompt, json_check=False, max_tokens=250,
            )
            text = response.choices[0].message.content.strip()
            return text[:800]
        except Exception as e:
            logger.warning("Trajectory summarization failed, using raw: %s", e)
            return f"解题成功 (flag: {flag})\n{history[:500]}"

    # ── 检索 ──

    def retrieve(self, problem_desc: str, problem_type: str = "",
                 k: int = 2) -> List[Dict]:
        """检索与当前题目最相关的 Few-Shot 成功示例。"""
        try:
            self.ensure_seeded()
            # 先按题型精确匹配，不够则放宽
            results = self.ms.search_few_shot_examples(
                problem_desc, problem_type=problem_type, n_results=k,
            )
            if len(results) < k and problem_type:
                # 放宽：不限制题型
                extra = self.ms.search_few_shot_examples(
                    problem_desc, problem_type="", n_results=k - len(results),
                )
                seen = {r.get("content", "") for r in results}
                for r in extra:
                    if r.get("content", "") not in seen:
                        results.append(r)
            return results[:k]
        except Exception as e:
            logger.warning("FewShotRetriever.retrieve() failed: %s", e)
            return []

    def format_for_prompt(self, examples: List[Dict]) -> str:
        """将检索到的示例格式化为 prompt 注入文本。"""
        if not examples:
            return ""
        lines = [
            "## 参考成功案例 (Few-Shot Examples)",
            "以下是与当前题目类似的成功解题案例，供参考（不要完全照搬，根据实际情况调整）：",
            "",
        ]
        for i, ex in enumerate(examples, 1):
            content = ex.get("content", "")
            ptype = ex.get("metadata", {}).get("problem_type", "")
            lines.append(f"### 案例 {i} (题型: {ptype})")
            lines.append(content)
            lines.append("")
        return "\n".join(lines)
