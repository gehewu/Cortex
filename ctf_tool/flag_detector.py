"""Flag 自动检测 — 5 层防误报机制。

检测链 (跨 flag_detector.py + solve_agent.py):
  Layer 1: 正则模式匹配    — 具体赛事前缀 → 通用格式 → 通用兜底
  Layer 2: 误报过滤        — 函数声明/JSON key/URL/HTML标签/空内容/引号值
  Layer 3: SC 语义验证     — SelfConsistencyVoter 投票 (verify_flag_semantic)
  Layer 4: LLM 分析确认    — _quick_analysis 快速路径 + analyzer.analyze_step_output
  Layer 5: 用户确认        — confirm_flag_callback 最终确认

Layers 1-3 在本文件中实现，Layers 4-5 由 solve_agent.py 调用方负责。
"""

import re
import logging
from typing import List, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from utils.self_consistency import SelfConsistencyVoter

logger = logging.getLogger(__name__)

# ── Layer 1: 正则模式匹配（按优先级排序） ──

# 常见 CTF flag 格式（按优先级排序 — 具体赛事前缀优先于通用模式，避免子串截断）
_FLAG_PATTERNS = [
    # 1a. 具体赛事前缀（24+ 已知 CTF 赛事，避免被通用 CTF/HTB 模式截断）
    re.compile(
        r'(?:shellmates|inctf|picoCTF|csaw|hitcon|defcon|sekai|asis|angstrom|b01lers'
        r'|corctf|dice|DUCTF|idek|kalmar|LITCTF|maple|osu|pbctf|plaid|port'
        r'|ractf|squ1rrel|sunshinectf|TFCCTF|tsgctf|uiuctf|utctf|vishwaCTF'
        r'|wacon|wpictf|zer0pts)\{[^}]+\}', re.IGNORECASE,
    ),
    # 1b. 通用已知格式
    re.compile(r'flag\{[^}]+\}', re.IGNORECASE),
    re.compile(r'FLAG\{[^}]+\}'),
    re.compile(r'CTF\{[^}]+\}', re.IGNORECASE),
    re.compile(r'HTB\{[^}]+\}', re.IGNORECASE),
    re.compile(r'HackTheBox\{[^}]+\}', re.IGNORECASE),
    re.compile(r'picoCTF\{[^}]+\}'),
    # 1c. 通用兜底：前缀 ≥3 字符 + 大括号内容 ≥3 字符（捕获未知赛事短 flag）
    #     允许特殊字符以涵盖 base64/编码 类 flag
    re.compile(r'[A-Za-z0-9_]{3,}\{[A-Za-z0-9_!@#$%^&*()\-+=.\[\]|:;<>?,/~` ]{3,}\}'),
]

# ── Layer 2: 误报过滤 ──

# 明确不是 flag 的模式（降低误报）
_FALSE_POSITIVE_PATTERNS = [
    re.compile(r'^(?:function|const|let|var|class|import|export|require)\s*[A-Za-z0-9_]*\s*\{'),
    re.compile(r'^\s*"[A-Za-z0-9_]+"\s*:\s*\{'),   # JSON key
    re.compile(r'\{[^}]*"[^}"]*"[^}]*\}'),           # 含引号的值（JSON/代码模板）
    re.compile(r'(?<![A-Za-z0-9_])\{[^}]{0,3}\}'),   # 空或极短内容（排除 flag{x} 误伤）
    re.compile(r'<[^>]+\{[^}]*\}[^>]*>'),           # HTML 标签内含大括号
    re.compile(r'[a-z]+://[^}]*\{[^}]*\}'),         # URL 中含大括号（非 flag）
]


def _is_false_positive(match_text: str) -> bool:
    """Layer 2: 检查匹配文本是否为已知误报模式。"""
    for fp in _FALSE_POSITIVE_PATTERNS:
        if fp.search(match_text):
            return True
    return False


# ── Layer 1+2: 正则检测入口 ──

def detect_flag(text: str) -> Optional[str]:
    """扫描文本，返回第一个匹配的 flag（按优先级，排除误报）。"""
    if not text:
        return None
    for pattern in _FLAG_PATTERNS:
        for match in pattern.finditer(text):
            candidate = match.group(0)
            if not _is_false_positive(candidate):
                return candidate
    return None


def extract_all_flags(text: str) -> List[str]:
    """提取文本中所有匹配的 flag（排除误报）。"""
    if not text:
        return []
    results: List[str] = []
    for pattern in _FLAG_PATTERNS:
        for match in pattern.finditer(text):
            candidate = match.group(0)
            if not _is_false_positive(candidate):
                results.append(candidate)
    # 保留所有匹配(含跨模式重复),由调用方按需去重
    return results


# ── Layer 3: SC 语义验证 ──

async def verify_flag_semantic(
    flag_candidate: str,
    context_text: str,
    voter: "SelfConsistencyVoter",
) -> bool:
    """Layer 3: 使用 Self-Consistency 投票验证 regex 匹配到的 flag 候选。

    仅在 regex 匹配到候选且需要二次确认时调用（保守策略，低成本）。

    Args:
        flag_candidate: regex 匹配到的 flag 字符串
        context_text: flag 出现的上下文（工具输出的周围文本，≤5000 字符）
        voter: SelfConsistencyVoter 实例

    Returns:
        True 如果投票确认为真 flag
    """
    try:
        result = await voter.verify_flag(flag_candidate, context_text)
        logger.info(
            "[SC-Flag] candidate=%s decision=%s confidence=%.2f votes=%s escalated=%s",
            flag_candidate[:60], result.decision, result.confidence,
            result.votes, result.escalated,
        )
        return result.decision == "is_flag" and result.confidence >= 0.5
    except Exception as e:
        logger.warning("[SC-Flag] 验证异常，默认信任 regex: %s", e)
        return True