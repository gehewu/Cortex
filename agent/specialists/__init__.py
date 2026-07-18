"""SpecialistAgent (Layer 3) — Prompt 增强插件，无独立 LLM。

每个 Specialist 加载相关 SKILL.md 文件，将领域知识注入 Layer 2 Agent 的 system prompt。
不发起独立的 LLM 调用——仅做知识检索和 Prompt 格式化。
"""

from agent.specialists.base import SpecialistBase, Skill
from agent.specialists.web import WebSpecialist
from agent.specialists.crypto import CryptoSpecialist
from agent.specialists.pwn import PwnSpecialist
from agent.specialists.reverse import ReverseSpecialist
from agent.specialists.forensics import ForensicsSpecialist
from agent.specialists.misc import MiscSpecialist
from agent.specialists.network import NetworkSpecialist

__all__ = [
    "SpecialistBase", "Skill",
    "WebSpecialist", "CryptoSpecialist", "PwnSpecialist",
    "ReverseSpecialist", "ForensicsSpecialist",
    "MiscSpecialist", "NetworkSpecialist",
]


def get_specialist_for_category(category: str) -> SpecialistBase:
    """根据 CTF 题型类别获取对应的 Specialist。

    Args:
        category: web / crypto / pwn / reverse / forensics / misc / network

    Returns:
        对应的 Specialist 实例
    """
    _map = {
        "web": WebSpecialist,
        "crypto": CryptoSpecialist,
        "pwn": PwnSpecialist,
        "reverse": ReverseSpecialist,
        "forensics": ForensicsSpecialist,
        "misc": MiscSpecialist,
        "network": NetworkSpecialist,
    }
    cls = _map.get(category.lower())
    if cls is None:
        return MiscSpecialist()  # 兜底
    return cls()


def get_all_specialists() -> list:
    """返回所有 Specialist 实例。"""
    return [
        WebSpecialist(), CryptoSpecialist(), PwnSpecialist(),
        ReverseSpecialist(), ForensicsSpecialist(),
        MiscSpecialist(), NetworkSpecialist(),
    ]
