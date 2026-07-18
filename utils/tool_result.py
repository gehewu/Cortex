"""标准化工具执行结果 — 每个工具调用返回此结构，供 Blackboard / Agent 消费。

设计原则 (来自 suggestion.txt 5.3):
  - data: 结构化字段（可由代码消费、序列化）
  - summary: 规则压缩的人类可读摘要（节省 LLM token）
  - evidence: 关键证据行（flag、漏洞确认信息等）
"""

import time
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ToolResult:
    """工具执行的标准结果。

    Attributes:
        success: 工具是否执行成功
        tool_name: 工具名称
        arguments: 原始调用参数
        data: 结构化数据 (e.g. {'ports': [80,443], 'service': 'nginx'})
        raw_output: 原始输出文本
        summary: 规则解析后的摘要（供 LLM 消费，节省 token）
        evidence: 关键证据行列表（flag、漏洞确认信息、报错等）
        error: 失败时的错误信息
        flags_found: 输出中检测到的 flag 列表
        timestamp: 执行时间戳
    """
    success: bool
    tool_name: str
    arguments: dict
    data: dict = field(default_factory=dict)
    raw_output: str = ""
    summary: str = ""
    evidence: list = field(default_factory=list)
    error: Optional[str] = None
    flags_found: list = field(default_factory=list)
    timestamp: float = field(default_factory=time.time)

    @classmethod
    def from_success(cls, tool_name: str, arguments: dict,
                     raw_output: str, summary: str = "",
                     data: dict = None, evidence: list = None,
                     flags_found: list = None) -> "ToolResult":
        """工厂方法 — 成功执行。"""
        return cls(
            success=True,
            tool_name=tool_name,
            arguments=arguments,
            raw_output=raw_output,
            summary=summary or raw_output,
            data=data or {},
            evidence=evidence or [],
            flags_found=flags_found or [],
        )

    @classmethod
    def from_error(cls, tool_name: str, arguments: dict,
                   error: str, raw_output: str = "") -> "ToolResult":
        """工厂方法 — 执行失败。"""
        return cls(
            success=False,
            tool_name=tool_name,
            arguments=arguments,
            error=error,
            raw_output=raw_output,
            summary=error,
        )

    @property
    def has_flag(self) -> bool:
        """输出中是否包含 flag。"""
        return len(self.flags_found) > 0

    @property
    def total_size(self) -> int:
        """原始输出字节数。"""
        return len(self.raw_output)

    @property
    def summary_size(self) -> int:
        """摘要字节数。"""
        return len(self.summary)

    @property
    def compression_ratio(self) -> float:
        """压缩比 = summary_size / total_size, 0 表示无输出。"""
        if self.total_size == 0:
            return 0.0
        return self.summary_size / self.total_size

    def to_dict(self) -> dict:
        """序列化为 dict (用于 checkpoint / Blackboard 存储)。"""
        return {
            "success": self.success,
            "tool_name": self.tool_name,
            "arguments": self.arguments,
            "data": self.data,
            "raw_output": self.raw_output[:2000],   # 截断长输出
            "summary": self.summary[:2000],
            "evidence": self.evidence,
            "error": self.error,
            "flags_found": self.flags_found,
            "timestamp": self.timestamp,
        }

    def __repr__(self) -> str:
        status = "OK" if self.success else "FAIL"
        size_info = f" {self.total_size}>{self.summary_size}B" if self.total_size else ""
        flag_info = f" FLAG:{self.flags_found[0]}" if self.flags_found else ""
        return (
            f"ToolResult({status} {self.tool_name}{size_info}{flag_info})"
        )
