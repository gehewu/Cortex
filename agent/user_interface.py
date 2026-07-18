"""用户界面抽象接口 — 解耦 Agent 与输入输出方式。

默认提供 CLIUserInterface（print/input），未来可替换为 API 实现。
"""

import logging
from abc import ABC, abstractmethod
from typing import List, Tuple

logger = logging.getLogger(__name__)


class UserInterface(ABC):
    """用户界面抽象基类。"""

    @abstractmethod
    def display(self, message: str, agent: str = ""):
        """向用户显示一条消息。

        Args:
            message: 消息内容
            agent: 发送消息的 Agent 标识（如 "commander"/"recon"），空字符串表示系统消息
        """

    # ── 阶段/思考/工具事件 (Web UI 友好) ─────────────────────────────────

    def emit_phase(self, phase: str, title: str, detail: str = "", agent: str = ""):
        """向 UI 推送一个阶段标记（阶段开始/结束、轮次切换、模式切换等）。

        Args:
            phase: 'start' | 'end' | 'info'
            title: 阶段标题（如 "Round 2/8"、"初始分析"、"ExploitAgent 启动"）
            detail: 阶段详细描述
            agent: 关联的 Agent 标识
        """

    def emit_think(self, content: str, agent: str = "", step: int = 0,
                   extra: dict = None):
        """向 UI 推送 LLM 的思考过程（已被 Web UI 视为核心可观测性事件）。

        Args:
            content: 思考内容
            agent: Agent 标识
            step: 当前步骤编号
            extra: 附加元数据（如 model、tokens、latency）
        """

    def emit_tool_call(self, tool_name: str, arguments: dict, agent: str = "",
                       step: int = 0):
        """向 UI 推送工具调用请求。

        Args:
            tool_name: 工具名
            arguments: 工具参数
            agent: 发起调用的 Agent
            step: 步骤编号
        """

    def emit_tool_result(self, tool_name: str, status: str, summary: str,
                         agent: str = "", step: int = 0,
                         raw_preview: str = ""):
        """向 UI 推送工具执行结果。

        Args:
            tool_name: 工具名
            status: 'ok' | 'error' | 'timeout'
            summary: 摘要
            agent: 调用的 Agent
            step: 步骤编号
            raw_preview: 原始输出预览（截断）
        """

    @abstractmethod
    def emit_breaker(self, kind: str, count: int, max_count: int,
                     triggered: bool, agent: str = ""):
        """向 UI 推送熔断事件（LLM 熔断 / 成本超限）。

        Args:
            kind: 'llm_failure' | 'cost_exceeded'
            count: 当前计数（失败次数 或 当前成本）
            max_count: 上限（最大失败次数 或 成本预算）
            triggered: 是否已触发熔断
            agent: 触发熔断的 Agent
        """

    @abstractmethod
    def emit_cost_warning(self, current: float, budget: float,
                          ratio: float, agent: str = ""):
        """向 UI 推送成本警告。

        Args:
            current: 当前累计成本 (USD)
            budget: 成本预算上限 (USD)
            ratio: current / budget 占比
            agent: 触发警告的 Agent
        """

    @abstractmethod
    def choose(self, prompt: str, options: List[str]) -> str:
        """让用户从选项列表中选择，返回选项文本（非编号）。"""

    @abstractmethod
    def confirm(self, prompt: str, yes_label: str = "y", no_label: str = "n") -> bool:
        """让用户确认是/否。"""

    @abstractmethod
    def prompt_text(self, prompt: str) -> str:
        """获取用户自由文本输入。"""

    def display_separator(self, char: str = "=", length: int = 48):
        """显示分隔线。"""
        self.display(char * length)


class CLIUserInterface(UserInterface):
    """命令行界面实现 — 使用 print / input。"""

    def display(self, message: str, agent: str = ""):
        prefix = f"[{agent}] " if agent else ""
        print(f"{prefix}{message}")

    # ── 阶段/思考/工具事件 (CLI 降级实现) ─────────────────────────────────

    def emit_phase(self, phase: str, title: str, detail: str = "", agent: str = ""):
        marker = {
            "start": "▶",
            "end": "■",
            "info": "·",
        }.get(phase, "·")
        line = f"{marker} {title}" + (f" — {detail}" if detail else "")
        self.display(line, agent=agent or "system")

    def emit_think(self, content: str, agent: str = "", step: int = 0,
                   extra: dict = None):
        # 截断超长输出避免淹没控制台
        snippet = content if len(content) <= 600 else content[:600] + "…"
        prefix = f"💭 [{agent} step {step}]" if agent else "💭"
        print(f"{prefix} {snippet}")

    def emit_tool_call(self, tool_name: str, arguments: dict, agent: str = "",
                       step: int = 0):
        import json as _json
        args = _json.dumps(arguments, ensure_ascii=False)
        if len(args) > 200:
            args = args[:200] + "…"
        prefix = f"🔧 [{agent} step {step}]" if agent else "🔧"
        print(f"{prefix} {tool_name}({args})")

    def emit_tool_result(self, tool_name: str, status: str, summary: str,
                         agent: str = "", step: int = 0,
                         raw_preview: str = ""):
        marker = {"ok": "✓", "error": "✗", "timeout": "⏱"}.get(status, "·")
        prefix = f"↳ [{agent} step {step}]" if agent else "↳"
        print(f"{prefix} {marker} {tool_name} → {summary}")
        if raw_preview:
            prev = raw_preview if len(raw_preview) <= 400 else raw_preview[:400] + "…"
            for line in prev.splitlines()[:8]:
                print(f"    │ {line}")

    def emit_breaker(self, kind: str, count: int, max_count: int,
                     triggered: bool, agent: str = ""):
        prefix = f"⚠ [{agent}]" if agent else "⚠"
        label = "LLM 熔断" if kind == "llm_failure" else "成本熔断"
        state = "已触发" if triggered else "接近上限"
        print(f"{prefix} {label}: {count}/{max_count} ({state})")

    def emit_cost_warning(self, current: float, budget: float,
                          ratio: float, agent: str = ""):
        prefix = f"💰 [{agent}]" if agent else "💰"
        print(f"{prefix} 成本警告: $%.4f / $%.2f (%.0f%%)" % (current, budget, ratio * 100))

    def choose(self, prompt: str, options: List[str]) -> str:
        self.display(f"\n{prompt}")
        for i, opt in enumerate(options, 1):
            self.display(f"{i}. {opt}")
        while True:
            try:
                choice = input("请输入选项编号: ").strip()
            except (EOFError, OSError):
                logger.warning("非交互环境，默认选择第一项")
                return options[0]
            if choice.isdigit() and 1 <= int(choice) <= len(options):
                return options[int(choice) - 1]
            self.display(f"无效选项，请输入 1-{len(options)}")

    def confirm(self, prompt: str, yes_label: str = "y", no_label: str = "n") -> bool:
        self.display(prompt)
        while True:
            try:
                response = input(
                    f"输入 '{yes_label}' 确认, '{no_label}' 取消: "
                ).strip().lower()
            except (EOFError, OSError):
                logger.warning("非交互环境，默认取消")
                return False
            if response == yes_label:
                return True
            elif response == no_label:
                return False
            self.display(f"无效输入，请输入 '{yes_label}' 或 '{no_label}'")

    def prompt_text(self, prompt: str) -> str:
        try:
            return input(prompt).strip()
        except (EOFError, OSError):
            logger.warning("非交互环境，返回空字符串")
            return ""
