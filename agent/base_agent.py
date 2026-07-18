"""BaseAgent — Layer 2 Agent 抽象基类。

四层架构中的位置:
  Layer 1  CommanderAgent → 调度与策略
  Layer 2  BaseAgent → 当前模块（Recon/Exploit/Analysis 的公共接口）
  Layer 3  Specialist → Prompt 增强
  Layer 4  ToolAgent → 纯执行

职责:
  - 定义所有 Layer 2 Agent 的公共接口
  - 持有 Blackboard（共享状态）、ToolAgent（工具执行）、MessageBus（任务收发）
  - 持有 Specialist 列表，用于增强 system prompt
  - 每个子类拥有独立的 LLM 实例（Plan A: 独立上下文）
"""

import logging
from abc import ABC, abstractmethod
from typing import Dict, List, Optional

from agent.blackboard import Blackboard
from agent.message_bus import MessageBus, Task, TaskResult
from agent.tool_agent import ToolAgent
from agent.specialists.base import SpecialistBase
from utils.llm_request import LLMRequest

logger = logging.getLogger(__name__)


class BaseAgent(ABC):
    """Layer 2 Agent 抽象基类。

    子类需实现:
      - agent_type: str            — 唯一标识 (recon / exploit / analysis)
      - _default_specialists()     — 返回默认 Specialist 实例列表
      - execute(task) -> TaskResult — 核心执行逻辑
    """

    agent_type: str = "base"

    def __init__(
        self,
        blackboard: Blackboard,
        tool_agent: Optional[ToolAgent] = None,
        message_bus: Optional[MessageBus] = None,
        llm_config_name: str = "solve_agent",
        specialists: Optional[List[SpecialistBase]] = None,
        ui=None,
    ):
        """
        Args:
            blackboard: 共享状态板（必需）
            tool_agent: 工具执行 Agent（可选，默认创建新实例）
            message_bus: 消息总线（可选，用于接收任务）
            llm_config_name: LLM 配置键名
            specialists: 专家列表（可选，默认使用 _default_specialists()）
            ui: 可选的用户界面（Web UI / CLI），用于推送 phase/think/tool_call 事件
        """
        self.blackboard = blackboard
        self.tool_agent = tool_agent or ToolAgent()
        self.message_bus = message_bus
        self._llm_config_name = llm_config_name
        self._llm: Optional[LLMRequest] = None
        self._specialists: Optional[List[SpecialistBase]] = None
        self._custom_specialists = specialists
        # 用户界面（用于向前端推送 phase/think/tool_call/tool_result 事件）
        # 接受 None / CLIUserInterface / WebSocketUserInterface 等任意实现
        self.ui = ui
        # 当前正在执行的 step 编号（供 think/工具事件回填）
        self._step_count = 0

        # LLM 调用熔断
        self._llm_failure_count = 0
        self._max_llm_failures = 3

        # 成本熔断 — 从全局配置读取预算上限
        self._max_cost_usd = 0.0
        self._cost_breaker_triggered = False
        try:
            from config import Config
            self._max_cost_usd = Config.load_config().get("max_solve_cost_usd", 0)
        except Exception:
            pass

        # 自动订阅 Blackboard 事件
        self._setup_blackboard_subscriptions()

    # ── LLM 懒加载 ────────────────────────────────────────────────────

    @property
    def llm(self) -> LLMRequest:
        """延迟创建 LLM 实例（首次访问时初始化）。"""
        if self._llm is None:
            self._llm = LLMRequest(self._llm_config_name)
        return self._llm

    @property
    def specialists(self) -> List[SpecialistBase]:
        """获取 Specialist 列表。"""
        if self._specialists is None:
            self._specialists = self._custom_specialists or self._default_specialists()
        return self._specialists

    # ── LLM 熔断 ───────────────────────────────────────────────────────

    def _call_llm_safe(self, prompt: str, use_tool: bool = False,
                       tools: List[dict] = None, tool_choice: str = "auto",
                       **kwargs) -> Optional:
        """安全的 LLM 调用封装 — 自动追踪失败计数。

        调用成功时自动重置 _llm_failure_count；失败时递增计数。
        子类应通过此方法调用 LLM 而非直接使用 self.llm.*。

        Args:
            prompt: 提示词文本
            use_tool: True 时调用 tool_completion，否则 text_completion
            tools: Function Calling 工具 schema（use_tool=True 时使用）
            tool_choice: Function Calling 模式
            **kwargs: 传递给 LLMRequest 的额外参数

        Returns:
            成功: (content, tool_calls) 或 ModelResponse
            LLM 异常: None
            熔断触发: None（同时记录日志）
            成本超限: None（同时记录日志）
        """
        if self._llm_failure_count >= self._max_llm_failures:
            logger.warning(
                "[%s] LLM 熔断已触发 (%d/%d)，拒绝调用",
                self.agent_type, self._llm_failure_count, self._max_llm_failures,
            )
            if self.ui is not None:
                try:
                    self.ui.emit_breaker(
                        kind="llm_failure",
                        count=self._llm_failure_count,
                        max_count=self._max_llm_failures,
                        triggered=True,
                        agent=self.agent_type,
                    )
                except Exception:
                    pass
            return None

        if self._is_cost_exceeded():
            logger.warning("[%s] 成本超限 ($%.2f)，拒绝调用",
                           self.agent_type, self._max_cost_usd)
            if self.ui is not None:
                try:
                    from utils.token_tracker import get_token_tracker
                    current_cost = get_token_tracker().snapshot().get("cost", 0.0)
                    budget = self._max_cost_usd
                    ratio = (current_cost / budget) if budget > 0 else 0.0
                    self.ui.emit_cost_warning(
                        current=current_cost,
                        budget=budget,
                        ratio=ratio,
                        agent=self.agent_type,
                    )
                except Exception:
                    pass
            return None

        try:
            if use_tool and tools:
                result = self.llm.tool_completion(
                    prompt=prompt, tools=tools,
                    tool_choice=tool_choice, **kwargs,
                )
            else:
                result = self.llm.text_completion(
                    prompt=prompt, json_check=False, **kwargs,
                )
            self._llm_failure_count = 0  # 成功 — 复位计数器
            return result
        except Exception as e:
            self._llm_failure_count += 1
            logger.error(
                "[%s] LLM 调用失败 (%d/%d): %s",
                self.agent_type, self._llm_failure_count, self._max_llm_failures, e,
            )
            return None

    def _is_llm_circuit_broken(self) -> bool:
        """检查 LLM 熔断是否已触发。"""
        return self._llm_failure_count >= self._max_llm_failures

    def _is_cost_exceeded(self) -> bool:
        """检查累计 API 费用是否超过设定上限。

        Returns:
            True 表示费用已超过上限（且上限 > 0），应终止执行。
        """
        if self._max_cost_usd <= 0 or self._cost_breaker_triggered:
            return self._cost_breaker_triggered
        try:
            from utils.token_tracker import get_token_tracker
            cost = get_token_tracker().snapshot().get("cost", 0.0)
            if self._step_count and self._step_count % 10 == 1:
                logger.info("[%s] 当前 API 费用: $%.4f (上限 $%.2f)",
                            self.agent_type, cost, self._max_cost_usd)
            if cost >= self._max_cost_usd:
                self._cost_breaker_triggered = True
                logger.warning(
                    "[%s] 成本熔断触发: $%.4f >= $%.2f",
                    self.agent_type, cost, self._max_cost_usd,
                )
                return True
        except Exception as e:
            logger.debug("[%s] 成本检查异常 (不阻断): %s", self.agent_type, e)
        return False

    # ── 抽象方法 ──────────────────────────────────────────────────────

    @abstractmethod
    def execute(self, task: Task) -> TaskResult:
        """执行一个任务并返回结果。

        Args:
            task: 从 MessageBus 接收的任务

        Returns:
            TaskResult 包含执行结果
        """
        ...

    def _default_specialists(self) -> List[SpecialistBase]:
        """子类覆盖以返回默认 Specialist 列表。"""
        return []

    # ── Blackboard 订阅 ────────────────────────────────────────────────

    def _setup_blackboard_subscriptions(self):
        """子类覆盖以订阅感兴趣的 Blackboard 事件。"""
        pass

    # ── Prompt 构建辅助 ───────────────────────────────────────────────

    def build_system_prompt(self, task_instruction: str,
                            context: Optional[dict] = None) -> str:
        """构建增强后的 system prompt（注入 Specialist 知识）。

        Args:
            task_instruction: 任务指令
            context: 额外上下文

        Returns:
            增强后的 system prompt
        """
        context = context or {}

        # 基础 prompt
        base = self._get_base_prompt()
        prompt = base + f"\n\n## 当前任务\n{task_instruction}"

        # 注入 Blackboard 相关状态
        bb_context = self._get_blackboard_context()
        if bb_context:
            prompt += f"\n\n## 当前状态\n{bb_context}"

        # 注入 Specialist 知识
        for specialist in self.specialists:
            if specialist.is_relevant(self.blackboard):
                query = context.get("query", task_instruction)
                prompt = specialist.enhance_prompt(prompt, {"query": query}, self.blackboard)

        return prompt

    def _get_base_prompt(self) -> str:
        """返回此 Agent 角色的基础 system prompt。子类覆盖。"""
        return ""

    def _get_blackboard_context(self) -> str:
        """从 Blackboard 提取与当前 Agent 相关的上下文摘要。"""
        parts = []
        stats = self.blackboard.get_stats()

        if stats["targets"] > 0:
            parts.append(self.blackboard.get_summary(max_targets=5, max_findings=3))

        active = self.blackboard.get_active_hypotheses()
        if active:
            parts.append("### 活跃假设")
            for h in active[:5]:
                parts.append(f"- [{h.id}] P={h.priority} {h.description[:120]}")

        assigned = self.blackboard.get_hypotheses_assigned_to(self.agent_type)
        if assigned:
            parts.append(f"### 委派给你的假设 ({len(assigned)} 个)")
            for h in assigned[:3]:
                facts = self.blackboard.get_facts_for_hypothesis(h.id)
                facts_str = "; ".join(f.content[:60] for f in facts[:3])
                parts.append(f"- [{h.id}] {h.description[:120]}")
                if facts_str:
                    parts.append(f"  支撑事实: {facts_str}")

        return "\n".join(parts)

    # ── Blackboard 写入辅助 ────────────────────────────────────────────

    def _post_tool_result_facts(self, tool_result):
        """将 ToolResult 中的证据自动发布为 Blackboard 事实。

        Args:
            tool_result: ToolResult 实例
        """
        from utils.tool_result import ToolResult

        if not isinstance(tool_result, ToolResult):
            return

        # 发现的 flag
        for flag in tool_result.flags_found:
            self.blackboard.post_fact(
                content=f"发现 flag: {flag}",
                confidence=1.0,
                source=self.agent_type,
                evidence=[flag],
            )

        # 证据行
        for line in tool_result.evidence:
            confidence = 0.7
            # 错误信息通常是可靠的
            if any(kw in line.lower() for kw in ("error", "sql", "syntax")):
                confidence = 0.9
            elif any(kw in line.lower() for kw in ("warning", "notice")):
                confidence = 0.5
            self.blackboard.post_fact(
                content=line[:200],
                confidence=confidence,
                source=self.agent_type,
                evidence=[line[:500]],
            )

    def _post_finding(self, finding_type: str, severity: str, target: str,
                      evidence: str = "", confidence: str = "possible"):
        """向 Blackboard 发布一个发现。"""
        self.blackboard.add_finding(
            finding_type=finding_type,
            severity=severity,
            target=target,
            evidence=evidence,
            confidence=confidence,
        )

    # ── 序列化 ────────────────────────────────────────────────────────

    def get_state(self) -> dict:
        """返回 Agent 可序列化的状态快照。"""
        return {
            "agent_type": self.agent_type,
            "llm_config_name": self._llm_config_name,
            "llm_failure_count": self._llm_failure_count,
            "max_llm_failures": self._max_llm_failures,
            "max_cost_usd": self._max_cost_usd,
            "cost_breaker_triggered": self._cost_breaker_triggered,
        }

    def get_summary(self) -> str:
        """返回 Agent 摘要。"""
        return f"[{self.agent_type}] LLM={self._llm_config_name} Specialists={len(self.specialists)}"
