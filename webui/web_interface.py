import asyncio
import logging
import threading
import time
import uuid
from typing import Optional

from agent.user_interface import UserInterface

logger = logging.getLogger(__name__)


class WebSocketUserInterface(UserInterface):
    """UserInterface implementation that bridges agent execution to WebSocket.

    Called from background threads (CommanderAgent uses ThreadPoolExecutor),
    uses asyncio.run_coroutine_threadsafe() to schedule WebSocket sends on
    the main event loop.

    Blocking methods (choose/confirm) use threading.Event to wait for
    the user's response arriving via WebSocket.
    """

    def __init__(self, session_id: str, ws_manager, loop: asyncio.AbstractEventLoop,
                 stop_event: Optional[threading.Event] = None):
        self._session_id = session_id
        self._ws_manager = ws_manager
        self._loop = loop
        self._pending_decisions: dict[str, threading.Event] = {}
        self._decision_results: dict[str, str] = {}
        self._lock = threading.Lock()
        self._stop_event = stop_event  # 会话级停止信号,choose/prompt_text 阻塞时定期检查
        self._agent_ref = None  # 引用活跃 Agent 实例, 用于 /runtime 端点
        self._on_waiting_change = None  # 等待状态变更回调, 由 app.py 注册

    def is_waiting_for_user(self) -> bool:
        """是否有未决的用户决策(choose/prompt_text 正在阻塞等待)。

        供 watchdog 调用:用户正在交互时不应被视为卡死。
        """
        with self._lock:
            return bool(self._pending_decisions)

    def _notify_waiting(self, waiting: bool):
        """通知会话状态变更:Agent 进入/退出等待用户决策。

        - 触发 app.py 注册的回调以更新 session status (WAITING_HIL / RUNNING)
        - 同时广播 status 消息给前端实时反映
        """
        cb = self._on_waiting_change
        if cb is not None:
            try:
                cb(waiting)
            except Exception:
                logger.warning("on_waiting_change callback failed", exc_info=True)
        self._send({
            "type": "status",
            "status": "waiting_hil" if waiting else "running",
            "session_id": self._session_id,
        })

    def _set_agent_ref(self, agent):
        """设置 Agent 引用，供 /api/sessions/{id}/runtime 端点读取状态。"""
        self._agent_ref = agent

    # ── helpers ──────────────────────────────────────────────────────

    def _send(self, message: dict):
        """Thread-safe async WebSocket broadcast."""
        try:
            asyncio.run_coroutine_threadsafe(
                self._ws_manager.broadcast(self._session_id, message),
                self._loop,
            )
        except Exception as e:
            logger.warning("WebSocketUserInterface._send failed: %s", e)

    # ── UserInterface implementation ─────────────────────────────────

    def display(self, message: str, agent: str = ""):
        self._send({
            "type": "think",
            "agent": agent or "system",
            "content": message,
            "timestamp": time.time(),
        })

    def choose(self, prompt: str, options: list[str]) -> str:
        decision_id = uuid.uuid4().hex[:12]
        event = threading.Event()

        with self._lock:
            self._pending_decisions[decision_id] = event

        self._send({
            "type": "decision_request",
            "id": decision_id,
            "question": prompt,
            "options": options,
        })
        self._notify_waiting(True)

        self._await_decision(event, decision_id, default=options[0] if options else "")
        self._notify_waiting(False)

        with self._lock:
            result = self._decision_results.pop(decision_id, options[0] if options else "")
            self._pending_decisions.pop(decision_id, None)

        return result

    def confirm(self, prompt: str, yes_label: str = "y", no_label: str = "n") -> bool:
        choice = self.choose(prompt, [yes_label, no_label])
        return choice == yes_label

    def prompt_text(self, prompt: str) -> str:
        """Block until the user submits free-text via WebSocket.

        Reuses the same decision_id/Event/result pattern as `choose()`.
        Sends a `text_request` message; the WS handler should call
        `resolve_decision(decision_id, text)` when the user submits.

        Times out after 300s and returns "" so the agent does not hang
        forever when the user closes the browser tab.
        """
        decision_id = uuid.uuid4().hex[:12]
        event = threading.Event()

        with self._lock:
            self._pending_decisions[decision_id] = event

        self._send({
            "type": "text_request",
            "id": decision_id,
            "question": prompt,
        })
        self._notify_waiting(True)

        self._await_decision(event, decision_id, default="")
        self._notify_waiting(False)

        with self._lock:
            result = self._decision_results.pop(decision_id, "")
            self._pending_decisions.pop(decision_id, None)

        return result

    def _await_decision(self, event: threading.Event, decision_id: str,
                        default: str, timeout: float = 300.0):
        """阻塞等待用户决策,期间定期检查 stop_event 以便及时响应"停止"。

        - 收到决策(event 被 set)→ 立即返回
        - stop_event 被 set → 立即返回(用 default 占位,调用方自行收尾)
        - 超过 timeout 秒 → 返回(用 default,避免永久挂起)
        """
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self._stop_event is not None and self._stop_event.is_set():
                logger.info("决策 %s 因会话停止而取消", decision_id)
                return
            # 每 5s 醒来检查一次 stop_event,长于 LLM 调用通常不会卡这么久
            if event.wait(timeout=5):
                return

    # ── called from WebSocket handler ────────────────────────────────

    def resolve_decision(self, decision_id: str, choice: str):
        """Resolve a pending decision with the user's choice."""
        with self._lock:
            event = self._pending_decisions.get(decision_id)
            if event:
                self._decision_results[decision_id] = choice
                event.set()
                logger.info("Decision resolved: %s -> %s", decision_id, choice)
            else:
                logger.warning("No pending decision found: %s", decision_id)

    # ── 阶段/思考/工具事件 ────────────────────────────────────────────────

    def emit_phase(self, phase: str, title: str, detail: str = "", agent: str = ""):
        """阶段标记 — 区分"开始/结束/信息"，Web UI 用专门样式渲染。"""
        self._send({
            "type": "phase",
            "phase": phase,
            "title": title,
            "detail": detail,
            "agent": agent or "system",
            "timestamp": time.time(),
        })

    def emit_think(self, content: str, agent: str = "", step: int = 0,
                   extra: dict = None):
        """LLM 思考过程推送（与 display() 的 'think' 类型一致，但更结构化）。"""
        self._send({
            "type": "think",
            "agent": agent or "system",
            "content": content,
            "step": step,
            "extra": extra or {},
            "timestamp": time.time(),
        })

    def emit_tool_call(self, tool_name: str, arguments: dict, agent: str = "",
                       step: int = 0):
        """工具调用请求推送。"""
        self._send({
            "type": "tool_call",
            "agent": agent or "system",
            "tool": tool_name,
            "arguments": arguments or {},
            "step": step,
            "timestamp": time.time(),
        })

    def emit_tool_result(self, tool_name: str, status: str, summary: str,
                         agent: str = "", step: int = 0,
                         raw_preview: str = ""):
        """工具执行结果推送。"""
        self._send({
            "type": "tool_result",
            "agent": agent or "system",
            "tool": tool_name,
            "status": status,
            "summary": summary,
            "raw_preview": raw_preview or "",
            "step": step,
            "timestamp": time.time(),
        })

    # ── 升级功能事件（Web UI 衔接） ──────────────────────────────────────

    def emit_breaker(self, kind: str, count: int, max_count: int,
                     triggered: bool, agent: str = ""):
        """熔断状态变更（LLM 调用熔断/成本熔断）。

        Args:
            kind: 'llm_failure' | 'cost_exceeded'
            count: 当前计数（失败次数 或 当前成本）
            max_count: 上限（最大失败次数 或 成本预算）
            triggered: 是否已触发熔断
            agent: 触发熔断的 Agent
        """
        self._send({
            "type": "breaker",
            "kind": kind,
            "count": count,
            "max": max_count,
            "triggered": triggered,
            "agent": agent or "system",
            "timestamp": time.time(),
        })

    def emit_verification(self, vuln_type: str, target: str, attempts: int,
                           status: str, description: str = ""):
        """漏洞验证闭环状态。

        status: 'started' | 'confirmed' | 'abandoned' | 'pending'
        """
        self._send({
            "type": "verification",
            "vuln_type": vuln_type,
            "target": target,
            "attempts": attempts,
            "status": status,
            "description": description,
            "timestamp": time.time(),
        })

    def emit_credential(self, cred_type: str, value: str, source: str):
        """凭据自动发现通知（凭据自动跟踪）。"""
        self._send({
            "type": "credential",
            "cred_type": cred_type,
            # 前端展示仅需短预览，原始值持久化在后端日志
            "value_preview": value[:40] + ("..." if len(value) > 40 else ""),
            "source": source,
            "timestamp": time.time(),
        })

    def emit_cost_warning(self, current: float, budget: float,
                          ratio: float, agent: str = ""):
        """成本接近上限警告（成本熔断）。

        Args:
            current: 当前累计成本 (USD)
            budget: 成本预算上限 (USD)
            ratio: current / budget 占比
            agent: 触发警告的 Agent
        """
        self._send({
            "type": "cost_warning",
            "current": round(current, 4),
            "budget": round(budget, 2),
            "ratio": round(ratio, 4),
            "agent": agent or "system",
            "timestamp": time.time(),
        })

    def emit_stuck(self, dimension: int, counter: int, max_counter: int):
        """僵局检测触发（6 维僵局检测）。"""
        self._send({
            "type": "stuck",
            "dimension": dimension,
            "counter": counter,
            "max": max_counter,
            "timestamp": time.time(),
        })
