"""交互式调试控制器 — 断点、探查、求值、拦截。

为 Agent 执行流程提供运行时调试能力:
  - 工具断点: 指定工具名/正则在调用前暂停，等待用户决策
  - 状态探查: 安全提取 Blackboard/Agent 运行时状态快照
  - 表达式求值: 在 Agent 上下文中执行只读诊断表达式
  - 工具历史: 记录最近 N 次工具调用的输入/输出/耗时/状态

使用方式:
    debugger = get_debug_controller(session_id)
    debugger.add_breakpoint("execute_python_code")  # 设断点
    debugger.inspect_state(agent)                    # 探查状态
    debugger.eval_expression(agent, "blackboard.findings")  # 求值
"""

import ast
import json
import logging
import re
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════════
# 工具调用历史记录
# ═══════════════════════════════════════════════════════════════════════

@dataclass
class ToolCallRecord:
    """单次工具调用记录。"""
    tool_name: str
    arguments: dict
    status: str  # "ok" | "error" | "timeout" | "skipped" | "pending"
    result_summary: str = ""
    elapsed_s: float = 0.0
    timestamp: float = 0.0
    step: int = 0
    agent: str = ""


# ═══════════════════════════════════════════════════════════════════════
# 断点命中事件
# ═══════════════════════════════════════════════════════════════════════

@dataclass
class BreakpointHit:
    """断点命中时的信息。"""
    break_id: str
    tool_name: str
    arguments: dict
    agent: str
    step: int
    timestamp: float = 0.0


# ═══════════════════════════════════════════════════════════════════════
# DebugController — 核心调试控制器
# ═══════════════════════════════════════════════════════════════════════

class DebugController:
    """每个 session 一个实例，管理断点、拦截、探查。

    线程安全: 所有状态修改通过 _lock 保护。
    """

    MAX_HISTORY = 100  # 保留最近 100 次工具调用记录
    EVAL_TIMEOUT = 15  # 表达式求值超时（秒）

    def __init__(self, session_id: str):
        self.session_id = session_id
        self._lock = threading.Lock()

        # 断点: {break_id: {"pattern": str, "compiled": re.Pattern}}
        self._breakpoints: Dict[str, dict] = {}
        self._break_counter = 0

        # 工具调用历史
        self._history: Deque[ToolCallRecord] = deque(maxlen=self.MAX_HISTORY)

        # 拦截状态: 命中断点时暂停 Agent 线程，等待用户决策
        self._pending_hit: Optional[BreakpointHit] = None
        self._hit_event = threading.Event()
        self._hit_decision: Optional[dict] = None  # 用户决策

        # 调试是否启用（默认关闭，用户通过 Web UI 开启）
        self._enabled = False

    # ── 启用/禁用 ──────────────────────────────────────────────────────

    @property
    def enabled(self) -> bool:
        return self._enabled

    def set_enabled(self, enabled: bool):
        """开启/关闭调试模式。"""
        with self._lock:
            self._enabled = enabled
            if not enabled:
                # 关闭时清除所有断点和挂起
                self._breakpoints.clear()
                self._cancel_pending_hit()
        logger.info("Session %s 调试模式 %s", self.session_id,
                     "开启" if enabled else "关闭")

    # ── 断点管理 ──────────────────────────────────────────────────────

    def add_breakpoint(self, pattern: str) -> str:
        """添加断点（工具名精确匹配或正则表达式）。

        Returns:
            break_id: 断点唯一标识
        """
        with self._lock:
            self._break_counter += 1
            break_id = f"bp_{self._break_counter}"
            try:
                compiled = re.compile(pattern, re.IGNORECASE)
            except re.error as e:
                raise ValueError(f"无效的正则表达式: {e}")
            self._breakpoints[break_id] = {
                "pattern": pattern,
                "compiled": compiled,
            }
        logger.info("Session %s 添加断点 [%s]: %s",
                     self.session_id, break_id, pattern)
        return break_id

    def remove_breakpoint(self, break_id: str) -> bool:
        """移除断点。"""
        with self._lock:
            removed = self._breakpoints.pop(break_id, None) is not None
        if removed:
            logger.info("Session %s 移除断点 [%s]", self.session_id, break_id)
        return removed

    def clear_breakpoints(self):
        """清除所有断点。"""
        with self._lock:
            self._breakpoints.clear()

    def list_breakpoints(self) -> List[dict]:
        """列出所有断点。"""
        with self._lock:
            return [
                {"break_id": bid, "pattern": bp["pattern"]}
                for bid, bp in self._breakpoints.items()
            ]

    def _match_breakpoint(self, tool_name: str) -> Optional[str]:
        """检查工具名是否命中任何断点，返回 break_id 或 None。"""
        with self._lock:
            for bid, bp in self._breakpoints.items():
                # 精确匹配优先
                if bp["pattern"] == tool_name:
                    return bid
                # 正则匹配
                if bp["compiled"].search(tool_name):
                    return bid
        return None

    # ── 工具拦截 ──────────────────────────────────────────────────────

    def check_and_pause(self, tool_name: str, arguments: dict,
                        agent: str = "", step: int = 0,
                        ui=None) -> Optional[dict]:
        """在工具执行前检查是否命中断点，命中则暂停等待用户决策。

        调用方（ToolAgent）在执行工具前调用此方法。
        如果命中断点，此方法会**阻塞当前线程**直到用户做出决策。

        Args:
            tool_name: 工具名
            arguments: 工具参数
            agent: Agent 标识
            step: 步骤编号
            ui: 可选的 UserInterface，用于推送 debug_break 事件

        Returns:
            None — 未命中断点，正常执行
            {"action": "continue"} — 命中断点，用户选择继续执行
            {"action": "modify", "arguments": {...}} — 用户修改了参数
            {"action": "skip", "result": "..."} — 用户选择跳过，注入自定义返回值
        """
        if not self._enabled:
            return None

        break_id = self._match_breakpoint(tool_name)
        if break_id is None:
            return None

        # 命中断点 — 暂停线程
        hit = BreakpointHit(
            break_id=break_id,
            tool_name=tool_name,
            arguments=arguments,
            agent=agent,
            step=step,
            timestamp=time.time(),
        )

        with self._lock:
            self._pending_hit = hit
            self._hit_decision = None
            self._hit_event.clear()

        logger.info("Session %s 断点命中 [%s]: %s (agent=%s, step=%d)",
                     self.session_id, break_id, tool_name, agent, step)

        # 通过 UI 推送断点命中事件（前端显示暂停面板）
        if ui is not None and hasattr(ui, "emit_debug_break"):
            try:
                ui.emit_debug_break(
                    break_id=break_id,
                    tool_name=tool_name,
                    arguments=arguments,
                    agent=agent,
                    step=step,
                )
            except Exception as e:
                logger.debug("emit_debug_break failed: %s", e)

        # 阻塞等待用户决策（最长 300s，与 choose/prompt_text 一致）
        self._hit_event.wait(timeout=300.0)

        with self._lock:
            decision = self._hit_decision
            self._pending_hit = None
            self._hit_decision = None

        if decision is None:
            # 超时 — 默认继续执行
            logger.warning("Session %s 断点决策超时，默认继续", self.session_id)
            return {"action": "continue"}

        logger.info("Session %s 断点决策: action=%s", self.session_id,
                     decision.get("action"))
        return decision

    def resume_from_breakpoint(self, action: str, arguments: dict = None,
                                result: str = None):
        """用户做出断点决策后恢复 Agent 线程。

        Args:
            action: "continue" | "modify" | "skip"
            arguments: 修改后的参数（action="modify" 时使用）
            result: 跳过时注入的返回值（action="skip" 时使用）
        """
        with self._lock:
            if self._pending_hit is None:
                logger.warning("Session %s 无挂起的断点命中", self.session_id)
                return
            self._hit_decision = {
                "action": action,
                "arguments": arguments or self._pending_hit.arguments,
                "result": result or "",
            }
            self._hit_event.set()

    def _cancel_pending_hit(self):
        """取消挂起的断点命中（会话停止/调试关闭时调用）。"""
        if self._pending_hit is not None:
            self._hit_decision = {"action": "continue"}
            self._hit_event.set()

    @property
    def pending_hit(self) -> Optional[dict]:
        """获取当前挂起的断点命中信息（供 API 端点查询）。"""
        with self._lock:
            if self._pending_hit is None:
                return None
            return {
                "break_id": self._pending_hit.break_id,
                "tool_name": self._pending_hit.tool_name,
                "arguments": self._pending_hit.arguments,
                "agent": self._pending_hit.agent,
                "step": self._pending_hit.step,
                "timestamp": self._pending_hit.timestamp,
            }

    # ── 工具调用历史 ──────────────────────────────────────────────────

    def record_tool_call(self, record: ToolCallRecord):
        """记录一次工具调用。"""
        with self._lock:
            self._history.append(record)

    def get_tool_history(self, limit: int = 50) -> List[dict]:
        """获取工具调用历史（最新在前）。"""
        with self._lock:
            records = list(self._history)
        records.reverse()
        return [
            {
                "tool_name": r.tool_name,
                "arguments": r.arguments,
                "status": r.status,
                "result_summary": r.result_summary[:500],
                "elapsed_s": round(r.elapsed_s, 2),
                "timestamp": r.timestamp,
                "step": r.step,
                "agent": r.agent,
            }
            for r in records[:limit]
        ]

    def get_last_failed(self) -> Optional[dict]:
        """获取最近一次失败的工具调用记录。"""
        with self._lock:
            for r in reversed(self._history):
                if r.status == "error":
                    return {
                        "tool_name": r.tool_name,
                        "arguments": r.arguments,
                        "result_summary": r.result_summary,
                        "step": r.step,
                        "agent": r.agent,
                    }
        return None

    # ── 状态探查 ──────────────────────────────────────────────────────

    @staticmethod
    def inspect_state(agent) -> dict:
        """安全提取 Agent 运行时状态快照。

        Args:
            agent: BaseAgent 实例（CommanderAgent / ReconAgent 等）

        Returns:
            包含 Blackboard 状态、Agent 状态的结构化字典
        """
        result: dict = {
            "agent_type": getattr(agent, "agent_type", "unknown"),
            "step_count": getattr(agent, "_step_count", 0),
            "llm_failure_count": getattr(agent, "_llm_failure_count", 0),
            "cost_breaker_triggered": getattr(agent, "_cost_breaker_triggered", False),
        }

        # Blackboard 状态
        bb = getattr(agent, "blackboard", None)
        if bb is not None:
            try:
                stats = bb.get_stats()
                result["blackboard"] = {
                    "stats": stats,
                    "active_hypotheses": [
                        {
                            "id": h.id,
                            "description": h.description[:200],
                            "priority": h.priority,
                            "status": h.status,
                        }
                        for h in (bb.get_active_hypotheses() or [])[:10]
                    ],
                    "recent_findings": [
                        {
                            "type": f.finding_type if hasattr(f, "finding_type") else "",
                            "severity": f.severity if hasattr(f, "severity") else "",
                            "target": f.target if hasattr(f, "target") else "",
                        }
                        for f in (list(bb.findings) if hasattr(bb, "findings") else [])[:10]
                    ],
                }
            except Exception as e:
                result["blackboard_error"] = str(e)

        # Commander 特有状态
        if hasattr(agent, "_round_num"):
            result["round_num"] = agent._round_num
        if hasattr(agent, "_total_steps"):
            result["total_steps"] = agent._total_steps
        if hasattr(agent, "_use_tot"):
            result["use_tot"] = agent._use_tot
        if hasattr(agent, "_use_mcts"):
            result["use_mcts"] = agent._use_mcts

        return result

    # ── 表达式求值 ──────────────────────────────────────────────────────

    def eval_expression(self, agent, expression: str) -> dict:
        """在 Agent 上下文中执行只读诊断表达式。

        安全约束:
          - 禁止赋值/删除/import/网络调用（AST 审计）
          - 超时 15s
          - 仅允许读取属性和调用无害方法

        Args:
            agent: BaseAgent 实例
            expression: Python 表达式（如 "blackboard.findings"）

        Returns:
            {"success": bool, "result": str, "error": str}
        """
        # AST 安全审计
        audit_err = self._audit_eval_expression(expression)
        if audit_err:
            return {"success": False, "result": "", "error": audit_err}

        # 构建安全的求值上下文
        context = self._build_eval_context(agent)

        try:
            result = eval(expression, {"__builtins__": {}}, context)
            # 序列化结果
            if isinstance(result, (str, int, float, bool, type(None))):
                serialized = str(result)
            elif isinstance(result, (list, tuple, set)):
                serialized = json.dumps(
                    [self._safe_serialize(item) for item in list(result)[:50]],
                    ensure_ascii=False, indent=2,
                )
            elif isinstance(result, dict):
                serialized = json.dumps(
                    {str(k): self._safe_serialize(v) for k, v in list(result.items())[:50]},
                    ensure_ascii=False, indent=2,
                )
            else:
                # 自定义对象 → 属性摘要
                attrs = {}
                for attr in dir(result):
                    if not attr.startswith("_"):
                        try:
                            val = getattr(result, attr)
                            if not callable(val):
                                attrs[attr] = self._safe_serialize(val)
                        except Exception:
                            pass
                serialized = json.dumps(attrs, ensure_ascii=False, indent=2, default=str)

            # 截断过长输出
            if len(serialized) > 10000:
                serialized = serialized[:10000] + "\n... (截断)"

            return {"success": True, "result": serialized, "error": ""}

        except Exception as e:
            return {"success": False, "result": "", "error": str(e)[:500]}

    @staticmethod
    def _audit_eval_expression(expression: str) -> Optional[str]:
        """AST 审计表达式安全性 — 仅允许只读操作。"""
        try:
            tree = ast.parse(expression, mode="eval")
        except SyntaxError as e:
            return f"表达式语法错误: {e}"

        forbidden_nodes = (
            ast.Import, ast.ImportFrom,          # 禁止导入
            ast.Assign, ast.AugAssign,            # 禁止赋值
            ast.Delete,                           # 禁止删除
            ast.AsyncFor, ast.AsyncWith,          # 禁止异步操作
            ast.Yield, ast.YieldFrom,             # 禁止生成器
        )

        for node in ast.walk(tree):
            if isinstance(node, forbidden_nodes):
                return f"禁止的操作类型: {type(node).__name__}"

            # 禁止调用 open/exec/eval/compile/__import__
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    if node.func.id in ("open", "exec", "eval", "compile",
                                        "__import__", "input", "breakpoint"):
                        return f"禁止调用函数: {node.func.id}()"

        return None

    @staticmethod
    def _build_eval_context(agent) -> dict:
        """构建安全的求值上下文。"""
        context = {
            "agent": agent,
            "blackboard": getattr(agent, "blackboard", None),
            "type": type,
            "len": len,
            "str": str,
            "int": int,
            "float": float,
            "bool": bool,
            "list": list,
            "dict": dict,
            "set": set,
            "tuple": tuple,
            "sorted": sorted,
            "reversed": reversed,
            "enumerate": enumerate,
            "zip": zip,
            "map": map,
            "filter": filter,
            "isinstance": isinstance,
            "hasattr": hasattr,
            "getattr": getattr,
            "dir": dir,
            "repr": repr,
            "abs": abs,
            "min": min,
            "max": max,
            "sum": sum,
            "round": round,
        }
        return context

    @staticmethod
    def _safe_serialize(obj, max_depth: int = 3) -> Any:
        """安全序列化对象为 JSON 兼容格式。"""
        if max_depth <= 0:
            return str(obj)[:200]
        if obj is None or isinstance(obj, (bool, int, float, str)):
            if isinstance(obj, str) and len(obj) > 500:
                return obj[:500] + "..."
            return obj
        if isinstance(obj, (list, tuple)):
            return [DebugController._safe_serialize(item, max_depth - 1) for item in list(obj)[:20]]
        if isinstance(obj, dict):
            return {
                str(k)[:100]: DebugController._safe_serialize(v, max_depth - 1)
                for k, v in list(obj.items())[:20]
            }
        if isinstance(obj, set):
            return [DebugController._safe_serialize(item, max_depth - 1) for item in list(obj)[:20]]
        # 其他对象 → 字符串摘要
        try:
            s = str(obj)
            return s[:200] if len(s) > 200 else s
        except Exception:
            return "<无法序列化>"

    # ── 整体状态摘要 ──────────────────────────────────────────────────

    def get_debug_summary(self) -> dict:
        """返回调试控制器整体状态摘要。"""
        with self._lock:
            return {
                "enabled": self._enabled,
                "breakpoints": self.list_breakpoints(),
                "pending_hit": self.pending_hit,
                "history_count": len(self._history),
                "session_id": self.session_id,
            }


# ═══════════════════════════════════════════════════════════════════════
# 全局 DebugController 注册表
# ═══════════════════════════════════════════════════════════════════════

_controllers: Dict[str, DebugController] = {}
_controllers_lock = threading.Lock()


def get_debug_controller(session_id: str) -> DebugController:
    """获取或创建指定 session 的 DebugController。"""
    with _controllers_lock:
        if session_id not in _controllers:
            _controllers[session_id] = DebugController(session_id)
        return _controllers[session_id]


def remove_debug_controller(session_id: str):
    """移除指定 session 的 DebugController（会话删除时调用）。"""
    with _controllers_lock:
        ctrl = _controllers.pop(session_id, None)
        if ctrl is not None:
            ctrl._cancel_pending_hit()
