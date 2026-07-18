"""TaskAgentBase + ReconAgent + ExploitAgent + AnalysisAgent (Layer 2).

每个 Agent 拥有独立的 LLM 上下文（Plan A），通过 Blackboard 共享状态，
通过 MessageBus 收发任务，通过 ToolAgent 执行工具，通过 Specialist 增强 prompt。

核心循环 (提取自 SolveAgent):
  think → act → analyze → update_blackboard → check_termination → repeat
"""

import asyncio
import json
import logging
import re
import time
from typing import Dict, List, Optional, Tuple

from agent.base_agent import BaseAgent
from agent.blackboard import Blackboard
from agent.context_window import ContextWindowManager
from agent.memory import Memory
from agent.message_bus import MessageBus, Task, TaskResult
from agent.tool_agent import ToolAgent
from agent.specialists.base import SpecialistBase
from agent.tot_thinker import ToTThinker
from utils.tool_result import ToolResult
from utils.tools import ToolUtils
from utils.llm_request import LLMRequest

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════════
# TaskAgentBase — 核心执行循环
# ═══════════════════════════════════════════════════════════════════════

class TaskAgentBase(BaseAgent):
    """Layer 2 Agent 基类 — 包含完整的 think→act→analyze 循环。

    与 SolveAgent 的关系:
      - 复用 Memory、工具加载机制
      - 替换: AttackSurface → Blackboard（组合）
      - 替换: 内联工具执行 → ToolAgent
      - 新增: Specialist prompt 增强
      - 新增: MessageBus 任务驱动
      - 删除: auto_mode/manual 交互（由 Commander 统一调度）
      - 删除: checkpoint（由 Commander 统一管理）
    """

    agent_type: str = "task_base"

    # 子类覆盖
    _ROLE_SYSTEM_PROMPT: str = ""
    _MAX_STEPS: int = 20
    _MAX_STUCK: int = 5

    def __init__(
        self,
        blackboard: Blackboard,
        tool_agent: Optional[ToolAgent] = None,
        message_bus: Optional[MessageBus] = None,
        llm_config_name: str = "solve_agent",
        specialists: Optional[List[SpecialistBase]] = None,
        memory: Optional[Memory] = None,
        ctx_window: Optional[ContextWindowManager] = None,
        problem: str = "",
        use_tot: bool = False,
        ui=None,
    ):
        super().__init__(
            blackboard=blackboard,
            tool_agent=tool_agent,
            message_bus=message_bus,
            llm_config_name=llm_config_name,
            specialists=specialists,
            ui=ui,
        )
        self.memory = memory or Memory(max_steps=self._MAX_STEPS)
        self.ctx_window = ctx_window or ContextWindowManager(
            hot_size=5, max_tokens=3000,
        )
        self.problem = problem
        self._step_count = 0
        self._stuck_counter = 0
        self._recent_tools: List[str] = []
        self._recent_outputs: List[str] = []
        self._current_task: Optional[Task] = None
        self._cancelled = False
        self._use_tot = use_tot
        self._tot_thinker: Optional[ToTThinker] = ToTThinker(candidate_count=3, ui=self.ui) if use_tot else None

    # ── 主入口 ────────────────────────────────────────────────────────

    def execute(self, task: Task) -> TaskResult:
        """同步入口 — 在内部创建事件循环驱动异步主循环。"""
        self._current_task = task
        self._cancelled = False
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self._execute_async(task))
        # 已有运行中的事件循环，使用线程池
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(asyncio.run, self._execute_async(task))
            return future.result(timeout=task.timeout + 60)

    async def _execute_async(self, task: Task) -> TaskResult:
        """异步主循环 — think → act → analyze → repeat。"""
        logger.info("[%s] 开始执行任务 %s: %s", self.agent_type, task.id, task.instruction[:80])
        start_time = time.time()

        # ── 阶段：Agent 启动 ──
        if self.ui is not None:
            try:
                self.ui.emit_phase(
                    "start",
                    f"{self.agent_type.upper()} 启动",
                    detail=task.instruction[:200],
                    agent=self.agent_type,
                )
            except Exception as e:
                logger.debug("emit_phase(start) failed: %s", e)

        # 构建系统上下文（使用分层上下文管理器）
        system_prompt = self.build_system_prompt(task.instruction)
        context = self.ctx_window.build_context()

        results: List[ToolResult] = []

        while self._step_count < self._MAX_STEPS and not self._cancelled:
            self._step_count += 1

            # 成本熔断 — 每步开始前检查累计 API 费用
            if self._is_cost_exceeded():
                logger.warning("[%s] 成本超限 ($%.2f)，终止执行",
                               self.agent_type, self._max_cost_usd)
                break

            # ── 阶段：Think ──
            if self.ui is not None:
                try:
                    self.ui.emit_phase(
                        "info",
                        f"Step {self._step_count} — 思考中…",
                        detail=f"基于 {len(getattr(self.memory, 'steps', []) or [])} 条历史",
                        agent=self.agent_type,
                    )
                except Exception as e:
                    logger.debug("emit_phase(think) failed: %s", e)

            # 1. Think — LLM 生成计划 + 工具调用（使用分层上下文）
            # ToT 模式: 生成多个候选工具调用方案 → 评估 → 选最优
            if self._use_tot and self._tot_thinker:
                think, tool_calls = await self._tot_thinker.think(
                    system_prompt, context, task.instruction,
                    self._step_count, self.llm,
                )
            else:
                think, tool_calls = await self._think(system_prompt, context, task)

            # ── 推送 LLM 思考过程 ──
            if self.ui is not None and think:
                try:
                    self.ui.emit_think(
                        think,
                        agent=self.agent_type,
                        step=self._step_count,
                    )
                except Exception as e:
                    logger.debug("emit_think failed: %s", e)

            if not tool_calls:
                # 检查是否 LLM 熔断触发
                if self._is_llm_circuit_broken():
                    logger.warning("[%s] LLM 熔断触发，强制退出循环", self.agent_type)
                    break
                logger.info("[%s] 无有效工具调用，退出循环", self.agent_type)
                break

            # ── 阶段：Act ──
            if self.ui is not None:
                try:
                    self.ui.emit_phase(
                        "info",
                        f"Step {self._step_count} — 执行 {len(tool_calls)} 个工具",
                        agent=self.agent_type,
                    )
                except Exception as e:
                    logger.debug("emit_phase(act) failed: %s", e)

            # 2. Act — ToolAgent 执行
            results: List[ToolResult] = []
            for tc in tool_calls:
                tname = tc.get("tool_name", "")
                targs = tc.get("arguments", {})
                # ── 推送工具调用请求 ──
                if self.ui is not None:
                    try:
                        self.ui.emit_tool_call(
                            tool_name=tname,
                            arguments=targs,
                            agent=self.agent_type,
                            step=self._step_count,
                        )
                    except Exception as e:
                        logger.debug("emit_tool_call failed: %s", e)

                result = await self.tool_agent.execute(tname, targs, think)
                results.append(result)

                # ── 推送工具执行结果 ──
                if self.ui is not None:
                    try:
                        status = "ok"
                        if getattr(result, "exit_code", 0) not in (0, None):
                            status = "error"
                        if getattr(result, "timed_out", False):
                            status = "timeout"
                        raw = ""
                        if getattr(result, "raw", None):
                            raw = str(result.raw)[:600]
                        self.ui.emit_tool_result(
                            tool_name=tname,
                            status=status,
                            summary=getattr(result, "summary", "") or "",
                            agent=self.agent_type,
                            step=self._step_count,
                            raw_preview=raw,
                        )
                    except Exception as e:
                        logger.debug("emit_tool_result failed: %s", e)

            # 3. Analyze — 解析输出
            analysis = self._analyze_results(think, results, context)

            # 4. Update Blackboard — 发布事实/flag/发现
            self._sync_to_blackboard(think, tool_calls, results, analysis)

            # 5. Update Memory + ContextWindow — 记录历史
            tools_used = [tc.get("tool_name", "?") for tc in tool_calls]
            combined_output = "\n".join(
                f"[{r.tool_name}] {r.summary}" for r in results
            )
            step_data = {
                "step": self._step_count,
                "think": think,
                "tool_name": ", ".join(tools_used),
                "tool_args": tool_calls,
                "output": combined_output,
                "analysis": analysis,
            }
            self.memory.add_step(step_data)
            self.ctx_window.add_step(step_data)

            # 重新构建分层上下文（包含最新步骤）
            context = self.ctx_window.build_context()

            # 6. Check termination
            if self._should_terminate(analysis, results):
                logger.info("[%s] 触发终止条件 (步骤 %d)", self.agent_type, self._step_count)
                break

            # 7. Stuck detection
            if self._detect_stuck(think, tools_used, combined_output, analysis):
                self._stuck_counter += 1
                if self._stuck_counter >= self._MAX_STUCK:
                    logger.warning("[%s] 僵局检测触发, 退出循环", self.agent_type)
                    self.memory.add_fact(
                        f"[策略切换 #{self._stuck_counter}] 当前方法无进展，请切换攻击路径"
                    )
                    self._stuck_counter = 0
            else:
                self._stuck_counter = 0

        # ── 阶段：Agent 结束 ──
        if self.ui is not None:
            try:
                self.ui.emit_phase(
                    "end",
                    f"{self.agent_type.upper()} 完成",
                    detail=f"{self._step_count} 步, {time.time() - start_time:.1f}s",
                    agent=self.agent_type,
                )
            except Exception as e:
                logger.debug("emit_phase(end) failed: %s", e)

        elapsed = time.time() - start_time
        logger.info("[%s] 任务 %s 完成 (%d 步, %.1fs)",
                    self.agent_type, task.id, self._step_count, elapsed)

        return TaskResult(
            task_id=task.id,
            success=True,
            result=self._build_result_dict(results),
            agent_name=self.agent_type,
        )

    def cancel(self):
        """取消当前执行。"""
        self._cancelled = True

    # ── Think ─────────────────────────────────────────────────────────

    async def _think(self, system_prompt: str, context: str,
                     task: Task) -> Tuple[str, List[dict]]:
        """调用 LLM 生成下一步计划和工具调用。

        2 层回退提取: 堆栈法 JSON → XML

        context 由 ContextWindowManager.build_context() 生成，
        包含 hot/warm/cold 三层分层历史，token 已控制在预算内。
        """
        prompt = (
            f"{system_prompt}\n\n"
            f"## 历史上下文\n{context}\n\n"
            f"## 当前任务\n{task.instruction}\n\n"
            f"## 第 {self._step_count} 步\n"
            f"请输出你的分析和下一步操作计划，然后以 JSON 格式指定工具调用: "
            f'{{"tool_calls": [{{"name": "工具名", "arguments": {{}}}}]]}}'
        )

        # 使用熔断安全调用
        response = self._call_llm_safe(prompt=prompt)
        if response is None:
            return "", []
        content = response.choices[0].message.content
        logger.debug("[%s] Think: %s", self.agent_type, content[:200])

        # Layer 1+2: 堆栈法 JSON → XML 提取
        tool_calls = self._extract_tool_calls(content)
        return content, tool_calls

    @staticmethod
    def _extract_json_blocks(text: str) -> List[dict]:
        """堆栈法提取所有平衡括号的 JSON 对象块，按长度降序。

        相比 regex，正确处理嵌套 JSON（如参数中包含 JSON 对象）。
        """
        blocks = []
        depth = 0
        start = -1
        for i, ch in enumerate(text):
            if ch == '{':
                if depth == 0:
                    start = i
                depth += 1
            elif ch == '}':
                if depth > 0:
                    depth -= 1
                    if depth == 0 and start >= 0:
                        blocks.append(text[start:i + 1])
        blocks.sort(key=len, reverse=True)
        return blocks

    @staticmethod
    def _extract_tool_calls(content: str) -> List[dict]:
        """从 LLM 输出中提取工具调用（堆栈法 JSON 解析 → XML 回退）。

        三层提取策略:
          1. 堆栈法 JSON: tool_calls 数组格式 + 单工具格式（向后兼容）
          2. XML 格式: <tool_call><name>...</name><arguments>...</arguments></tool_call>
        """
        import re
        # Layer 1: 堆栈法 JSON 提取（处理嵌套 JSON）
        for candidate in TaskAgentBase._extract_json_blocks(content):
            try:
                data = json.loads(candidate)
            except json.JSONDecodeError:
                continue
            if isinstance(data, dict):
                # 1a. tool_calls 数组格式
                if "tool_calls" in data and isinstance(data["tool_calls"], list):
                    return [
                        {"tool_name": tc.get("name") or tc.get("tool_name", ""),
                         "arguments": tc.get("arguments", {})}
                        for tc in data["tool_calls"]
                    ]
                # 1b. 单工具格式（向后兼容）
                if "name" in data or "tool_name" in data:
                    return [{"tool_name": data.get("name") or data.get("tool_name", ""),
                             "arguments": data.get("arguments", {})}]

        # Layer 2: XML 回退
        xml_pattern = re.compile(
            r'<tool_call>\s*<name>(.*?)</name>\s*<arguments>(.*?)</arguments>\s*</tool_call>',
            re.DOTALL,
        )
        calls = []
        for m in xml_pattern.finditer(content):
            tname = m.group(1).strip()
            try:
                args = json.loads(m.group(2).strip())
            except json.JSONDecodeError:
                args = {}
            calls.append({"tool_name": tname, "arguments": args})

        return calls

    # ── Analyze ───────────────────────────────────────────────────────

    def _analyze_results(self, think: str, results: List[ToolResult],
                         history: str) -> dict:
        """分析工具执行结果 — 优先使用 LLM Analyzer，回退规则分析。"""
        combined = "\n".join(
            f"[{r.tool_name}] {'OK' if r.success else 'FAIL'}: {r.summary[:500]}"
            for r in results
        )

        # 快速路径：有 flag
        for r in results:
            if r.flags_found:
                return {
                    "flag_found": True,
                    "flag": r.flags_found[0],
                    "progress_level": "significant",
                    "analysis": f"工具 {r.tool_name} 发现 flag: {r.flags_found[0]}",
                    "terminate": True,
                }

        # 快速路径：全部失败
        if all(not r.success for r in results):
            return {
                "flag_found": False,
                "progress_level": "none",
                "analysis": f"全部 {len(results)} 个工具执行失败",
                "terminate": False,
            }

        # LLM 分析
        try:
            from agent.analyzer import Analyzer
            from config import Config
            config = Config.load_config()
            analyzer = Analyzer(config=config, problem=self.problem)
            return analyzer.analyze_step_output(
                self.memory, think, combined, self._step_count,
            )
        except Exception as e:
            logger.debug("[%s] LLM 分析失败: %s, 使用回退分析", self.agent_type, e)

        return {
            "flag_found": False,
            "progress_level": "moderate",
            "analysis": combined[:500],
            "terminate": False,
        }

    # ── Blackboard 同步 ───────────────────────────────────────────────

    def _sync_to_blackboard(self, think: str, tool_calls: List[dict],
                            results: List[ToolResult], analysis: dict):
        """将本轮执行结果同步到 Blackboard。"""
        # 发布 flag
        for r in results:
            for flag in r.flags_found:
                self.blackboard.post_fact(
                    content=f"发现 flag: {flag}",
                    confidence=1.0,
                    source=self.agent_type,
                    evidence=[flag],
                )

        # 发布证据
        for r in results:
            for line in r.evidence:
                conf = 0.9 if any(
                    kw in line.lower()
                    for kw in ("error", "sql", "syntax", "password", "vulnerab")
                ) else 0.7
                self.blackboard.post_fact(
                    content=line[:200],
                    confidence=conf,
                    source=self.agent_type,
                    evidence=[line[:500]],
                )

        # 渗透模式：发布发现
        vuln = analysis.get("vulnerability", {})
        if analysis.get("vulnerability_found") and isinstance(vuln, dict):
            target = ""
            for tc in tool_calls:
                target = tc.get("arguments", {}).get("host", "") or \
                         tc.get("arguments", {}).get("url", "") or target
            self.blackboard.add_finding(
                finding_type=vuln.get("type", "unknown"),
                severity=vuln.get("severity", "medium"),
                target=target or "unknown",
                evidence=str(vuln.get("evidence", ""))[:500],
                confidence=vuln.get("confidence", "possible"),
            )

        # 更新攻击面
        for tc in tool_calls:
            tname = tc.get("tool_name", "")
            targs = tc.get("arguments", {})
            combined = "\n".join(r.summary for r in results)
            self.blackboard.analyze_step(tname, targs, combined, analysis)

        # ── 攻击链图谱：记录 action 节点 ──
        # analyze_step 已触发 target/service/finding 节点创建（通过监听器），
        # 此处创建 action 节点并连接 discovers/targets/enables 边。
        chain_builder = getattr(self.blackboard, 'chain_builder', None)
        if chain_builder is not None:
            combined_summary = "\n".join(r.summary for r in results)
            for idx, tc in enumerate(tool_calls):
                tname = tc.get("tool_name", "?")
                targs = tc.get("arguments", {})
                # 从对应 result 推断执行状态
                r = results[idx] if idx < len(results) else None
                if r is not None:
                    if getattr(r, "timed_out", False):
                        status = "timeout"
                    elif getattr(r, "exit_code", 0) not in (0, None):
                        status = "error"
                    else:
                        status = "ok"
                else:
                    status = "ok"
                chain_builder.add_action_node(
                    step=self._step_count, idx=idx,
                    agent_type=self.agent_type,
                    tool_name=tname, tool_args=targs,
                    status=status, summary=combined_summary,
                )

    # ── 终止判定 ──────────────────────────────────────────────────────

    def _should_terminate(self, analysis: dict,
                          results: List[ToolResult]) -> bool:
        """判断是否应该终止执行。"""
        # Flag 发现
        if analysis.get("flag_found") or analysis.get("terminate"):
            return True
        for r in results:
            if r.flags_found:
                return True
        return False

    # ── 僵局检测 ──────────────────────────────────────────────────────

    def _detect_stuck(self, think: str, tools: List[str],
                      output: str, analysis: dict) -> bool:
        """简化的僵局检测。"""
        # LLM 标记无进展
        if analysis.get("progress_level") == "none":
            return True

        # 连续相同工具
        self._recent_tools.append(tools[0] if tools else "none")
        if len(self._recent_tools) > 6:
            self._recent_tools.pop(0)
        if len(self._recent_tools) >= 4:
            from collections import Counter
            most = Counter(self._recent_tools[-4:]).most_common(1)
            if most and most[0][1] >= 3:
                return True

        # 输出重复
        sample = output[:200]
        self._recent_outputs.append(sample)
        if len(self._recent_outputs) > 4:
            self._recent_outputs.pop(0)
        if len(self._recent_outputs) >= 3:
            if self._recent_outputs[-1] == self._recent_outputs[-2] == self._recent_outputs[-3]:
                return True

        return False

    # ── 辅助方法 ──────────────────────────────────────────────────────

    def _build_result_dict(self, results: List[ToolResult]) -> dict:
        """构建任务结果摘要 dict。"""
        flags = []
        for r in results:
            flags.extend(r.flags_found)
        return {
            "agent": self.agent_type,
            "steps": self._step_count,
            "tools_used": [r.tool_name for r in results],
            "flags_found": list(set(flags)),
            "blackboard_stats": self.blackboard.get_stats(),
        }

    def _get_base_prompt(self) -> str:
        return self._ROLE_SYSTEM_PROMPT


# ═══════════════════════════════════════════════════════════════════════
# ReconAgent — 信息收集
# ═══════════════════════════════════════════════════════════════════════

class ReconAgent(TaskAgentBase):
    """侦察 Agent — 负责端口扫描、服务识别、路径枚举、信息收集。

    模型: Sonnet (成本优化)
    并行上限: 3
    """

    agent_type = "recon"

    _ROLE_SYSTEM_PROMPT = (
        "你是一个 CTF / 渗透测试的**侦察专家**。\n"
        "你的职责是尽可能多地收集目标信息：\n"
        "1. 端口扫描 — 使用 network_tool 扫描目标端口和服务\n"
        "2. 服务识别 — 识别 Web 框架、数据库、中间件版本\n"
        "3. 路径枚举 — 发现隐藏目录、文件、API 端点\n"
        "4. 技术栈识别 — 记录使用的编程语言、框架、库\n"
        "5. 输入点发现 — 识别所有用户可控制的参数和端点\n\n"
        "**工作方式**:\n"
        "- 每次只执行 1-2 个工具调用，保持精确\n"
        "- 发现的信息通过 post_fact 写入 Blackboard（置信度标注）\n"
        "- 发现潜在漏洞点时，通过 post_hypothesis 创建攻击假设\n"
        "- 收集完毕后标记相关假设为待利用状态\n\n"
        "**输出格式**: 先分析当前已知信息，然后以 JSON 给出工具调用。"
    )

    _MAX_STEPS = 15

    def _default_specialists(self) -> List[SpecialistBase]:
        from agent.specialists import WebSpecialist, NetworkSpecialist
        return [WebSpecialist(), NetworkSpecialist()]


# ═══════════════════════════════════════════════════════════════════════
# ExploitAgent — 漏洞利用
# ═══════════════════════════════════════════════════════════════════════

class ExploitAgent(TaskAgentBase):
    """漏洞利用 Agent — 负责对 ReconAgent 发现的漏洞点进行验证和利用。

    模型: Opus (高能力)
    并行上限: 2
    """

    agent_type = "exploit"

    _ROLE_SYSTEM_PROMPT = (
        "你是一个 CTF / 渗透测试的**漏洞利用专家**。\n"
        "你的职责是基于已知信息验证和利用漏洞：\n"
        "1. 漏洞验证 — 对 Blackboard 中的活跃假设进行 PoC 验证\n"
        "2. 漏洞利用 — 执行完整的利用链获取 flag 或权限\n"
        "3. 凭据获取 — 从漏洞中提取密码/token/key 等敏感信息\n"
        "4. 二次确认 — 对 Blackboard 中低置信度事实进行验证\n\n"
        "**工作方式**:\n"
        "- 优先处理高优先级假设（来自 Blackboard get_active_hypotheses）\n"
        "- 每次只执行 1 个利用操作，观察完整结果后再决定下一步\n"
        "- 成功时 confirm_hypothesis，失败时 falsify_hypothesis\n"
        "- 新的发现通过 post_fact 和 add_finding 写入 Blackboard\n\n"
        "**输出格式**: 先分析利用路径，然后以 JSON 给出工具调用。"
    )

    _MAX_STEPS = 12

    def _default_specialists(self) -> List[SpecialistBase]:
        from agent.specialists import (
            WebSpecialist, CryptoSpecialist, PwnSpecialist,
        )
        return [WebSpecialist(), CryptoSpecialist(), PwnSpecialist()]


# ═══════════════════════════════════════════════════════════════════════
# AnalysisAgent — 文件/数据分析
# ═══════════════════════════════════════════════════════════════════════

class AnalysisAgent(TaskAgentBase):
    """分析 Agent — 负责文件分析、编码解码、逆向、取证、流量分析。

    模型: Sonnet (成本优化)
    并行上限: 2
    """

    agent_type = "analysis"

    _ROLE_SYSTEM_PROMPT = (
        "你是一个 CTF 的**数据分析与逆向专家**。\n"
        "你的职责是处理非交互式的分析任务：\n"
        "1. 文件分析 — 识别文件类型、提取隐藏数据、修复损坏文件\n"
        "2. 编码解码 — 识别和破解各种编码/加密方案\n"
        "3. 逆向工程 — 分析二进制/脚本的逻辑，提取关键算法\n"
        "4. 流量分析 — 解析 pcap，提取协议数据和传输内容\n"
        "5. 隐写分析 — 检测和提取隐写数据\n"
        "6. 交叉验证 — 验证其他 Agent 发现的置信度\n\n"
        "**工作方式**:\n"
        "- 先对附件/样本做快速分类，确定分析方向\n"
        "- 每次执行 1-2 个工具调用\n"
        "- 分析结果通过 post_fact 写入 Blackboard\n"
        "- 发现矛盾事实时降低相关假设置信度（错误传播第二层）\n\n"
        "**输出格式**: 先分析技术细节，然后以 JSON 给出工具调用。"
    )

    _MAX_STEPS = 10

    def _default_specialists(self) -> List[SpecialistBase]:
        from agent.specialists import (
            ReverseSpecialist, ForensicsSpecialist, MiscSpecialist,
        )
        return [ReverseSpecialist(), ForensicsSpecialist(), MiscSpecialist()]
