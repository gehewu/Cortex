"""CommanderAgent (Layer 1) — 多 Agent 系统的总指挥。

职责:
  1. 分析题目/目标 → 规划攻击策略
  2. 创建初始假设 → 发布到 Blackboard
  3. 向 Layer 2 Agent 分发任务 → 通过 MessageBus
  4. 监控 Blackboard 状态 → 动态调整优先级
  5. 跨 Agent 错误传播 → 第三层（置信度交叉验证）
  6. 决定何时终止 → 找到 flag / 覆盖率足够 / 方法穷尽

模型分配: Commander = Opus（高层推理，调用频率低但决策质量要求高）
并行限制: Recon≤3, Exploit≤2, Analysis≤2（动态填充）
"""

import asyncio
import concurrent.futures
import logging
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from config import get_project_root
from agent.base_agent import BaseAgent
from agent.blackboard import Blackboard
from agent.message_bus import MessageBus, Task, TaskResult
from agent.tool_agent import ToolAgent
from agent.task_agent import ReconAgent, ExploitAgent, AnalysisAgent
from agent.specialists import get_all_specialists
from agent.tot_solver import ToTSolver, ToTResult
from agent.mcts_solver import MCTSSolver, MCTSResult

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════════
# 调度策略数据结构
# ═══════════════════════════════════════════════════════════════════════

@dataclass
class RoundPlan:
    """一轮执行计划。"""
    round_num: int
    tasks: List[Task] = field(default_factory=list)
    reasoning: str = ""  # LLM 决策理由


@dataclass
class OrchestrationResult:
    """编排最终结果。"""
    success: bool
    flag: str = ""
    findings: list = field(default_factory=list)
    total_steps: int = 0
    rounds: int = 0
    elapsed: float = 0.0
    blackboard_summary: dict = field(default_factory=dict)
    error: str = ""


# ═══════════════════════════════════════════════════════════════════════
# CommanderAgent
# ═══════════════════════════════════════════════════════════════════════

class CommanderAgent(BaseAgent):
    """Layer 1 指挥官 — 多 Agent 协作编排。

    使用方式:
        bb = Blackboard()
        bus = MessageBus()
        commander = CommanderAgent(blackboard=bb, message_bus=bus)
        result = await commander.orchestrate("题目描述...", mode="ctf")
    """

    agent_type = "commander"
    llm_config_name = "solve_agent"  # 可由外部覆盖为 Opus

    # 并行限制（符合 Plan A 设计）
    _MAX_PARALLEL_RECON = 3
    _MAX_PARALLEL_EXPLOIT = 2
    _MAX_PARALLEL_ANALYSIS = 2
    _MAX_ROUNDS = 10
    _TASK_TIMEOUT = 180.0  # 单个任务超时（秒）

    _SYSTEM_PROMPT = (
        "你是一个 CTF/渗透测试的**总指挥官**。\n"
        "你负责调度多个专业 Agent 协作完成任务：\n"
        "- ReconAgent: 信息收集（端口扫描、服务识别、路径枚举）\n"
        "- ExploitAgent: 漏洞利用（PoC 验证、攻击链执行、flag 获取）\n"
        "- AnalysisAgent: 数据分析（文件分析、逆向、编码解码、流量分析）\n\n"
        "**你的决策职责**:\n"
        "1. 分析 Blackboard 上的当前状态（假设、事实、发现）\n"
        "2. 决定下一步调度哪些 Agent、分配什么任务\n"
        "3. 为每个任务设定优先级（0-10，越大越优先）\n"
        "4. 判断是否已经找到 flag 或需要终止\n\n"
        "**决策原则**:\n"
        "- 初期优先 ReconAgent 收集信息\n"
        "- 有活跃假设时优先 ExploitAgent 验证\n"
        "- 有附件/编码数据时调度 AnalysisAgent\n"
        "- 僵局时调整策略或切换攻击面\n"
        "- 找到 flag 或方法穷尽时发出终止信号\n\n"
        "**输出格式**: 以 JSON 格式输出你的调度决策。"
    )

    def __init__(
        self,
        blackboard: Blackboard,
        message_bus: Optional[MessageBus] = None,
        tool_agent: Optional[ToolAgent] = None,
        llm_config_name: str = "solve_agent",
        use_tot: bool = False,
        tot_beam_width: int = 2,
        tot_candidate_count: int = 5,
        use_mcts: bool = False,
        mcts_iterations: int = 15,
        mcts_exploration_constant: float = 1.0,
        ui=None,
    ):
        """
        Args:
            use_tot: 是否启用 Tree of Thoughts + Beam Search
            tot_beam_width: ToT beam 宽度（保留的状态数）
            tot_candidate_count: 每轮生成的候选策略数
            use_mcts: 是否启用 MCTS 执行模型（与 use_tot 互斥，MCTS 优先）
            mcts_iterations: MCTS 最大迭代次数
            mcts_exploration_constant: UCB1 探索常数
            ui: 可选的用户界面（WebSocket / CLI），用于推送编排阶段事件
        """
        super().__init__(
            blackboard=blackboard,
            tool_agent=tool_agent,
            message_bus=message_bus or MessageBus(),
            llm_config_name=llm_config_name,
            specialists=get_all_specialists(),  # Commander 拥有全部专家视角
            ui=ui,
        )

        # Agent 池（按需创建，复用实例）
        self._agent_pool: Dict[str, BaseAgent] = {}
        self._agent_pool_lock = threading.RLock()  # 防止并发创建多个同类型 Agent

        # 并行控制
        self._recon_sem = asyncio.Semaphore(self._MAX_PARALLEL_RECON)
        self._exploit_sem = asyncio.Semaphore(self._MAX_PARALLEL_EXPLOIT)
        self._analysis_sem = asyncio.Semaphore(self._MAX_PARALLEL_ANALYSIS)

        # 运行时状态
        self._round_num = 0
        self._total_steps = 0
        self._cancelled = False
        self._problem = ""
        self._mode = "ctf"

        # ToT 配置
        self._use_tot = use_tot
        self._tot_beam_width = tot_beam_width
        self._tot_candidate_count = tot_candidate_count

        # MCTS 配置（与 ToT 互斥，MCTS 优先）
        self._use_mcts = use_mcts
        self._mcts_iterations = mcts_iterations
        self._mcts_exploration_constant = mcts_exploration_constant


    def cancel(self):
        """Request cancellation of the current orchestration.

        取消信号向 Agent 池传播,使 ToT/MCTS 等子流程也能响应停止。
        """
        self._cancelled = True
        logger.info("[Commander] 收到取消信号")
        with self._agent_pool_lock:
            for agent in self._agent_pool.values():
                if hasattr(agent, 'cancel'):
                    agent.cancel()

    # ── 主入口 ────────────────────────────────────────────────────────

    def orchestrate(self, problem: str, mode: str = "ctf",
                    max_rounds: int = None) -> OrchestrationResult:
        """同步入口 — 内部驱动异步编排循环。"""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self._orchestrate_async(problem, mode, max_rounds))

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(
                asyncio.run, self._orchestrate_async(problem, mode, max_rounds)
            )
            return future.result(timeout=3600)

    async def _orchestrate_async(self, problem: str, mode: str = "ctf",
                                  max_rounds: int = None) -> OrchestrationResult:
        """异步编排主循环。"""
        self._problem = problem
        self._mode = mode
        max_rounds = max_rounds or self._MAX_ROUNDS
        start_time = time.time()

        logger.info("[Commander] 开始编排, 模式=%s, 最大轮次=%d", mode, max_rounds)

        # ── 阶段：Commander 启动 ──
        if self.ui is not None:
            try:
                self.ui.emit_phase(
                    "start",
                    "Commander 启动",
                    detail=f"模式={mode.upper()}, 最大轮次={max_rounds}",
                    agent="commander",
                )
                self.ui.emit_think(
                    f"开始分析任务: {problem[:200]}",
                    agent="commander",
                    step=0,
                )
            except Exception as e:
                logger.debug("emit_phase(start) failed: %s", e)

        # Phase 0: 初始分析 — 分类题型，创建初始假设
        await self._initial_analysis(problem, mode)

        # MCTS 模式：使用 Monte Carlo Tree Search 替代固定轮次循环
        if self._use_mcts:
            logger.info("[Commander] 启用 MCTS 执行模型 (iters=%d, C=%.1f)",
                       self._mcts_iterations, self._mcts_exploration_constant)
            if self.ui is not None:
                try:
                    self.ui.emit_phase("info", "MCTS 推理模式已启用", agent="commander")
                except Exception as e:
                    logger.debug("emit_phase(mcts) failed: %s", e)
            mcts = MCTSSolver(
                iterations=self._mcts_iterations,
                exploration_constant=self._mcts_exploration_constant,
                max_depth=max_rounds,
                candidate_count=3,
                llm_config_name=self._llm_config_name,
                ui=self.ui,  # 传递 ui 以推送搜索过程
            )
            mcts_result = await mcts.solve(problem, mode, commander=self)
            elapsed = time.time() - start_time
            return OrchestrationResult(
                success=mcts_result.success,
                flag=mcts_result.flag,
                findings=list(self.blackboard.findings),
                total_steps=mcts_result.total_executions,
                rounds=mcts_result.total_iterations,
                elapsed=elapsed,
                blackboard_summary=self.blackboard.get_stats(),
            )

        # ToT 模式：使用 Tree of Thoughts + Beam Search 替代固定轮次循环
        if self._use_tot:
            logger.info("[Commander] 启用 ToT + Beam Search (beam=%d, candidates=%d)",
                       self._tot_beam_width, self._tot_candidate_count)
            if self.ui is not None:
                try:
                    self.ui.emit_phase("info", "ToT 推理模式已启用", agent="commander")
                except Exception as e:
                    logger.debug("emit_phase(tot) failed: %s", e)
            tot = ToTSolver(
                beam_width=self._tot_beam_width,
                candidate_count=self._tot_candidate_count,
                max_depth=max_rounds,
                review_interval=3,
                llm_config_name=self._llm_config_name,
                ui=self.ui,  # 传递 ui 以推送树搜索过程
            )
            tot_result = await tot.solve(problem, mode, commander=self)
            elapsed = time.time() - start_time
            return OrchestrationResult(
                success=tot_result.success,
                flag=tot_result.flag,
                findings=list(self.blackboard.findings),
                total_steps=tot_result.total_executions,
                rounds=tot_result.total_depth,
                elapsed=elapsed,
                blackboard_summary=self.blackboard.get_stats(),
            )

        # Phase 1-N: 轮次调度 (非 ToT 模式)
        for round_num in range(1, max_rounds + 1):
            if self._cancelled:
                break

            self._round_num = round_num
            logger.info("[Commander] === Round %d/%d ===", round_num, max_rounds)

            # ── 阶段：新一轮 ──
            if self.ui is not None:
                try:
                    self.ui.emit_phase(
                        "start",
                        f"Round {round_num}/{max_rounds}",
                        detail="指挥官规划中…",
                        agent="commander",
                    )
                except Exception as e:
                    logger.debug("emit_phase(round) failed: %s", e)

            # 成本熔断 — 每轮开始时检查累计 API 费用
            if self._is_cost_exceeded():
                logger.warning("[Commander] 成本超限 ($%.2f)，终止编排",
                               self._max_cost_usd)
                elapsed = time.time() - start_time
                return OrchestrationResult(
                    success=False,
                    error=f"达到成本上限 ${self._max_cost_usd}",
                    total_steps=self._total_steps,
                    rounds=round_num,
                    elapsed=elapsed,
                    blackboard_summary=self.blackboard.get_stats(),
                )

            # 1. 规划：LLM 决定本轮任务（含熔断保护）
            try:
                plan = await self._plan_round(problem, mode)
            except RuntimeError as e:
                logger.error("[Commander] 编排终止: %s", e)
                elapsed = time.time() - start_time
                return OrchestrationResult(
                    success=False,
                    error=str(e),
                    total_steps=self._total_steps,
                    rounds=round_num,
                    elapsed=elapsed,
                    blackboard_summary=self.blackboard.get_stats(),
                )
            if not plan.tasks:
                logger.info("[Commander] 无更多任务, 结束编排")
                if self.ui is not None:
                    try:
                        self.ui.emit_phase("info", "本轮无新任务, 结束编排", agent="commander")
                    except Exception as e:
                        logger.debug("emit_phase(end-round) failed: %s", e)
                break

            # ── 推送 Commander 的规划结果 ──
            if self.ui is not None:
                try:
                    task_summary = ", ".join(
                        t.agent_type for t in plan.tasks[:5]
                    ) or "(空)"
                    self.ui.emit_think(
                        f"[Commander 规划] {plan.reasoning or '派发任务'}\n"
                        f"  → 任务: {task_summary}",
                        agent="commander",
                        step=round_num,
                    )
                except Exception as e:
                    logger.debug("emit_think(plan) failed: %s", e)

            # 2. 分发 + 并行执行
            await self._execute_round(plan)

            # 3. 评估：检查是否找到 flag
            flag = self._check_for_flag()
            if flag:
                elapsed = time.time() - start_time
                logger.info("[Commander] 发现 flag: %s", flag)
                if self.ui is not None:
                    try:
                        self.ui.emit_phase("end", "编排完成 — Flag 已发现", agent="commander")
                    except Exception as e:
                        logger.debug("emit_phase(end-flag) failed: %s", e)
                return OrchestrationResult(
                    success=True,
                    flag=flag,
                    findings=list(self.blackboard.findings),
                    total_steps=self._total_steps,
                    rounds=round_num,
                    elapsed=elapsed,
                    blackboard_summary=self.blackboard.get_stats(),
                )

            # 4. 终止条件检查
            if self._should_terminate():
                logger.info("[Commander] 触发终止条件")
                if self.ui is not None:
                    try:
                        self.ui.emit_phase("end", "编排完成 — 终止条件触发", agent="commander")
                    except Exception as e:
                        logger.debug("emit_phase(end-term) failed: %s", e)
                break

        elapsed = time.time() - start_time
        # 最后再检查一次 flag（可能在某轮执行中被发现但未触发即时检查）
        flag = self._check_for_flag()
        return OrchestrationResult(
            success=bool(flag),
            flag=flag or "",
            findings=list(self.blackboard.findings),
            total_steps=self._total_steps,
            rounds=self._round_num,
            elapsed=elapsed,
            blackboard_summary=self.blackboard.get_stats(),
            error="" if flag else "方法穷尽, 未找到 flag",
        )

    def execute(self, task: Task) -> TaskResult:
        """实现 BaseAgent 抽象方法 — 将 Task 映射为编排操作。

        CommanderAgent 的主入口是 orchestrate()，此方法提供
        与 MessageBus 工作模型的兼容性。
        """
        result = self.orchestrate(
            problem=task.instruction,
            mode=self._mode,
        )
        return TaskResult(
            task_id=task.id,
            success=result.success,
            result={
                "flag": result.flag,
                "rounds": result.rounds,
                "total_steps": result.total_steps,
                "findings": result.findings,
                "elapsed": result.elapsed,
            },
            agent_name=self.agent_type,
            error=result.error if not result.success else None,
        )

    # ── Phase 0: 初始分析 ─────────────────────────────────────────────

    async def _initial_analysis(self, problem: str, mode: str):
        """分析题目，分类题型，创建初始假设。"""
        try:
            from ctf_tool.challenge_classifier import classify as classify_challenge
            import os
            files = os.listdir(os.path.join(get_project_root(), "attachments")) if os.path.isdir(os.path.join(get_project_root(), "attachments")) else []
            classification = classify_challenge(problem[:500], files, "")
            challenge_type = classification.get("primary_type", "unknown")
            logger.info("[Commander] 题目分类: %s (置信度: %.2f)",
                       challenge_type,
                       classification.get("confidence", 0))
        except Exception as e:
            logger.debug("[Commander] 题目分类失败: %s", e)
            challenge_type = "unknown"

        # 创建初始假设
        if challenge_type == "web":
            self.blackboard.post_hypothesis(
                "Web 应用存在漏洞", "recon → vuln discovery → exploit",
                confidence=0.5, priority=5,
            )
        elif challenge_type == "crypto":
            self.blackboard.post_hypothesis(
                "加密方案存在弱点", "cipher analysis → key recovery → decrypt",
                confidence=0.5, priority=5,
            )
        elif challenge_type == "pwn":
            self.blackboard.post_hypothesis(
                "二进制存在内存漏洞", "reverse → vuln analysis → exploit",
                confidence=0.5, priority=5,
            )
        elif challenge_type in ("reverse", "forensics"):
            self.blackboard.post_hypothesis(
                "文件包含隐藏数据", "file analysis → extract → decode",
                confidence=0.5, priority=5,
            )
        else:
            self.blackboard.post_hypothesis(
                "题目存在可利用的攻击面", "recon → analysis → exploit",
                confidence=0.4, priority=3,
            )

        # 存储分类结果
        self.blackboard.post_fact(
            content=f"题目分类: {challenge_type}",
            confidence=0.6,
            source="commander",
        )

    # ── Phase 1: 规划轮次 ─────────────────────────────────────────────

    async def _plan_round(self, problem: str, mode: str) -> RoundPlan:
        """LLM 分析 Blackboard 状态，规划本轮任务。"""
        stats = self.blackboard.get_stats()
        active_hyps = self.blackboard.get_active_hypotheses()
        confirmed_hyps = self.blackboard.get_confirmed_hypotheses()

        # 构建 LLM 规划 prompt
        prompt = self._build_planning_prompt(problem, mode, stats,
                                             active_hyps, confirmed_hyps)

        # 使用熔断安全调用
        response = self._call_llm_safe(prompt=prompt)
        if response is not None:
            content = response.choices[0].message.content
            logger.debug("[Commander] 规划输出: %s", content[:300])
            plan = self._parse_plan(content, active_hyps)
            return plan
        else:
            # 检查是否熔断已触发
            if self._is_llm_circuit_broken():
                logger.error("[Commander] LLM 熔断触发，终止规划")
                raise RuntimeError(
                    f"Commander LLM 连续失败 {self._llm_failure_count}/{self._max_llm_failures} 次，熔断终止"
                )
            logger.warning("[Commander] LLM 规划失败，使用回退策略")
            return self._fallback_plan(active_hyps)

    def _build_planning_prompt(self, problem: str, mode: str,
                               stats: dict, active_hyps: list,
                               confirmed_hyps: list) -> str:
        """构建 LLM 规划 prompt。"""
        # Blackboard 摘要
        bb_sections = [f"## Blackboard 状态 (Round {self._round_num})"]

        # 统计
        bb_sections.append(
            f"目标: {stats['targets']} | 服务: {stats['services']} | "
            f"发现: {stats['findings']} | 事实: {stats['facts']} | "
            f"已确认事实: {stats['confirmed_facts']}"
        )

        # 活跃假设
        if active_hyps:
            bb_sections.append("\n### 活跃假设 (待验证)")
            for h in active_hyps[:8]:
                facts = self.blackboard.get_facts_for_hypothesis(h.id)
                fact_str = "; ".join(f.content[:60] for f in facts[:2])
                bb_sections.append(
                    f"- [{h.id}] P={h.priority} {h.description[:100]}\n"
                    f"  攻击路径: {h.attack_path[:80]}\n"
                    f"  委派: {h.assigned_to or '未分配'} | 支撑事实: {fact_str or '无'}"
                )

        # 已确认假设
        if confirmed_hyps:
            bb_sections.append("\n### 已确认假设")
            for h in confirmed_hyps[:3]:
                bb_sections.append(f"- [{h.id}] {h.description[:100]}")

        # 假设统计
        bb_sections.append(
            f"\n假设总计: {stats['hypotheses_total']} "
            f"(活跃: {stats['hypotheses_active']}, "
            f"已确认: {stats['hypotheses_confirmed']}, "
            f"已证伪: {stats['hypotheses_falsified']})"
        )

        # 攻击面
        if stats["targets"] > 0:
            bb_sections.append("\n### 攻击面")
            bb_sections.append(self.blackboard.get_summary(max_targets=5, max_findings=5))

        full_prompt = (
            f"{self._SYSTEM_PROMPT}\n\n"
            f"## 题目\n{problem[:800]}\n\n"
            f"## 模式\n{mode}\n\n"
            + "\n".join(bb_sections) +
            f"\n\n## 决策指令\n"
            f"根据以上 Blackboard 状态，决定本轮 (Round {self._round_num}) 应调度哪些 Agent。\n\n"
            f"**调度规则**:\n"
            f"- ReconAgent: 当缺少目标信息时 (目标数<2 或 服务未枚举)\n"
            f"- ExploitAgent: 当有活跃假设需要验证时\n"
            f"- AnalysisAgent: 当有附件/文件需要分析时\n"
            f"- 优先级 (0-10): 越可能接近 flag 的越高\n"
            f"- 如果已找到 flag 或所有可能路径都已尝试，输出 terminate: true\n"
            f"- 每轮最多分配 4 个任务\n\n"
            f'请输出 JSON: {{"reasoning": "...", "tasks": [{{"agent": "recon/exploit/analysis", '
            f'"instruction": "...", "priority": 5, "hypothesis_id": "HYP-xxx(可选)"}}], '
            f'"terminate": false}}'
        )
        return full_prompt

    def _parse_plan(self, content: str,
                    active_hyps: list) -> RoundPlan:
        """解析 LLM 规划输出为 RoundPlan。"""
        import json
        import re

        # 提取 JSON
        m = re.search(r'\{[^{}]*"tasks"\s*:\s*\[.*?\][^{}]*\}', content, re.DOTALL)
        if not m:
            # 尝试更宽松的匹配
            m = re.search(r'\{.*\}', content, re.DOTALL)

        if not m:
            return self._fallback_plan(active_hyps)

        try:
            data = json.loads(m.group(0))
        except json.JSONDecodeError:
            return self._fallback_plan(active_hyps)

        if data.get("terminate"):
            logger.info("[Commander] LLM 建议终止")
            return RoundPlan(round_num=self._round_num, reasoning=data.get("reasoning", ""))

        tasks_data = data.get("tasks", [])
        tasks = []
        for td in tasks_data:
            agent_type = td.get("agent", "").lower()
            if agent_type not in ("recon", "exploit", "analysis"):
                continue

            instruction = td.get("instruction", "")
            if not instruction:
                continue

            task = Task(
                task_type=agent_type,
                target_agent=agent_type,
                instruction=instruction,
                hypothesis_id=td.get("hypothesis_id"),
                priority=min(max(td.get("priority", 5), 0), 10),
                timeout=self._TASK_TIMEOUT,
            )
            tasks.append(task)

        return RoundPlan(
            round_num=self._round_num,
            tasks=tasks,
            reasoning=data.get("reasoning", ""),
        )

    def _fallback_plan(self, active_hyps: list) -> RoundPlan:
        """回退策略 — 基于 Blackboard 状态的规则调度（零 LLM 成本）。"""
        tasks = []

        # 如果有未分配的活跃假设，优先创建 exploit 任务
        unassigned = [h for h in active_hyps
                      if not h.assigned_to or h.assigned_to == ""]
        for h in unassigned[:2]:
            self.blackboard.assign_hypothesis(h.id, "exploit")
            tasks.append(Task(
                task_type="exploit",
                target_agent="exploit",
                instruction=f"验证假设: {h.description}\n攻击路径: {h.attack_path}",
                hypothesis_id=h.id,
                priority=h.priority + 2,  # exploit 任务优先级略高
                timeout=self._TASK_TIMEOUT,
            ))

        # 如果目标信息不足，添加 recon 任务
        stats = self.blackboard.get_stats()
        if stats["targets"] < 2 or stats["services"] < 3:
            # 从问题中提取可能的目标
            target_hint = self._problem[:200]
            tasks.append(Task(
                task_type="recon",
                target_agent="recon",
                instruction=f"扫描目标并枚举服务。题目提示: {target_hint}",
                priority=7,
                timeout=self._TASK_TIMEOUT,
            ))

        # 如果有附件目录，添加 analysis 任务
        import os
        if os.path.isdir(os.path.join(get_project_root(), "attachments")) and os.listdir(os.path.join(get_project_root(), "attachments")):
            tasks.append(Task(
                task_type="analysis",
                target_agent="analysis",
                instruction="分析 attachments/ 目录下的文件",
                priority=5,
                timeout=self._TASK_TIMEOUT,
            ))

        return RoundPlan(
            round_num=self._round_num,
            tasks=tasks,
            reasoning="回退策略: 基于 Blackboard 状态的规则调度",
        )

    # ── Phase 2: 执行轮次 ─────────────────────────────────────────────

    async def _execute_round(self, plan: RoundPlan):
        """并行执行本轮所有任务（带并发限制）。"""
        if not plan.tasks:
            return

        logger.info("[Commander] 本轮 %d 个任务: %s",
                    len(plan.tasks),
                    ", ".join(f"{t.target_agent}(P={t.priority})" for t in plan.tasks))

        # 按 agent 类型分组
        groups: Dict[str, List[Task]] = {"recon": [], "exploit": [], "analysis": []}
        for task in plan.tasks:
            agent_type = task.target_agent
            if agent_type in groups:
                groups[agent_type].append(task)
            else:
                groups["recon"].append(task)

        # 并发执行（每种类型有独立的并发限制）
        coros = []
        for agent_type, tasks in groups.items():
            sem = {
                "recon": self._recon_sem,
                "exploit": self._exploit_sem,
                "analysis": self._analysis_sem,
            }.get(agent_type, self._recon_sem)

            for task in tasks:
                coros.append(self._run_single_task(agent_type, task, sem))

        if coros:
            results = await asyncio.gather(*coros, return_exceptions=True)
            for i, r in enumerate(results):
                if isinstance(r, Exception):
                    logger.warning("[Commander] 任务执行异常: %s", r)

    async def _run_single_task(self, agent_type: str, task: Task,
                               sem: asyncio.Semaphore):
        """获取 Agent 实例并执行单个任务（受信号量控制）。"""
        async with sem:
            agent = self._get_or_create_agent(agent_type)
            logger.debug("[Commander] 执行 %s 任务 %s: %s",
                        agent_type, task.id, task.instruction[:60])

            # 在线程池中运行同步 execute
            loop = asyncio.get_running_loop()
            try:
                result = await asyncio.wait_for(
                    loop.run_in_executor(None, agent.execute, task),
                    timeout=task.timeout,
                )
            except asyncio.TimeoutError:
                logger.warning("[Commander] 任务超时 %s (%s)", task.id, agent_type)
                result = TaskResult(
                    task_id=task.id,
                    success=False,
                    error="timeout",
                    agent_name=agent_type,
                )

            if isinstance(result, TaskResult):
                self._total_steps += getattr(result, 'result', {}).get('steps', 0) if hasattr(result, 'result') and isinstance(result.result, dict) else 0

            # 也通过 MessageBus 通知完成（如果有）
            if self.message_bus:
                try:
                    self.message_bus.complete_task(
                        task.id,
                        result=result.result if isinstance(result, TaskResult) else result,
                        success=result.success if isinstance(result, TaskResult) else True,
                        agent_name=agent_type,
                    )
                except Exception:
                    pass

            return result

    def _get_or_create_agent(self, agent_type: str) -> BaseAgent:
        """从池中获取或创建 Agent 实例（线程安全，Double-Checked Locking）。"""
        # 快速路径：无锁检查
        if agent_type in self._agent_pool:
            return self._agent_pool[agent_type]

        agent_map = {
            "recon": lambda: ReconAgent(
                blackboard=self.blackboard,
                tool_agent=self.tool_agent,
                message_bus=self.message_bus,
                llm_config_name="solve_agent",
                problem=self._problem,
                use_tot=self._use_tot,
                ui=self.ui,  # 传递 ui, 让子 Agent 也能推送事件
            ),
            "exploit": lambda: ExploitAgent(
                blackboard=self.blackboard,
                tool_agent=self.tool_agent,
                message_bus=self.message_bus,
                llm_config_name="solve_agent",
                problem=self._problem,
                use_tot=self._use_tot,
                ui=self.ui,
            ),
            "analysis": lambda: AnalysisAgent(
                blackboard=self.blackboard,
                tool_agent=self.tool_agent,
                message_bus=self.message_bus,
                llm_config_name="solve_agent",
                problem=self._problem,
                use_tot=self._use_tot,
                ui=self.ui,
            ),
        }

        factory = agent_map.get(agent_type)
        if factory is None:
            logger.warning("[Commander] 未知 Agent 类型: %s, 回退到 recon", agent_type)
            factory = agent_map["recon"]

        agent = factory()

        # 加锁写入池（Double-Checked Locking：防止并发创建）
        with self._agent_pool_lock:
            if agent_type in self._agent_pool:
                # 另一个线程已经创建了，复用它的实例
                return self._agent_pool[agent_type]
            self._agent_pool[agent_type] = agent
            logger.debug("[Commander] 创建 %s Agent 实例", agent_type)
            return agent

    # ── Phase 3: 评估与终止判定 ───────────────────────────────────────

    def _check_for_flag(self) -> Optional[str]:
        """检查 Blackboard 中是否有 flag 发现 — 使用 flag_detector 支持多格式。"""
        from ctf_tool.flag_detector import detect_flag

        # 检查 confirmed facts
        for fact in self.blackboard.get_confirmed_facts():
            result = detect_flag(fact.content)
            if result:
                return result

        # 检查 findings
        for finding in self.blackboard.findings:
            evidence = finding.evidence or ""
            result = detect_flag(str(evidence))
            if result:
                return result

        return None

    def _should_terminate(self) -> bool:
        """判断是否应终止编排。"""
        stats = self.blackboard.get_stats()

        # 1. 有已确认的发现（渗透模式）
        if self._mode == "pentest" and stats["hypotheses_confirmed"] > 0:
            active = stats["hypotheses_active"]
            if active == 0:
                logger.info("[Commander] 所有假设已处理完毕")
                return True

        # 2. CTF 模式：所有假设已证伪且无活跃假设
        if stats["hypotheses_active"] == 0:
            if stats["hypotheses_total"] > 0:
                logger.info("[Commander] 无活跃假设")
                return True

        # 3. 连续多轮无新发现
        if self._round_num >= 5 and stats["targets"] == 0 and stats["facts"] < 3:
            logger.info("[Commander] 多轮无有效信息收集")
            return True

        return False

    # ── 辅助方法 ──────────────────────────────────────────────────────

    def get_state(self) -> dict:
        state = super().get_state()
        state.update({
            "round_num": self._round_num,
            "total_steps": self._total_steps,
            "mode": self._mode,
            "agent_pool": list(self._agent_pool.keys()),
            "llm_failure_count": self._llm_failure_count,
            "max_llm_failures": self._max_llm_failures,
            "max_cost_usd": self._max_cost_usd,
            "cost_breaker_triggered": self._cost_breaker_triggered,
        })
        return state

    # ── 辅助方法 ──────────────────────────────────────────────────────

    def get_summary(self) -> str:
        stats = self.blackboard.get_stats()
        return (
            f"[commander] Round={self._round_num} "
            f"H={stats['hypotheses_active']} active "
            f"F={stats['facts']} "
            f"Pool={'+'.join(self._agent_pool.keys())}"
        )
