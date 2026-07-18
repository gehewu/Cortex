"""MCTSSolver — Monte Carlo Tree Search 求解器（优化方案 2.2）。

在 Commander 层使用 MCTS 替代 Beam Search 做策略搜索：
  1. Selection:   UCB1 平衡探索与利用，从根节点遍历到叶节点
  2. Expansion:   在叶节点展开 3-5 个候选策略（LLM 生成 + 评分）
  3. Execution:   执行最高分候选（通过 Commander 的工具调用管道）
  4. Backpropagation: 将执行结果的价值信号沿路径向上回传

设计原则:
  - 可插拔：use_mcts=False 时系统行为与原来完全一致
  - 持久树：所有节点保留不剪枝（受 max_total_nodes 限制）
  - 与 Commander 协作：MCTSSolver 调用 Commander._run_single_task() 执行
  - 轻量：每轮 2 次 LLM 调用（生成+评估），1 次工具执行
"""

import asyncio
import json
import logging
import math
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from agent.blackboard import Blackboard
from agent.message_bus import Task
from agent.tot_solver import CandidateStrategy
from utils.llm_request import LLMRequest

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════════
# 数据结构
# ═══════════════════════════════════════════════════════════════════════


@dataclass
class MCTSNode:
    """MCTS 树节点 — 代表一个状态快照 + 执行反馈。

    属性:
        blackboard_snapshot: 执行后的 Blackboard 快照
        visits:     该节点被 UCB1 选中的次数（= backpropagation 次数）
        total_value: 累计回传价值（avg_value = total_value / visits）
        expanded:   是否已生成子节点候选
        executed:   节点自身的策略是否已被执行
        terminal:   无法继续展开（无可执行子节点或无候选生成）
    """
    state_id: str = field(default_factory=lambda: f"MCTS-{uuid.uuid4().hex[:8]}")
    blackboard_snapshot: dict = field(default_factory=dict)
    parent: Optional["MCTSNode"] = None
    children: List["MCTSNode"] = field(default_factory=list)
    visits: int = 0
    total_value: float = 0.0
    depth: int = 0
    expanded: bool = False
    executed: bool = False
    action_taken: Optional[CandidateStrategy] = None
    attempted_approaches: Set[str] = field(default_factory=set)
    terminal: bool = False
    flag_found: bool = False

    @property
    def avg_value(self) -> float:
        """节点平均价值 — UCB1 的利用项。"""
        return self.total_value / self.visits if self.visits > 0 else 0.0

    def ucb1(self, exploration_constant: float, parent_visits: int) -> float:
        """UCB1 上置信界。

        Args:
            exploration_constant: 探索常数 C（越大越倾向探索）
            parent_visits: 父节点访问次数

        Returns:
            UCB1 值（未访问节点返回无穷大，确保被优先选中）
        """
        if self.visits == 0:
            return float('inf')
        exploitation = self.avg_value
        exploration = exploration_constant * math.sqrt(
            math.log(parent_visits) / self.visits
        )
        return exploitation + exploration


@dataclass
class MCTSResult:
    """MCTS 求解结果。"""
    success: bool
    flag: str = ""
    best_node: Optional[MCTSNode] = None
    total_iterations: int = 0
    total_executions: int = 0
    total_nodes: int = 0
    elapsed: float = 0.0
    error: str = ""


# ═══════════════════════════════════════════════════════════════════════
# MCTSSolver
# ═══════════════════════════════════════════════════════════════════════


class MCTSSolver:
    """Monte Carlo Tree Search 求解器。

    每轮迭代：
      1. SELECT:    UCB1 从根到叶
      2. EXPAND:    LLM 生成候选策略 → 创建子节点
      3. SCORE:     LLM 批量评分候选
      4. EXECUTE:   选择最高分未执行子节点 → 通过 Commander 执行
      5. VALUE:     从执行结果计算价值信号
      6. BACKPROP:  沿路径向上回传价值
      7. PRUNE:     每 N 轮裁剪低分节点（受 max_total_nodes 控制）

    使用方式:
        mcts = MCTSSolver(iterations=15, exploration_constant=1.0)
        result = await mcts.solve(problem, mode="ctf", commander=commander)
    """

    def __init__(
        self,
        iterations: int = 15,
        exploration_constant: float = 1.0,
        max_depth: int = 10,
        candidate_count: int = 3,
        prune_interval: int = 5,
        max_total_nodes: int = 50,
        candidate_temperature: float = 0.8,
        llm_config_name: str = "solve_agent",
        ui=None,
    ):
        """
        Args:
            iterations: 最大迭代次数（= MCTS 搜索轮数）
            exploration_constant: UCB1 探索常数 C（越大越探索，越小越利用）
            max_depth: 最大搜索深度
            candidate_count: 每节点展开的候选数
            prune_interval: 每 N 轮裁剪一次低分节点
            max_total_nodes: 树节点上限（超过则裁剪）
            candidate_temperature: 候选生成 temperature
            llm_config_name: LLM 配置键名
            ui: 可选的用户界面, 用于向前端推送 MCTS 搜索过程
        """
        self.iterations = iterations
        self.exploration_constant = exploration_constant
        self.max_depth = max_depth
        self.candidate_count = candidate_count
        self.prune_interval = prune_interval
        self.max_total_nodes = max_total_nodes
        self.candidate_temperature = candidate_temperature
        self.ui = ui

        self._llm_config_name = llm_config_name
        self._llm: Optional[LLMRequest] = None

        # 运行时
        self._execution_count = 0

    @property
    def llm(self) -> LLMRequest:
        if self._llm is None:
            self._llm = LLMRequest(self._llm_config_name)
        return self._llm

    # ── 主入口 ────────────────────────────────────────────────────────

    async def solve(self, problem: str, mode: str = "ctf",
                    commander=None) -> MCTSResult:
        """MCTS 主求解循环。

        Args:
            problem: 题目描述
            mode: "ctf" / "pentest"
            commander: CommanderAgent 实例

        Returns:
            MCTSResult
        """
        if commander is None:
            return MCTSResult(success=False, error="commander 不能为 None")

        start_time = time.time()
        root = MCTSNode(
            blackboard_snapshot=commander.blackboard.to_dict(),
        )
        iteration = 0

        for iteration in range(1, self.iterations + 1):
            if getattr(commander, '_cancelled', False) is True:
                logger.info("[MCTS] 收到取消信号,终止搜索 (iter=%d)", iteration)
                break
            logger.info("[MCTS] === Iter %d/%d (nodes=%d) ===",
                       iteration, self.iterations,
                       self._count_nodes(root))

            # ── 推送迭代进度到 UI ──
            if self.ui is not None:
                try:
                    self.ui.emit_phase(
                        "info",
                        f"MCTS Iter {iteration}/{self.iterations}",
                        detail=f"节点数: {self._count_nodes(root)}",
                        agent="MCTS",
                    )
                except Exception:
                    pass

            # ── 1. SELECT: UCB1 遍历到叶节点 ──
            leaf = self._select(root)
            if leaf is None or leaf.terminal:
                logger.debug("[MCTS] 叶节点不可用，提前终止")
                break
            if leaf.depth >= self.max_depth:
                leaf.terminal = True
                continue

            # ── 2. EXPAND: 生成候选策略 ──
            if not leaf.expanded:
                candidates = await self._generate_candidates(
                    leaf, problem,
                )
                if not candidates:
                    leaf.terminal = True
                    continue

                # 创建子节点（受节点上限限制）
                space = max(1, self.max_total_nodes - self._count_nodes(root))
                children = []
                for i, c in enumerate(candidates[:space]):
                    child = MCTSNode(
                        blackboard_snapshot=leaf.blackboard_snapshot,
                        depth=leaf.depth + 1,
                        parent=leaf,
                        action_taken=c,
                        attempted_approaches=leaf.attempted_approaches | (
                            {c.approach_type} if c.approach_type else set()
                        ),
                    )
                    children.append(child)

                leaf.children = children
                leaf.expanded = True

                # ── 推送候选生成到 UI ──
                if self.ui is not None and children:
                    try:
                        child_descs = []
                        for c in children:
                            if c.action_taken:
                                child_descs.append(
                                    f"{c.action_taken.approach_type}: "
                                    f"{c.action_taken.description[:60]}"
                                )
                        self.ui.emit_phase(
                            "info",
                            f"MCTS 展开 {len(children)} 个候选",
                            detail="; ".join(child_descs),
                            agent="MCTS",
                        )
                    except Exception:
                        pass

                if not children:
                    leaf.terminal = True
                    continue

            # ── 3. 评分（首次展开时已评分，这里只给未评分候选补分） ──
            unscored = [c for c in leaf.children
                        if c.action_taken and c.action_taken.score <= 0.0
                        and not c.executed]
            if unscored:
                await self._evaluate_candidates(
                    [c.action_taken for c in unscored], problem,
                )

            # ── 4. 选择最高分未执行子节点 ──
            candidate = self._pick_best_child(leaf)
            if candidate is None:
                leaf.terminal = True
                continue

            # ── 5. EXECUTE: 通过 Commander 执行 ──
            bb_before_snapshot = commander.blackboard.to_dict()
            new_bb_dict = await self._execute_strategy(
                candidate.action_taken, commander, mode,
            )
            candidate.blackboard_snapshot = new_bb_dict
            candidate.executed = True
            self._execution_count += 1

            # ── 推送执行完成到 UI ──
            if self.ui is not None and candidate.action_taken:
                try:
                    self.ui.emit_phase(
                        "info",
                        f"MCTS 执行: {candidate.action_taken.approach_type}",
                        detail=candidate.action_taken.description[:100],
                        agent="MCTS",
                    )
                except Exception:
                    pass

            # ── 6. VALUE + BACKPROPAGATE ──
            value = self._compute_value(
                bb_before_snapshot, new_bb_dict, candidate.action_taken,
            )
            self._backpropagate(candidate, value)
            logger.debug("[MCTS] Iter %d: action=%s value=%.3f",
                        iteration,
                        candidate.action_taken.approach_type
                        if candidate.action_taken else "?",
                        value)

            # ── 7. 检查 flag ──
            flag = self._extract_flag_from_snapshot(new_bb_dict)
            if flag:
                candidate.flag_found = True
                elapsed = time.time() - start_time
                logger.info("[MCTS] 发现 flag: %s (iter=%d)", flag, iteration)
                return MCTSResult(
                    success=True, flag=flag, best_node=candidate,
                    total_iterations=iteration,
                    total_executions=self._execution_count,
                    total_nodes=self._count_nodes(root),
                    elapsed=elapsed,
                )

            # ── 8. 裁剪 ──
            if iteration % self.prune_interval == 0:
                self._prune_tree(root)

            # ── 9. 提前终止 ──
            if self._should_terminate(root, iteration):
                logger.info("[MCTS] 提前终止（全树已执行或超出深度）")
                break

        elapsed = time.time() - start_time
        best_node = self._find_best_node(root)
        flag = ""
        if best_node:
            flag = self._extract_flag_from_snapshot(best_node.blackboard_snapshot)
        return MCTSResult(
            success=bool(flag), flag=flag, best_node=best_node,
            total_iterations=iteration,
            total_executions=self._execution_count,
            total_nodes=self._count_nodes(root),
            elapsed=elapsed,
            error="" if flag else "方法穷尽，未找到 flag",
        )

    # ── 1. SELECT ─────────────────────────────────────────────────────

    def _select(self, node: MCTSNode) -> Optional[MCTSNode]:
        """UCB1 遍历：从给定节点出发，找到最值得展开的叶节点。

        UCB1 选择逻辑：
          - 未展开节点 → 直接返回（ready to expand）
          - 终端节点 → 返回自身
          - 有未执行子节点 → UCB1 选择子节点继续
          - 全部已执行 → 对已执行子节点做 UCB1 选择（允许 revisit）
        """
        current = node
        for _ in range(self.max_depth * 2):  # 防止无限循环
            if current.terminal:
                return current
            if not current.expanded or not current.children:
                return current

            # 从未执行子节点中选 UCB1 最高分
            unexecuted = [c for c in current.children if not c.executed]
            if unexecuted:
                best = max(
                    unexecuted,
                    key=lambda c: c.ucb1(
                        self.exploration_constant,
                        max(current.visits, 1),
                    ),
                )
                current = best
                continue

            # 全部已执行 → 在已执行子节点中 UCB1 选择（探索其他路径）
            executed = [c for c in current.children if c.executed]
            if executed:
                best = max(
                    executed,
                    key=lambda c: c.ucb1(
                        self.exploration_constant,
                        max(current.visits, 1),
                    ),
                )
                current = best
                continue

            return current

        return current

    # ── 2. EXPAND ─────────────────────────────────────────────────────

    async def _generate_candidates(
        self, node: MCTSNode, problem: str,
    ) -> List[CandidateStrategy]:
        """LLM 生成 N 个候选策略（自包含，不依赖 ToTSolver）。"""
        bb = Blackboard.from_dict(node.blackboard_snapshot)
        attempted = list(node.attempted_approaches)
        attempted_str = ", ".join(attempted) if attempted else "无"

        # 构建事实摘要
        facts_summary = self._build_facts_summary(bb)
        hyps_summary = self._build_hypotheses_summary(bb)

        prompt = (
            "你是一个 CTF/渗透测试的**战略规划专家**。\n"
            "基于当前状态，生成多个不同的下一步策略。\n\n"
            f"## 当前状态\n"
            f"- 轮次: 第 {node.depth + 1} 轮\n"
            f"- 已确认事实: {facts_summary}\n"
            f"- 活跃假设: {hyps_summary}\n"
            f"- 已尝试方法: {attempted_str}\n\n"
            f"## 题目\n{problem[:500]}\n\n"
            f"## 任务\n"
            f"生成 {self.candidate_count} 个**显著不同**的下一步策略。\n"
            f"每条策略必须包含:\n"
            f"1. description: 具体要做什么（明确的目标）\n"
            f"2. expected_info_gain: 执行后能获得什么新信息\n"
            f"3. tasks: 分配给 Agent 的任务列表，每条任务含:\n"
            f'   - agent: "recon"/"exploit"/"analysis"\n'
            f'   - instruction: 具体的任务指令\n'
            f"   - priority: 优先级 1-10\n"
            f"4. approach_type: 攻击类型 (port_scan/sqli/file_analysis/crypto_attack/...)\n\n"
            f"**要求**: 策略之间覆盖不同的攻击面（Web/网络/文件/密码/认证）。\n"
            f"**输出格式**: JSON 数组 [{{...}}, {{...}}, ...]"
        )

        response = self.llm.text_completion(
            prompt=prompt, json_check=False,
            temperature=self.candidate_temperature,
        )
        content = response.choices[0].message.content
        logger.debug("[MCTS] 候选生成: %s", content[:300])

        return self._parse_candidates(content)

    def _parse_candidates(self, content: str) -> List[CandidateStrategy]:
        """解析 LLM 输出的候选 JSON 数组。"""
        m = re.search(r'\[.*\]', content, re.DOTALL)
        if not m:
            logger.warning("[MCTS] 无法提取 JSON 数组: %s", content[:200])
            return []

        try:
            data = json.loads(m.group(0))
        except json.JSONDecodeError:
            return []

        if not isinstance(data, list):
            if isinstance(data, dict):
                data = data.get("candidates") or data.get("strategies") or []
            else:
                return []

        candidates = []
        for item in data[:self.candidate_count]:
            if not isinstance(item, dict):
                continue
            strategy = CandidateStrategy.from_dict(item)
            if strategy.description or strategy.tasks:
                candidates.append(strategy)
        return candidates

    async def _evaluate_candidates(
        self, candidates: List[CandidateStrategy], problem: str,
    ) -> None:
        """LLM 批量评分候选（自包含，不依赖 ToTSolver）。"""
        if not candidates:
            return
        if len(candidates) <= 1:
            candidates[0].score = 0.8
            candidates[0].evaluation_reasoning = "唯一候选"
            return

        items = []
        for i, c in enumerate(candidates):
            tasks_desc = "; ".join(
                f"[{t.get('agent', '?')}] {t.get('instruction', '')[:80]}"
                for t in c.tasks[:3]
            )
            items.append(
                f"### 候选 {i} (ID: {c.strategy_id})\n"
                f"- 描述: {c.description}\n"
                f"- 预期信息增益: {c.expected_info_gain}\n"
                f"- 攻击类型: {c.approach_type}\n"
                f"- 任务: {tasks_desc}"
            )

        prompt = (
            "你是一个 CTF/渗透测试的**策略评估专家**。\n"
            "对以下候选策略逐一评分 (0-1)。\n\n"
            f"## 题目背景\n{problem[:300]}\n\n"
            f"## 候选策略\n\n"
            + "\n\n".join(items) +
            f"\n\n## 评分标准\n"
            f"- 预期收益 (30%): 能否逼近 flag\n"
            f"- 信息增量 (30%): 能获得多少新知识\n"
            f"- 可行性 (25%): 当前条件是否具备\n"
            f"- 风险控制 (15%): 是否避免触发封禁/破坏目标\n\n"
            f"**输出格式**: JSON 数组\n"
            f'[{{"strategy_id": "...", "score": 0.X, "reasoning": "一句话理由"}}, ...]'
        )

        response = self.llm.text_completion(prompt=prompt, json_check=False)
        content = response.choices[0].message.content
        logger.debug("[MCTS] 评估输出: %s", content[:300])

        scores = self._parse_evaluation(content)
        for c in candidates:
            if c.strategy_id in scores:
                c.score = scores[c.strategy_id][0]
                c.evaluation_reasoning = scores[c.strategy_id][1]

    @staticmethod
    def _parse_evaluation(content: str) -> Dict[str, Tuple[float, str]]:
        """解析 LLM 评分输出。"""
        m = re.search(r'\[.*\]', content, re.DOTALL)
        if not m:
            return {}
        try:
            data = json.loads(m.group(0))
        except json.JSONDecodeError:
            return {}
        if not isinstance(data, list):
            return {}
        result = {}
        for item in data:
            if not isinstance(item, dict):
                continue
            sid = item.get("strategy_id", "")
            if not sid:
                continue
            score = float(item.get("score", 0.5))
            score = max(0.0, min(1.0, score))
            result[sid] = (score, item.get("reasoning", ""))
        return result

    # ── 4. PICK BEST CHILD ────────────────────────────────────────────

    @staticmethod
    def _pick_best_child(node: MCTSNode) -> Optional[MCTSNode]:
        """从已展开但未执行的子节点中选最高分。"""
        unexecuted = [c for c in node.children if not c.executed]
        if not unexecuted:
            return None
        return max(
            unexecuted,
            key=lambda c: c.action_taken.score if c.action_taken else 0.0,
        )

    # ── 5. EXECUTE ────────────────────────────────────────────────────

    async def _execute_strategy(
        self, candidate: Optional[CandidateStrategy],
        commander, mode: str,
    ) -> dict:
        """执行候选策略 → 返回执行后的 Blackboard 快照。"""
        if not candidate or not candidate.tasks:
            return commander.blackboard.to_dict()

        coros = []
        for td in candidate.tasks:
            agent_type = td.get("agent", "recon")
            if agent_type not in ("recon", "exploit", "analysis"):
                agent_type = "recon"

            task = Task(
                task_type=agent_type,
                target_agent=agent_type,
                instruction=td.get("instruction", candidate.description),
                priority=min(max(td.get("priority", 5), 0), 10),
                timeout=getattr(commander, '_TASK_TIMEOUT', 180.0),
            )

            sem = {
                "recon": commander._recon_sem,
                "exploit": commander._exploit_sem,
                "analysis": commander._analysis_sem,
            }.get(agent_type, commander._recon_sem)

            coros.append(commander._run_single_task(agent_type, task, sem))

        if coros:
            await asyncio.gather(*coros, return_exceptions=True)

        return commander.blackboard.to_dict()

    # ── 6. BACKPROPAGATE ──────────────────────────────────────────────

    def _compute_value(
        self,
        bb_before_snapshot: dict,
        bb_after_snapshot: dict,
        candidate: Optional[CandidateStrategy],
    ) -> float:
        """计算一次执行的价值信号（0 ~ 1）。

        价值来源（取加权和，上限 1.0）：
          - flag 找到 → 1.0（直接返回）
          - 新增已确认事实 → 每个 0.1，上限 0.3
          - 新增发现（漏洞） → 每个 0.15，上限 0.3
          - 新增服务/目标 → 每个 0.05，上限 0.15
          - 新增已确认假设 → 每个 0.2，上限 0.4
          - 候选评分 → +score * 0.1
          - 基础分 → 0.3（确保即使无新增信息也有正反馈）

        Args:
            bb_before_snapshot: 执行前的 Blackboard 快照
            bb_after_snapshot: 执行后的 Blackboard 快照
            candidate: 执行的候选策略

        Returns:
            float 0.0 ~ 1.0
        """
        # Flag check
        flag = self._extract_flag_from_snapshot(bb_after_snapshot)
        if flag:
            return 1.0

        before = Blackboard.from_dict(bb_before_snapshot)
        after = Blackboard.from_dict(bb_after_snapshot)
        before_stats = before.get_stats()
        after_stats = after.get_stats()

        value = 0.3  # 基础分

        # 事实增量
        delta_facts = (
            after_stats.get('confirmed_facts', 0)
            - before_stats.get('confirmed_facts', 0)
        )
        value += min(delta_facts * 0.1, 0.3)

        # 发现增量
        delta_findings = (
            after_stats.get('findings', 0)
            - before_stats.get('findings', 0)
        )
        value += min(delta_findings * 0.15, 0.3)

        # 服务增量
        delta_services = (
            after_stats.get('services', 0)
            - before_stats.get('services', 0)
        )
        value += min(delta_services * 0.05, 0.15)

        # 假设确认增量
        delta_confirmed = (
            after_stats.get('hypotheses_confirmed', 0)
            - before_stats.get('hypotheses_confirmed', 0)
        )
        value += min(delta_confirmed * 0.2, 0.4)

        # 候选评分奖励
        if candidate:
            value += candidate.score * 0.1

        return min(value, 1.0)

    def _backpropagate(self, node: MCTSNode, value: float):
        """将价值信号沿路径向上传播到根节点。

        路径上每个节点: visits += 1, total_value += value
        """
        current = node
        while current is not None:
            current.visits += 1
            current.total_value += value
            current = current.parent

    # ── 7. FLAG DETECTION ─────────────────────────────────────────────

    @staticmethod
    def _extract_flag_from_snapshot(snapshot: dict) -> str:
        """从 Blackboard 快照中提取 flag。

        与 Commander._check_for_flag 保持一致:同时检查 facts.content 和
        findings.evidence,并使用 flag_detector 支持多格式(CTF{}/HTB{}/flag{} 等)。
        """
        from ctf_tool.flag_detector import detect_flag

        if not snapshot:
            return ""

        # 1. 检查 facts.content
        facts = snapshot.get("facts", {})
        for fact_data in facts.values():
            content = fact_data.get("content", "")
            flag = detect_flag(content)
            if flag:
                return flag

        # 2. 检查 findings.evidence(原遗漏项 — flag 常出现在工具输出证据中)
        as_dict = snapshot.get("attack_surface", {}) or {}
        findings = as_dict.get("findings", []) or []
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            evidence = finding.get("evidence", "") or ""
            flag = detect_flag(str(evidence))
            if flag:
                return flag

        return ""

    # ── TREE MANAGEMENT ───────────────────────────────────────────────

    @staticmethod
    def _build_facts_summary(bb: Blackboard) -> str:
        """构建 Blackboard 事实摘要。"""
        parts = []
        stats = bb.get_stats()
        parts.append(
            f"目标: {stats.get('targets', 0)}, "
            f"服务: {stats.get('services', 0)}, "
            f"发现: {stats.get('findings', 0)}"
        )
        confirmed = bb.get_confirmed_facts()
        if confirmed:
            facts_text = "; ".join(f.content[:80] for f in confirmed[:5])
            parts.append(f"已确认: {facts_text}")
        return " | ".join(parts)

    @staticmethod
    def _build_hypotheses_summary(bb: Blackboard) -> str:
        """构建假设摘要。"""
        active = bb.get_active_hypotheses()
        if not active:
            return "无活跃假设"
        items = [f"{h.description[:60]} (P={h.priority})" for h in active[:5]]
        return "; ".join(items)

    @staticmethod
    def _count_nodes(node: MCTSNode) -> int:
        """递归统计整树的节点数。"""
        count = 1
        for child in node.children:
            count += MCTSSolver._count_nodes(child)
        return count

    def _prune_tree(self, root: MCTSNode):
        """裁剪低分分支以控制内存。

        策略：当节点数超过 max_total_nodes 时，移除已执行且 avg_value < 0.2 的节点。
        """
        if self._count_nodes(root) <= self.max_total_nodes:
            return

        # 收集所有可裁剪节点
        candidates: List[Tuple[MCTSNode, float]] = []
        queue = [root]
        while queue:
            node = queue.pop(0)
            for child in node.children:
                if child.executed and child.avg_value < 0.2:
                    candidates.append((child, child.avg_value))
                queue.append(child)

        # 按 avg_value 升序裁剪
        candidates.sort(key=lambda x: x[1])
        for node_to_prune, _ in candidates:
            if self._count_nodes(root) <= self.max_total_nodes:
                break
            if node_to_prune.parent:
                node_to_prune.parent.children = [
                    c for c in node_to_prune.parent.children
                    if c.state_id != node_to_prune.state_id
                ]
                logger.debug("[MCTS] Pruned node %s (value=%.3f)",
                            node_to_prune.state_id[:8], node_to_prune.avg_value)

    @staticmethod
    def _find_best_node(root: MCTSNode) -> Optional[MCTSNode]:
        """找到全树中 avg_value 最高的已执行节点。"""
        best = None
        best_val = -1.0
        queue = [root]
        while queue:
            node = queue.pop(0)
            if node.executed and node.avg_value > best_val:
                best = node
                best_val = node.avg_value
            queue.extend(node.children)
        return best

    @staticmethod
    def _should_terminate(root: MCTSNode, iteration: int) -> bool:
        """判断是否提前终止。"""
        # 根节点所有子节点都已执行完成
        if root.children and all(
            c.executed for c in root.children if c.expanded
        ):
            # 检查是否还有未展开的路径
            if root.expanded:
                return True
        return False
