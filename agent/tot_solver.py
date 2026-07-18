"""ToTSolver — Tree of Thoughts + Beam Search 求解器（优化方案 2.1）。

在 Commander 层展开多条推理路径，LLM 自我评估后 Beam Search 剪枝：
  - 每个决策点生成 N=5 个候选策略（高 temperature）
  - LLM 批量评估 → 保留 top beam_width=2 执行
  - 每 3 轮全局路径评审，决定继续/回溯/终止
  - 智能回溯：保留已收集信息，只改变攻击方向

设计原则:
  - 可插拔：use_tot=False 时系统行为与原来完全一致
  - 与 Commander 协作：ToTSolver 调用 Commander._execute_round() 执行任务
  - 分支隔离：每个 beam 在独立 Blackboard 副本上执行
"""

import asyncio
import json
import logging
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from agent.blackboard import Blackboard
from utils.llm_request import LLMRequest

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════════
# 数据结构
# ═══════════════════════════════════════════════════════════════════════


@dataclass
class CandidateStrategy:
    """一个候选 Commander 级策略。"""

    strategy_id: str = field(default_factory=lambda: f"CS-{uuid.uuid4().hex[:8]}")
    description: str = ""
    expected_info_gain: str = ""
    tasks: List[dict] = field(default_factory=list)
    # 每条 task: {"agent": "recon/exploit/analysis", "instruction": "...", "priority": 5}
    approach_type: str = ""  # port_scan / sqli / file_analysis / credential_attack / ...
    score: float = 0.0
    evaluation_reasoning: str = ""

    @classmethod
    def from_dict(cls, data: dict) -> "CandidateStrategy":
        return cls(
            strategy_id=data.get("strategy_id", f"CS-{uuid.uuid4().hex[:8]}"),
            description=data.get("description", ""),
            expected_info_gain=data.get("expected_info_gain", ""),
            tasks=data.get("tasks", []),
            approach_type=data.get("approach_type", data.get("type", "")),
            score=data.get("score", 0.0),
            evaluation_reasoning=data.get("evaluation_reasoning", data.get("reasoning", "")),
        )


@dataclass
class ToTState:
    """Tree of Thoughts 中的一个状态节点。

    每个 state 包含:
      - Blackboard 快照（独立分支状态）
      - 累积路径分数
      - 已尝试的攻击类型（避免重复）
    """

    state_id: str = field(default_factory=lambda: f"TOT-{uuid.uuid4().hex[:8]}")
    blackboard_snapshot: dict = field(default_factory=dict)
    path_score: float = 1.0
    depth: int = 0
    parent_id: Optional[str] = None
    action_taken: Optional[CandidateStrategy] = None
    attempted_approaches: Set[str] = field(default_factory=set)

    def total_approaches(self) -> Set[str]:
        return self.attempted_approaches


@dataclass
class ToTResult:
    """ToT 求解结果。"""

    success: bool
    flag: str = ""
    best_state: Optional[ToTState] = None
    total_depth: int = 0
    total_executions: int = 0  # 实际执行的 Commander 轮数
    elapsed: float = 0.0
    error: str = ""


# ═══════════════════════════════════════════════════════════════════════
# ToTSolver
# ═══════════════════════════════════════════════════════════════════════


class ToTSolver:
    """Tree of Thoughts + Beam Search 求解器。

    使用方式:
        tot = ToTSolver(beam_width=2, candidate_count=5)
        result = await tot.solve(problem, mode="ctf", commander=commander)
    """

    # Token 预算: 候选生成和评估各自使用的最大 prompt 长度
    _MAX_CANDIDATE_CHARS = 400
    _MAX_FACTS_CHARS = 1500

    # 攻击类型分类（用于多样性奖励）
    _APPROACH_CATEGORIES = {
        "port_scan": "侦察",
        "service_discovery": "侦察",
        "dir_enum": "侦察",
        "tech_detect": "侦察",
        "sqli": "Web注入",
        "xss": "Web注入",
        "ssti": "Web注入",
        "ssrf": "Web注入",
        "command_injection": "Web注入",
        "file_upload": "Web攻击",
        "lfi": "Web攻击",
        "rfi": "Web攻击",
        "auth_bypass": "认证攻击",
        "credential_attack": "认证攻击",
        "session_hijack": "认证攻击",
        "crypto_attack": "密码",
        "reverse": "逆向",
        "file_analysis": "文件分析",
        "network_attack": "网络",
        "exploit": "利用",
        "privesc": "提权",
        "unknown": "其他",
    }

    def __init__(
        self,
        beam_width: int = 2,
        candidate_count: int = 5,
        max_depth: int = 20,
        review_interval: int = 3,
        exploration_weight: float = 0.15,
        llm_config_name: str = "solve_agent",
        candidate_temperature: float = 0.8,
        ui=None,
    ):
        """
        Args:
            beam_width: 每轮保留的状态数
            candidate_count: 每个状态生成的候选数
            max_depth: 最大搜索深度（Commander 轮数）
            review_interval: 全局评审间隔（每 N 轮）
            exploration_weight: 探索奖励权重（0=纯贪心, 1=纯探索）
            llm_config_name: LLM 配置键名
            candidate_temperature: 候选生成 temperature
            ui: 可选的用户界面, 用于向前端推送 ToT 搜索过程
        """
        self.beam_width = beam_width
        self.candidate_count = candidate_count
        self.max_depth = max_depth
        self.review_interval = review_interval
        self.exploration_weight = exploration_weight
        self.candidate_temperature = candidate_temperature
        self.ui = ui

        self._llm_config_name = llm_config_name
        self._llm: Optional[LLMRequest] = None
        self._sc_voter = None  # SelfConsistencyVoter, 懒加载

        # 运行时
        self._tree: Dict[str, ToTState] = {}  # state_id → state
        self._execution_count = 0

    @property
    def llm(self) -> LLMRequest:
        if self._llm is None:
            self._llm = LLMRequest(self._llm_config_name)
        return self._llm

    @property
    def sc_voter(self):
        if self._sc_voter is None:
            from utils.self_consistency import create_voter_from_config
            self._sc_voter = create_voter_from_config()
        return self._sc_voter

    # ── 主入口 ────────────────────────────────────────────────────────

    async def solve(self, problem: str, mode: str = "ctf",
                    commander=None) -> ToTResult:
        """主求解循环 — 替代 Commander._orchestrate_async 的轮次循环。

        Args:
            problem: 题目描述
            mode: "ctf" / "pentest"
            commander: CommanderAgent 实例（用于 _plan_round / _execute_round）

        Returns:
            ToTResult
        """
        if commander is None:
            return ToTResult(success=False, error="commander 不能为 None")

        start_time = time.time()

        # 创建根状态
        initial_bb_dict = commander.blackboard.to_dict()
        root = ToTState(
            blackboard_snapshot=initial_bb_dict,
            path_score=1.0,
            depth=0,
        )
        self._tree[root.state_id] = root
        beam: List[ToTState] = [root]

        # 全局事实池（智能回溯核心）
        global_facts: Dict[str, dict] = {}

        for depth in range(1, self.max_depth + 1):
            if getattr(commander, '_cancelled', False) is True:
                logger.info("[ToT] 收到取消信号,终止搜索 (depth=%d)", depth)
                break
            logger.info("[ToT] === Depth %d/%d (beam=%d) ===",
                       depth, self.max_depth, len(beam))

            if not beam:
                logger.info("[ToT] Beam 为空，终止")
                break

            # ── Phase 1: 对每个 beam state 生成候选 ──
            all_pairs: List[Tuple[ToTState, List[CandidateStrategy]]] = []
            for state in beam:
                bb = self._restore_bb_with_facts(
                    state.blackboard_snapshot, global_facts
                )
                candidates = await self._generate_candidates(
                    bb, problem, depth, list(state.attempted_approaches)
                )
                all_pairs.append((state, candidates))
                logger.debug("[ToT] State %s 生成 %d 个候选",
                           state.state_id[:8], len(candidates))

            # ── Phase 2: 批量评估所有候选 ──
            flat_candidates = []
            for state, candidates in all_pairs:
                flat_candidates.extend(candidates)

            if flat_candidates:
                await self._evaluate_candidates(flat_candidates, problem)

            # ── Phase 3: 执行 top beam_width 候选（并行分支） ──
            new_states: List[ToTState] = []

            for state, candidates in all_pairs:
                # 按 score 排序，取 top beam_width
                candidates.sort(key=lambda c: c.score, reverse=True)
                top = candidates[:self.beam_width]

                # 并行执行（每个候选在独立 BB 副本上）
                tasks = []
                for candidate in top:
                    branch_bb = self._restore_bb_with_facts(
                        state.blackboard_snapshot, global_facts
                    )
                    tasks.append(
                        self._execute_strategy(candidate, branch_bb, commander, mode)
                    )

                results = await asyncio.gather(*tasks, return_exceptions=True)

                for candidate, result in zip(top, results):
                    if isinstance(result, Exception):
                        logger.warning("[ToT] 策略执行异常: %s", result)
                        continue

                    new_bb_dict = result
                    # 提取新事实 → 全局池
                    branch_bb = self._restore_bb_with_facts(new_bb_dict, {})
                    new_facts = self._extract_key_facts(branch_bb)
                    global_facts.update(new_facts)

                    # 更新已尝试方法
                    new_approaches = state.attempted_approaches | {candidate.approach_type}

                    # 计算路径分数
                    bonus = self._exploration_bonus(state, candidate)
                    combined_score = state.path_score * candidate.score * bonus

                    new_state = ToTState(
                        blackboard_snapshot=new_bb_dict,
                        path_score=combined_score,
                        depth=depth,
                        parent_id=state.state_id,
                        action_taken=candidate,
                        attempted_approaches=new_approaches,
                    )
                    self._tree[new_state.state_id] = new_state
                    new_states.append(new_state)

                    logger.debug(
                        "[ToT] State %s ← %s score=%.3f path=%.3f bonus=%.2f",
                        new_state.state_id[:8], candidate.approach_type,
                        candidate.score, combined_score, bonus,
                    )

            # ── Phase 4: Beam pruning ──
            new_states.sort(key=lambda s: s.path_score, reverse=True)
            beam = new_states[:self.beam_width]

            logger.info("[ToT] Pruned: %d → %d states",
                       len(new_states), len(beam))

            # ── Phase 5: 全局评审 ──
            if depth > 1 and depth % self.review_interval == 0:
                beam = await self._global_review(beam, problem, global_facts)

            # ── Phase 6: Flag 检测 ──
            for state in beam:
                flag = self._extract_flag(state)
                if flag:
                    elapsed = time.time() - start_time
                    logger.info("[ToT] 发现 flag: %s (depth=%d)", flag, depth)
                    return ToTResult(
                        success=True, flag=flag, best_state=state,
                        total_depth=depth, total_executions=self._execution_count,
                        elapsed=elapsed,
                    )

        # 方法穷尽
        elapsed = time.time() - start_time
        best_state = beam[0] if beam else None
        flag = self._extract_flag(best_state) if best_state else ""
        return ToTResult(
            success=bool(flag),
            flag=flag,
            best_state=best_state,
            total_depth=min(depth, self.max_depth) if 'depth' in dir() else self.max_depth,
            total_executions=self._execution_count,
            elapsed=elapsed,
            error="" if flag else "方法穷尽，未找到 flag",
        )

    # ── Phase 1: 候选生成 ─────────────────────────────────────────────

    async def _generate_candidates(
        self, bb: Blackboard, problem: str, depth: int,
        attempted: List[str],
    ) -> List[CandidateStrategy]:
        """LLM 生成 N 个候选策略（高 temperature）。"""
        facts_summary = self._build_facts_summary(bb)
        attempted_str = ", ".join(attempted) if attempted else "无"

        prompt = (
            "你是一个 CTF/渗透测试的**战略规划专家**。\n"
            "基于当前状态，生成多个不同的下一步策略。\n\n"
            f"## 当前状态\n"
            f"- 轮次: 第 {depth} 轮\n"
            f"- 已确认事实: {facts_summary}\n"
            f"- 活跃假设: {self._build_hypotheses_summary(bb)}\n"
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
        logger.debug("[ToT] 候选生成输出: %s", content[:300])

        return self._parse_candidates(content)

    def _parse_candidates(self, content: str) -> List[CandidateStrategy]:
        """解析 LLM 输出的候选策略 JSON 数组。"""
        # 尝试提取 JSON 数组
        m = re.search(r'\[.*\]', content, re.DOTALL)
        if not m:
            logger.warning("[ToT] 无法从输出中提取 JSON 数组: %s", content[:200])
            return []

        try:
            data = json.loads(m.group(0))
        except json.JSONDecodeError:
            logger.warning("[ToT] JSON 解析失败")
            return []

        if not isinstance(data, list):
            # 可能是 {"candidates": [...]} 或 {"strategies": [...]}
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

    # ── Phase 2: 候选评估 ─────────────────────────────────────────────

    async def _evaluate_candidates(
        self, candidates: List[CandidateStrategy], problem: str,
    ) -> None:
        """LLM 批量评分（1 次调用），将分数写回 candidate.score。"""
        if len(candidates) <= 1:
            if candidates:
                candidates[0].score = 0.8
                candidates[0].evaluation_reasoning = "唯一候选"
            return

        # 构建候选列表文本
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
        logger.debug("[ToT] 评估输出: %s", content[:300])

        scores = self._parse_evaluation(content)
        for c in candidates:
            if c.strategy_id in scores:
                c.score = scores[c.strategy_id][0]
                c.evaluation_reasoning = scores[c.strategy_id][1]

        # ── Gate 3: SC 事后校验（评分歧义时触发） ──
        await self._sc_validate_if_ambiguous(candidates, problem)

    async def _sc_validate_if_ambiguous(
        self, candidates: List[CandidateStrategy], problem: str,
    ) -> None:
        """当 top-2 候选分数差距 < 0.15 时，触发 SC 投票打破平局。"""
        if len(candidates) < 2:
            return
        sorted_cands = sorted(candidates, key=lambda c: c.score, reverse=True)
        diff = sorted_cands[0].score - sorted_cands[1].score
        if diff >= 0.15:
            return

        logger.info("[ToT-SC] 评分歧义 (top2_diff=%.3f < 0.15)，触发 SC 投票", diff)
        try:
            sc = self.sc_voter
            candidates_json = json.dumps([
                {
                    "strategy_id": c.strategy_id,
                    "description": c.description,
                    "expected_info_gain": c.expected_info_gain,
                    "approach_type": c.approach_type,
                    "score": c.score,
                    "evaluation_reasoning": c.evaluation_reasoning,
                }
                for c in candidates
            ], ensure_ascii=False)
            result = await sc.validate_scores(candidates_json)
            logger.info(
                "[ToT-SC] winner=%s confidence=%.2f votes=%s",
                result.decision[:20], result.confidence, result.all_votes,
            )
            for c in candidates:
                if c.strategy_id == result.decision:
                    c.score = min(1.0, c.score + 0.1)
                    c.evaluation_reasoning += " [SC winner]"
                    break
        except Exception as e:
            logger.warning("[ToT-SC] 投票失败，保持原评分: %s", e)

    def _parse_evaluation(self, content: str) -> Dict[str, Tuple[float, str]]:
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
            reasoning = item.get("reasoning", "")
            result[sid] = (score, reasoning)
        return result

    # ── Phase 3: 策略执行 ─────────────────────────────────────────────

    async def _execute_strategy(
        self, candidate: CandidateStrategy, bb: Blackboard,
        commander, mode: str,
    ) -> dict:
        """执行候选策略的任务 → 返回新的 Blackboard.to_dict()。

        委托给 Commander 的任务执行管道：
          1. 将 candidate.tasks 转为 Commander Task
          2. 调用 Commander._run_single_task()
          3. 各 Agent 的结果自动写入 bb（共享引用）
        """
        from agent.message_bus import Task

        self._execution_count += 1

        if not candidate.tasks:
            logger.debug("[ToT] 策略 %s 无任务，跳过执行", candidate.strategy_id[:8])
            return bb.to_dict()

        # 为每条 task 创建 Commander Task 并执行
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
                timeout=commander._TASK_TIMEOUT,
            )

            sem = {
                "recon": commander._recon_sem,
                "exploit": commander._exploit_sem,
                "analysis": commander._analysis_sem,
            }.get(agent_type, commander._recon_sem)

            coros.append(commander._run_single_task(agent_type, task, sem))

        # 并行执行（使用 Commander 的并发控制和 BB 共享）
        if coros:
            await asyncio.gather(*coros, return_exceptions=True)

        return bb.to_dict()

    # ── Phase 5: 全局评审 ─────────────────────────────────────────────

    async def _global_review(
        self, beam: List[ToTState], problem: str, global_facts: dict,
    ) -> List[ToTState]:
        """每 review_interval 轮全局评审。

        LLM 评估每条路径的前景，输出:
          - continue: 保留该状态
          - backtrack: 丢弃该状态（低分）
          - merge: 合并相似状态

        返回修剪后的 beam。
        """
        if len(beam) <= 1:
            return beam

        items = []
        for i, state in enumerate(beam):
            action_desc = ""
            if state.action_taken:
                action_desc = (
                    f"{state.action_taken.description[:100]} "
                    f"(score={state.action_taken.score:.2f})"
                )
            bb = Blackboard.from_dict(state.blackboard_snapshot)
            items.append(
                f"### 路径 {i} (ID: {state.state_id[:8]})\n"
                f"- 深度: {state.depth}\n"
                f"- 路径分数: {state.path_score:.3f}\n"
                f"- 最近行动: {action_desc}\n"
                f"- 已尝试: {', '.join(state.attempted_approaches)}\n"
                f"- 事实数: {bb.fact_count}\n"
                f"- 活跃假设: {len(bb.get_active_hypotheses())}"
            )

        facts_summary = self._build_global_facts_summary(global_facts)
        prompt = (
            "你是一个 CTF 解题的**路径评审专家**。\n"
            f"## 题目\n{problem[:300]}\n\n"
            f"## 全局已收集信息\n{facts_summary}\n\n"
            f"## 当前路径\n\n"
            + "\n\n".join(items) +
            f"\n\n## 评审指令\n"
            f"对每条路径输出评审意见:\n"
            f"- continue: 该路径前景良好，继续\n"
            f"- backtrack: 该路径前景差，应回溯到其他方向\n"
            f"- 如果两条路径高度相似，建议保留得分更高的\n\n"
            f"输出 JSON: [{{"
            f'"state_id": "TOT-xxxxxxxx", '
            f'"decision": "continue"|"backtrack", '
            f'"reasoning": "..."}}]'
        )

        response = self.llm.text_completion(prompt=prompt, json_check=False)
        content = response.choices[0].message.content

        decisions = self._parse_review(content)
        logger.info("[ToT] 全局评审: %s",
                   {s.state_id[:8]: decisions.get(s.state_id, "continue")
                    for s in beam})

        # 过滤标记为 backtrack 的状态
        kept = [s for s in beam
                if decisions.get(s.state_id, "continue") != "backtrack"]

        if not kept:
            logger.warning("[ToT] 全局评审后 beam 为空，保留最高分状态")
            beam.sort(key=lambda s: s.path_score, reverse=True)
            kept = [beam[0]]

        return kept

    def _parse_review(self, content: str) -> Dict[str, str]:
        """解析评审输出。"""
        m = re.search(r'\[.*\]', content, re.DOTALL)
        if not m:
            return {}
        try:
            data = json.loads(m.group(0))
        except json.JSONDecodeError:
            return {}

        result = {}
        for item in data if isinstance(data, list) else []:
            if isinstance(item, dict):
                sid = item.get("state_id", "")
                decision = item.get("decision", "continue")
                if sid:
                    result[sid] = decision
        return result

    # ── 探索奖励 ──────────────────────────────────────────────────────

    def _exploration_bonus(self, state: ToTState,
                           candidate: CandidateStrategy) -> float:
        """鼓励策略多样性。

        同类型连续使用 → 惩罚
        全新攻击方向 → 奖励
        """
        atype = candidate.approach_type or "unknown"

        # 获取该类型的类别
        category = self._APPROACH_CATEGORIES.get(atype, "其他")

        # 统计历史中该类别出现的次数
        recent_types = list(state.attempted_approaches)

        # 如果最近 3 次中有 ≥2 次同类型 → 惩罚
        if len(recent_types) >= 2:
            recent_categories = [
                self._APPROACH_CATEGORIES.get(t, "其他")
                for t in recent_types[-3:]
            ]
            if recent_categories.count(category) >= 2 and len(recent_categories) >= 2:
                return 1.0 - self.exploration_weight  # 0.85

        # 全新类型 → 奖励
        all_categories = {
            self._APPROACH_CATEGORIES.get(t, "其他")
            for t in recent_types
        }
        if category not in all_categories:
            return 1.0 + self.exploration_weight  # 1.15

        return 1.0

    # ── 智能回溯: 全局事实管理 ────────────────────────────────────────

    def _extract_key_facts(self, bb: Blackboard) -> Dict[str, dict]:
        """从 Blackboard 提取关键事实（跨分支共享）。

        只提取高置信度 (≥0.7) 的事实。
        """
        facts = {}
        for fact in bb.get_confirmed_facts():
            key = fact.key or self._derive_fact_key(fact.content)
            if key:
                facts[key] = {
                    "content": fact.content,
                    "confidence": fact.confidence,
                    "source": fact.source,
                }
        # 也提取高置信度未确认事实
        for fact_id, fact in bb._facts.items():
            if fact.confidence >= 0.8:
                key = fact.key or self._derive_fact_key(fact.content)
                if key and key not in facts:
                    facts[key] = {
                        "content": fact.content,
                        "confidence": fact.confidence,
                        "source": fact.source,
                    }
        return facts

    @staticmethod
    def _derive_fact_key(content: str) -> str:
        """从事实内容推导 key。"""
        content_lower = content.lower()
        # 提取关键模式
        for pattern, label in [
            (r'port\s*(\d+)', 'port'),
            (r'service[s]?\s*[:：]\s*(\w+)', 'svc'),
            (r'flag(\{[^}]+\})', 'flag'),
            (r'version\s*[:：]\s*([\w.]+)', 'ver'),
            (r'(nginx|apache|iis|tomcat|mysql|postgresql|redis|ssh|ftp)',
             'tech'),
        ]:
            m = re.search(pattern, content_lower)
            if m:
                return f"{label}:{m.group(1)}"
        return content_lower[:40].replace(" ", "_")

    def _restore_bb_with_facts(self, snapshot: dict,
                               global_facts: dict) -> Blackboard:
        """恢复 Blackboard 并注入全局累积事实。"""
        bb = Blackboard.from_dict(snapshot)

        # 注入全局事实（不在当前 snapshot 中的）
        existing_contents = {
            f.content.lower() for f in bb._facts.values()
        }
        for key, fact_data in global_facts.items():
            if fact_data["content"].lower() not in existing_contents:
                bb.post_fact(
                    content=fact_data["content"],
                    confidence=fact_data.get("confidence", 0.8),
                    source=fact_data.get("source", "tot_backtrack"),
                    key=key,
                )

        return bb

    def _merge_accumulated_facts(self, bb: Blackboard,
                                 global_facts: dict) -> Blackboard:
        """同 _restore_bb_with_facts，公开方法供外部使用。"""
        return self._restore_bb_with_facts(bb.to_dict(), global_facts)

    # ── Flag 检测 ─────────────────────────────────────────────────────

    @staticmethod
    def _extract_flag(state: ToTState) -> str:
        """从 state 的 Blackboard 快照中提取 flag。

        与 Commander._check_for_flag 保持一致:同时检查 facts.content 和
        findings.evidence,并使用 flag_detector 支持多格式(CTF{}/HTB{}/flag{} 等)。
        """
        from ctf_tool.flag_detector import detect_flag

        if not state or not state.blackboard_snapshot:
            return ""

        snapshot = state.blackboard_snapshot

        # 1. 检查 confirmed facts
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

    # ── Prompt 构建辅助 ───────────────────────────────────────────────

    @staticmethod
    def _build_facts_summary(bb: Blackboard) -> str:
        """构建 Blackboard 事实摘要。"""
        parts = []

        # 攻击面统计
        stats = bb.get_stats()
        parts.append(
            f"目标: {stats.get('targets', 0)}, "
            f"服务: {stats.get('services', 0)}, "
            f"发现: {stats.get('findings', 0)}"
        )

        # 高置信度事实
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
    def _build_global_facts_summary(global_facts: dict) -> str:
        """构建全局事实摘要（用于评审 prompt）。"""
        if not global_facts:
            return "暂无"

        items = []
        for key, data in list(global_facts.items())[:10]:
            items.append(f"- [{key}] {data['content'][:100]} "
                        f"(置信度: {data['confidence']:.1f})")
        return "\n".join(items) if items else "暂无"
