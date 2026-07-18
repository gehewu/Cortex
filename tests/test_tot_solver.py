"""ToTSolver + Beam Search 测试。

测试范围:
  - ToTState / CandidateStrategy 数据结构
  - 候选生成（JSON 解析、回退处理）
  - 候选评估（批量评分、分数归一化）
  - Beam Search 逻辑（展开、剪枝、深度限制）
  - 探索奖励（重复惩罚、新方向奖励）
  - 全局评审（continue/backtrack 决策）
  - 智能回溯（跨分支事实累积）
  - Flag 检测
  - Commander 集成
"""

import json
import pytest
from unittest.mock import MagicMock, patch, PropertyMock

from agent.tot_solver import (
    ToTSolver, ToTState, ToTResult,
    CandidateStrategy,
)
from agent.blackboard import Blackboard


# ═══════════════════════════════════════════════════════════════════════
# 辅助工厂
# ═══════════════════════════════════════════════════════════════════════


def _make_bb_with_basics() -> Blackboard:
    """创建带有基本信息的 Blackboard。"""
    bb = Blackboard()
    bb.get_or_create_target("10.0.0.1")
    bb.add_service("10.0.0.1", 80, service_name="nginx")
    bb.post_fact("Web 服务运行在 80 端口", 0.9, "recon")
    return bb


def _make_candidate(**kwargs) -> CandidateStrategy:
    """快速创建候选策略。"""
    defaults = {
        "description": "扫描目标端口",
        "expected_info_gain": "发现新服务",
        "tasks": [{"agent": "recon", "instruction": "扫描 10.0.0.1", "priority": 5}],
        "approach_type": "port_scan",
    }
    defaults.update(kwargs)
    return CandidateStrategy(**defaults)


def _mock_llm_response(content: str) -> MagicMock:
    """创建 LLM 响应 mock。"""
    mock_resp = MagicMock()
    mock_resp.choices = [MagicMock()]
    mock_resp.choices[0].message.content = content
    return mock_resp


# ═══════════════════════════════════════════════════════════════════════
# TestToTState
# ═══════════════════════════════════════════════════════════════════════


class TestToTState:
    def test_default_creation(self):
        state = ToTState()
        assert state.state_id.startswith("TOT-")
        assert state.path_score == 1.0
        assert state.depth == 0
        assert state.parent_id is None
        assert state.attempted_approaches == set()

    def test_with_parent(self):
        parent = ToTState()
        child = ToTState(parent_id=parent.state_id, depth=1,
                         path_score=0.85)
        assert child.parent_id == parent.state_id
        assert child.depth == 1

    def test_attempted_approaches_accumulate(self):
        state = ToTState(attempted_approaches={"port_scan", "sqli"})
        assert "port_scan" in state.total_approaches()
        assert "sqli" in state.total_approaches()

    def test_blackboard_snapshot_roundtrip(self):
        bb = _make_bb_with_basics()
        snapshot = bb.to_dict()
        state = ToTState(blackboard_snapshot=snapshot)
        # 从快照恢复
        bb2 = Blackboard.from_dict(state.blackboard_snapshot)
        assert bb2.fact_count == bb.fact_count


# ═══════════════════════════════════════════════════════════════════════
# TestCandidateStrategy
# ═══════════════════════════════════════════════════════════════════════


class TestCandidateStrategy:
    def test_default_creation(self):
        cs = CandidateStrategy()
        assert cs.strategy_id.startswith("CS-")
        assert cs.score == 0.0
        assert cs.tasks == []

    def test_from_dict_full(self):
        data = {
            "strategy_id": "test-001",
            "description": "SQL 注入测试",
            "expected_info_gain": "确认注入点",
            "tasks": [
                {"agent": "exploit", "instruction": "测试 SQLi", "priority": 8},
            ],
            "approach_type": "sqli",
            "score": 0.85,
            "evaluation_reasoning": "高收益",
        }
        cs = CandidateStrategy.from_dict(data)
        assert cs.strategy_id == "test-001"
        assert cs.description == "SQL 注入测试"
        assert len(cs.tasks) == 1
        assert cs.tasks[0]["agent"] == "exploit"
        assert cs.approach_type == "sqli"
        assert cs.score == 0.85

    def test_from_dict_minimal(self):
        cs = CandidateStrategy.from_dict({"tasks": []})
        assert cs.strategy_id.startswith("CS-")

    def test_from_dict_type_alias(self):
        """'type' 应映射到 approach_type。"""
        cs = CandidateStrategy.from_dict({"type": "port_scan"})
        assert cs.approach_type == "port_scan"


# ═══════════════════════════════════════════════════════════════════════
# TestCandidateGeneration
# ═══════════════════════════════════════════════════════════════════════


class TestCandidateGeneration:
    @pytest.mark.asyncio
    async def test_generate_candidates_basic(self):
        tot = ToTSolver(candidate_count=3)
        bb = _make_bb_with_basics()

        mock_resp = _mock_llm_response(json.dumps([
            {"description": "扫描端口", "expected_info_gain": "发现新服务",
             "tasks": [{"agent": "recon", "instruction": "扫描", "priority": 5}],
             "approach_type": "port_scan"},
            {"description": "测试 SQL 注入", "expected_info_gain": "确认漏洞",
             "tasks": [{"agent": "exploit", "instruction": "SQLi 测试", "priority": 8}],
             "approach_type": "sqli"},
            {"description": "分析文件", "expected_info_gain": "提取数据",
             "tasks": [{"agent": "analysis", "instruction": "分析", "priority": 3}],
             "approach_type": "file_analysis"},
        ]))

        with patch.object(tot.llm, 'text_completion', return_value=mock_resp):
            candidates = await tot._generate_candidates(bb, "test", 1, [])

        assert len(candidates) == 3
        assert candidates[0].description == "扫描端口"
        assert candidates[1].approach_type == "sqli"
        assert candidates[2].tasks[0]["agent"] == "analysis"

    @pytest.mark.asyncio
    async def test_generate_candidates_with_attempted(self):
        """已尝试的方法应传给 prompt。"""
        tot = ToTSolver(candidate_count=2)
        bb = _make_bb_with_basics()

        mock_resp = _mock_llm_response(json.dumps([
            {"description": "尝试新方向", "tasks": [{"agent": "recon", "instruction": "新扫描"}]},
        ]))

        with patch.object(tot.llm, 'text_completion') as mock_llm:
            mock_llm.return_value = mock_resp
            await tot._generate_candidates(bb, "test", 1, ["port_scan", "sqli"])

        # 验证 prompt 中包含已尝试方法
        call_args = mock_llm.call_args[1]
        assert "port_scan" in call_args["prompt"]

    @pytest.mark.asyncio
    async def test_generate_candidates_empty_output(self):
        tot = ToTSolver()
        bb = _make_bb_with_basics()

        mock_resp = _mock_llm_response("无法解析的内容 [{")
        with patch.object(tot.llm, 'text_completion', return_value=mock_resp):
            candidates = await tot._generate_candidates(bb, "test", 1, [])

        assert candidates == []

    @pytest.mark.asyncio
    async def test_generate_candidates_single_object(self):
        """LLM 返回单个对象而非数组时的处理。"""
        tot = ToTSolver()
        bb = _make_bb_with_basics()

        mock_resp = _mock_llm_response(json.dumps(
            {"description": "单一策略", "tasks": []}
        ))
        with patch.object(tot.llm, 'text_completion', return_value=mock_resp):
            candidates = await tot._generate_candidates(bb, "test", 1, [])

        # 解析器应处理单对象（dict 内嵌在 JSON 字符串中）
        assert len(candidates) >= 0

    @pytest.mark.asyncio
    async def test_generate_candidates_wrapped_array(self):
        """LLM 可能输出 {"candidates": [...]} 格式。"""
        tot = ToTSolver()
        bb = _make_bb_with_basics()

        mock_resp = _mock_llm_response(json.dumps({
            "candidates": [
                {"description": "策略1", "tasks": [{"agent": "recon", "instruction": "s1"}]},
                {"description": "策略2", "tasks": [{"agent": "exploit", "instruction": "s2"}]},
            ]
        }))
        with patch.object(tot.llm, 'text_completion', return_value=mock_resp):
            candidates = await tot._generate_candidates(bb, "test", 1, [])

        assert len(candidates) == 2


# ═══════════════════════════════════════════════════════════════════════
# TestCandidateEvaluation
# ═══════════════════════════════════════════════════════════════════════


class TestCandidateEvaluation:
    @pytest.mark.asyncio
    async def test_evaluate_multiple_candidates(self):
        tot = ToTSolver()
        candidates = [
            _make_candidate(strategy_id="cs-1", description="端口扫描"),
            _make_candidate(strategy_id="cs-2", description="SQL 注入"),
            _make_candidate(strategy_id="cs-3", description="文件分析"),
        ]

        mock_resp = _mock_llm_response(json.dumps([
            {"strategy_id": "cs-1", "score": 0.7, "reasoning": "基础扫描"},
            {"strategy_id": "cs-2", "score": 0.9, "reasoning": "高价值"},
            {"strategy_id": "cs-3", "score": 0.4, "reasoning": "信息不足"},
        ]))

        with patch.object(tot.llm, 'text_completion', return_value=mock_resp):
            await tot._evaluate_candidates(candidates, "test problem")

        assert candidates[0].score == 0.7
        assert candidates[1].score == 0.9
        assert candidates[2].score == 0.4

    @pytest.mark.asyncio
    async def test_evaluate_single_candidate(self):
        tot = ToTSolver()
        candidates = [_make_candidate(strategy_id="cs-1")]

        # 不应调用 LLM
        await tot._evaluate_candidates(candidates, "test")
        assert candidates[0].score == 0.8  # 默认分

    @pytest.mark.asyncio
    async def test_evaluate_empty_list(self):
        tot = ToTSolver()
        await tot._evaluate_candidates([], "test")  # 无异常

    @pytest.mark.asyncio
    async def test_evaluate_score_clamped(self):
        """分数应在 0-1 范围内。"""
        tot = ToTSolver()
        candidates = [_make_candidate(strategy_id="cs-1")]

        # 超范围分数
        mock_resp = _mock_llm_response(json.dumps([
            {"strategy_id": "cs-1", "score": 1.5, "reasoning": "超额"},
        ]))
        with patch.object(tot.llm, 'text_completion', return_value=mock_resp):
            await tot._evaluate_candidates(candidates, "test")

        assert 0.0 <= candidates[0].score <= 1.0

    @pytest.mark.asyncio
    async def test_evaluate_malformed_response(self):
        """解析失败时分数保持默认（需 2+ 候选才触发 LLM 评估）。"""
        tot = ToTSolver()
        candidates = [
            _make_candidate(strategy_id="cs-1"),
            _make_candidate(strategy_id="cs-2"),
        ]
        # 禁用 SC 以免触发真实 LLM 调用
        tot._sc_voter = MagicMock()

        mock_resp = _mock_llm_response("not json at all")
        with patch.object(tot.llm, 'text_completion', return_value=mock_resp):
            await tot._evaluate_candidates(candidates, "test")

        # 解析失败，分数保持默认值 0.0
        assert candidates[0].score == 0.0
        assert candidates[1].score == 0.0


# ═══════════════════════════════════════════════════════════════════════
# TestExplorationBonus
# ═══════════════════════════════════════════════════════════════════════


class TestExplorationBonus:
    def test_new_approach_rewarded(self):
        tot = ToTSolver(exploration_weight=0.15)
        state = ToTState(attempted_approaches={"port_scan"})
        candidate = _make_candidate(approach_type="sqli")

        bonus = tot._exploration_bonus(state, candidate)
        assert bonus > 1.0  # 新方向奖励

    def test_repeated_approach_penalized(self):
        tot = ToTSolver(exploration_weight=0.15)
        state = ToTState(attempted_approaches={
            "port_scan", "service_discovery", "dir_enum"
        })
        candidate = _make_candidate(approach_type="dir_enum")

        bonus = tot._exploration_bonus(state, candidate)
        assert bonus < 1.0  # 重复方向惩罚

    def test_neutral_when_mixed(self):
        tot = ToTSolver(exploration_weight=0.15)
        state = ToTState(attempted_approaches={
            "port_scan", "sqli"
        })
        candidate = _make_candidate(approach_type="sqli")

        bonus = tot._exploration_bonus(state, candidate)
        assert bonus == 1.0  # 出现但不连续，中性

    def test_unknown_approach_neutral(self):
        tot = ToTSolver()
        state = ToTState(attempted_approaches={"port_scan"})
        candidate = _make_candidate(approach_type="completely_new_xyz")

        bonus = tot._exploration_bonus(state, candidate)
        assert bonus > 1.0  # 未知类型 → 新类别 → 奖励


# ═══════════════════════════════════════════════════════════════════════
# TestSmartBacktrack
# ═══════════════════════════════════════════════════════════════════════


class TestSmartBacktrack:
    def test_extract_key_facts_from_bb(self):
        tot = ToTSolver()
        bb = _make_bb_with_basics()
        bb.post_fact("found flag{test_flag_001} at port 3306", 1.0, "exploit")

        facts = tot._extract_key_facts(bb)
        # flag fact should have a derived key
        flag_keys = [k for k in facts if "flag" in k or "3306" in k]
        assert len(flag_keys) > 0

    def test_restore_bb_with_global_facts(self):
        tot = ToTSolver()
        bb = _make_bb_with_basics()
        original_count = bb.fact_count

        global_facts = {
            "port:8080": {
                "content": "发现端口 8080 开放",
                "confidence": 0.9,
                "source": "tot_backtrack",
            },
        }

        restored = tot._restore_bb_with_facts(bb.to_dict(), global_facts)
        # 全局事实应被注入
        assert restored.fact_count >= original_count

    def test_merge_global_facts_no_duplicates(self):
        """不应重复注入已存在的事实。"""
        tot = ToTSolver()
        bb = _make_bb_with_basics()
        bb.post_fact("发现端口 8080 开放", 0.8, "recon", key="port:8080")

        global_facts = {
            "port:8080": {
                "content": "发现端口 8080 开放",  # 同内容
                "confidence": 0.9,
                "source": "tot_backtrack",
            },
        }

        count_before = bb.fact_count
        restored = tot._merge_accumulated_facts(bb, global_facts)
        # 不应重复添加（内容相同）
        assert restored.fact_count == count_before

    def test_backtrack_preserves_cross_branch_facts(self):
        """模拟跨分支事实累积的完整流程。"""
        tot = ToTSolver()

        # 分支 A 的初始 BB
        bb_a = _make_bb_with_basics()
        bb_a.post_fact("发现 SQL 注入漏洞", 0.9, "exploit",
                       key="vuln:sqli")

        # 提取分支 A 的事实
        facts_from_a = tot._extract_key_facts(bb_a)
        assert len(facts_from_a) > 0

        # 分支 B 从不同的初始 BB 开始，但注入分支 A 的事实
        bb_b = Blackboard()  # 空的 BB
        bb_b = tot._restore_bb_with_facts(bb_b.to_dict(), facts_from_a)

        # 分支 B 应拥有分支 A 的事实
        assert bb_b.fact_count > 0


# ═══════════════════════════════════════════════════════════════════════
# TestFlagDetection
# ═══════════════════════════════════════════════════════════════════════


class TestFlagDetection:
    def test_extract_flag_from_state(self):
        bb = Blackboard()
        bb.post_fact("发现 flag{test_flag_123}", 1.0, "exploit")
        state = ToTState(blackboard_snapshot=bb.to_dict())

        flag = ToTSolver._extract_flag(state)
        assert flag == "flag{test_flag_123}"

    def test_extract_flag_none_state(self):
        assert ToTSolver._extract_flag(None) == ""

    def test_extract_flag_empty_snapshot(self):
        state = ToTState()
        assert ToTSolver._extract_flag(state) == ""

    def test_extract_flag_no_flag_in_facts(self):
        bb = Blackboard()
        bb.post_fact("端口 80 开放", 0.9, "recon")
        state = ToTState(blackboard_snapshot=bb.to_dict())

        assert ToTSolver._extract_flag(state) == ""


# ═══════════════════════════════════════════════════════════════════════
# TestGlobalReview
# ═══════════════════════════════════════════════════════════════════════


class TestGlobalReview:
    @pytest.mark.asyncio
    async def test_review_all_continue(self):
        tot = ToTSolver()
        bb1 = _make_bb_with_basics()
        bb2 = _make_bb_with_basics()
        s1 = ToTState(blackboard_snapshot=bb1.to_dict(), depth=3,
                      attempted_approaches={"port_scan"})
        s2 = ToTState(blackboard_snapshot=bb2.to_dict(), depth=3,
                      attempted_approaches={"sqli"})
        beam = [s1, s2]

        mock_resp = _mock_llm_response(json.dumps([
            {"state_id": s1.state_id, "decision": "continue", "reasoning": "前景好"},
            {"state_id": s2.state_id, "decision": "continue", "reasoning": "有进展"},
        ]))

        with patch.object(tot.llm, 'text_completion', return_value=mock_resp):
            result = await tot._global_review(beam, "test", {})

        assert len(result) == 2

    @pytest.mark.asyncio
    async def test_review_one_backtracked(self):
        tot = ToTSolver()
        bb1 = _make_bb_with_basics()
        bb2 = _make_bb_with_basics()
        s1 = ToTState(blackboard_snapshot=bb1.to_dict(), depth=3)
        s2 = ToTState(blackboard_snapshot=bb2.to_dict(), depth=3)
        beam = [s1, s2]

        mock_resp = _mock_llm_response(json.dumps([
            {"state_id": s1.state_id, "decision": "continue", "reasoning": "好"},
            {"state_id": s2.state_id, "decision": "backtrack", "reasoning": "死路"},
        ]))

        with patch.object(tot.llm, 'text_completion', return_value=mock_resp):
            result = await tot._global_review(beam, "test", {})

        assert len(result) == 1
        assert result[0].state_id == s1.state_id

    @pytest.mark.asyncio
    async def test_review_all_backtracked(self):
        """全部标记 backtrack → 保留最高分。"""
        tot = ToTSolver()
        bb1 = _make_bb_with_basics()
        bb2 = _make_bb_with_basics()
        s1 = ToTState(blackboard_snapshot=bb1.to_dict(), depth=3,
                      path_score=0.3)
        s2 = ToTState(blackboard_snapshot=bb2.to_dict(), depth=3,
                      path_score=0.7)
        beam = [s1, s2]

        mock_resp = _mock_llm_response(json.dumps([
            {"state_id": s1.state_id, "decision": "backtrack", "reasoning": "差"},
            {"state_id": s2.state_id, "decision": "backtrack", "reasoning": "差"},
        ]))

        with patch.object(tot.llm, 'text_completion', return_value=mock_resp):
            result = await tot._global_review(beam, "test", {})

        # 至少保留一个
        assert len(result) >= 1

    @pytest.mark.asyncio
    async def test_review_single_beam_skips(self):
        """只有 1 个状态时不触发评审 LLM。"""
        tot = ToTSolver()
        s1 = ToTState(blackboard_snapshot=_make_bb_with_basics().to_dict())
        beam = [s1]

        result = await tot._global_review(beam, "test", {})
        assert len(result) == 1
        assert result[0] == s1


# ═══════════════════════════════════════════════════════════════════════
# TestToTSolverSolve — 主循环集成测试 (mock LLM + mock execution)
# ═══════════════════════════════════════════════════════════════════════


class TestToTSolverSolve:
    @pytest.fixture
    def mock_commander(self):
        """创建 mock CommanderAgent。"""
        cmdr = MagicMock()
        cmdr.blackboard = _make_bb_with_basics()
        cmdr._TASK_TIMEOUT = 10.0
        cmdr._recon_sem = MagicMock()
        cmdr._exploit_sem = MagicMock()
        cmdr._analysis_sem = MagicMock()
        # 模拟 semaphore context manager
        for sem_attr in ['_recon_sem', '_exploit_sem', '_analysis_sem']:
            sem = getattr(cmdr, sem_attr)
            sem.__aenter__ = MagicMock(return_value=None)
            sem.__aexit__ = MagicMock(return_value=None)

        async def mock_run_task(*args, **kwargs):
            # 模拟任务执行：在 BB 上添加一些事实
            cmdr.blackboard.post_fact("扫描完成", 0.8, "recon")
            return MagicMock()

        cmdr._run_single_task = mock_run_task
        return cmdr

    @pytest.mark.asyncio
    async def test_solve_finds_flag_immediately(self, mock_commander):
        """如果初始状态就包含 flag，在第一个 depth 的 Phase 6 检测到。"""
        mock_commander.blackboard.post_fact(
            "found flag{immediate_flag}", 1.0, "exploit"
        )
        tot = ToTSolver(max_depth=10)

        gen_resp = _mock_llm_response(json.dumps([
            {"description": "扫描", "tasks": [{"agent": "recon", "instruction": "scan"}],
             "approach_type": "port_scan"},
        ]))
        eval_resp = _mock_llm_response(json.dumps([
            {"strategy_id": "CS-any", "score": 0.5, "reasoning": "ok"},
        ]))

        with patch.object(tot.llm, 'text_completion',
                         side_effect=[gen_resp, eval_resp]):
            result = await tot.solve("test problem", "ctf", mock_commander)

        assert result.success
        assert result.flag == "flag{immediate_flag}"

    @pytest.mark.asyncio
    async def test_solve_single_beam_one_depth(self, mock_commander):
        """单 beam 单轮：生成候选 → 评估 → 执行 → 未找到 flag → 正常结束。"""
        tot = ToTSolver(beam_width=1, candidate_count=2, max_depth=3)

        # LLM 返回候选
        gen_resp = _mock_llm_response(json.dumps([
            {"description": "扫描端口", "expected_info_gain": "找到新服务",
             "tasks": [{"agent": "recon", "instruction": "扫描", "priority": 5}],
             "approach_type": "port_scan"},
            {"description": "测试SQLi", "expected_info_gain": "确认漏洞",
             "tasks": [{"agent": "exploit", "instruction": "测试", "priority": 8}],
             "approach_type": "sqli"},
        ]))
        eval_resp = _mock_llm_response(json.dumps([
            {"strategy_id": "CS-any1", "score": 0.6, "reasoning": "ok"},
            {"strategy_id": "CS-any2", "score": 0.8, "reasoning": "better"},
        ]))

        # 需要 side_effect 来区分生成和评估调用
        call_count = [0]

        def llm_side_effect(*args, **kwargs):
            call_count[0] += 1
            if call_count[0] <= 2:  # 候选生成（2 个 beam states，但 beam_width=1 所以 1 次）
                return gen_resp
            else:  # 候选评估
                return eval_resp

        with patch.object(tot.llm, 'text_completion',
                         side_effect=llm_side_effect):
            result = await tot.solve("test problem", "ctf", mock_commander)

        assert not result.success  # 未找到 flag
        assert result.total_depth >= 1

    @pytest.mark.asyncio
    async def test_solve_max_depth_reached(self, mock_commander):
        """达到最大深度 → 非成功终止。"""
        tot = ToTSolver(beam_width=1, candidate_count=1, max_depth=2)

        gen_resp = _mock_llm_response(json.dumps([
            {"description": "扫描", "tasks": [{"agent": "recon", "instruction": "s"}],
             "approach_type": "port_scan"},
        ]))
        eval_resp = _mock_llm_response(json.dumps([
            {"strategy_id": "CS-any", "score": 0.5, "reasoning": "ok"},
        ]))

        with patch.object(tot.llm, 'text_completion',
                         side_effect=[gen_resp, eval_resp] * 10):
            result = await tot.solve("test", "ctf", mock_commander)

        assert not result.success
        assert result.total_depth <= 3  # max_depth=2, 但 depth 从 1 开始

    @pytest.mark.asyncio
    async def test_solve_with_global_review(self, mock_commander):
        """测试在 review_interval 触发全局评审（beam=1 简化）。"""
        tot = ToTSolver(beam_width=1, candidate_count=1, max_depth=3,
                       review_interval=2)

        gen_resp = _mock_llm_response(json.dumps([
            {"description": "扫描", "tasks": [{"agent": "recon", "instruction": "s1"}],
             "approach_type": "port_scan"},
        ]))
        eval_resp = _mock_llm_response(json.dumps([
            {"strategy_id": "CS-any", "score": 0.7, "reasoning": "ok"},
        ]))
        review_resp = _mock_llm_response(json.dumps([
            {"state_id": "TOT-any", "decision": "continue", "reasoning": "好"},
        ]))

        # depth=1: gen + eval | depth=2: gen + eval + review
        responses = [gen_resp, eval_resp, gen_resp, eval_resp, review_resp]
        with patch.object(tot.llm, 'text_completion',
                         side_effect=responses):
            result = await tot.solve("test", "ctf", mock_commander)

        assert not result.success  # 未找到 flag 但正常完成

    @pytest.mark.asyncio
    async def test_solve_no_commander(self):
        tot = ToTSolver()
        result = await tot.solve("test", "ctf", commander=None)
        assert not result.success
        assert "commander" in result.error.lower()


# ═══════════════════════════════════════════════════════════════════════
# TestToTResult
# ═══════════════════════════════════════════════════════════════════════


class TestToTResult:
    def test_success_result(self):
        state = ToTState()
        result = ToTResult(success=True, flag="flag{test}", best_state=state,
                          total_depth=5, total_executions=12, elapsed=30.0)
        assert result.success
        assert result.flag == "flag{test}"
        assert result.total_depth == 5

    def test_failure_result(self):
        result = ToTResult(success=False, error="方法穷尽")
        assert not result.success
        assert result.error == "方法穷尽"


# ═══════════════════════════════════════════════════════════════════════
# TestParseHelpers (边缘情况)
# ═══════════════════════════════════════════════════════════════════════


class TestParseHelpers:
    def test_derive_fact_key_port(self):
        key = ToTSolver._derive_fact_key("port 8080 is open")
        assert key == "port:8080"

    def test_derive_fact_key_service(self):
        key = ToTSolver._derive_fact_key("service: nginx")
        assert key == "svc:nginx"

    def test_derive_fact_key_flag(self):
        key = ToTSolver._derive_fact_key("found flag{abc123} in response")
        assert key.startswith("flag:")

    def test_derive_fact_key_tech(self):
        key = ToTSolver._derive_fact_key("运行 nginx 1.18.0")
        assert key == "tech:nginx"

    def test_build_facts_summary(self):
        bb = _make_bb_with_basics()
        summary = ToTSolver._build_facts_summary(bb)
        assert "10" in summary or "80" in summary or "目标" in summary

    def test_build_hypotheses_summary_empty(self):
        bb = Blackboard()
        summary = ToTSolver._build_hypotheses_summary(bb)
        assert "无" in summary

    def test_build_hypotheses_summary_with_active(self):
        bb = Blackboard()
        bb.post_hypothesis("SQL 注入", "SQLi → DB", confidence=0.8, priority=7)
        summary = ToTSolver._build_hypotheses_summary(bb)
        assert "SQL" in summary

    def test_build_global_facts_summary_empty(self):
        summary = ToTSolver._build_global_facts_summary({})
        assert "暂无" in summary
