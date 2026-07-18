"""MCTSSolver 测试（优化方案 2.2）。

测试范围:
  - MCTSNode 数据结构（avg_value, ucb1）
  - _select UCB1 遍历
  - _generate_candidates / _evaluate_candidates（mock LLM）
  - _pick_best_child
  - _compute_value 价值计算
  - _backpropagate 价值回传
  - _extract_flag_from_snapshot
  - _count_nodes / _prune_tree 树管理
  - _execute_strategy（mock Commander）
  - solve 主循环（mock LLM + mock execution）
  - CommanderAgent use_mcts 集成
"""

import json
import math
import pytest
from unittest.mock import MagicMock, patch, PropertyMock

from agent.mcts_solver import (
    MCTSSolver, MCTSNode, MCTSResult,
)
from agent.blackboard import Blackboard
from agent.tot_solver import CandidateStrategy


# ═══════════════════════════════════════════════════════════════════════
# 辅助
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
        "score": 0.8,
    }
    defaults.update(kwargs)
    return CandidateStrategy(**defaults)


def _mock_llm_response(content: str) -> MagicMock:
    """创建 LLM 响应 mock。"""
    mock_resp = MagicMock()
    mock_resp.choices = [MagicMock()]
    mock_resp.choices[0].message.content = content
    return mock_resp


def _make_mock_commander() -> MagicMock:
    """创建 mock CommanderAgent。"""
    cmdr = MagicMock()
    cmdr.blackboard = _make_bb_with_basics()
    cmdr._TASK_TIMEOUT = 10.0
    cmdr._recon_sem = MagicMock()
    cmdr._exploit_sem = MagicMock()
    cmdr._analysis_sem = MagicMock()
    for sem_attr in ('_recon_sem', '_exploit_sem', '_analysis_sem'):
        sem = getattr(cmdr, sem_attr)
        sem.__aenter__ = MagicMock(return_value=None)
        sem.__aexit__ = MagicMock(return_value=None)

    async def mock_run_task(agent_type, task, sem):
        cmdr.blackboard.post_fact("扫描完成: 端口 80 开放", 0.8, "recon")
        return MagicMock()

    cmdr._run_single_task = mock_run_task
    return cmdr


# ═══════════════════════════════════════════════════════════════════════
# TestMCTSNode
# ═══════════════════════════════════════════════════════════════════════


class TestMCTSNode:
    def test_default_creation(self):
        node = MCTSNode()
        assert node.state_id.startswith("MCTS-")
        assert node.visits == 0
        assert node.total_value == 0.0
        assert node.depth == 0
        assert not node.expanded
        assert not node.executed
        assert not node.terminal

    def test_avg_value_zero_visits(self):
        node = MCTSNode()
        assert node.avg_value == 0.0

    def test_avg_value_computed(self):
        node = MCTSNode(visits=4, total_value=2.0)
        assert node.avg_value == 0.5

    def test_ucb1_unvisited(self):
        parent = MCTSNode(visits=10)
        child = MCTSNode(visits=0, parent=parent)
        assert child.ucb1(1.0, 10) == float('inf')

    def test_ucb1_formula(self):
        parent = MCTSNode(visits=10)
        child = MCTSNode(visits=5, total_value=3.0, parent=parent)
        # exploitation = 3/5 = 0.6
        # exploration = C * sqrt(ln(10)/5) = 1.0 * sqrt(2.3026/5) ≈ 0.678
        ucb = child.ucb1(1.0, 10)
        assert 1.2 < ucb < 1.4

    def test_ucb1_exploration_constant_increases_value(self):
        parent = MCTSNode(visits=10)
        child = MCTSNode(visits=5, total_value=3.0, parent=parent)
        low_c = child.ucb1(0.5, 10)
        high_c = child.ucb1(2.0, 10)
        assert high_c > low_c

    def test_parent_child_relationship(self):
        parent = MCTSNode()
        child = MCTSNode(parent=parent, depth=1)
        parent.children.append(child)
        assert child.parent is parent
        assert child in parent.children

    def test_attempted_approaches_inherit(self):
        parent = MCTSNode(attempted_approaches={"port_scan"})
        child = MCTSNode(
            parent=parent,
            attempted_approaches=parent.attempted_approaches | {"sqli"},
        )
        assert "port_scan" in child.attempted_approaches
        assert "sqli" in child.attempted_approaches


# ═══════════════════════════════════════════════════════════════════════
# TestSelect
# ═══════════════════════════════════════════════════════════════════════


class TestSelect:
    def test_select_on_unexpanded_root(self):
        mcts = MCTSSolver()
        root = MCTSNode()
        leaf = mcts._select(root)
        assert leaf is root
        assert not leaf.expanded

    def test_select_returns_terminal_as_is(self):
        mcts = MCTSSolver()
        root = MCTSNode(terminal=True)
        leaf = mcts._select(root)
        assert leaf.terminal

    def test_select_picks_unexecuted_child(self):
        mcts = MCTSSolver(exploration_constant=1.0)
        root = MCTSNode(visits=1, total_value=0.5)
        child1 = MCTSNode(visits=1, total_value=0.9, depth=1,
                          parent=root, executed=False)
        child2 = MCTSNode(visits=1, total_value=0.1, depth=1,
                          parent=root, executed=False)
        root.children = [child1, child2]
        root.expanded = True

        # UCB1 should pick child1 (higher value, same visits)
        leaf = mcts._select(root)
        assert leaf.state_id == child1.state_id

    def test_select_prefers_unvisited_child(self):
        mcts = MCTSSolver()
        root = MCTSNode(visits=5)
        child1 = MCTSNode(visits=3, total_value=2.0, parent=root,
                          executed=False)
        child2 = MCTSNode(visits=0, parent=root, executed=False)  # unvisited
        root.children = [child1, child2]
        root.expanded = True

        # Unvisited should be chosen (ucb1 = inf)
        leaf = mcts._select(root)
        assert leaf.state_id == child2.state_id

    def test_select_continues_through_executed_to_depth(self):
        mcts = MCTSSolver()
        root = MCTSNode(visits=3)
        mid = MCTSNode(visits=2, total_value=1.0, parent=root,
                       depth=1, executed=True)
        deep = MCTSNode(visits=0, parent=mid,
                        depth=2, executed=False)
        root.children = [mid]
        mid.children = [deep]
        root.expanded = True
        mid.expanded = True

        leaf = mcts._select(root)
        assert leaf is deep


# ═══════════════════════════════════════════════════════════════════════
# TestGenerateAndEvaluate
# ═══════════════════════════════════════════════════════════════════════


class TestGenerateAndEvaluate:
    @pytest.mark.asyncio
    async def test_generate_candidates_basic(self):
        mcts = MCTSSolver(candidate_count=3)
        node = MCTSNode(blackboard_snapshot=_make_bb_with_basics().to_dict())

        mock_resp = _mock_llm_response(json.dumps([
            {"description": "扫描端口", "expected_info_gain": "发现新服务",
             "tasks": [{"agent": "recon", "instruction": "扫描", "priority": 5}],
             "approach_type": "port_scan"},
            {"description": "测试 SQL 注入", "expected_info_gain": "确认漏洞",
             "tasks": [{"agent": "exploit", "instruction": "SQLi 测试", "priority": 8}],
             "approach_type": "sqli"},
        ]))

        with patch.object(mcts.llm, 'text_completion', return_value=mock_resp):
            candidates = await mcts._generate_candidates(node, "test problem")

        assert len(candidates) >= 1
        assert candidates[0].description == "扫描端口"

    @pytest.mark.asyncio
    async def test_generate_candidates_empty_output(self):
        mcts = MCTSSolver()
        node = MCTSNode(blackboard_snapshot=_make_bb_with_basics().to_dict())

        mock_resp = _mock_llm_response("invalid json [[")
        with patch.object(mcts.llm, 'text_completion', return_value=mock_resp):
            candidates = await mcts._generate_candidates(node, "test")

        assert candidates == []

    @pytest.mark.asyncio
    async def test_evaluate_candidates(self):
        mcts = MCTSSolver()
        candidates = [
            _make_candidate(strategy_id="cs-1", description="端口扫描"),
            _make_candidate(strategy_id="cs-2", description="SQL 注入"),
        ]

        mock_resp = _mock_llm_response(json.dumps([
            {"strategy_id": "cs-1", "score": 0.7, "reasoning": "基础扫描"},
            {"strategy_id": "cs-2", "score": 0.9, "reasoning": "高价值"},
        ]))

        with patch.object(mcts.llm, 'text_completion', return_value=mock_resp):
            await mcts._evaluate_candidates(candidates, "test")

        assert candidates[0].score == 0.7
        assert candidates[1].score == 0.9

    @pytest.mark.asyncio
    async def test_evaluate_candidates_empty_list(self):
        mcts = MCTSSolver()
        await mcts._evaluate_candidates([], "test")  # 不应抛异常


# ═══════════════════════════════════════════════════════════════════════
# TestPickBestChild
# ═══════════════════════════════════════════════════════════════════════


class TestPickBestChild:
    def test_picks_highest_score(self):
        node = MCTSNode(expanded=True)
        c1 = MCTSNode(action_taken=_make_candidate(score=0.7), executed=False)
        c2 = MCTSNode(action_taken=_make_candidate(score=0.9), executed=False)
        node.children = [c1, c2]

        best = MCTSSolver._pick_best_child(node)
        assert best is c2

    def test_returns_none_when_all_executed(self):
        node = MCTSNode(expanded=True)
        c1 = MCTSNode(executed=True)
        c2 = MCTSNode(executed=True)
        node.children = [c1, c2]

        best = MCTSSolver._pick_best_child(node)
        assert best is None

    def test_returns_none_when_no_children(self):
        node = MCTSNode()
        best = MCTSSolver._pick_best_child(node)
        assert best is None


# ═══════════════════════════════════════════════════════════════════════
# TestComputeValue
# ═══════════════════════════════════════════════════════════════════════


class TestComputeValue:
    def test_base_value(self):
        mcts = MCTSSolver()
        bb = _make_bb_with_basics()
        candidate = _make_candidate(score=0.8)
        value = mcts._compute_value(bb.to_dict(), bb.to_dict(), candidate)
        # base 0.3 + score 0.08 = 0.38
        assert 0.35 <= value <= 0.45

    def test_flag_value_is_max(self):
        mcts = MCTSSolver()
        bb_before = _make_bb_with_basics()
        bb_after = _make_bb_with_basics()
        bb_after.post_fact("found flag{test_flag_123}", 1.0, "exploit")
        value = mcts._compute_value(bb_before.to_dict(), bb_after.to_dict(), None)
        assert value == 1.0

    def test_new_facts_increase_value(self):
        mcts = MCTSSolver()
        bb_before = _make_bb_with_basics()
        bb_after = _make_bb_with_basics()
        bb_after.post_fact("新发现: 端口 3306 开放", 0.9, "recon")
        bb_after.post_fact("新发现: MySQL 5.7", 0.9, "recon")
        value = mcts._compute_value(bb_before.to_dict(), bb_after.to_dict(),
                                     _make_candidate(score=0.5))
        # base 0.3 + 2 facts * 0.1 + score 0.05 = 0.55
        assert value > 0.4

    def test_value_clamped_to_1(self):
        mcts = MCTSSolver()
        # 即使传入极大增量，返回值不应超过 1.0
        bb_before = Blackboard()
        # 直接操作 snapshot 模拟极大增量
        before = {"facts": {}, "fact_keys": {}, "conflict_log": [],
                  "event_log": [], "hypotheses": {},
                  "attack_surface": {"targets": {}, "findings": [],
                                     "technologies": {}, "covered_labels": []}}
        after = {"facts": {"f1": {"id": "f1", "content": "x" * 100,
                                  "confidence": 1.0, "source": "test",
                                  "key": "", "evidence": [],
                                  "related_hypotheses": []}},
                 "fact_keys": {}, "conflict_log": [], "event_log": [],
                 "hypotheses": {},
                 "attack_surface": {"targets": {}, "findings": [],
                                    "technologies": {}, "covered_labels": []}}
        value = mcts._compute_value(before, after, _make_candidate(score=0.9))
        assert value <= 1.0


# ═══════════════════════════════════════════════════════════════════════
# TestBackpropagate
# ═══════════════════════════════════════════════════════════════════════


class TestBackpropagate:
    def test_backpropagate_single_node(self):
        mcts = MCTSSolver()
        node = MCTSNode()
        assert node.visits == 0
        assert node.total_value == 0.0

        mcts._backpropagate(node, 0.8)
        assert node.visits == 1
        assert node.total_value == 0.8

    def test_backpropagate_to_root(self):
        mcts = MCTSSolver()
        root = MCTSNode()
        child = MCTSNode(parent=root)
        grandchild = MCTSNode(parent=child)

        mcts._backpropagate(grandchild, 0.6)

        assert grandchild.visits == 1
        assert grandchild.total_value == 0.6
        assert child.visits == 1
        assert child.total_value == 0.6
        assert root.visits == 1
        assert root.total_value == 0.6

    def test_backpropagate_accumulates(self):
        mcts = MCTSSolver()
        root = MCTSNode()
        child = MCTSNode(parent=root)
        root.children.append(child)

        mcts._backpropagate(child, 0.5)
        mcts._backpropagate(child, 0.3)

        assert child.visits == 2
        assert child.total_value == 0.8
        assert child.avg_value == 0.4


# ═══════════════════════════════════════════════════════════════════════
# TestFlagDetection
# ═══════════════════════════════════════════════════════════════════════


class TestFlagDetection:
    def test_extract_flag_found(self):
        snapshot = {
            "facts": {
                "f1": {"content": "found flag{test_flag_123}", "confidence": 1.0},
            }
        }
        flag = MCTSSolver._extract_flag_from_snapshot(snapshot)
        assert flag == "flag{test_flag_123}"

    def test_extract_flag_not_found(self):
        snapshot = {
            "facts": {
                "f1": {"content": "端口 80 开放", "confidence": 0.9},
            }
        }
        flag = MCTSSolver._extract_flag_from_snapshot(snapshot)
        assert flag == ""

    def test_extract_flag_empty_snapshot(self):
        assert MCTSSolver._extract_flag_from_snapshot({}) == ""
        assert MCTSSolver._extract_flag_from_snapshot(None) == ""

    def test_extract_flag_no_facts_key(self):
        assert MCTSSolver._extract_flag_from_snapshot({"other": "data"}) == ""


# ═══════════════════════════════════════════════════════════════════════
# TestTreeManagement
# ═══════════════════════════════════════════════════════════════════════


class TestTreeManagement:
    def test_count_nodes_single(self):
        root = MCTSNode()
        assert MCTSSolver._count_nodes(root) == 1

    def test_count_nodes_with_children(self):
        root = MCTSNode()
        c1 = MCTSNode(parent=root)
        c2 = MCTSNode(parent=root)
        c1a = MCTSNode(parent=c1)
        root.children = [c1, c2]
        c1.children = [c1a]
        assert MCTSSolver._count_nodes(root) == 4

    def test_prune_tree_under_limit(self):
        mcts = MCTSSolver(max_total_nodes=50)
        root = MCTSNode()
        child = MCTSNode(parent=root, executed=True, total_value=0.1, visits=1)
        root.children = [child]
        before = MCTSSolver._count_nodes(root)
        mcts._prune_tree(root)
        after = MCTSSolver._count_nodes(root)
        assert after == before  # 未超限，不裁剪

    def test_prune_removes_low_value_nodes(self):
        mcts = MCTSSolver(max_total_nodes=2)
        root = MCTSNode()
        # 创建高值和低值子节点
        high = MCTSNode(parent=root, executed=True, total_value=0.5, visits=1)
        low = MCTSNode(parent=root, executed=True, total_value=0.1, visits=1)  # avg=0.1 < 0.2
        root.children = [high, low]
        root.expanded = True

        mcts._prune_tree(root)

        assert MCTSSolver._count_nodes(root) == 2
        # low value node should be pruned because total nodes (3) > max (2)

    def test_find_best_node(self):
        root = MCTSNode()
        high = MCTSNode(parent=root, executed=True, total_value=0.9, visits=1)
        low = MCTSNode(parent=root, executed=True, total_value=0.1, visits=1)
        root.children = [high, low]

        best = MCTSSolver._find_best_node(root)
        assert best is high

    def test_find_best_node_prefers_executed(self):
        root = MCTSNode()
        not_exec = MCTSNode(parent=root, executed=False, total_value=0.0, visits=0)
        executed = MCTSNode(parent=root, executed=True, total_value=0.5, visits=1)
        root.children = [not_exec, executed]

        best = MCTSSolver._find_best_node(root)
        assert best is executed


# ═══════════════════════════════════════════════════════════════════════
# TestExecuteStrategy
# ═══════════════════════════════════════════════════════════════════════


class TestExecuteStrategy:
    @pytest.mark.asyncio
    async def test_execute_strategy_with_tasks(self):
        mcts = MCTSSolver()
        commander = _make_mock_commander()
        candidate = _make_candidate(score=0.8)

        new_snapshot = await mcts._execute_strategy(candidate, commander, "ctf")

        assert isinstance(new_snapshot, dict)
        assert "facts" in new_snapshot
        assert "attack_surface" in new_snapshot

    @pytest.mark.asyncio
    async def test_execute_strategy_no_tasks(self):
        mcts = MCTSSolver()
        commander = _make_mock_commander()
        candidate = _make_candidate(tasks=[])

        new_snapshot = await mcts._execute_strategy(candidate, commander, "ctf")
        assert isinstance(new_snapshot, dict)

    @pytest.mark.asyncio
    async def test_execute_strategy_none_candidate(self):
        mcts = MCTSSolver()
        commander = _make_mock_commander()
        new_snapshot = await mcts._execute_strategy(None, commander, "ctf")
        assert isinstance(new_snapshot, dict)

    @pytest.mark.asyncio
    async def test_execute_propagates_exceptions(self):
        mcts = MCTSSolver()
        commander = _make_mock_commander()

        async def failing_task(*args, **kwargs):
            raise Exception("task failed")

        commander._run_single_task = failing_task
        candidate = _make_candidate(score=0.8)

        # 不应向外抛异常
        new_snapshot = await mcts._execute_strategy(candidate, commander, "ctf")
        assert isinstance(new_snapshot, dict)


# ═══════════════════════════════════════════════════════════════════════
# TestMCTSSolverSolve — 主循环集成测试 (mock LLM + mock execution)
# ═══════════════════════════════════════════════════════════════════════


class TestMCTSSolverSolve:
    @pytest.mark.asyncio
    async def test_solve_no_commander(self):
        mcts = MCTSSolver()
        result = await mcts.solve("test", "ctf", commander=None)
        assert not result.success
        assert "commander" in result.error.lower()

    @pytest.mark.asyncio
    async def test_solve_finds_flag(self):
        mcts = MCTSSolver(iterations=3, candidate_count=2)
        commander = _make_mock_commander()
        # Inject flag into commander's BB
        commander.blackboard.post_fact("found flag{mcts_flag}", 1.0, "exploit")

        gen_resp = _mock_llm_response(json.dumps([
            {"description": "扫描端口", "expected_info_gain": "信息",
             "tasks": [{"agent": "recon", "instruction": "扫描", "priority": 5}],
             "approach_type": "port_scan"},
        ]))

        with patch.object(mcts.llm, 'text_completion', return_value=gen_resp):
            result = await mcts.solve("test problem", "ctf", commander)

        assert result.success
        assert result.flag == "flag{mcts_flag}"

    @pytest.mark.asyncio
    async def test_solve_no_flag_found(self):
        mcts = MCTSSolver(iterations=3, candidate_count=1)
        commander = _make_mock_commander()

        gen_resp = _mock_llm_response(json.dumps([
            {"description": "扫描", "tasks": [{"agent": "recon", "instruction": "s"}],
             "approach_type": "port_scan"},
        ]))

        with patch.object(mcts.llm, 'text_completion', return_value=gen_resp):
            result = await mcts.solve("test", "ctf", commander)

        assert not result.success
        assert result.total_iterations >= 1
        assert result.total_nodes >= 1

    @pytest.mark.asyncio
    async def test_solve_returns_node_stats(self):
        mcts = MCTSSolver(iterations=2, candidate_count=1)
        commander = _make_mock_commander()

        gen_resp = _mock_llm_response(json.dumps([
            {"description": "端口扫描", "tasks": [
                {"agent": "recon", "instruction": "扫描"}],
             "approach_type": "port_scan"},
        ]))

        with patch.object(mcts.llm, 'text_completion', return_value=gen_resp):
            result = await mcts.solve("test", "ctf", commander)

        assert result.total_executions >= 0
        assert result.total_nodes >= 1
        assert result.elapsed >= 0.0


# ═══════════════════════════════════════════════════════════════════════
# TestCommanderIntegration
# ═══════════════════════════════════════════════════════════════════════


class TestCommanderIntegration:
    def test_commander_use_mcts_default_disabled(self):
        """验证 CommanderAgent 默认不启用 MCTS。"""
        from agent.commander import CommanderAgent
        bb = Blackboard()
        commander = CommanderAgent(blackboard=bb)
        assert not commander._use_mcts

    def test_commander_use_mcts_enabled(self):
        """验证启用 MCTS 时参数正确传递。"""
        from agent.commander import CommanderAgent
        bb = Blackboard()
        commander = CommanderAgent(
            blackboard=bb,
            use_mcts=True,
            mcts_iterations=20,
            mcts_exploration_constant=1.5,
        )
        assert commander._use_mcts
        assert commander._mcts_iterations == 20
        assert commander._mcts_exploration_constant == 1.5

    @pytest.mark.asyncio
    async def test_commander_mcts_branch_is_callable(self):
        """验证 use_mcts=True 时指挥官走 MCTS 路径不崩溃。"""
        from agent.commander import CommanderAgent
        bb = _make_bb_with_basics()
        commander = CommanderAgent(
            blackboard=bb,
            use_mcts=True,
            mcts_iterations=2,
        )

        gen_resp = _mock_llm_response(json.dumps([
            {"description": "扫描端口", "tasks": [
                {"agent": "recon", "instruction": "扫描"}],
             "approach_type": "port_scan"},
        ]))

        with patch.object(commander.llm, 'text_completion', return_value=gen_resp):
            result = await commander._orchestrate_async("test problem", "ctf")

        assert isinstance(result.success, bool)
        assert isinstance(result.rounds, int)
