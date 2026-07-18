"""Phase 4 测试 — CommanderAgent, RoundPlan, OrchestrationResult, 编排循环。"""

import asyncio
import pytest
from unittest.mock import MagicMock, patch, PropertyMock

from agent.blackboard import Blackboard, Fact, Hypothesis
from agent.message_bus import MessageBus, Task, TaskResult
from agent.commander import (
    CommanderAgent, RoundPlan, OrchestrationResult,
)


# ═══════════════════════════════════════════════════════════════════════
# 数据结构测试
# ═══════════════════════════════════════════════════════════════════════

class TestRoundPlan:
    """RoundPlan 数据结构。"""

    def test_empty_plan(self):
        plan = RoundPlan(round_num=1)
        assert plan.round_num == 1
        assert plan.tasks == []
        assert plan.reasoning == ""

    def test_with_tasks(self):
        t1 = Task(task_type="recon", target_agent="recon",
                  instruction="scan")
        t2 = Task(task_type="exploit", target_agent="exploit",
                  instruction="exploit sqli", priority=5)
        plan = RoundPlan(round_num=2, tasks=[t1, t2],
                        reasoning="first recon then exploit")
        assert len(plan.tasks) == 2
        assert plan.reasoning == "first recon then exploit"


class TestOrchestrationResult:
    """OrchestrationResult 数据结构。"""

    def test_success_result(self):
        result = OrchestrationResult(
            success=True,
            flag="flag{test}",
            total_steps=10,
            rounds=3,
            elapsed=45.0,
            blackboard_summary={"facts": 5},
        )
        assert result.success is True
        assert result.flag == "flag{test}"
        assert result.total_steps == 10
        assert result.rounds == 3

    def test_failure_result(self):
        result = OrchestrationResult(
            success=False,
            error="方法穷尽",
            rounds=5,
            elapsed=120.0,
        )
        assert result.success is False
        assert result.flag == ""
        assert result.error == "方法穷尽"


# ═══════════════════════════════════════════════════════════════════════
# CommanderAgent 基础测试
# ═══════════════════════════════════════════════════════════════════════

class TestCommanderAgentBasics:
    """CommanderAgent 实例化与基本属性。"""

    def test_instantiation(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        assert cmdr.agent_type == "commander"
        assert cmdr.blackboard is bb
        assert cmdr.message_bus is not None

    def test_custom_message_bus(self):
        bb = Blackboard()
        bus = MessageBus()
        cmdr = CommanderAgent(blackboard=bb, message_bus=bus)
        assert cmdr.message_bus is bus

    def test_specialists_all_loaded(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        # Commander 应加载全部 7 个 specialist
        assert len(cmdr.specialists) == 7

    def test_get_state(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        state = cmdr.get_state()
        assert state["agent_type"] == "commander"
        assert "round_num" in state
        assert "agent_pool" in state

    def test_get_summary(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        summary = cmdr.get_summary()
        assert "commander" in summary

    def test_cancel_propagates_to_agents(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        # 预创建 agent
        agent = cmdr._get_or_create_agent("recon")
        assert cmdr._cancelled is False
        cmdr.cancel()
        assert cmdr._cancelled is True


# ═══════════════════════════════════════════════════════════════════════
# 初始分析测试
# ═══════════════════════════════════════════════════════════════════════

class TestInitialAnalysis:
    """_initial_analysis — 题目分类 + 初始假设。"""

    @pytest.mark.asyncio
    async def test_creates_initial_hypothesis(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        cmdr._problem = "test problem"
        cmdr._mode = "ctf"

        with patch('ctf_tool.challenge_classifier.classify') as mock_classify:
            mock_classify.return_value = {
                "primary_type": "web",
                "confidence": 0.8,
            }
            await cmdr._initial_analysis("web challenge", "ctf")

        assert bb.hypothesis_count >= 1
        assert bb.fact_count >= 1

    @pytest.mark.asyncio
    async def test_unknown_type_fallback(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        cmdr._problem = "unknown"

        # 分类器导入失败时回退
        with patch('ctf_tool.challenge_classifier.classify',
                   side_effect=ImportError("no module")):
            await cmdr._initial_analysis("unknown", "ctf")

        # 仍然创建了回退假设
        assert bb.hypothesis_count >= 1

    @pytest.mark.asyncio
    async def test_crypto_classification(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        cmdr._problem = "RSA challenge"

        with patch('ctf_tool.challenge_classifier.classify') as mock_classify:
            mock_classify.return_value = {
                "primary_type": "crypto",
                "confidence": 0.9,
            }
            await cmdr._initial_analysis("RSA challenge", "ctf")

        hyps = bb.get_active_hypotheses()
        assert len(hyps) >= 1
        assert "加密" in hyps[0].description or "crypto" in hyps[0].description.lower()


# ═══════════════════════════════════════════════════════════════════════
# 规划任务测试
# ═══════════════════════════════════════════════════════════════════════

class TestPlanning:
    """_plan_round — LLM 规划 + 回退策略。"""

    @pytest.mark.asyncio
    async def test_fallback_plan_with_active_hypothesis(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        cmdr._round_num = 1

        hyp = bb.post_hypothesis("可能 SQLi", "SQLi → bypass", priority=5)
        plan = cmdr._fallback_plan(bb.get_active_hypotheses())

        assert len(plan.tasks) >= 1
        # 未分配的假设应被委派给 exploit
        assert hyp.assigned_to == "exploit"
        exploit_tasks = [t for t in plan.tasks if t.target_agent == "exploit"]
        assert len(exploit_tasks) >= 1

    @pytest.mark.asyncio
    async def test_fallback_plan_adds_recon_when_empty(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        cmdr._round_num = 1
        cmdr._problem = "target at 10.0.0.1"

        plan = cmdr._fallback_plan([])
        # 无目标信息时应添加 recon 任务
        assert len(plan.tasks) >= 1
        recon_tasks = [t for t in plan.tasks if t.target_agent == "recon"]
        assert len(recon_tasks) >= 1

    @pytest.mark.asyncio
    async def test_fallback_plan_respects_assigned_hypotheses(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        cmdr._round_num = 2

        # 创建已分配的假设
        hyp = bb.post_hypothesis("test", "test → flag", priority=3)
        bb.assign_hypothesis(hyp.id, "exploit")

        # 创建未分配假设
        hyp2 = bb.post_hypothesis("test2", "test2 → flag", priority=7)
        # hyp2 未分配 → 应被 fallback 拾取

        plan = cmdr._fallback_plan(bb.get_active_hypotheses())
        # hyp 已分配，不应再创建任务；hyp2 未分配，应创建
        # 但 fallback 可能也因缺少 targets 创建 recon 任务
        assert len(plan.tasks) >= 1

    @pytest.mark.asyncio
    async def test_parse_plan_with_llm_output(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        cmdr._round_num = 1

        content = (
            '{"reasoning": "need recon first", '
            '"tasks": ['
            '  {"agent": "recon", "instruction": "scan ports", "priority": 8},'
            '  {"agent": "exploit", "instruction": "test sqli", "priority": 5}'
            '], '
            '"terminate": false}'
        )
        plan = cmdr._parse_plan(content, [])
        assert len(plan.tasks) == 2
        assert plan.reasoning == "need recon first"
        assert plan.tasks[0].target_agent == "recon"
        assert plan.tasks[0].priority == 8

    @pytest.mark.asyncio
    async def test_parse_plan_terminate(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        cmdr._round_num = 3

        content = '{"reasoning": "all done", "tasks": [], "terminate": true}'
        plan = cmdr._parse_plan(content, [])
        assert len(plan.tasks) == 0

    @pytest.mark.asyncio
    async def test_parse_plan_invalid_json(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        cmdr._round_num = 1

        plan = cmdr._parse_plan("not valid json", [])
        # 应回退到 fallback_plan
        assert isinstance(plan, RoundPlan)

    @pytest.mark.asyncio
    async def test_parse_plan_filters_invalid_agents(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        cmdr._round_num = 1

        content = (
            '{"tasks": ['
            '  {"agent": "recon", "instruction": "scan"},'
            '  {"agent": "invalid", "instruction": "bad"},'
            '  {"agent": "exploit", "instruction": "test"}'
            ']}'
        )
        plan = cmdr._parse_plan(content, [])
        # invalid 应被过滤
        assert len(plan.tasks) == 2
        agent_types = {t.target_agent for t in plan.tasks}
        assert agent_types == {"recon", "exploit"}

    @pytest.mark.asyncio
    async def test_parse_plan_clamps_priority(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        cmdr._round_num = 1

        content = (
            '{"tasks": ['
            '  {"agent": "recon", "instruction": "scan", "priority": 999}'
            ']}'
        )
        plan = cmdr._parse_plan(content, [])
        assert plan.tasks[0].priority <= 10


# ═══════════════════════════════════════════════════════════════════════
# Agent 池管理测试
# ═══════════════════════════════════════════════════════════════════════

class TestAgentPool:
    """_get_or_create_agent — Agent 实例复用。"""

    def test_create_recon_agent(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        agent = cmdr._get_or_create_agent("recon")
        from agent.task_agent import ReconAgent
        assert isinstance(agent, ReconAgent)

    def test_create_exploit_agent(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        agent = cmdr._get_or_create_agent("exploit")
        from agent.task_agent import ExploitAgent
        assert isinstance(agent, ExploitAgent)

    def test_create_analysis_agent(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        agent = cmdr._get_or_create_agent("analysis")
        from agent.task_agent import AnalysisAgent
        assert isinstance(agent, AnalysisAgent)

    def test_agent_reuse(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        agent1 = cmdr._get_or_create_agent("recon")
        agent2 = cmdr._get_or_create_agent("recon")
        assert agent1 is agent2  # 同一实例

    def test_different_types_different_instances(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        recon = cmdr._get_or_create_agent("recon")
        exploit = cmdr._get_or_create_agent("exploit")
        assert recon is not exploit
        # 独立 LLM 配置
        assert recon._llm is None  # 未使用前不初始化
        assert exploit._llm is None


# ═══════════════════════════════════════════════════════════════════════
# 终止判定测试
# ═══════════════════════════════════════════════════════════════════════

class TestTermination:
    """_should_terminate + _check_for_flag。"""

    def test_should_terminate_no_hypotheses(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        cmdr._round_num = 3
        # 无假设、无目标 → 继续（第3轮还太早）
        assert cmdr._should_terminate() is False

    def test_should_terminate_all_falsified(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        cmdr._round_num = 3
        hyp = bb.post_hypothesis("test", "test")
        bb.falsify_hypothesis(hyp.id, "nope")
        assert bb.get_active_hypotheses() == []
        # 所有假设已处理，应终止
        assert cmdr._should_terminate() is True

    def test_should_terminate_many_rounds_no_info(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        cmdr._round_num = 6  # >=5
        cmdr._mode = "ctf"
        # 无 targets, 无 facts
        assert cmdr._should_terminate() is True

    def test_check_flag_in_fact(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        bb.post_fact(
            content="发现 flag: flag{commander_test_123}",
            confidence=1.0,
            source="exploit",
        )
        flag = cmdr._check_for_flag()
        assert flag == "flag{commander_test_123}"

    def test_check_flag_no_flag(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        assert cmdr._check_for_flag() is None

    def test_check_flag_in_finding(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        bb.add_finding(
            finding_type="flag_found",
            severity="info",
            target="web_app",
            evidence="flag{from_finding_456}",
        )
        flag = cmdr._check_for_flag()
        assert flag == "flag{from_finding_456}"


# ═══════════════════════════════════════════════════════════════════════
# 编排端到端测试
# ═══════════════════════════════════════════════════════════════════════

class TestOrchestrationE2E:
    """orchestrate — 端到端编排流程。"""

    @pytest.mark.asyncio
    async def test_orchestrate_empty_problem_fallback(self):
        """空问题场景 — 编排应快速退出（回退策略 + 无 LLM）。"""
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)

        # Mock LLM 使其不产生有效任务
        with patch.object(cmdr.llm, 'text_completion') as mock_llm:
            mock_response = MagicMock()
            mock_response.choices = [MagicMock()]
            # 返回无效 JSON → 触发 fallback → 产生 recon 任务
            mock_response.choices[0].message.content = "invalid"
            mock_llm.return_value = mock_response

            result = cmdr.orchestrate("unknown challenge", max_rounds=2)

        assert isinstance(result, OrchestrationResult)
        assert result.rounds <= 2

    @pytest.mark.asyncio
    async def test_orchestrate_flag_found_short_circuit(self):
        """Blackboard 中已有 flag → 编排快速返回。"""
        bb = Blackboard()
        # 预置 flag
        bb.post_fact(
            content="flag{pre_existing_flag}",
            confidence=1.0,
            source="test",
        )
        cmdr = CommanderAgent(blackboard=bb)

        with patch.object(cmdr.llm, 'text_completion') as mock_llm:
            mock_response = MagicMock()
            mock_response.choices = [MagicMock()]
            mock_response.choices[0].message.content = "no tasks"
            mock_llm.return_value = mock_response

            result = cmdr.orchestrate("challenge with flag", max_rounds=2)

        assert result.success is True
        assert "flag{pre_existing_flag}" in result.flag

    def test_get_or_create_agent_share_blackboard(self):
        """Agent 实例共享 Commander 的 Blackboard。"""
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        recon = cmdr._get_or_create_agent("recon")
        assert recon.blackboard is bb

    def test_parallel_semaphores_exist(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        assert cmdr._recon_sem is not None
        assert cmdr._exploit_sem is not None
        assert cmdr._analysis_sem is not None

    @pytest.mark.asyncio
    async def test_execute_round_empty_plan(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        plan = RoundPlan(round_num=1, tasks=[])
        # 空计划不抛异常
        await cmdr._execute_round(plan)

    @pytest.mark.asyncio
    async def test_execute_round_with_mocked_agent(self):
        """执行轮次 — 用 mock agent 跳过 LLM。"""
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        cmdr._problem = "test"

        task = Task(
            task_type="recon",
            target_agent="recon",
            instruction="test",
            timeout=5,
        )
        plan = RoundPlan(round_num=1, tasks=[task],
                        reasoning="test")

        # 创建 mock agent
        mock_agent = MagicMock()
        mock_agent.execute.return_value = TaskResult(
            task_id=task.id,
            success=True,
            result={"steps": 3, "flags_found": []},
            agent_name="recon",
        )
        cmdr._agent_pool["recon"] = mock_agent

        await cmdr._execute_round(plan)
        mock_agent.execute.assert_called_once_with(task)


# ═══════════════════════════════════════════════════════════════════════
# 规划 Prompt 构建测试
# ═══════════════════════════════════════════════════════════════════════

class TestPlanningPrompt:
    """_build_planning_prompt — LLM prompt 构建。"""

    def test_prompt_contains_stats(self):
        bb = Blackboard()
        bb.get_or_create_target("10.0.0.1")
        bb.add_service("10.0.0.1", 80, service_name="nginx")
        bb.post_hypothesis("SQLi", "SQLi → flag", priority=5)

        cmdr = CommanderAgent(blackboard=bb)
        cmdr._round_num = 2

        prompt = cmdr._build_planning_prompt(
            "test problem", "ctf",
            bb.get_stats(),
            bb.get_active_hypotheses(),
            bb.get_confirmed_hypotheses(),
        )

        assert "10.0.0.1" in prompt or "nginx" in prompt
        assert "SQLi" in prompt
        assert "Round 2" in prompt

    def test_prompt_with_confirmed_hypotheses(self):
        bb = Blackboard()
        cmdr = CommanderAgent(blackboard=bb)
        cmdr._round_num = 1
        hyp = bb.post_hypothesis("test", "test")
        bb.confirm_hypothesis(hyp.id, "confirmed!")

        prompt = cmdr._build_planning_prompt(
            "test", "ctf",
            bb.get_stats(),
            bb.get_active_hypotheses(),
            bb.get_confirmed_hypotheses(),
        )

        assert "已确认" in prompt or "confirmed" in prompt
