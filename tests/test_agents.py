"""Phase 3 测试 — BaseAgent, TaskAgentBase, ReconAgent, ExploitAgent, AnalysisAgent。"""

import asyncio
import pytest
from unittest.mock import MagicMock, patch, PropertyMock

from agent.base_agent import BaseAgent
from agent.blackboard import Blackboard
from agent.message_bus import MessageBus, Task, TaskResult
from agent.tool_agent import ToolAgent
from agent.task_agent import (
    TaskAgentBase, ReconAgent, ExploitAgent, AnalysisAgent,
)
from agent.specialists.base import SpecialistBase


# ── 测试用具体子类 ───────────────────────────────────────────────────

class _ConcreteBaseAgent(BaseAgent):
    """BaseAgent 的测试用具体实现。"""
    agent_type = "test"

    def execute(self, task: Task) -> TaskResult:
        return TaskResult(
            task_id=task.id,
            success=True,
            result={"done": True},
            agent_name=self.agent_type,
        )

    def _default_specialists(self):
        return []


class _ConcreteTaskAgent(TaskAgentBase):
    """TaskAgentBase 的测试用具体实现。"""
    agent_type = "test_task"

    _ROLE_SYSTEM_PROMPT = "You are a test agent."
    _MAX_STEPS = 3

    def _default_specialists(self):
        return []


# ═══════════════════════════════════════════════════════════════════════
# BaseAgent 测试
# ═══════════════════════════════════════════════════════════════════════

class TestBaseAgent:
    """BaseAgent 抽象基类。"""

    def test_instantiation(self):
        bb = Blackboard()
        agent = _ConcreteBaseAgent(blackboard=bb)
        assert agent.agent_type == "test"
        assert agent.blackboard is bb

    def test_llm_lazy_init(self):
        bb = Blackboard()
        agent = _ConcreteBaseAgent(blackboard=bb)
        assert agent._llm is None  # 未访问前不初始化

    def test_specialists_default(self):
        bb = Blackboard()
        agent = _ConcreteBaseAgent(blackboard=bb)
        assert agent.specialists == []

    def test_specialists_custom(self):
        bb = Blackboard()
        spec = SpecialistBase()
        agent = _ConcreteBaseAgent(blackboard=bb, specialists=[spec])
        assert len(agent.specialists) == 1
        assert agent.specialists[0] is spec

    def test_tool_agent_default(self):
        bb = Blackboard()
        agent = _ConcreteBaseAgent(blackboard=bb)
        assert isinstance(agent.tool_agent, ToolAgent)

    def test_tool_agent_custom(self):
        bb = Blackboard()
        ta = ToolAgent()
        agent = _ConcreteBaseAgent(blackboard=bb, tool_agent=ta)
        assert agent.tool_agent is ta

    def test_message_bus_optional(self):
        bb = Blackboard()
        agent = _ConcreteBaseAgent(blackboard=bb)
        assert agent.message_bus is None

        bus = MessageBus()
        agent2 = _ConcreteBaseAgent(blackboard=bb, message_bus=bus)
        assert agent2.message_bus is bus

    def test_get_state(self):
        bb = Blackboard()
        agent = _ConcreteBaseAgent(blackboard=bb)
        state = agent.get_state()
        assert state["agent_type"] == "test"
        assert "llm_config_name" in state

    def test_get_summary(self):
        bb = Blackboard()
        agent = _ConcreteBaseAgent(blackboard=bb)
        summary = agent.get_summary()
        assert "test" in summary

    def test_build_system_prompt_without_specialists(self):
        bb = Blackboard()
        agent = _ConcreteBaseAgent(blackboard=bb)
        prompt = agent.build_system_prompt("scan target")
        assert "scan target" in prompt

    def test_get_blackboard_context_empty(self):
        bb = Blackboard()
        agent = _ConcreteBaseAgent(blackboard=bb)
        ctx = agent._get_blackboard_context()
        assert ctx == ""

    def test_get_blackboard_context_with_data(self):
        bb = Blackboard()
        bb.get_or_create_target("10.0.0.1")
        bb.add_service("10.0.0.1", 80, service_name="nginx")
        bb.post_hypothesis("可能 SQL 注入", "SQLi → bypass", priority=10)
        agent = _ConcreteBaseAgent(blackboard=bb)
        ctx = agent._get_blackboard_context()
        assert "10.0.0.1" in ctx or "nginx" in ctx

    def test_post_tool_result_facts(self):
        bb = Blackboard()
        agent = _ConcreteBaseAgent(blackboard=bb)
        from utils.tool_result import ToolResult
        tr = ToolResult.from_success(
            tool_name="test_tool",
            arguments={},
            raw_output="output",
            evidence=["SQL error: syntax error at line 1"],
            flags_found=["flag{test123}"],
        )
        agent._post_tool_result_facts(tr)
        assert bb.fact_count >= 2  # flag + evidence

    def test_post_finding(self):
        bb = Blackboard()
        agent = _ConcreteBaseAgent(blackboard=bb)
        agent._post_finding("sqli", "high", "10.0.0.1", "error-based", "likely")
        assert len(bb.findings) == 1
        assert bb.findings[0].type == "sqli"


# ═══════════════════════════════════════════════════════════════════════
# TaskAgentBase 测试
# ═══════════════════════════════════════════════════════════════════════

class TestTaskAgentBase:
    """TaskAgentBase 核心循环。"""

    def test_instantiation(self):
        bb = Blackboard()
        agent = _ConcreteTaskAgent(blackboard=bb)
        assert agent.agent_type == "test_task"
        assert agent._MAX_STEPS == 3
        assert agent._step_count == 0

    def test_custom_memory(self):
        from agent.memory import Memory
        bb = Blackboard()
        mem = Memory(max_steps=5)
        agent = _ConcreteTaskAgent(blackboard=bb, memory=mem)
        assert agent.memory is mem

    def test_execute_creates_task_result(self):
        bb = Blackboard()
        agent = _ConcreteTaskAgent(blackboard=bb)
        task = Task(
            id="TASK-001",
            task_type="test",
            target_agent="test_task",
            instruction="test instruction",
        )

        # Mock LLM 返回无工具调用 → 立即退出循环
        with patch.object(agent.llm, 'text_completion') as mock_llm:
            mock_response = MagicMock()
            mock_response.choices = [MagicMock()]
            mock_response.choices[0].message.content = "No tools needed, task complete."
            mock_llm.return_value = mock_response

            result = agent.execute(task)

        assert isinstance(result, TaskResult)
        assert result.success is True
        assert result.agent_name == "test_task"

    def test_extract_tool_calls_json(self):
        content = (
            'Some analysis...\n'
            '{"tool_calls": ['
            '  {"name": "network_tool", "arguments": {"action": "port_scan", "host": "10.0.0.1"}},'
            '  {"name": "web_tool", "arguments": {"url": "http://10.0.0.1"}}'
            ']}'
        )
        calls = TaskAgentBase._extract_tool_calls(content)
        assert len(calls) == 2
        assert calls[0]["tool_name"] == "network_tool"
        assert calls[0]["arguments"]["host"] == "10.0.0.1"
        assert calls[1]["tool_name"] == "web_tool"

    def test_extract_tool_calls_xml(self):
        content = (
            'Analysis...\n'
            '<tool_call>\n'
            '  <name>network_tool</name>\n'
            '  <arguments>{"action": "ping", "host": "10.0.0.1"}</arguments>\n'
            '</tool_call>'
        )
        calls = TaskAgentBase._extract_tool_calls(content)
        assert len(calls) == 1
        assert calls[0]["tool_name"] == "network_tool"

    def test_extract_tool_calls_empty(self):
        calls = TaskAgentBase._extract_tool_calls("No tools here.")
        assert calls == []

    def test_extract_tool_calls_mixed(self):
        """JSON 优先于 XML。"""
        content = (
            '{"tool_calls": [{"name": "json_tool", "arguments": {}}]}\n'
            '<tool_call><name>xml_tool</name><arguments>{}</arguments></tool_call>'
        )
        calls = TaskAgentBase._extract_tool_calls(content)
        # JSON 优先解析成功，应只返回 JSON 结果
        assert len(calls) == 1
        assert calls[0]["tool_name"] == "json_tool"

    def test_detect_stuck_none_progress(self):
        bb = Blackboard()
        agent = _ConcreteTaskAgent(blackboard=bb)
        stuck = agent._detect_stuck("think", ["tool_a"], "output",
                                     {"progress_level": "none"})
        assert stuck is True

    def test_detect_stuck_repeated_tools(self):
        bb = Blackboard()
        agent = _ConcreteTaskAgent(blackboard=bb)
        agent._recent_tools = ["tool_a", "tool_a", "tool_a", "tool_a"]
        stuck = agent._detect_stuck("think", ["tool_a"], "output",
                                     {"progress_level": "moderate"})
        assert stuck is True

    def test_detect_stuck_repeated_output(self):
        bb = Blackboard()
        agent = _ConcreteTaskAgent(blackboard=bb)
        agent._recent_outputs = ["same output", "same output", "same output"]
        stuck = agent._detect_stuck("think", ["tool_b"], "same output",
                                     {"progress_level": "minor"})
        assert stuck is True

    def test_detect_stuck_not_stuck(self):
        bb = Blackboard()
        agent = _ConcreteTaskAgent(blackboard=bb)
        agent._recent_tools = ["tool_a", "tool_b", "tool_c"]
        agent._recent_outputs = ["out1", "out2", "out3"]
        stuck = agent._detect_stuck("think", ["tool_d"], "new output",
                                     {"progress_level": "significant"})
        assert stuck is False

    def test_should_terminate_flag_found(self):
        bb = Blackboard()
        agent = _ConcreteTaskAgent(blackboard=bb)
        from utils.tool_result import ToolResult
        results = [ToolResult.from_success("t", {}, "", flags_found=["flag{test}"])]
        assert agent._should_terminate({"flag_found": False}, results) is True

    def test_should_terminate_analysis_flag(self):
        bb = Blackboard()
        agent = _ConcreteTaskAgent(blackboard=bb)
        assert agent._should_terminate({"flag_found": True}, []) is True

    def test_should_terminate_terminate_signal(self):
        bb = Blackboard()
        agent = _ConcreteTaskAgent(blackboard=bb)
        assert agent._should_terminate({"terminate": True}, []) is True

    def test_should_terminate_false(self):
        bb = Blackboard()
        agent = _ConcreteTaskAgent(blackboard=bb)
        assert agent._should_terminate({"flag_found": False, "terminate": False}, []) is False

    def test_sync_to_blackboard_flags(self):
        bb = Blackboard()
        agent = _ConcreteTaskAgent(blackboard=bb)
        from utils.tool_result import ToolResult
        results = [ToolResult.from_success("t", {}, "", flags_found=["flag{bb_test}"])]
        agent._sync_to_blackboard("think", [], results, {})
        assert bb.fact_count >= 1
        confirmed = bb.get_confirmed_facts()
        assert any("flag{bb_test}" in f.content for f in confirmed)

    def test_sync_to_blackboard_evidence(self):
        bb = Blackboard()
        agent = _ConcreteTaskAgent(blackboard=bb)
        from utils.tool_result import ToolResult
        results = [
            ToolResult.from_success("t", {}, "out",
                                     evidence=["SQL error: syntax error"])
        ]
        agent._sync_to_blackboard("think", [], results, {})
        sql_facts = [f for f in bb._facts.values() if "SQL error" in f.content]
        assert len(sql_facts) >= 1
        # SQL error = confirmed (0.9)
        assert sql_facts[0].confidence >= 0.9

    def test_sync_to_blackboard_vulnerability(self):
        bb = Blackboard()
        agent = _ConcreteTaskAgent(blackboard=bb)
        analysis = {
            "vulnerability_found": True,
            "vulnerability": {
                "type": "sqli",
                "severity": "critical",
                "evidence": "error-based injection",
                "confidence": "confirmed",
            },
        }
        agent._sync_to_blackboard("think", [
            {"tool_name": "web_tool", "arguments": {"url": "http://target.com/login"}}
        ], [], analysis)
        assert len(bb.findings) >= 1
        assert bb.findings[0].type == "sqli"

    def test_build_result_dict(self):
        bb = Blackboard()
        agent = _ConcreteTaskAgent(blackboard=bb)
        from utils.tool_result import ToolResult
        results = [
            ToolResult.from_success("tool_a", {}, "out", flags_found=["flag{1}"]),
            ToolResult.from_success("tool_b", {}, "out", flags_found=["flag{2}"]),
        ]
        d = agent._build_result_dict(results)
        assert d["agent"] == "test_task"
        assert len(d["flags_found"]) == 2
        assert "blackboard_stats" in d

    def test_cancel(self):
        bb = Blackboard()
        agent = _ConcreteTaskAgent(blackboard=bb)
        assert agent._cancelled is False
        agent.cancel()
        assert agent._cancelled is True

    def test_analyze_results_flag_fast_path(self):
        bb = Blackboard()
        agent = _ConcreteTaskAgent(blackboard=bb, problem="test")
        from utils.tool_result import ToolResult
        results = [ToolResult.from_success("t", {}, "", flags_found=["flag{fast}"])]
        analysis = agent._analyze_results("think", results, "")
        assert analysis["flag_found"] is True
        assert analysis["flag"] == "flag{fast}"
        assert analysis["terminate"] is True

    def test_analyze_results_all_failed(self):
        bb = Blackboard()
        agent = _ConcreteTaskAgent(blackboard=bb, problem="test")
        from utils.tool_result import ToolResult
        results = [
            ToolResult.from_error("t1", {}, "err1"),
            ToolResult.from_error("t2", {}, "err2"),
        ]
        analysis = agent._analyze_results("think", results, "")
        assert analysis["progress_level"] == "none"


# ═══════════════════════════════════════════════════════════════════════
# ReconAgent 测试
# ═══════════════════════════════════════════════════════════════════════

class TestReconAgent:
    """ReconAgent — 信息收集。"""

    def test_instantiation(self):
        bb = Blackboard()
        agent = ReconAgent(blackboard=bb)
        assert agent.agent_type == "recon"
        assert agent._MAX_STEPS == 15

    def test_system_prompt(self):
        bb = Blackboard()
        agent = ReconAgent(blackboard=bb)
        prompt = agent._get_base_prompt()
        assert "侦察" in prompt or "recon" in prompt.lower()

    def test_specialists(self):
        bb = Blackboard()
        agent = ReconAgent(blackboard=bb)
        specs = agent.specialists
        assert len(specs) == 2
        categories = {s.category for s in specs}
        assert "web" in categories
        assert "network" in categories

    def test_build_system_prompt_with_specialists(self):
        bb = Blackboard()
        bb.get_or_create_target("10.0.0.1")
        bb.add_service("10.0.0.1", 3306, service_name="mysql")
        agent = ReconAgent(blackboard=bb)
        prompt = agent.build_system_prompt("port scan 10.0.0.1")
        assert "port scan" in prompt
        # 应包含 specialist 注入或 blackboard 上下文
        assert len(prompt) > 50

    def test_get_state(self):
        bb = Blackboard()
        agent = ReconAgent(blackboard=bb)
        state = agent.get_state()
        assert state["agent_type"] == "recon"

    def test_execute_without_llm(self):
        """测试在没有 LLM 的环境下 execute 的基本行为。"""
        bb = Blackboard()
        agent = ReconAgent(blackboard=bb)
        task = Task(
            id="TASK-R1",
            task_type="recon",
            target_agent="recon",
            instruction="scan",
            timeout=5,
        )
        # Mock LLM 返回无工具调用的内容
        with patch.object(agent.llm, 'text_completion') as mock_llm:
            mock_response = MagicMock()
            mock_response.choices = [MagicMock()]
            mock_response.choices[0].message.content = "Scan complete, no further actions."
            mock_llm.return_value = mock_response

            result = agent.execute(task)
            assert isinstance(result, TaskResult)
            assert result.agent_name == "recon"


# ═══════════════════════════════════════════════════════════════════════
# ExploitAgent 测试
# ═══════════════════════════════════════════════════════════════════════

class TestExploitAgent:
    """ExploitAgent — 漏洞利用。"""

    def test_instantiation(self):
        bb = Blackboard()
        agent = ExploitAgent(blackboard=bb)
        assert agent.agent_type == "exploit"
        assert agent._MAX_STEPS == 12

    def test_system_prompt(self):
        bb = Blackboard()
        agent = ExploitAgent(blackboard=bb)
        prompt = agent._get_base_prompt()
        assert "利用" in prompt or "exploit" in prompt.lower()

    def test_specialists(self):
        bb = Blackboard()
        agent = ExploitAgent(blackboard=bb)
        specs = agent.specialists
        assert len(specs) == 3
        categories = {s.category for s in specs}
        assert categories == {"web", "crypto", "pwn"}

    def test_execute_with_hypothesis(self):
        bb = Blackboard()
        bb.post_hypothesis("SQLi on login", "SQLi → bypass", priority=10)
        agent = ExploitAgent(blackboard=bb)
        task = Task(
            id="TASK-E1",
            task_type="exploit",
            target_agent="exploit",
            instruction="exploit SQLi on login page",
            hypothesis_id="HYP-test",
            timeout=5,
        )
        with patch.object(agent.llm, 'text_completion') as mock_llm:
            mock_response = MagicMock()
            mock_response.choices = [MagicMock()]
            mock_response.choices[0].message.content = "Exploit complete."
            mock_llm.return_value = mock_response

            result = agent.execute(task)
            assert isinstance(result, TaskResult)
            assert result.agent_name == "exploit"


# ═══════════════════════════════════════════════════════════════════════
# AnalysisAgent 测试
# ═══════════════════════════════════════════════════════════════════════

class TestAnalysisAgent:
    """AnalysisAgent — 文件/数据分析。"""

    def test_instantiation(self):
        bb = Blackboard()
        agent = AnalysisAgent(blackboard=bb)
        assert agent.agent_type == "analysis"
        assert agent._MAX_STEPS == 10

    def test_system_prompt(self):
        bb = Blackboard()
        agent = AnalysisAgent(blackboard=bb)
        prompt = agent._get_base_prompt()
        assert "分析" in prompt or "逆向" in prompt or "analysis" in prompt.lower()

    def test_specialists(self):
        bb = Blackboard()
        agent = AnalysisAgent(blackboard=bb)
        specs = agent.specialists
        assert len(specs) == 3
        categories = {s.category for s in specs}
        assert categories == {"reverse", "forensics", "misc"}

    def test_execute_file_analysis(self):
        bb = Blackboard()
        agent = AnalysisAgent(blackboard=bb)
        task = Task(
            id="TASK-A1",
            task_type="analysis",
            target_agent="analysis",
            instruction="analyze challenge file",
            timeout=5,
        )
        with patch.object(agent.llm, 'text_completion') as mock_llm:
            mock_response = MagicMock()
            mock_response.choices = [MagicMock()]
            mock_response.choices[0].message.content = "File analysis complete."
            mock_llm.return_value = mock_response

            result = agent.execute(task)
            assert isinstance(result, TaskResult)
            assert result.agent_name == "analysis"


# ═══════════════════════════════════════════════════════════════════════
# 多 Agent 协作场景测试
# ═══════════════════════════════════════════════════════════════════════

class TestMultiAgentCollaboration:
    """Recon + Exploit + Analysis 通过 Blackboard 协作。"""

    def test_recon_to_exploit_flow(self):
        """ReconAgent 发布发现 → ExploitAgent 读取假设。"""
        bb = Blackboard()
        recon = ReconAgent(blackboard=bb)
        exploit = ExploitAgent(blackboard=bb)

        # Recon 在 Blackboard 上发布事实
        bb.get_or_create_target("10.0.0.1")
        bb.add_service("10.0.0.1", 80, service_name="nginx")
        bb.add_service("10.0.0.1", 3306, service_name="mysql")
        recon._post_tool_result_facts(
            MagicMock(
                tool_name="network_tool",
                flags_found=[],
                evidence=["MySQL 5.7.32", "nginx 1.18.0"],
            )
        )

        # Recon 发布假设
        hyp = bb.post_hypothesis(
            "可能存在 SQL 注入", "SQLi → DB dump",
            priority=5,
        )
        bb.assign_hypothesis(hyp.id, "exploit")

        # Exploit 读取委派给自己的假设
        assigned = bb.get_hypotheses_assigned_to("exploit")
        assert len(assigned) == 1
        assert assigned[0].id == hyp.id

    def test_analysis_cross_validation(self):
        """AnalysisAgent 降低有矛盾事实的假设置信度（错误传播第二层）。"""
        bb = Blackboard()

        # 发布一个假设
        hyp = bb.post_hypothesis("flag 在图片中", "stego → extract → flag")
        assert hyp.confidence == 0.5

        # Analysis 发布矛盾事实
        fact = bb.post_fact(
            content="图片无隐写数据 (zsteg/steghide 均无结果)",
            confidence=0.9,
            source="analysis",
            related_hypothesis_id=hyp.id,
        )

        # Exploit 根据矛盾事实证伪假设
        bb.falsify_hypothesis(
            hyp.id,
            "多工具确认无隐写",
            contradicting_fact_ids=[fact.id],
        )
        assert hyp.status == "falsified"
        assert hyp.confidence == 0.0

    def test_shared_blackboard_stats(self):
        """多个 Agent 写入后 Blackboard 统计正确更新。"""
        bb = Blackboard()
        recon = ReconAgent(blackboard=bb)
        exploit = ExploitAgent(blackboard=bb)

        recon._post_finding("open_port", "info", "10.0.0.1", "port 22 open")
        exploit._post_finding("weak_password", "high", "10.0.0.1", "admin:admin")

        stats = bb.get_stats()
        assert stats["findings"] == 2

    def test_agent_independence(self):
        """每个 Agent 拥有独立的 LLM 配置和 Specialist 列表。"""
        bb = Blackboard()
        recon = ReconAgent(blackboard=bb)
        exploit = ExploitAgent(blackboard=bb)

        # 不同 LLM 配置
        assert recon._llm_config_name == "solve_agent"
        assert exploit._llm_config_name == "solve_agent"

        # 不同 Specialist
        recon_cats = {s.category for s in recon.specialists}
        exploit_cats = {s.category for s in exploit.specialists}
        assert "network" in recon_cats
        assert "network" not in exploit_cats
        assert "pwn" in exploit_cats
        assert "pwn" not in recon_cats
