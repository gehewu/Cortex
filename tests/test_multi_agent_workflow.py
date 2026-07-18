"""Phase 5 测试 — MultiAgentWorkflow、CLI 集成。"""

import os
import pytest
from unittest.mock import MagicMock, patch

from agent.blackboard import Blackboard
from agent.message_bus import MessageBus
from agent.multi_agent_workflow import MultiAgentWorkflow


# ═══════════════════════════════════════════════════════════════════════
# MultiAgentWorkflow 测试
# ═══════════════════════════════════════════════════════════════════════

class TestMultiAgentWorkflow:
    """MultiAgentWorkflow 基础功能。"""

    @pytest.fixture
    def config(self):
        return {
            "prompt_version": "v1",
            "llm": {
                "solve_agent": {
                    "model": "test-model",
                    "api_key": "test-key",
                    "api_base": "http://test",
                },
                "pre_processor": {
                    "model": "test-pre",
                    "api_key": "test-key",
                    "api_base": "http://test",
                },
                "analyzer": {
                    "model": "test-analyzer",
                    "api_key": "test-key",
                    "api_base": "http://test",
                },
            },
            "max_orchestration_rounds": 3,
        }

    def test_instantiation(self, config):
        wf = MultiAgentWorkflow(config=config, mode="ctf")
        assert wf.mode == "ctf"
        assert wf.config is config

    def test_pentest_mode(self, config):
        wf = MultiAgentWorkflow(config=config, mode="pentest")
        assert wf.mode == "pentest"

    def test_get_checkpoint_data(self, config):
        wf = MultiAgentWorkflow(config=config, mode="ctf")
        bb = Blackboard()
        bb.post_fact("test fact", 1.0, "recon")
        ck = wf.get_checkpoint_data(bb, "test problem")
        assert "meta" in ck
        assert "agent_state" in ck
        assert ck["agent_state"]["blackboard"] is not None

    def test_solve_returns_fallback(self, config):
        """测试 solve() 在没有 LLM 时的降级行为。"""
        wf = MultiAgentWorkflow(config=config, mode="ctf")
        wf.ui = MagicMock()
        wf.ui.confirm.return_value = False

        # Mock LLM 使编排快速退出
        with patch.object(wf, '_summary_input', return_value="test problem"):
            result = wf.solve("test problem")
            assert isinstance(result, str)

    def test_format_pentest_result_empty(self, config):
        wf = MultiAgentWorkflow(config=config, mode="pentest")
        from agent.commander import OrchestrationResult
        r = OrchestrationResult(success=True, findings=[])
        assert "未发现漏洞" in wf._format_pentest_result(r)

    def test_format_pentest_result_with_findings(self, config):
        wf = MultiAgentWorkflow(config=config, mode="pentest")
        from agent.commander import OrchestrationResult
        from agent.attack_surface import Finding

        findings = [
            Finding(type="sqli", severity="critical", target="web",
                   evidence="test"),
            Finding(type="xss", severity="high", target="web",
                   evidence="test"),
        ]
        r = OrchestrationResult(success=True, findings=findings)
        result = wf._format_pentest_result(r)
        assert "2" in result
        assert "critical" in result.lower() or "严重" in result

    def test_confirm_flag_yes(self, config):
        wf = MultiAgentWorkflow(config=config, mode="ctf")
        wf.ui = MagicMock()
        wf.ui.confirm.return_value = True
        assert wf._confirm_flag("flag{test}") is True
        wf.ui.confirm.assert_called_once()

    def test_confirm_flag_no(self, config):
        wf = MultiAgentWorkflow(config=config, mode="ctf")
        wf.ui = MagicMock()
        wf.ui.confirm.return_value = False
        assert wf._confirm_flag("flag{test}") is False


# ═══════════════════════════════════════════════════════════════════════

    def test_get_checkpoint_data(self, config):
        wf = MultiAgentWorkflow(config=config, mode="ctf")
        bb = Blackboard()
        ck = wf.get_checkpoint_data(bb, "test")
        assert "agent_state" in ck

    def test_solve_with_mocked_commander(self, config):
        """solve() 使用 mock Commander 快速验证流程。"""
        wf = MultiAgentWorkflow(config=config, mode="ctf")
        wf.ui = MagicMock()

        with patch('agent.multi_agent_workflow.CommanderAgent') as MockCmdr:
            from agent.commander import OrchestrationResult
            mock_cmdr = MagicMock()
            mock_cmdr.orchestrate.return_value = OrchestrationResult(
                success=True,
                flag="flag{mocked_integration}",
                rounds=2,
                total_steps=8,
                blackboard_summary={"targets": 1},
            )
            MockCmdr.return_value = mock_cmdr

            with patch.object(wf, '_summary_input', return_value="test"):
                with patch.object(wf, '_confirm_flag', return_value=True):
                    result = wf.solve("test problem")
                    assert result == "flag{mocked_integration}"

    def test_blackboard_checkpoint_roundtrip(self, config):
        """Blackboard checkpoint 序列化 → 反序列化 → 工作流恢复。"""
        bb = Blackboard()
        bb.get_or_create_target("10.0.0.1")
        bb.add_service("10.0.0.1", 80, service_name="nginx")
        bb.post_hypothesis("sqli", "sqli → flag")
        bb.post_fact("port 80 open", 1.0, "recon")

        wf = MultiAgentWorkflow(config=config, mode="ctf")
        ck = wf.get_checkpoint_data(bb, "test problem")

        # 模拟 checkpoint 恢复
        restored_bb = Blackboard.from_dict(ck["agent_state"]["blackboard"])
        assert restored_bb.fact_count == bb.fact_count
        assert restored_bb.hypothesis_count == bb.hypothesis_count
        assert len(restored_bb.targets) == len(bb.targets)
