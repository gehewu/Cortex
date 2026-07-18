"""Meta-Prompting (3.7) 测试。

测试范围:
  - 规则引擎: format_violations / repetitions / param_hallucination / json_parse_failures
  - PromptWeaknessCollector: collect() 集成规则 → 存储
  - PromptOptimizer: review / generate_optimization
  - MemorySystem: add_prompt_weakness / search_prompt_weaknesses / get_prompt_weaknesses_for_review
  - SolveAgent 集成: _record_step_for_meta / _analyze_prompt_weaknesses / _finish_solve
  - 降级: 无步数、DB异常、规则异常
"""

import pytest
from unittest.mock import MagicMock, patch


# ═══════════════════════════════════════════════════════════════════════════
# TestRuleEngines
# ═══════════════════════════════════════════════════════════════════════════


class TestRuleEngines:
    """规则引擎确定性检测"""

    def test_detect_format_violations(self):
        from agent.prompt_optimizer import _detect_format_violations
        history = [
            {"step_num": 1, "invalid_tool_calls": ["fake_tool_1"]},
            {"step_num": 2, "invalid_tool_calls": []},
            {"step_num": 3, "invalid_tool_calls": ["fake_tool_2", "fake_tool_3"]},
        ]
        result = _detect_format_violations(history)
        assert len(result) == 3  # one per invalid tool
        assert all(r["weakness_type"] == "format_violation" for r in result)
        assert result[0]["template_key"] == "think_next"

    def test_detect_format_violations_empty(self):
        from agent.prompt_optimizer import _detect_format_violations
        assert _detect_format_violations([]) == []
        assert _detect_format_violations([{"step_num": 1, "invalid_tool_calls": []}]) == []

    def test_detect_repetitions_consecutive(self):
        from agent.prompt_optimizer import _detect_repetitions
        history = [
            {"step_num": 1, "tools_used": [("curl", {"url": "http://x"})]},
            {"step_num": 2, "tools_used": [("curl", {"url": "http://x"})]},  # same
        ]
        result = _detect_repetitions(history)
        assert len(result) == 1
        assert result[0]["weakness_type"] == "repetition"

    def test_detect_repetitions_different_params_ok(self):
        from agent.prompt_optimizer import _detect_repetitions
        history = [
            {"step_num": 1, "tools_used": [("curl", {"url": "http://a"})]},
            {"step_num": 2, "tools_used": [("curl", {"url": "http://b"})]},  # different
        ]
        result = _detect_repetitions(history)
        assert result == []

    def test_detect_param_hallucination(self):
        from agent.prompt_optimizer import _detect_param_hallucination
        history = [
            {"step_num": 1, "combined_output": "Error: 404 Not Found on /fake/path"},
            {"step_num": 2, "combined_output": "Success: flag{test}"},
        ]
        result = _detect_param_hallucination(history)
        assert len(result) == 1
        assert result[0]["weakness_type"] == "hallucination"

    def test_detect_param_hallucination_connection_refused(self):
        from agent.prompt_optimizer import _detect_param_hallucination
        history = [
            {"step_num": 1, "combined_output": "Connection refused to 10.0.0.1"},
        ]
        result = _detect_param_hallucination(history)
        assert len(result) == 1

    def test_detect_json_parse_failures(self):
        from agent.prompt_optimizer import _detect_json_parse_failures
        history = [
            {"step_num": 1, "json_parse_failed": False},
            {"step_num": 2, "json_parse_failed": True},
            {"step_num": 3, "json_parse_failed": True},
        ]
        result = _detect_json_parse_failures(history)
        assert len(result) == 2
        assert result[0]["template_key"] == "step_analysis"


# ═══════════════════════════════════════════════════════════════════════════
# TestPromptWeaknessCollector
# ═══════════════════════════════════════════════════════════════════════════


class TestPromptWeaknessCollector:
    """PromptWeaknessCollector.collect()"""

    @staticmethod
    def _make_collector():
        from agent.prompt_optimizer import PromptWeaknessCollector
        ms = MagicMock()
        ms.add_prompt_weakness.return_value = "doc_1"
        return PromptWeaknessCollector(ms), ms

    def test_collect_no_violations_returns_zero(self):
        collector, ms = self._make_collector()
        history = [{"step_num": 1, "tools_used": [], "combined_output": "ok",
                     "invalid_tool_calls": [], "json_parse_failed": False}]
        result = collector.collect(history)
        assert result == 0
        ms.add_prompt_weakness.assert_not_called()

    def test_collect_with_violations_stores(self):
        collector, ms = self._make_collector()
        history = [
            {"step_num": 1, "tools_used": [("curl", {"url": "x"})],
             "combined_output": "404 Not Found",
             "invalid_tool_calls": ["bad_tool"],
             "json_parse_failed": True},
        ]
        result = collector.collect(history)
        assert result >= 2  # format_violation + hallucination
        assert ms.add_prompt_weakness.call_count >= 2

    def test_collect_handles_exceptions_gracefully(self):
        from agent.prompt_optimizer import PromptWeaknessCollector
        ms = MagicMock()
        ms.add_prompt_weakness.side_effect = Exception("DB error")
        collector = PromptWeaknessCollector(ms)
        # Should not raise
        result = collector.collect([{
            "step_num": 1, "tools_used": [("t", {})],
            "combined_output": "404", "invalid_tool_calls": ["bad"],
            "json_parse_failed": False,
        }])
        assert result == 0  # all add calls failed


# ═══════════════════════════════════════════════════════════════════════════
# TestPromptOptimizer
# ═══════════════════════════════════════════════════════════════════════════


class TestPromptOptimizer:
    """PromptOptimizer — review / generate_optimization"""

    def test_review_returns_summary(self):
        from agent.prompt_optimizer import PromptOptimizer
        ms = MagicMock()
        ms.get_prompt_weaknesses_for_review.return_value = "## Prompt 弱点汇总\n共 3 条"
        optimizer = PromptOptimizer(ms)
        result = optimizer.review()
        assert "弱点汇总" in result

    def test_review_handles_empty(self):
        from agent.prompt_optimizer import PromptOptimizer
        ms = MagicMock()
        ms.get_prompt_weaknesses_for_review.return_value = "暂无 Prompt 弱点记录。"
        optimizer = PromptOptimizer(ms)
        assert "暂无" in optimizer.review()

    def test_generate_optimization_empty(self):
        from agent.prompt_optimizer import PromptOptimizer
        ms = MagicMock()
        ms.search_prompt_weaknesses.return_value = []
        optimizer = PromptOptimizer(ms)
        result = optimizer.generate_optimization()
        assert "暂无" in result or "无需优化" in result

    def test_generate_optimization_with_data(self):
        from agent.prompt_optimizer import PromptOptimizer
        ms = MagicMock()
        ms.search_prompt_weaknesses.return_value = [
            {"content": "test weakness", "metadata": {
                "type": "prompt_weakness", "weakness_type": "format_violation",
                "template_key": "think_next",
            }},
        ]
        optimizer = PromptOptimizer(ms)
        mock_resp = MagicMock()
        mock_resp.choices = [MagicMock()]
        mock_resp.choices[0].message.content = "# Prompt 优化方案\n\n## 1. think_next\n修改建议..."
        optimizer.llm.text_completion = MagicMock(return_value=mock_resp)
        result = optimizer.generate_optimization()
        assert "优化方案" in result or "think_next" in result


# ═══════════════════════════════════════════════════════════════════════════
# TestMemorySystemPromptWeakness
# ═══════════════════════════════════════════════════════════════════════════


class TestMemorySystemPromptWeakness:
    """MemorySystem prompt_weakness 方法"""

    def test_add_prompt_weakness_stores_with_correct_metadata(self):
        from rag.memory_base import MemorySystem
        ms = MemorySystem()
        with patch.object(ms, '_add') as mock_add:
            ms.add_prompt_weakness(
                "format_violation", "think_next",
                "LLM编造了工具", "约束不够强", "增加强化表述",
            )
            mock_add.assert_called_once()
            metadatas = mock_add.call_args[1]['metadatas'][0]
            assert metadatas['type'] == 'prompt_weakness'
            assert metadatas['weakness_type'] == 'format_violation'
            assert metadatas['template_key'] == 'think_next'

    def test_search_prompt_weaknesses_filters_by_type(self):
        from rag.memory_base import MemorySystem
        ms = MemorySystem()
        with patch.object(ms, 'search_memories') as mock_search:
            mock_search.return_value = []
            ms.search_prompt_weaknesses(weakness_type="format_violation", n_results=5)
            mock_search.assert_called_once_with(
                "", n_results=5,
                filters={"type": "prompt_weakness", "weakness_type": "format_violation"},
            )

    def test_get_prompt_weaknesses_for_review_formats_content(self):
        from rag.memory_base import MemorySystem
        ms = MemorySystem()
        with patch.object(ms, 'search_prompt_weaknesses') as mock_search:
            mock_search.return_value = [
                {"content": "test content", "metadata": {
                    "type": "prompt_weakness",
                    "weakness_type": "format_violation",
                    "template_key": "think_next",
                }},
            ]
            result = ms.get_prompt_weaknesses_for_review(limit=5)
            assert "弱点汇总" in result
            assert "format_violation" in result
            assert "think_next" in result

    def test_get_prompt_weaknesses_for_review_empty(self):
        from rag.memory_base import MemorySystem
        ms = MemorySystem()
        with patch.object(ms, 'search_prompt_weaknesses', return_value=[]):
            result = ms.get_prompt_weaknesses_for_review()
            assert "暂无" in result


# ═══════════════════════════════════════════════════════════════════════════
# TestSolveAgentMetaIntegration
# ═══════════════════════════════════════════════════════════════════════════


class TestSolveAgentMetaIntegration:
    """SolveAgent Meta-Prompt 集成"""

    def test_meta_init_state(self):
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test", mode="ctf",
                           agent_options={"auto_mode": True})
        assert agent._prompt_weakness_collector is None
        assert agent._step_history_for_meta == []

    def test_record_step_for_meta(self):
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test", mode="ctf",
                           agent_options={"auto_mode": True})
        agent._record_step_for_meta(1, ["curl"], "output here",
                                     json_parse_failed=False)
        assert len(agent._step_history_for_meta) == 1
        assert agent._step_history_for_meta[0]["step_num"] == 1

    def test_analyze_prompt_weaknesses_skips_when_few_steps(self):
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test", mode="ctf",
                           agent_options={"auto_mode": True})
        agent._analyze_prompt_weaknesses()  # <5 steps, should skip silently
        # No error raised

    def test_finish_solve_triggers_analysis(self):
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test", mode="ctf",
                           agent_options={"auto_mode": True})
        agent._step_history_for_meta = [{"step_num": i} for i in range(1, 6)]  # 5 steps
        agent._prompt_weakness_collector = MagicMock()
        result = agent._finish_solve("test result")
        assert result == "test result"

    def test_prompt_weakness_collector_lazy_load(self):
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test", mode="ctf",
                           agent_options={"auto_mode": True})
        assert agent._prompt_weakness_collector is None
        collector = agent.prompt_weakness_collector
        assert collector is not None
        from agent.prompt_optimizer import PromptWeaknessCollector
        assert isinstance(collector, PromptWeaknessCollector)
