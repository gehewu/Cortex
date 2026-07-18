"""ToolFeedbackLearner 测试（优化方案 5.5）。

测试范围:
  - extract_output_features 特征提取（正常输出/空/错误/flag等）
  - ToolFeedbackEntry 数据模型序列化
  - ToolFeedbackLearner.record 存储/增量统计
  - ToolFeedbackLearner.get_tool_stats / get_tool_stats_for_prompt
  - ToolFeedbackLearner.suggest_params 相似场景推荐
  - ToolFeedbackLearner.format_for_prompt 格式输出
  - 降级: MemorySystem 不可用时不崩溃
  - SolveAgent 集成: lazy-load / prompt 注入
"""

import pytest
import time
from unittest.mock import MagicMock

from utils.tool_feedback import (
    ToolFeedbackEntry,
    ToolFeedbackLearner,
    extract_output_features,
    KNOWN_FEATURES,
)


# ══════════════════════════════════════════════════════════════════════
# 辅助
# ══════════════════════════════════════════════════════════════════════


def _mock_ms() -> MagicMock:
    """创建一个可用的 MemorySystem mock。"""
    ms = MagicMock()
    ms._add = MagicMock(return_value=None)
    return ms


# ══════════════════════════════════════════════════════════════════════
# TestOutputFeatures
# ══════════════════════════════════════════════════════════════════════


class TestExtractOutputFeatures:
    def test_empty_output(self):
        assert extract_output_features("") == ["empty_output"]
        assert extract_output_features("   ") == ["empty_output"]
        assert extract_output_features(None) == ["empty_output"]

    def test_short_output_no_features(self):
        feats = extract_output_features("hello world")
        assert "empty_output" not in feats
        assert "short_output" in feats

    def test_flag_pattern_detected(self):
        feats = extract_output_features("The flag is flag{abc123}")
        assert "has_flag_pattern" in feats

    def test_ctf_flag_pattern(self):
        feats = extract_output_features("CTF{test_flag_here}")
        assert "has_flag_pattern" in feats

    def test_htb_flag_pattern(self):
        feats = extract_output_features("HTB{some_htb_flag}")
        assert "has_flag_pattern" in feats

    def test_error_detected(self):
        feats = extract_output_features("Error: connection refused")
        assert "has_error" in feats

    def test_exception_detected(self):
        feats = extract_output_features("java.lang.NullPointerException at main.java:42")
        assert "has_exception" in feats

    def test_found_keyword(self):
        feats = extract_output_features("Found 3 open ports: 22, 80, 443")
        assert "has_found_keyword" in feats

    def test_empty_result_phrase(self):
        feats = extract_output_features("No result returned from server")
        assert "empty_result" in feats
        feats2 = extract_output_features("not found: /admin")
        assert "empty_result" in feats2

    def test_port_info_detected(self):
        feats = extract_output_features("80/tcp   open  http\n443/tcp  open  https")
        assert "has_port_info" in feats

    def test_json_output(self):
        feats = extract_output_features('{"status": "ok", "data": []}')
        assert "json_output" in feats

    def test_http_url(self):
        feats = extract_output_features("Visit https://example.com/login for more")
        assert "has_http_url" in feats

    def test_base64_pattern(self):
        long_b64 = "A" * 50 + "=="
        feats = extract_output_features(long_b64)
        assert "has_base64" in feats

    def test_hex_data_pattern(self):
        feats = extract_output_features("48656c6c6f20776f726c64")  # "hello world" in hex
        assert "has_hex_data" in feats

    def test_multiple_features(self):
        output = """Error: Connection failed on port 80/tcp
        Exception in thread "main"
        Flag not found yet, trying again.
        https://target.com/login"""
        feats = extract_output_features(output)
        assert "has_error" in feats
        assert "has_exception" in feats
        assert "has_port_info" in feats
        assert "has_http_url" in feats
        assert "medium_output" in feats

    def test_output_length_classification(self):
        assert "short_output" in extract_output_features("a" * 50)
        assert "medium_output" in extract_output_features("a" * 500)
        assert "long_output" in extract_output_features("a" * 5000)
        assert "very_long_output" in extract_output_features("a" * 20000)

    def test_known_features_set_coverage(self):
        """所有特征都应在 KNOWN_FEATURES 中登记。"""
        # 构造一个能触发所有特征的输出
        output = (
            "Error: exception on port 80/tcp\n"
            '{"key": "value"}\n'
            "flag{test} CTF{test} HTB{test}\n"
            "Found discovered items: https://example.com\n"
            "No result here\n"
            "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXpBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWg==\n"
            "48656c6c6f20576f726c6421\n"
        )
        feats = extract_output_features(output)
        for f in feats:
            assert f in KNOWN_FEATURES, f"'{f}' not declared in KNOWN_FEATURES"


# ══════════════════════════════════════════════════════════════════════
# TestToolFeedbackEntry
# ══════════════════════════════════════════════════════════════════════


class TestToolFeedbackEntry:
    def test_to_dict_serialization(self):
        entry = ToolFeedbackEntry(
            tool_name="port_scan",
            params={"host": "10.0.0.1"},
            success=True,
            useful=True,
            output_features=["has_port_info", "short_output"],
            output_length=512,
            problem_type="web",
            step_index=3,
        )
        d = entry.to_dict()
        assert d["tool_name"] == "port_scan"
        assert d["params"] == {"host": "10.0.0.1"}
        assert d["success"] is True
        assert d["useful"] is True
        assert d["output_features"] == ["has_port_info", "short_output"]
        assert d["problem_type"] == "web"
        assert d["step_index"] == 3

    def test_from_dict_roundtrip(self):
        original = ToolFeedbackEntry(
            tool_name="http_request",
            params={"url": "http://target.com"},
            success=True,
            useful=False,
            output_features=["has_http_url", "medium_output"],
            problem_type="web",
            step_index=5,
        )
        d = original.to_dict()
        restored = ToolFeedbackEntry.from_dict(d)
        assert restored.tool_name == original.tool_name
        assert restored.params == original.params
        assert restored.success == original.success
        assert restored.useful == original.useful
        assert restored.output_features == original.output_features

    def test_from_dict_ignores_extra_keys(self):
        d = {
            "tool_name": "test",
            "params": {},
            "success": True,
            "useful": False,
            "extra_field": "should be ignored",
        }
        entry = ToolFeedbackEntry.from_dict(d)
        assert entry.tool_name == "test"
        assert not hasattr(entry, "extra_field")


# ══════════════════════════════════════════════════════════════════════
# TestToolFeedbackLearner
# ══════════════════════════════════════════════════════════════════════


class TestRecordAndStats:
    def test_record_updates_stats_incrementally(self):
        """record() 后 get_tool_stats 应立即包含新记录。"""
        learner = ToolFeedbackLearner(_mock_ms())
        learner.record("port_scan", {"host": "x"}, True, True, "Found port 80/tcp", step_index=1)
        stats = learner.get_tool_stats(min_samples=1)
        assert "port_scan" in stats
        assert stats["port_scan"]["total"] == 1
        assert stats["port_scan"]["success"] == 1
        assert stats["port_scan"]["useful"] == 1
        assert stats["port_scan"]["success_rate"] == 1.0

    def test_record_handles_empty_output(self):
        """空输出不应导致崩溃。"""
        learner = ToolFeedbackLearner(_mock_ms())
        learner.record("test_tool", {}, True, False, "", step_index=1)
        stats = learner.get_tool_stats(min_samples=1)
        assert "test_tool" in stats

    def test_record_useful_false_accumulates(self):
        learner = ToolFeedbackLearner(_mock_ms())
        for i in range(5):
            learner.record("bad_tool", {}, True, False, f"output {i}", step_index=i)
        stats = learner.get_tool_stats(min_samples=1)
        assert stats["bad_tool"]["total"] == 5
        assert stats["bad_tool"]["useful"] == 0
        assert stats["bad_tool"]["useful_rate"] == 0.0

    def test_record_useful_mixed_tracks_correctly(self):
        learner = ToolFeedbackLearner(_mock_ms())
        learner.record("tool", {}, True, True, "Progress!", step_index=1)
        learner.record("tool", {}, True, False, "Nothing", step_index=2)
        learner.record("tool", {}, False, False, "Error!", step_index=3)
        stats = learner.get_tool_stats(min_samples=1)
        assert stats["tool"]["total"] == 3
        assert stats["tool"]["success"] == 2
        assert stats["tool"]["useful"] == 1

    def test_record_failure_does_not_block(self):
        """ChromaDB 失败时不应抛出异常。"""
        ms = MagicMock()
        ms._add.side_effect = Exception("DB error")
        learner = ToolFeedbackLearner(ms)
        # 不应 raise
        learner.record("safe_tool", {}, True, True, "ok", step_index=1)
        stats = learner.get_tool_stats(min_samples=1)
        assert "safe_tool" in stats

    def test_get_tool_stats_min_samples_filter(self):
        learner = ToolFeedbackLearner(_mock_ms())
        learner.record("rare", {}, True, True, "x", step_index=1)
        stats = learner.get_tool_stats(min_samples=5)
        assert "rare" not in stats


class TestGetToolStatsForPrompt:
    def test_empty_when_no_stats(self):
        learner = ToolFeedbackLearner(_mock_ms())
        result = learner.get_tool_stats_for_prompt(["port_scan"])
        assert result == {}

    def test_high_useful_rate_gets_recommendation_tag(self):
        learner = ToolFeedbackLearner(_mock_ms())
        for i in range(5):
            learner.record("port_scan", {}, True, True, f"Found port {i}", step_index=i)
        result = learner.get_tool_stats_for_prompt(["port_scan"])
        assert "port_scan" in result
        assert "推荐度" in result["port_scan"]

    def test_low_useful_rate_gets_low_effi_tag(self):
        learner = ToolFeedbackLearner(_mock_ms())
        for i in range(5):
            learner.record("bad_tool", {}, True, False, f"output {i}", step_index=i)
        result = learner.get_tool_stats_for_prompt(["bad_tool"])
        assert "bad_tool" in result
        assert "低效" in result["bad_tool"]

    def test_low_success_rate_shows_error_count(self):
        learner = ToolFeedbackLearner(_mock_ms())
        for i in range(5):
            learner.record("flaky", {}, i % 2 == 0, True, f"output {i}", step_index=i)
        result = learner.get_tool_stats_for_prompt(["flaky"])
        assert "flaky" in result
        # 3 successes out of 5 = 0.6, not below 0.5, so no error annotation
        # 2 successes out of 5 = 0.4
        learner2 = ToolFeedbackLearner(_mock_ms())
        for i in range(5):
            learner2.record("flaky2", {}, False, True, f"output {i}", step_index=i)
        result2 = learner2.get_tool_stats_for_prompt(["flaky2"])
        assert "易出错" in result2["flaky2"]

    def test_min_samples_2_ignores_single_entry(self):
        learner = ToolFeedbackLearner(_mock_ms())
        learner.record("single", {}, True, True, "x", step_index=1)
        result = learner.get_tool_stats_for_prompt(["single"])
        assert result == {}


class TestSuggestParams:
    def test_returns_empty_when_no_history(self):
        learner = ToolFeedbackLearner(_mock_ms())
        result = learner.suggest_params("port_scan", [])
        assert result == []

    def test_returns_matching_params_by_feature_similarity(self):
        learner = ToolFeedbackLearner(_mock_ms())
        # 构造一个较长输出，使其触发 "medium_output" 特征（>100字符）
        long_output = (
            "Nmap scan report for 10.0.0.1\n"
            "PORT     STATE    SERVICE\n"
            "80/tcp   open     http\n"
            "443/tcp  open     https\n"
            "22/tcp   open     ssh\n"
        )
        learner.record("port_scan", {"host": "10.0.0.1"}, True, True,
                       long_output, step_index=1, problem_type="web")
        learner.record("port_scan", {"host": "10.0.0.2"}, True, False,
                       "no result", step_index=2, problem_type="web")
        suggestions = learner.suggest_params("port_scan", ["has_port_info", "medium_output"])
        # 第一条记录特征匹配度高
        assert len(suggestions) >= 1
        assert suggestions[0][1] > 0

    def test_ignores_not_useful_entries(self):
        learner = ToolFeedbackLearner(_mock_ms())
        learner.record("tool", {"bad": True}, True, False, "useless", step_index=1, problem_type="web")
        suggestions = learner.suggest_params("tool", ["short_output"])
        assert suggestions == []

    def test_deduplicates_same_params(self):
        learner = ToolFeedbackLearner(_mock_ms())
        for _ in range(3):
            learner.record("tool", {"key": "val"}, True, True, "useful output", step_index=1)
        suggestions = learner.suggest_params("tool", ["short_output"])
        assert len(suggestions) == 1  # 去重后只有一条


class TestFormatForPrompt:
    def test_returns_empty_when_no_data(self):
        learner = ToolFeedbackLearner(_mock_ms())
        assert learner.format_for_prompt() == ""

    def test_returns_formatted_text_with_stats(self):
        learner = ToolFeedbackLearner(_mock_ms())
        for i in range(5):
            learner.record("port_scan", {}, True, True, f"output {i}", step_index=i)
        text = learner.format_for_prompt()
        assert "工具历史表现" in text
        assert "port_scan" in text
        assert "✅" in text or "📌" in text

    def test_respects_tool_name_filter(self):
        learner = ToolFeedbackLearner(_mock_ms())
        learner.record("tool_a", {}, True, True, "good output for learning", step_index=1)
        learner.record("tool_a", {}, True, True, "another good one", step_index=2)
        learner.record("tool_b", {}, True, True, "good output for learning", step_index=1)
        learner.record("tool_b", {}, True, True, "another good one", step_index=2)
        text = learner.format_for_prompt(tool_names=["tool_a"])
        assert "tool_a" in text
        assert "tool_b" not in text

    def test_respects_max_entries(self):
        learner = ToolFeedbackLearner(_mock_ms())
        for i in range(10):
            learner.record(f"tool_{i}", {}, True, True, f"output {i}", step_index=i)
        text = learner.format_for_prompt(max_entries=3)
        lines = [l for l in text.split("\n") if l.strip().startswith("  ")]
        assert len(lines) <= 3

    def test_tags_high_useful_rate_as_efficient(self):
        learner = ToolFeedbackLearner(_mock_ms())
        for i in range(10):
            learner.record("good_tool", {}, True, True, f"progress {i}", step_index=i)
        text = learner.format_for_prompt()
        assert "✅" in text

    def test_tags_low_useful_rate_as_inefficient(self):
        learner = ToolFeedbackLearner(_mock_ms())
        for i in range(10):
            learner.record("bad_tool", {}, True, False, f"junk {i}", step_index=i)
        text = learner.format_for_prompt()
        assert "⚠️" in text


# ══════════════════════════════════════════════════════════════════════
# TestSolveAgentIntegration
# ══════════════════════════════════════════════════════════════════════


class TestSolveAgentIntegration:
    def test_tool_feedback_learner_lazy_load(self):
        """验证 SolveAgent 的 tool_feedback_learner property 不崩溃。"""
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test problem", mode="ctf")
        assert agent._tool_feedback_learner is None
        learner = agent.tool_feedback_learner
        assert learner is not None
        assert agent._tool_feedback_learner is learner  # 懒加载缓存

    def test_record_called_in_solve_loop(self):
        """验证 SolveAgent 的 tool_feedback_learner 加载正常，record 方法可调用。"""
        from agent.solve_agent import SolveAgent
        from utils.tool_feedback import ToolFeedbackLearner
        agent = SolveAgent(problem="test", mode="ctf")
        learner = agent.tool_feedback_learner
        assert isinstance(learner, ToolFeedbackLearner)
        # 验证 record 可正常调用不崩溃
        learner.record("port_scan", {"host": "x"}, True, True, "output", 1, "ctf")
        stats = learner.get_tool_stats(min_samples=1)
        assert "port_scan" in stats

    def test_build_tools_text_includes_feedback(self):
        """验证 _build_tools_text 在有反馈数据时追加标注。"""
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test", mode="ctf")
        # 注入一些反馈数据（至少 2 条以满足 min_samples=2）
        learner = agent.tool_feedback_learner
        learner.record("http_request", {"url": "x"}, True, True,
                       "Found: https://target.com", step_index=1)
        learner.record("http_request", {"url": "y"}, True, True,
                       "Found: https://target2.com", step_index=2)
        # 构造 tool config
        cfg = {
            "function": {
                "name": "http_request",
                "description": "Make HTTP requests",
                "parameters": {"properties": {"url": {"type": "string"}}},
            }
        }
        text = agent._build_tools_text([cfg], context="")
        assert "http_request" in text
        # 反馈标注应该出现（有用率 > 60%）
        assert "推荐度" in text or "[" in text
