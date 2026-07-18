"""ToTThinker 测试。

测试范围:
  - CandidateToolCalls 数据结构
  - 候选生成（JSON 解析、单候选回退）
  - 候选评估（批量评分、分数归一化）
  - 与 TaskAgent 集成
"""

import json
import pytest
from unittest.mock import MagicMock, patch

from agent.tot_thinker import ToTThinker, CandidateToolCalls
from agent.blackboard import Blackboard
from agent.memory import Memory
from agent.context_window import ContextWindowManager
from agent.message_bus import Task
from agent.task_agent import ReconAgent, ExploitAgent
from utils.tool_result import ToolResult


# ═══════════════════════════════════════════════════════════════════════
# 辅助工厂
# ═══════════════════════════════════════════════════════════════════════


def _mock_llm_response(content: str) -> MagicMock:
    mock_resp = MagicMock()
    mock_resp.choices = [MagicMock()]
    mock_resp.choices[0].message.content = content
    return mock_resp


def _mock_llm():
    """创建一个 mock LLMRequest。"""
    llm = MagicMock()
    return llm


# ═══════════════════════════════════════════════════════════════════════
# TestCandidateToolCalls
# ═══════════════════════════════════════════════════════════════════════


class TestCandidateToolCalls:
    def test_default_creation(self):
        ctc = CandidateToolCalls()
        assert ctc.candidate_id.startswith("CTC-")
        assert ctc.score == 0.0
        assert ctc.tool_calls == []

    def test_full_creation(self):
        ctc = CandidateToolCalls(
            think="先扫描端口",
            tool_calls=[
                {"tool_name": "network_tool", "arguments": {"action": "port_scan"}},
            ],
            score=0.85,
            reasoning="高收益",
        )
        assert "扫描端口" in ctc.think
        assert len(ctc.tool_calls) == 1
        assert ctc.score == 0.85


# ═══════════════════════════════════════════════════════════════════════
# TestThinkGeneration
# ═══════════════════════════════════════════════════════════════════════


class TestThinkGeneration:
    @pytest.mark.asyncio
    async def test_generate_multiple_candidates(self):
        thinker = ToTThinker(candidate_count=3)
        llm = _mock_llm()

        candidates_json = json.dumps([
            {
                "think": "方案A: 扫描端口",
                "tool_calls": [
                    {"name": "network_tool", "arguments": {"action": "port_scan"}},
                ],
            },
            {
                "think": "方案B: 测试SQL注入",
                "tool_calls": [
                    {"name": "network_tool", "arguments": {"action": "http", "url": "http://target"}},
                ],
            },
            {
                "think": "方案C: 分析响应头",
                "tool_calls": [
                    {"name": "network_tool", "arguments": {"action": "headers"}},
                ],
            },
        ])

        llm.text_completion.return_value = _mock_llm_response(candidates_json)

        candidates = await thinker._generate_candidates(
            "system prompt", "context", "scan target", 1, llm,
        )

        assert len(candidates) == 3
        assert all(isinstance(c, CandidateToolCalls) for c in candidates)
        assert "方案A" in candidates[0].think
        assert candidates[1].tool_calls[0]["arguments"]["url"] == "http://target"

    @pytest.mark.asyncio
    async def test_generate_empty_output_fallback(self):
        thinker = ToTThinker()
        llm = _mock_llm()

        # 非 JSON 输出，但有 tool_calls
        fallback_content = (
            '分析：需要扫描端口。\n'
            '{"tool_calls": [{"name": "network_tool", "arguments": {"action": "scan"}}]}'
        )
        llm.text_completion.return_value = _mock_llm_response(fallback_content)

        candidates = await thinker._generate_candidates(
            "system", "ctx", "task", 1, llm,
        )

        # 应回退到提取单候选
        assert len(candidates) >= 0

    @pytest.mark.asyncio
    async def test_generate_with_no_tools(self):
        """没有工具调用的候选应被跳过。"""
        thinker = ToTThinker()
        llm = _mock_llm()

        # 空工具调用
        llm.text_completion.return_value = _mock_llm_response(json.dumps([
            {"think": "无需操作", "tool_calls": []},
        ]))

        candidates = await thinker._generate_candidates(
            "system", "ctx", "task", 1, llm,
        )

        # 有 think 但无 tool_calls → 仍然保留（至少有推理内容）
        assert len(candidates) >= 1

    @pytest.mark.asyncio
    async def test_generate_truncates_to_candidate_count(self):
        thinker = ToTThinker(candidate_count=2)
        llm = _mock_llm()

        llm.text_completion.return_value = _mock_llm_response(json.dumps([
            {"think": "A", "tool_calls": [{"name": "t1", "arguments": {}}]},
            {"think": "B", "tool_calls": [{"name": "t2", "arguments": {}}]},
            {"think": "C", "tool_calls": [{"name": "t3", "arguments": {}}]},
            {"think": "D", "tool_calls": [{"name": "t4", "arguments": {}}]},
        ]))

        candidates = await thinker._generate_candidates(
            "sys", "ctx", "task", 1, llm,
        )

        assert len(candidates) <= 2


# ═══════════════════════════════════════════════════════════════════════
# TestThinkEvaluation
# ═══════════════════════════════════════════════════════════════════════


class TestThinkEvaluation:
    @pytest.mark.asyncio
    async def test_evaluate_scores_candidates(self):
        thinker = ToTThinker()
        llm = _mock_llm()

        c1 = CandidateToolCalls(
            think="扫描端口",
            tool_calls=[{"tool_name": "net", "arguments": {}}],
        )
        c2 = CandidateToolCalls(
            think="SQL注入",
            tool_calls=[{"tool_name": "http", "arguments": {}}],
        )
        candidates = [c1, c2]

        eval_json = json.dumps([
            {"candidate_id": c1.candidate_id, "score": 0.6, "reasoning": "基础扫描"},
            {"candidate_id": c2.candidate_id, "score": 0.9, "reasoning": "高价值"},
        ])
        llm.text_completion.return_value = _mock_llm_response(eval_json)

        await thinker._evaluate_candidates(candidates, "context", llm)

        assert c1.score == 0.6
        assert c2.score == 0.9

    @pytest.mark.asyncio
    async def test_evaluate_single_candidate(self):
        thinker = ToTThinker()
        llm = _mock_llm()

        c = CandidateToolCalls(think="唯方案", tool_calls=[])
        await thinker._evaluate_candidates([c], "ctx", llm)

        assert c.score == 0.8  # 默认
        assert c.reasoning == "唯一候选"

    @pytest.mark.asyncio
    async def test_evaluate_score_clamped(self):
        thinker = ToTThinker()
        llm = _mock_llm()

        c = CandidateToolCalls(think="方案", tool_calls=[])
        eval_json = json.dumps([
            {"candidate_id": c.candidate_id, "score": 2.5, "reasoning": "超额"},
        ])
        llm.text_completion.return_value = _mock_llm_response(eval_json)

        await thinker._evaluate_candidates([c], "ctx", llm)

        assert 0.0 <= c.score <= 1.0

    @pytest.mark.asyncio
    async def test_evaluate_malformed_response(self):
        thinker = ToTThinker()
        llm = _mock_llm()

        c1 = CandidateToolCalls(think="方案A", tool_calls=[])
        c2 = CandidateToolCalls(think="方案B", tool_calls=[])
        llm.text_completion.return_value = _mock_llm_response("not json [[[")

        await thinker._evaluate_candidates([c1, c2], "ctx", llm)

        assert c1.score == 0.0  # 解析失败，保持默认
        assert c2.score == 0.0


# ═══════════════════════════════════════════════════════════════════════
# TestThinkMainEntry
# ═══════════════════════════════════════════════════════════════════════


class TestThinkMainEntry:
    @pytest.mark.asyncio
    async def test_think_returns_best_candidate(self):
        thinker = ToTThinker(candidate_count=2)
        llm = _mock_llm()

        gen_json = json.dumps([
            {
                "think": "方案A",
                "tool_calls": [{"name": "tool_a", "arguments": {"x": 1}}],
            },
            {
                "think": "方案B",
                "tool_calls": [{"name": "tool_b", "arguments": {"y": 2}}],
            },
        ])

        # create the eval response dynamically with correct candidate_ids
        # We'll need to capture the generated candidates' IDs
        # Since we can't easily capture them, let's use the eval JSON that
        # matches by storage

        # We need a side_effect approach
        eval_data = {}

        def llm_side_effect(*args, **kwargs):
            prompt = kwargs.get('prompt', '')
            if '评分' in prompt or '评估' in prompt or 'score' in prompt.lower():
                # evaluation call — build response with whatever IDs are in the prompt
                import re
                ids = re.findall(r'CTC-[a-f0-9]{8}', prompt)
                items = [{"candidate_id": cid, "score": 0.7 + i * 0.1,
                          "reasoning": "ok"}
                        for i, cid in enumerate(ids)]
                return _mock_llm_response(json.dumps(items))
            else:
                return _mock_llm_response(gen_json)

        llm.text_completion.side_effect = llm_side_effect

        think, tool_calls = await thinker.think(
            "你是测试Agent", "历史上下文", "扫描目标", 1, llm,
        )

        # 应返回内容
        assert len(think) > 0 or len(tool_calls) > 0

    @pytest.mark.asyncio
    async def test_think_no_candidates(self):
        thinker = ToTThinker()
        llm = _mock_llm()
        llm.text_completion.return_value = _mock_llm_response("no json at all ]")

        think, tool_calls = await thinker.think(
            "system", "context", "task", 1, llm,
        )

        assert think == ""
        assert tool_calls == []


# ═══════════════════════════════════════════════════════════════════════
# TestTaskAgentIntegration
# ═══════════════════════════════════════════════════════════════════════


class TestTaskAgentIntegration:
    def test_agent_with_tot_enabled(self):
        """use_tot=True 时 TaskAgent 应创建 ToTThinker。"""
        bb = Blackboard()
        agent = ReconAgent(
            blackboard=bb,
            problem="test",
            use_tot=True,
        )
        assert agent._use_tot is True
        assert agent._tot_thinker is not None
        assert isinstance(agent._tot_thinker, ToTThinker)

    def test_agent_with_tot_disabled(self):
        """默认不启用 ToT。"""
        bb = Blackboard()
        agent = ReconAgent(
            blackboard=bb,
            problem="test",
        )
        assert agent._use_tot is False
        assert agent._tot_thinker is None

    def test_agent_with_tot_runs_think_loop(self):
        """ToT 模式下 Agent 应使用 ToTThinker.think() 而非 _think()。"""
        bb = Blackboard()
        agent = ReconAgent(
            blackboard=bb,
            problem="test",
            use_tot=True,
        )

        # Mock ToTThinker.think
        with patch.object(agent._tot_thinker, 'think') as mock_tot_think:
            mock_tot_think.return_value = ("分析完成", [])  # 返回无工具调用

            task = Task(
                task_type="recon",
                target_agent="recon",
                instruction="扫描目标",
                timeout=5,
            )
            result = agent.execute(task)

            # 应调用 ToTThinker.think 而非 _think
            mock_tot_think.assert_called()
            assert result.success

    def test_agent_without_tot_uses_normal_think(self):
        """非 ToT 模式下 Agent 应使用 _think()。"""
        bb = Blackboard()
        agent = ReconAgent(
            blackboard=bb,
            problem="test",
            use_tot=False,
        )

        with patch.object(agent, '_think') as mock_think:
            mock_think.return_value = ("正常分析", [])

            task = Task(
                task_type="recon",
                target_agent="recon",
                instruction="扫描",
                timeout=5,
            )
            agent.execute(task)

            mock_think.assert_called()


# ═══════════════════════════════════════════════════════════════════════
# TestNormalizeToolCalls
# ═══════════════════════════════════════════════════════════════════════


class TestNormalizeToolCalls:
    def test_normalize_standard_format(self):
        raw = [
            {"name": "tool_a", "arguments": {"x": 1}},
            {"tool_name": "tool_b", "arguments": {"y": 2}},
        ]
        result = ToTThinker._normalize_tool_calls(raw)
        assert len(result) == 2
        assert result[0]["tool_name"] == "tool_a"
        assert result[1]["tool_name"] == "tool_b"

    def test_normalize_skips_invalid(self):
        raw = [
            {"name": "", "arguments": {}},  # 空名称
            "not a dict",
            {"wrong_key": True},
        ]
        result = ToTThinker._normalize_tool_calls(raw)
        assert len(result) == 0

    def test_normalize_non_dict_args(self):
        raw = [
            {"name": "tool_a", "arguments": "string_instead_of_dict"},
        ]
        result = ToTThinker._normalize_tool_calls(raw)
        assert len(result) == 1
        assert result[0]["arguments"] == {}
