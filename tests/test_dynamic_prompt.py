"""动态提示词组装 测试。

测试范围:
  - ToolUtils.filter_tools_by_relevance() 向量筛选
  - ToolUtils._ensure_all_tool_embeddings() 向量缓存
  - SolveAgent._build_tools_text() 上下文感知筛选
  - SolveAgent._build_prompt() 动态组装
  - SolveAgent._build_tool_context() 上下文构建
  - 工具筛选回退（embedding 失败时返回全量）
  - always_include 强制包含
"""

import pytest
from unittest.mock import MagicMock, patch, PropertyMock


# ═══════════════════════════════════════════════════════════════════════════
# TestToolFilterByRelevance
# ═══════════════════════════════════════════════════════════════════════════


class TestToolFilterByRelevance:
    """ToolUtils.filter_tools_by_relevance() — 向量相似度筛选"""

    @staticmethod
    def _make_tool_utils():
        from utils.tools import ToolUtils
        tu = ToolUtils()
        # 模拟本地工具
        tu.local_function_configs = [
            {"function": {"name": "nmap_scan", "description": "端口扫描和服务发现"}},
            {"function": {"name": "curl_request", "description": "发送HTTP请求"}},
            {"function": {"name": "sqlmap_test", "description": "SQL注入自动化检测"}},
            {"function": {"name": "hydra_bruteforce", "description": "密码爆破"}},
            {"function": {"name": "file_read", "description": "读取本地文件内容"}},
        ]
        tu.mcp_function_configs = []
        return tu

    def test_returns_all_when_embedding_fails(self):
        tu = self._make_tool_utils()
        with patch.object(tu, '_get_embedding', return_value=[]):
            result = tu.filter_tools_by_relevance("test query", top_k=3)
        assert len(result) == 5

    def test_returns_top_k_when_embedding_works(self):
        tu = self._make_tool_utils()
        # 模拟 embedding 返回，所有工具向量相同 → 得分相同 → 取前 k
        with patch.object(tu, '_get_embedding', return_value=[0.1] * 128):
            with patch.object(tu, '_cosine_similarity', return_value=0.5):
                result = tu.filter_tools_by_relevance("test query", top_k=3)
        assert len(result) == 3

    def test_always_include_forces_tools(self):
        tu = self._make_tool_utils()
        with patch.object(tu, '_get_embedding', return_value=[0.1] * 128):
            with patch.object(tu, '_cosine_similarity', return_value=0.5):
                result = tu.filter_tools_by_relevance(
                    "test", top_k=3,
                    always_include={"curl_request", "file_read"},
                )
        # 强制包含的 2 个 + 向量 top-1 = 3
        assert len(result) == 3
        names = [c["function"]["name"] for c in result]
        assert "curl_request" in names
        assert "file_read" in names

    def test_always_include_does_not_exceed_top_k_when_enough_slots(self):
        tu = self._make_tool_utils()
        with patch.object(tu, '_get_embedding', return_value=[0.1] * 128):
            with patch.object(tu, '_cosine_similarity', return_value=0.5):
                result = tu.filter_tools_by_relevance(
                    "test", top_k=5,
                    always_include={"curl_request"},
                )
        # 1 强制 + 4 向量 = 5
        assert len(result) == 5

    def test_no_duplicates_when_always_include_overlaps_scored(self):
        tu = self._make_tool_utils()
        with patch.object(tu, '_get_embedding', return_value=[0.1] * 128):
            # 所有工具得分相同
            with patch.object(tu, '_cosine_similarity', return_value=0.5):
                result = tu.filter_tools_by_relevance(
                    "test", top_k=5,
                    always_include={"nmap_scan"},
                )
        names = [c["function"]["name"] for c in result]
        assert names.count("nmap_scan") == 1


class TestEnsureAllToolEmbeddings:
    """ToolUtils._ensure_all_tool_embeddings() — 向量缓存"""

    def test_creates_embeddings_for_uncached_tools(self):
        from utils.tools import ToolUtils
        tu = ToolUtils()
        tu.local_function_configs = [
            {"function": {"name": "tool_a", "description": "desc a"}},
        ]
        tu.mcp_function_configs = []
        tu.tool_embeddings_map = {}

        with patch.object(tu, '_get_embedding', return_value=[0.1] * 128):
            with patch.object(tu, '_save_embeddings_cache'):
                tu._ensure_all_tool_embeddings()

        assert "tool_a" in tu.tool_embeddings_map
        assert tu.tool_embeddings_map["tool_a"]["text"] == "tool_a: desc a"

    def test_skips_cached_tools_with_same_hash(self):
        from utils.tools import ToolUtils
        tu = ToolUtils()
        tu.local_function_configs = [
            {"function": {"name": "tool_b", "description": "desc b"}},
        ]
        tu.mcp_function_configs = []
        # 预填充缓存
        current_hash = tu._calculate_tool_hash(tu.local_function_configs[0])
        tu.tool_embeddings_map = {
            "tool_b": {"hash": current_hash, "embedding": [0.1] * 128, "text": "tool_b: desc b"},
        }

        with patch.object(tu, '_get_embedding') as mock_embed:
            tu._ensure_all_tool_embeddings()
            mock_embed.assert_not_called()

    def test_updates_cache_when_hash_changed(self):
        from utils.tools import ToolUtils
        tu = ToolUtils()
        tu.local_function_configs = [
            {"function": {"name": "tool_c", "description": "new description"}},
        ]
        tu.mcp_function_configs = []
        # 预填充旧 hash
        tu.tool_embeddings_map = {
            "tool_c": {"hash": "old_hash_value", "embedding": [0.1] * 128},
        }

        with patch.object(tu, '_get_embedding', return_value=[0.2] * 128):
            with patch.object(tu, '_save_embeddings_cache'):
                tu._ensure_all_tool_embeddings()

        assert tu.tool_embeddings_map["tool_c"]["hash"] != "old_hash_value"


# ═══════════════════════════════════════════════════════════════════════════
# TestBuildToolsText
# ═══════════════════════════════════════════════════════════════════════════


class TestBuildToolsText:
    """SolveAgent._build_tools_text() — 上下文感知筛选"""

    @staticmethod
    def _make_agent():
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test", mode="ctf", agent_options={"auto_mode": True})
        return agent

    def test_without_context_returns_all_tools(self):
        agent = self._make_agent()
        agent.function_configs = [
            {"function": {"name": "tool_x", "description": "desc x",
             "parameters": {"properties": {}, "required": []}}},
            {"function": {"name": "tool_y", "description": "desc y",
             "parameters": {"properties": {}, "required": []}}},
        ]
        text = agent._build_tools_text()
        assert "tool_x" in text
        assert "tool_y" in text

    def test_with_context_filters_by_relevance(self):
        agent = self._make_agent()
        agent.function_configs = [
            {"function": {"name": "tool_x", "description": "desc x",
             "parameters": {"properties": {}, "required": []}}},
            {"function": {"name": "tool_y", "description": "desc y",
             "parameters": {"properties": {}, "required": []}}},
        ]
        agent.tool.filter_tools_by_relevance = MagicMock(return_value=[
            {"function": {"name": "tool_x", "description": "desc x",
             "parameters": {"properties": {}, "required": []}}},
        ])
        text = agent._build_tools_text(context="scan ports")
        assert "tool_x" in text
        assert "tool_y" not in text
        agent.tool.filter_tools_by_relevance.assert_called_once()

    def test_with_explicit_configs_skips_filtering(self):
        agent = self._make_agent()
        explicit = [
            {"function": {"name": "explicit_tool", "description": "explicit",
             "parameters": {"properties": {}, "required": []}}},
        ]
        text = agent._build_tools_text(tool_configs=explicit, context="ignored")
        assert "explicit_tool" in text

    def test_formats_required_params(self):
        agent = self._make_agent()
        agent.function_configs = [
            {"function": {
                "name": "test_tool",
                "description": "测试工具",
                "parameters": {
                    "properties": {
                        "url": {"type": "string", "description": "目标URL"},
                        "port": {"type": "integer", "description": "端口号"},
                    },
                    "required": ["url"],
                },
            }},
        ]
        text = agent._build_tools_text()
        assert "url" in text
        assert "必填" in text
        assert "port" in text


# ═══════════════════════════════════════════════════════════════════════════
# TestBuildPrompt
# ═══════════════════════════════════════════════════════════════════════════


class TestBuildPrompt:
    """SolveAgent._build_prompt() — 动态 prompt 组装"""

    @staticmethod
    def _make_agent():
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test", mode="ctf", agent_options={"auto_mode": True})
        return agent

    def test_renders_template_with_vars(self):
        agent = self._make_agent()
        prompt = agent._build_prompt(
            "think_next",
            {"question": "SQL注入题目", "history_summary": "无历史",
             "tools_text": "- sqlmap: SQL注入", "skills_text": "",
             "lessons_context": "", "phase": "exploit",
             "ctf_category": "Web", "scope": "test"},
        )
        assert "SQL注入题目" in prompt
        assert "sqlmap" in prompt

    def test_build_prompt_injects_lessons_fallback(self):
        agent = self._make_agent()
        lesson_text = "## 历史教训 (Episodic Memory)\n1. 不要重复扫描"
        prompt = agent._build_prompt(
            "think_next",
            {"question": "test", "history_summary": "", "tools_text": "",
             "skills_text": "", "lessons_context": "", "phase": "recon",
             "ctf_category": "", "scope": "test"},
            lessons_context=lesson_text,
        )
        assert "不要重复扫描" in prompt

    def test_build_prompt_skips_lessons_when_already_in_template(self):
        agent = self._make_agent()
        lesson_text = "## 历史教训 (Episodic Memory)\n1. test lesson"
        prompt = agent._build_prompt(
            "think_next",
            {"question": "test", "history_summary": "", "tools_text": "",
             "skills_text": "", "lessons_context": lesson_text, "phase": "recon",
             "ctf_category": "", "scope": "test"},
            lessons_context=lesson_text,
        )
        # lessons_context 已通过模板注入，不应重复出现两次
        assert prompt.count("test lesson") == 1

    def test_build_prompt_injects_step_zero_context(self):
        agent = self._make_agent()
        agent._step_count = 2
        agent._step_zero_context = "\n## 步骤零: 先扫描端口\n"
        prompt = agent._build_prompt(
            "think_next",
            {"question": "test", "history_summary": "", "tools_text": "",
             "skills_text": "", "lessons_context": "", "phase": "recon",
             "ctf_category": "", "scope": "test"},
        )
        assert "步骤零" in prompt

    def test_build_prompt_skips_step_zero_after_step_3(self):
        agent = self._make_agent()
        agent._step_count = 5
        agent._step_zero_context = "\n## 步骤零: 先扫描端口\n"
        prompt = agent._build_prompt(
            "think_next",
            {"question": "test", "history_summary": "", "tools_text": "",
             "skills_text": "", "lessons_context": "", "phase": "recon",
             "ctf_category": "", "scope": "test"},
        )
        assert "步骤零" not in prompt

    def test_build_prompt_injects_attack_surface_in_pentest_mode(self):
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test", mode="pentest",
                           agent_options={"auto_mode": True})
        agent.attack_surface = MagicMock()
        agent.attack_surface.get_summary.return_value = "端口80: nginx, 端口22: ssh"
        prompt = agent._build_prompt(
            "think_next",
            {"question": "test", "history_summary": "", "tools_text": "",
             "skills_text": "", "lessons_context": "", "phase": "recon",
             "ctf_category": "", "scope": "test"},
        )
        assert "nginx" in prompt
        assert "ssh" in prompt


# ═══════════════════════════════════════════════════════════════════════════
# TestBuildToolContext
# ═══════════════════════════════════════════════════════════════════════════


class TestBuildToolContext:
    """SolveAgent._build_tool_context() — 工具筛选上下文"""

    def test_includes_problem_and_history(self):
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="flag在/admin目录下", mode="ctf",
                           agent_options={"auto_mode": True})
        # Mock memory.get_summary
        agent.memory = MagicMock()
        agent.memory.get_summary.return_value = "步骤1: 扫描80端口 → 发现nginx"
        ctx = agent._build_tool_context()
        assert "flag在/admin目录下" in ctx
        assert "nginx" in ctx

    def test_truncates_to_1000_chars(self):
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="A" * 600, mode="ctf",
                           agent_options={"auto_mode": True})
        agent.memory = MagicMock()
        agent.memory.get_summary.return_value = "B" * 800
        ctx = agent._build_tool_context()
        assert len(ctx) <= 1010  # ~1000 + newline


# ═══════════════════════════════════════════════════════════════════════════
# TestDynamicPromptIntegration
# ═══════════════════════════════════════════════════════════════════════════


class TestDynamicPromptIntegration:
    """集成测试 — next_instruction 使用动态工具筛选"""

    def test_next_instruction_uses_filtered_tools(self):
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test web challenge", mode="ctf",
                           agent_options={"auto_mode": True})
        # Mock LLM response
        mock_resp = MagicMock()
        mock_resp.choices = [MagicMock()]
        mock_resp.choices[0].message.content = (
            '### 当前状态\n已知信息: 无\n'
            '{"tool_calls": [{"name": "curl_request", "arguments": {"url": "http://test"}}]}'
        )
        agent.solve_llm.text_completion = MagicMock(return_value=mock_resp)
        # Mock tool.filter_tools_by_relevance
        agent.tool.filter_tools_by_relevance = MagicMock(return_value=[
            {"function": {"name": "curl_request", "description": "HTTP请求",
             "parameters": {"properties": {}, "required": []}}},
        ])
        agent.tool._dynamic_tool_map = {}
        agent.tools = {"curl_request": MagicMock()}
        agent.function_configs = [
            {"function": {"name": "curl_request", "description": "HTTP请求",
             "parameters": {"properties": {}, "required": []}}},
            {"function": {"name": "sqlmap_test", "description": "SQL注入",
             "parameters": {"properties": {}, "required": []}}},
        ]

        result = agent.next_instruction()
        assert result is not None
        agent.tool.filter_tools_by_relevance.assert_called_once()

    def test_next_instruction_fallback_still_works(self):
        """回退路径（general_next）在工具筛选后仍被正确触发。"""
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test", mode="ctf", agent_options={"auto_mode": True})
        # 第一次 LLM 调用返回无工具调用的内容
        mock_think = MagicMock()
        mock_think.choices = [MagicMock()]
        mock_think.choices[0].message.content = "只是思考，没有工具调用"

        agent.solve_llm.text_completion = MagicMock(return_value=mock_think)
        agent.tool.filter_tools_by_relevance = MagicMock(return_value=[
            {"function": {"name": "curl_request", "description": "HTTP请求",
             "parameters": {"properties": {}, "required": []}}},
        ])
        agent.tool._dynamic_tool_map = {}
        agent.tools = {"curl_request": MagicMock()}
        agent.function_configs = [
            {"function": {"name": "curl_request", "description": "HTTP请求",
             "parameters": {"properties": {}, "required": []}}},
        ]

        # Mock tool_general 避免真实工具加载
        with patch.object(agent, 'tool_general', return_value=[
            {"tool_name": "curl_request", "arguments": {"url": "http://test"}},
        ]):
            result = agent.next_instruction()
        # 回退路径被触发，tool_general 被调用
        assert result is not None
        assert result[1][0]["tool_name"] == "curl_request"
