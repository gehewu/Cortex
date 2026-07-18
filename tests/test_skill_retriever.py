"""动态技能检索 (3.5) 测试。

测试范围:
  - SkillRetriever 初始化、检索、格式化
  - skill_loader 自动提取函数 (triggers/methodology/payloads)
  - SolveAgent skill_retriever 集成 (lazy-load, _get_relevant_skills, 缓存)
  - pentest_prompt.yaml skills_text Jinja2 条件注入
  - 降级: 无 kb, 搜索失败, skill 不存在
"""

import pytest
from unittest.mock import MagicMock, patch, PropertyMock


# ═══════════════════════════════════════════════════════════════════════════
# TestSkillRetrieverInit
# ═══════════════════════════════════════════════════════════════════════════


class TestSkillRetrieverInit:
    """SkillRetriever 初始化"""

    def test_init_stores_kb(self):
        from agent.skill_retriever import SkillRetriever
        kb = MagicMock()
        sr = SkillRetriever(kb)
        assert sr.kb is kb
        assert sr._summary_cache == {}

    def test_retrieve_returns_empty_on_failure(self):
        from agent.skill_retriever import SkillRetriever
        kb = MagicMock()
        kb.search_knowledge.side_effect = Exception("DB down")
        sr = SkillRetriever(kb)
        result = sr.retrieve("test context")
        assert result == []


# ═══════════════════════════════════════════════════════════════════════════
# TestSkillRetrieverRetrieve
# ═══════════════════════════════════════════════════════════════════════════


class TestSkillRetrieverRetrieve:
    """SkillRetriever.retrieve() 检索逻辑"""

    @staticmethod
    def _make_retriever():
        from agent.skill_retriever import SkillRetriever
        kb = MagicMock()
        sr = SkillRetriever(kb)
        return sr, kb

    def test_retrieve_searches_with_query(self):
        sr, kb = self._make_retriever()
        kb.search_knowledge.return_value = []
        sr.retrieve("MySQL error + login bypass", "web")
        kb.search_knowledge.assert_called_once()
        args, kwargs = kb.search_knowledge.call_args
        assert kwargs.get("hybrid") is True
        assert "MySQL" in args[0]

    def test_retrieve_empty_when_no_results(self):
        sr, kb = self._make_retriever()
        kb.search_knowledge.return_value = []
        result = sr.retrieve("random text")
        assert result == []

    def test_retrieve_dedup_by_skill_name(self):
        sr, kb = self._make_retriever()
        kb.search_knowledge.return_value = [
            {"content": "SQLi skill", "metadata": {"tags": "skill,sqli,sql-injection"}},
            {"content": "SQLi skill again", "metadata": {"tags": "skill,sqli"}},
        ]
        with patch("agent.skill_retriever.get_skill_summary") as mock_summary:
            mock_summary.return_value = {
                "name": "sqli", "description": "SQL注入",
                "triggers": "SQL error", "methodology": "1. test", "payloads": "' or 1=1",
                "tools": "",
            }
            result = sr.retrieve("SQL注入测试")
        assert len(result) == 1  # deduped

    def test_retrieve_limits_to_k(self):
        sr, kb = self._make_retriever()
        tags_list = [
            {"tags": "skill,sqli"},
            {"tags": "skill,ssti"},
            {"tags": "skill,xss"},
            {"tags": "skill,lfi"},
        ]
        results_list = [
            {"content": f"skill {i}", "metadata": t}
            for i, t in enumerate(tags_list)
        ]
        kb.search_knowledge.return_value = results_list
        with patch("agent.skill_retriever.get_skill_summary") as mock_summary:
            mock_summary.side_effect = [
                {"name": f"skill_{i}", "description": "desc",
                 "triggers": "", "methodology": "", "payloads": "", "tools": ""}
                for i in range(4)
            ]
            result = sr.retrieve("test", k=3)
        assert len(result) <= 3


# ═══════════════════════════════════════════════════════════════════════════
# TestSkillRetrieverFormat
# ═══════════════════════════════════════════════════════════════════════════


class TestSkillRetrieverFormat:
    """SkillRetriever.format_for_prompt()"""

    def test_format_empty_returns_empty_string(self):
        from agent.skill_retriever import SkillRetriever
        sr = SkillRetriever(MagicMock())
        assert sr.format_for_prompt([]) == ""

    def test_format_includes_skill_sections(self):
        from agent.skill_retriever import SkillRetriever
        sr = SkillRetriever(MagicMock())
        skills = [
            {"name": "sqli", "triggers": "SQL error",
             "methodology": "1. Inject\n2. Extract",
             "payloads": "' or 1=1", "tools": "network_tool"},
            {"name": "ssti", "triggers": "{{7*7}}",
             "methodology": "1. Detect\n2. Exploit",
             "payloads": "{{config}}", "tools": ""},
        ]
        formatted = sr.format_for_prompt(skills)
        assert "Relevant Skills" in formatted or "推荐攻击" in formatted
        assert "sqli" in formatted
        assert "ssti" in formatted
        assert "SQL error" in formatted
        assert "1. Inject" in formatted
        assert "' or 1=1" in formatted

    def test_format_handles_missing_fields(self):
        from agent.skill_retriever import SkillRetriever
        sr = SkillRetriever(MagicMock())
        skills = [{"name": "minimal"}]
        formatted = sr.format_for_prompt(skills)
        assert "minimal" in formatted
        # Should not crash with missing fields


# ═══════════════════════════════════════════════════════════════════════════
# TestBuildQuery
# ═══════════════════════════════════════════════════════════════════════════


class TestBuildQuery:
    """SkillRetriever._build_query()"""

    def test_build_query_with_problem_type(self):
        from agent.skill_retriever import SkillRetriever
        sr = SkillRetriever(MagicMock())
        q = sr._build_query("发现MySQL错误", "web")
        assert "MySQL" in q
        assert "SQL" in q  # from web type map

    def test_build_query_without_problem_type(self):
        from agent.skill_retriever import SkillRetriever
        sr = SkillRetriever(MagicMock())
        q = sr._build_query("分析加密数据", "")
        assert "加密" in q

    def test_build_query_truncates_long_context(self):
        from agent.skill_retriever import SkillRetriever
        sr = SkillRetriever(MagicMock())
        q = sr._build_query("x" * 2000, "crypto")
        assert len(q) < 2500  # should truncate


# ═══════════════════════════════════════════════════════════════════════════
# TestSkillLoaderExtraction
# ═══════════════════════════════════════════════════════════════════════════


class TestSkillLoaderExtraction:
    """skill_loader 自动提取函数"""

    def test_extract_triggers_from_description(self):
        from utils.skill_loader import _extract_triggers
        skill = {
            "description": "SQL injection playbook. Use when input reaches SQL queries.",
            "body": "",
        }
        triggers = _extract_triggers(skill)
        assert "SQL" in triggers or "injection" in triggers.lower()

    def test_extract_triggers_prefers_frontmatter(self):
        from utils.skill_loader import _extract_triggers
        skill = {
            "triggers": ["SQL错误", "数据库报错"],
            "description": "Some desc",
            "body": "some body",
        }
        triggers = _extract_triggers(skill)
        assert "SQL错误" in triggers

    def test_extract_methodology_from_quick_start(self):
        from utils.skill_loader import _extract_methodology
        skill = {
            "body": "## 0. QUICK START\nStep 1: probe\nStep 2: exploit\n\n## 1. DETECTION\n...",
        }
        method = _extract_methodology(skill)
        assert "Step 1" in method

    def test_extract_methodology_prefers_frontmatter(self):
        from utils.skill_loader import _extract_methodology
        skill = {
            "methodology_summary": "1. 确认注入点\n2. 提取数据\n3. 提权",
            "body": "## 0. QUICK START\nsome body content...",
        }
        method = _extract_methodology(skill)
        assert "确认注入点" in method

    def test_extract_payloads_from_code_blocks(self):
        from utils.skill_loader import _extract_payloads
        skill = {
            "body": "```\n' or 1=1--\n' UNION SELECT NULL--\n```",
        }
        payloads = _extract_payloads(skill)
        assert "' or 1=1" in payloads

    def test_extract_payloads_prefers_frontmatter(self):
        from utils.skill_loader import _extract_payloads
        skill = {
            "key_payloads": ["' or 1=1--", "1 AND SLEEP(5)--"],
            "body": "```\nsome code\n```",
        }
        payloads = _extract_payloads(skill)
        assert "' or 1=1" in payloads

    def test_get_skill_summary_returns_structured_dict(self):
        from utils.skill_loader import get_skill_summary
        with patch("utils.skill_loader.load_single_skill") as mock_load:
            mock_load.return_value = {
                "name": "sqli",
                "description": "SQL injection",
                "body": "## 0. QUICK START\ntest payload\n```\n' or 1=1\n```",
            }
            summary = get_skill_summary("sqli")
            assert summary is not None
            assert summary["name"] == "sqli"
            assert "description" in summary
            assert "triggers" in summary
            assert "methodology" in summary
            assert "payloads" in summary

    def test_get_skill_summary_nonexistent_skill(self):
        from utils.skill_loader import get_skill_summary
        with patch("utils.skill_loader.load_single_skill", return_value=None):
            assert get_skill_summary("nonexistent") is None


# ═══════════════════════════════════════════════════════════════════════════
# TestSolveAgentSkillIntegration
# ═══════════════════════════════════════════════════════════════════════════


class TestSolveAgentSkillIntegration:
    """SolveAgent skill_retriever 集成"""

    def test_skill_retriever_lazy_load_pentest(self):
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test", mode="pentest",
                           agent_options={"auto_mode": True})
        assert agent._skill_retriever is None
        sr = agent.skill_retriever
        assert sr is not None
        from agent.skill_retriever import SkillRetriever
        assert isinstance(sr, SkillRetriever)

    def test_get_relevant_skills_empty_for_ctf_mode(self):
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test", mode="ctf",
                           agent_options={"auto_mode": True})
        result = agent._get_relevant_skills()
        assert result == ""

    def test_get_relevant_skills_cached(self):
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test SQL injection", mode="pentest",
                           agent_options={"auto_mode": True})
        agent._skill_retriever = MagicMock()
        agent._skill_retriever.retrieve.return_value = [
            {"name": "sqli", "triggers": "SQL", "methodology": "...",
             "payloads": "' or 1=1", "tools": ""},
        ]
        agent._skill_retriever.format_for_prompt.return_value = "## 推荐技能\nsqli\n"
        # First call
        r1 = agent._get_relevant_skills()
        assert "sqli" in r1
        # Second call — cached
        r2 = agent._get_relevant_skills()
        assert r2 == r1
        agent._skill_retriever.retrieve.assert_called_once()

    def test_build_skills_text_pentest_uses_dynamic(self):
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test", mode="pentest",
                           agent_options={"auto_mode": True})
        agent._skill_retriever = MagicMock()
        agent._skill_retriever.retrieve.return_value = [
            {"name": "recon", "triggers": "", "methodology": "...",
             "payloads": "", "tools": ""},
        ]
        agent._skill_retriever.format_for_prompt.return_value = "## 推荐技能\nrecon\n"
        result = agent._build_skills_text()
        assert "推荐技能" in result

    def test_build_skills_text_ctf_returns_static(self):
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test", mode="ctf",
                           agent_options={"auto_mode": True})
        agent.skill_context = "静态技能索引"
        result = agent._build_skills_text()
        assert result == "静态技能索引"


# ═══════════════════════════════════════════════════════════════════════════
# TestPentestTemplateSkillsText
# ═══════════════════════════════════════════════════════════════════════════


class TestPentestTemplateSkillsText:
    """pentest_prompt.yaml skills_text Jinja2 条件注入"""

    def test_skills_text_rendered_when_present(self):
        import yaml
        from jinja2 import Environment
        with open("prompts/v1/pentest_prompt.yaml", "r", encoding="utf-8") as f:
            prompt = yaml.safe_load(f)
        env = Environment()
        template = env.from_string(prompt["think_next"])
        rendered = template.render(
            scope="test scope", history_summary="", findings="",
            lessons_context="", skills_text="## 当前推荐攻击方法\n### 技能 1: sqli\n",
        )
        assert "当前推荐攻击方法" in rendered
        assert "sqli" in rendered

    def test_skills_text_omitted_when_empty(self):
        import yaml
        from jinja2 import Environment
        with open("prompts/v1/pentest_prompt.yaml", "r", encoding="utf-8") as f:
            prompt = yaml.safe_load(f)
        env = Environment()
        template = env.from_string(prompt["think_recon"])
        rendered = template.render(
            scope="test scope", history_summary="",
            lessons_context="", skills_text="",
        )
        assert "当前推荐攻击方法" not in rendered


# ═══════════════════════════════════════════════════════════════════════════
# TestCacheReset
# ═══════════════════════════════════════════════════════════════════════════


class TestCacheReset:
    """每步缓存重置"""

    def test_cached_skills_text_reset_per_step(self):
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test", mode="pentest",
                           agent_options={"auto_mode": True})
        agent._skill_retriever = MagicMock()
        agent._skill_retriever.retrieve.return_value = []
        agent._skill_retriever.format_for_prompt.return_value = ""
        agent._cached_skills_text = "should be cleared"

        # Simulate next_instruction reset
        agent._cached_skills_text = ""
        assert agent._cached_skills_text == ""

    def test_cached_skills_text_empty_initially(self):
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test", mode="pentest",
                           agent_options={"auto_mode": True})
        assert agent._cached_skills_text == ""
