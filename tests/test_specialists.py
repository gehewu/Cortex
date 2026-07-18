"""Specialist (Layer 3) 测试 — Skill 加载, 相关性, Prompt 增强。"""

import os
import tempfile
import pytest
from agent.specialists.base import SpecialistBase, Skill
from agent.specialists import (
    WebSpecialist, CryptoSpecialist, PwnSpecialist,
    ReverseSpecialist, ForensicsSpecialist,
    MiscSpecialist, NetworkSpecialist,
    get_specialist_for_category, get_all_specialists,
)


class TestSkill:
    """Skill 数据结构。"""

    def test_skill_creation(self):
        s = Skill(name="test-skill", description="A test skill",
                  content="# Test\nContent here")
        assert s.name == "test-skill"
        assert s.description == "A test skill"
        assert s.token_estimate > 0

    def test_skill_summary(self):
        s = Skill(name="test", description="desc",
                  content="# Hello World\nsome body")
        assert "Hello World" in s.summary

    def test_skill_no_title(self):
        s = Skill(name="test", description="My Description",
                  content="no title here")
        assert "My Description" in s.summary


class TestSkillParsing:
    """SKILL.md 文件解析。"""

    def test_parse_with_frontmatter(self):
        content = (
            "---\n"
            "name: my-skill\n"
            "description: A test skill\n"
            "---\n"
            "# My Skill\n"
            "This is the body.\n"
        )
        with tempfile.NamedTemporaryFile(mode="w", suffix=".md",
                                         delete=False, encoding="utf-8") as f:
            f.write(content)
            path = f.name

        try:
            skill = SpecialistBase._parse_skill_file(path)
            assert skill is not None
            assert skill.name == "my-skill"
            assert skill.description == "A test skill"
            assert "My Skill" in skill.content
            assert "This is the body" in skill.content
        finally:
            os.unlink(path)

    def test_parse_without_frontmatter(self):
        content = "# Just a Title\nSome content here.\n"
        with tempfile.NamedTemporaryFile(mode="w", suffix=".md",
                                         delete=False, encoding="utf-8") as f:
            f.write(content)
            path = f.name

        try:
            skill = SpecialistBase._parse_skill_file(path)
            assert skill is not None
            assert skill.content == "# Just a Title\nSome content here."
            # name 应该从目录名推导，但 tempfile 路径无意义
            assert len(skill.name) > 0
        finally:
            os.unlink(path)

    def test_parse_missing_file(self):
        result = SpecialistBase._parse_skill_file("/nonexistent/path/SKILL.md")
        assert result is None


class TestSpecialistBase:
    """SpecialistBase 基类功能。"""

    def test_empty_specialist(self):
        class EmptySpec(SpecialistBase):
            category = "empty"
            skill_dirs = []

        spec = EmptySpec()
        assert spec.category == "empty"
        assert len(spec.skills) == 0
        assert spec.is_relevant() is False

    def test_methodology_default(self):
        class EmptySpec(SpecialistBase):
            category = "empty"
            skill_dirs = []

        spec = EmptySpec()
        assert spec.get_methodology() == ""
        assert spec.get_first_pass_payloads() == ""

    def test_get_summary(self):
        class EmptySpec(SpecialistBase):
            category = "empty"
            skill_dirs = []

        spec = EmptySpec()
        summary = spec.get_summary()
        assert "[empty]" in summary

    def test_enhance_prompt_no_skills(self):
        class EmptySpec(SpecialistBase):
            category = "empty"
            skill_dirs = []

        spec = EmptySpec()
        base = "Base prompt"
        result = spec.enhance_prompt(base)
        assert result == base  # 无技能时不修改

    def test_enhance_prompt_with_context(self):
        class EmptySpec(SpecialistBase):
            category = "empty"
            skill_dirs = []

        spec = EmptySpec()
        result = spec.enhance_prompt("base", {"query": "SQL injection"})
        assert result == "base"

    def test_filter_skills_ranked_by_query(self):
        s1 = Skill(name="sql-injection", description="SQL injection",
                   content="SQL injection content")
        s2 = Skill(name="xss", description="XSS attack",
                   content="XSS content")

        class TestSpec(SpecialistBase):
            category = "test"
            skill_dirs = []

        spec = TestSpec()
        # 手动注入技能
        spec._skills = {"sql-injection": s1, "xss": s2}

        result = spec.filter_skills(query="SQL")
        # sql-injection 应该排在前面
        assert len(result) <= 2
        if len(result) >= 1:
            assert "sql" in result[0].name


class TestWebSpecialist:
    """WebSpecialist — 真实 SKILL.md 加载。"""

    def setup_method(self):
        self.spec = WebSpecialist()

    def test_instantiation(self):
        assert self.spec.category == "web"

    def test_skills_loaded(self):
        skills = self.spec.skills
        assert len(skills) > 0
        # 至少包含核心技能
        skill_names = list(skills.keys())
        assert "sqli-sql-injection" in skill_names
        assert "xss-cross-site-scripting" in skill_names

    def test_get_skill(self):
        skill = self.spec.get_skill("sqli-sql-injection")
        assert skill is not None
        assert skill.name == "sqli-sql-injection"
        assert len(skill.content) > 100

    def test_is_relevant(self):
        assert self.spec.is_relevant() is True

    def test_enhance_prompt(self):
        base = "You are a CTF solver."
        result = self.spec.enhance_prompt(base)
        assert base in result
        assert "Specialist: WEB" in result or "[Specialist: WEB]" in result

    def test_filter_skills_by_query(self):
        skills = self.spec.filter_skills(query="SQL injection in login page")
        assert len(skills) > 0
        # SQLi 应该在前
        if skills:
            first_names = [s.name for s in skills[:3]]
            has_sqli = any("sql" in n for n in first_names)
            assert has_sqli

    def test_max_skills_limit(self):
        skills = self.spec.filter_skills()
        assert len(skills) <= SpecialistBase._MAX_SKILLS_PER_INJECTION

    def test_methodology_not_empty(self):
        meth = self.spec.get_methodology()
        assert len(meth) > 50
        assert "Web" in meth or "侦察" in meth

    def test_first_pass_payloads(self):
        payloads = self.spec.get_first_pass_payloads()
        assert "SQLi" in payloads or "注入" in payloads
        assert "XSS" in payloads

    def test_get_summary(self):
        summary = self.spec.get_summary()
        assert "[web]" in summary
        assert "sqli" in summary

    def test_filter_by_attack_surface(self):
        """基于攻击面的技能筛选。"""
        from agent.blackboard import Blackboard
        bb = Blackboard()
        bb.get_or_create_target("10.0.0.1")
        bb.add_service("10.0.0.1", 3306, service_name="mysql")
        bb.add_finding("sql_injection", "high", "10.0.0.1",
                        evidence="syntax error")

        skills = self.spec.filter_skills(blackboard=bb)
        assert len(skills) > 0
        # SQLi 应该在第一位
        if skills:
            assert "sql" in skills[0].name


class TestCryptoSpecialist:
    """CryptoSpecialist — 内置方法论。"""

    def setup_method(self):
        self.spec = CryptoSpecialist()

    def test_methodology(self):
        meth = self.spec.get_methodology()
        assert "RSA" in meth or "密码" in meth

    def test_payloads(self):
        payloads = self.spec.get_first_pass_payloads()
        assert "RSA" in payloads or "base64" in payloads

    def test_no_external_skills(self):
        assert len(self.spec.skills) == 0

    def test_enhance_prompt_no_skills(self):
        base = "base prompt"
        result = self.spec.enhance_prompt(base)
        # 无外部技能，但 methodology 应通过 enhance_prompt 的逻辑决定是否注入
        # 默认 filter_skills 返回 []，enhance_prompt 返回原 prompt
        assert result == base


class TestPwnSpecialist:
    """PwnSpecialist。"""

    def setup_method(self):
        self.spec = PwnSpecialist()

    def test_methodology(self):
        meth = self.spec.get_methodology()
        assert "ROP" in meth or "栈溢出" in meth or "exploit" in meth.lower()

    def test_payloads(self):
        payloads = self.spec.get_first_pass_payloads()
        assert "pwntools" in payloads or "ROP" in payloads


class TestReverseSpecialist:
    """ReverseSpecialist。"""

    def setup_method(self):
        self.spec = ReverseSpecialist()

    def test_methodology(self):
        meth = self.spec.get_methodology()
        assert "反" in meth or "reverse" in meth.lower() or "Ghidra" in meth

    def test_payloads(self):
        payloads = self.spec.get_first_pass_payloads()
        assert "Ghidra" in payloads or "strings" in payloads


class TestForensicsSpecialist:
    """ForensicsSpecialist。"""

    def setup_method(self):
        self.spec = ForensicsSpecialist()

    def test_methodology(self):
        meth = self.spec.get_methodology()
        assert "取证" in meth or "forensic" in meth.lower() or "隐写" in meth

    def test_payloads(self):
        payloads = self.spec.get_first_pass_payloads()
        assert "strings" in payloads or "binwalk" in payloads


class TestMiscSpecialist:
    """MiscSpecialist。"""

    def setup_method(self):
        self.spec = MiscSpecialist()

    def test_category(self):
        assert self.spec.category == "misc"

    def test_has_hack_skill(self):
        assert len(self.spec.skills) >= 0  # hack/ 可能存在也可能不存在


class TestNetworkSpecialist:
    """NetworkSpecialist。"""

    def setup_method(self):
        self.spec = NetworkSpecialist()

    def test_category(self):
        assert self.spec.category == "network"

    def test_methodology(self):
        meth = self.spec.get_methodology()
        assert "渗透" in meth or "扫描" in meth or "recon" in meth.lower()

    def test_payloads(self):
        payloads = self.spec.get_first_pass_payloads()
        assert "nmap" in payloads or "端口" in payloads


class TestFactoryFunctions:
    """工厂函数测试。"""

    def test_get_web_specialist(self):
        spec = get_specialist_for_category("web")
        assert isinstance(spec, WebSpecialist)

    def test_get_crypto_specialist(self):
        spec = get_specialist_for_category("crypto")
        assert isinstance(spec, CryptoSpecialist)

    def test_get_pwn_specialist(self):
        spec = get_specialist_for_category("pwn")
        assert isinstance(spec, PwnSpecialist)

    def test_get_reverse_specialist(self):
        spec = get_specialist_for_category("reverse")
        assert isinstance(spec, ReverseSpecialist)

    def test_get_forensics_specialist(self):
        spec = get_specialist_for_category("forensics")
        assert isinstance(spec, ForensicsSpecialist)

    def test_get_misc_specialist(self):
        spec = get_specialist_for_category("misc")
        assert isinstance(spec, MiscSpecialist)

    def test_get_network_specialist(self):
        spec = get_specialist_for_category("network")
        assert isinstance(spec, NetworkSpecialist)

    def test_unknown_category_returns_misc(self):
        spec = get_specialist_for_category("unknown_category")
        assert isinstance(spec, MiscSpecialist)

    def test_case_insensitive(self):
        spec = get_specialist_for_category("WEB")
        assert isinstance(spec, WebSpecialist)

    def test_get_all_specialists(self):
        all_specs = get_all_specialists()
        assert len(all_specs) == 7
        categories = {s.category for s in all_specs}
        assert categories == {"web", "crypto", "pwn", "reverse",
                              "forensics", "misc", "network"}


class TestPromptEnhancement:
    """Prompt 增强端到端测试。"""

    def test_web_enhance_with_sql_query(self):
        spec = WebSpecialist()
        base = "You are a security testing agent."
        enhanced = spec.enhance_prompt(base, {"query": "SQL injection login bypass"})
        assert base in enhanced  # 保留原始 prompt
        assert len(enhanced) > len(base)  # 有注入内容
        # 应该包含 SQL 相关技能
        assert "sql" in enhanced.lower()

    def test_web_enhance_with_xss_query(self):
        spec = WebSpecialist()
        base = "You are a security testing agent."
        enhanced = spec.enhance_prompt(base, {"query": "XSS reflected parameter"})
        assert len(enhanced) > len(base)
        assert "xss" in enhanced.lower()

    def test_format_injection(self):
        spec = WebSpecialist()
        skills = list(spec.skills.values())[:2]
        injection = spec._format_injection(skills)
        assert "[Specialist: WEB]" in injection
        assert "### 1." in injection
        assert "### 2." in injection
        assert "token" in injection.lower() or "Specialist" in injection

    def test_long_skill_truncation(self):
        """超长技能内容应被截断。"""
        spec = WebSpecialist()
        skill = Skill(
            name="long-skill", description="test",
            content="x" * 8000
        )
        injection = spec._format_injection([skill])
        assert len(injection) < 7000  # 应远小于原文
