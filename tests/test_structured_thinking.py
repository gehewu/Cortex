"""结构化思维链注入 + 反幻觉约束 测试。

测试范围:
  - CTF think_next 模板渲染（三段式结构、反幻觉规则、输出格式）
  - Pentest think_next 模板渲染（三段式结构、METH规则、反幻觉规则）
  - Jinja2 条件注入兼容性（lessons_context、skills_text）
  - 模板变量替换正确性
"""

import pytest
from jinja2 import Environment


# ═══════════════════════════════════════════════════════════════════════════
# 辅助
# ═══════════════════════════════════════════════════════════════════════════


def _load_prompt_yaml():
    import yaml
    with open("prompts/v1/prompt.yaml", "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def _load_pentest_prompt_yaml():
    import yaml
    with open("prompts/v1/pentest_prompt.yaml", "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def _render(template_str: str, **kwargs) -> str:
    env = Environment()
    # 默认值
    defaults = {
        "question": "测试题目",
        "scope": "192.168.1.0/24",
        "history_summary": "步骤1: 扫描了80端口, 发现nginx",
        "findings": "无",
        "ctf_category": "Web",
        "tools_text": "- nmap: 端口扫描\n- curl: HTTP请求",
        "skills_text": "",
        "lessons_context": "",
        "phase": "recon",
    }
    defaults.update(kwargs)
    template = env.from_string(template_str)
    return template.render(**defaults)


# ═══════════════════════════════════════════════════════════════════════════
# TestCTFThinkNextStructure
# ═══════════════════════════════════════════════════════════════════════════


class TestCTFThinkNextStructure:
    """CTF think_next 模板 — 结构化思维链"""

    def test_renders_current_state_section(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "当前状态" in rendered
        assert "已知信息" in rendered
        assert "已排除假设" in rendered
        assert "当前最佳假设" in rendered

    def test_renders_info_gap_section(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "信息缺口" in rendered
        assert "缺少什么" in rendered

    def test_renders_next_steps_section(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "下一步" in rendered
        assert "优先级1" in rendered
        assert "优先级2" in rendered
        assert "预期结果" in rendered

    def test_sections_in_correct_order(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"])
        pos_state = rendered.index("当前状态")
        pos_gap = rendered.index("信息缺口")
        pos_next = rendered.index("下一步")
        assert pos_state < pos_gap < pos_next

    def test_renders_strategy_constraints(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "策略约束" in rendered
        assert "2次无进展则切换" in rendered


class TestCTFAntiHallucination:
    """CTF think_next 模板 — 反幻觉硬约束"""

    def test_output_rules_section_present(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "输出规则" in rendered

    def test_tool_name_must_match_list(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "工具名称必须精确匹配" in rendered

    def test_params_must_come_from_known_facts(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "参数值必须来自" in rendered
        assert "禁止编造" in rendered

    def test_no_repeat_on_empty_or_failed(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "不要重复相同操作" in rendered

    def test_flag_validation_rule(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "flag 判定" in rendered
        assert "flag{" in rendered


class TestCTFOutputFormat:
    """CTF think_next 模板 — 输出格式保持兼容"""

    def test_json_tool_calls_format_present(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "tool_calls" in rendered
        assert '"name"' in rendered
        assert '"arguments"' in rendered

    def test_tool_name_from_list_rule(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "工具名称必须从「可用工具列表」中选择" in rendered

    def test_empty_array_when_no_tools(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "空数组" in rendered


# ═══════════════════════════════════════════════════════════════════════════
# TestCTFJinja2Conditionals
# ═══════════════════════════════════════════════════════════════════════════


class TestCTFJinja2Conditionals:
    """Jinja2 条件注入兼容性"""

    def test_lessons_context_injected_when_provided(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"],
                           lessons_context="## 历史教训\n1. 不要重复扫描")
        assert "历史教训" in rendered
        assert "不要重复扫描" in rendered

    def test_no_lessons_placeholder_when_empty(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"], lessons_context="")
        assert "历史教训 (Episodic Memory)" not in rendered

    def test_skills_text_injected_when_provided(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"],
                           skills_text="### SQL注入\n触发条件: 发现SQL错误")
        assert "SQL注入" in rendered
        assert "触发条件" in rendered

    def test_no_skills_section_when_empty(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"], skills_text="")
        assert "### SQL注入" not in rendered


class TestCTFTemplateVars:
    """模板变量替换"""

    def test_question_is_rendered(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"], question="flag在/admin目录下")
        assert "flag在/admin目录下" in rendered

    def test_history_summary_is_rendered(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"],
                           history_summary="步骤1: curl http://target → 200 OK")
        assert "curl http://target" in rendered

    def test_ctf_category_is_rendered(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"], ctf_category="Reverse")
        assert "Reverse" in rendered

    def test_tools_text_is_rendered(self):
        prompt = _load_prompt_yaml()
        rendered = _render(prompt["think_next"],
                           tools_text="- sqlmap: SQL注入自动化\n- hydra: 密码爆破")
        assert "sqlmap" in rendered
        assert "hydra" in rendered


# ═══════════════════════════════════════════════════════════════════════════
# TestPentestThinkNextStructure
# ═══════════════════════════════════════════════════════════════════════════


class TestPentestThinkNextStructure:
    """Pentest think_next 模板 — 结构化思维链"""

    def test_renders_current_state_section(self):
        prompt = _load_pentest_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "当前状态" in rendered
        assert "已知信息" in rendered

    def test_renders_info_gap_section(self):
        prompt = _load_pentest_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "信息缺口" in rendered

    def test_renders_next_steps_section(self):
        prompt = _load_pentest_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "下一步" in rendered
        assert "优先级1" in rendered

    def test_sections_in_correct_order(self):
        prompt = _load_pentest_prompt_yaml()
        rendered = _render(prompt["think_next"])
        pos_state = rendered.index("当前状态")
        pos_gap = rendered.index("信息缺口")
        pos_next = rendered.index("下一步")
        assert pos_state < pos_gap < pos_next

    def test_meth_rules_present(self):
        prompt = _load_pentest_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "不放弃规则" in rendered
        assert "METH-046" in rendered
        assert "攻击链追到底规则" in rendered
        assert "METH-050" in rendered

    def test_strategy_constraints_present(self):
        prompt = _load_pentest_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "策略约束" in rendered
        assert "攻击面" in rendered


class TestPentestAntiHallucination:
    """Pentest think_next 模板 — 反幻觉硬约束"""

    def test_output_rules_section_present(self):
        prompt = _load_pentest_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "输出规则" in rendered

    def test_tool_name_must_match(self):
        prompt = _load_pentest_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "工具名称必须精确匹配" in rendered

    def test_params_no_fabrication(self):
        prompt = _load_pentest_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "禁止编造" in rendered

    def test_evidence_collection_rule(self):
        prompt = _load_pentest_prompt_yaml()
        rendered = _render(prompt["think_next"])
        assert "完整证据" in rendered


class TestPentestJinja2Conditionals:
    """Pentest Jinja2 条件注入兼容性"""

    def test_lessons_context_injected(self):
        prompt = _load_pentest_prompt_yaml()
        rendered = _render(prompt["think_next"],
                           lessons_context="## 历史教训\n1. 先扫描再攻击")
        assert "历史教训" in rendered
        assert "先扫描再攻击" in rendered

    def test_no_lessons_when_empty(self):
        prompt = _load_pentest_prompt_yaml()
        rendered = _render(prompt["think_next"], lessons_context="")
        assert "历史教训 (Episodic Memory)" not in rendered


class TestPentestTemplateVars:
    """Pentest 模板变量替换"""

    def test_scope_is_rendered(self):
        prompt = _load_pentest_prompt_yaml()
        rendered = _render(prompt["think_next"], scope="10.0.0.0/8")
        assert "10.0.0.0/8" in rendered

    def test_findings_are_rendered(self):
        prompt = _load_pentest_prompt_yaml()
        rendered = _render(prompt["think_next"], findings="发现: 端口22开放SSH弱口令")
        assert "端口22开放SSH弱口令" in rendered

    def test_history_summary_is_rendered(self):
        prompt = _load_pentest_prompt_yaml()
        rendered = _render(prompt["think_next"],
                           history_summary="步骤1: nmap扫描 → 发现80,443,22")
        assert "nmap扫描" in rendered
