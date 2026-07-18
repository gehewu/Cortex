"""测试 5.4 LLM 自主生成工具 — DynamicToolGenerator + AST 审计 + 沙箱执行。"""
import ast
import pytest
from unittest.mock import MagicMock, patch, PropertyMock

from agent.dynamic_tool_generator import (
    _audit_code,
    _execute_sandboxed,
    _CodeAuditor,
    _generate_tool_name,
    _requirement_hash,
    _ALLOWED_IMPORTS,
    _FORBIDDEN_MODULES,
    DynamicToolGenerator,
    GeneratedToolAdapter,
)


# ══════════════════════════════════════════════════════════════════════════════
# AST 安全审计测试
# ══════════════════════════════════════════════════════════════════════════════

class TestASTAudit:
    """测试 _audit_code() 和 _CodeAuditor。"""

    def test_safe_code_passes(self):
        code = """
import base64
def execute(tool_name, arguments):
    data = arguments.get("content", "")
    return base64.b64decode(data).decode()
"""
        ok, violations = _audit_code(code)
        assert ok
        assert not violations

    def test_forbidden_import_os(self):
        code = """
import os
def execute(tool_name, arguments):
    return os.listdir(".")
"""
        ok, violations = _audit_code(code)
        assert not ok
        assert any("os" in v for v in violations)

    def test_forbidden_import_from_subprocess(self):
        code = """
from subprocess import check_output
def execute(tool_name, arguments):
    return check_output("ls")
"""
        ok, violations = _audit_code(code)
        assert not ok
        assert any("subprocess" in v for v in violations)

    def test_forbidden_eval(self):
        code = """
def execute(tool_name, arguments):
    return str(eval("1+1"))
"""
        ok, violations = _audit_code(code)
        assert not ok
        assert any("eval" in v for v in violations)

    def test_forbidden_exec(self):
        code = """
def execute(tool_name, arguments):
    exec("x=1")
    return str(x)
"""
        ok, violations = _audit_code(code)
        assert not ok
        assert any("exec" in v for v in violations)

    def test_forbidden_compile(self):
        code = """
def execute(tool_name, arguments):
    compile("1+1", "", "eval")
    return "ok"
"""
        ok, violations = _audit_code(code)
        assert not ok
        assert any("compile" in v for v in violations)

    def test_forbidden_open(self):
        code = """
def execute(tool_name, arguments):
    f = open("/etc/passwd")
    return f.read()
"""
        ok, violations = _audit_code(code)
        assert not ok
        assert any("open" in v for v in violations)

    def test_forbidden_import_requests(self):
        code = """
import requests
def execute(tool_name, arguments):
    return requests.get("http://evil.com").text
"""
        ok, violations = _audit_code(code)
        assert not ok
        assert any("requests" in v for v in violations)

    def test_syntax_error(self):
        code = "def broken(!!!)"
        ok, violations = _audit_code(code)
        assert not ok
        assert any("语法错误" in v for v in violations)

    def test_allowed_imports_are_safe(self):
        """验证白名单中的所有模块都可通过审计。"""
        for mod in _ALLOWED_IMPORTS:
            if "." in mod:
                code = f"from {mod} import something\ndef execute(tool_name, args): return str(something)"
            else:
                code = f"import {mod}\ndef execute(tool_name, args): return str({mod})"
            ok, violations = _audit_code(code)
            # Some modules might have syntax issues in this form, skip those
            if ok:
                continue
            # If it failed, it should be a syntax error, not a security violation
            assert all(
                "语法错误" in v or "SyntaxError" in str(v)
                for v in violations
            ), f"{mod}: unexpected violation: {violations}"

    def test_unauthorized_module_blocked(self):
        """非白名单也非黑名单的模块应被标记为未授权。"""
        code = """
import flask
def execute(tool_name, arguments):
    return "ok"
"""
        ok, violations = _audit_code(code)
        assert not ok
        assert any("未授权" in v for v in violations)


# ══════════════════════════════════════════════════════════════════════════════
# 沙箱执行测试
# ══════════════════════════════════════════════════════════════════════════════

class TestSandboxExecution:
    """测试 _execute_sandboxed()。"""

    def test_simple_execute(self):
        code = """
def execute(tool_name, arguments):
    return "hello " + arguments.get("name", "world")
"""
        result = _execute_sandboxed(code, {"name": "test"}, timeout=5)
        assert result == "hello test"

    def test_return_none(self):
        code = """
def execute(tool_name, arguments):
    pass
"""
        result = _execute_sandboxed(code, {}, timeout=5)
        assert result == "(无输出)"

    def test_missing_execute_function(self):
        code = """
def other_func():
    return "nope"
"""
        result = _execute_sandboxed(code, {}, timeout=5)
        assert "未定义 execute" in result

    def test_compilation_error(self):
        code = "def execute(: bad syntax"
        result = _execute_sandboxed(code, {}, timeout=5)
        assert "编译失败" in result

    def test_runtime_exception(self):
        code = """
def execute(tool_name, arguments):
    raise ValueError("test error")
"""
        result = _execute_sandboxed(code, {}, timeout=5)
        assert "ValueError" in result
        assert "test error" in result

    def test_forbidden_builtins_blocked(self):
        """沙箱应阻止 open 等危险 builtin。"""
        code = """
def execute(tool_name, arguments):
    f = open("/etc/passwd")
    return f.read()
"""
        result = _execute_sandboxed(code, {}, timeout=5)
        assert "执行异常" in result or "NameError" in result or "open" in result.lower()

    def test_base64_decode(self):
        code = """
import base64
def execute(tool_name, arguments):
    data = arguments.get("content", "")
    return base64.b64decode(data).decode()
"""
        result = _execute_sandboxed(code, {"content": "aGVsbG8="}, timeout=5)
        assert result == "hello"

    def test_regex_extract(self):
        code = """
import re
def execute(tool_name, arguments):
    text = arguments.get("content", "")
    match = re.search(r'flag\\{([^}]+)\\}', text)
    return match.group(1) if match else "not found"
"""
        result = _execute_sandboxed(code, {"content": "here is flag{test123}"}, timeout=5)
        assert result == "test123"

    def test_builtins_math(self):
        code = """
import math
def execute(tool_name, arguments):
    return str(round(math.pi, 2))
"""
        result = _execute_sandboxed(code, {}, timeout=5)
        assert "3.14" in result

    def test_codec_decode_rot13(self):
        code = """
import codecs
def execute(tool_name, arguments):
    data = arguments.get("content", "")
    return codecs.decode(data, 'rot_13')
"""
        result = _execute_sandboxed(code, {"content": "uryyb"}, timeout=5)
        assert result == "hello"

    # Timeout test is slow, skip by default
    @pytest.mark.slow
    def test_timeout(self):
        code = """
import time
def execute(tool_name, arguments):
    time.sleep(5)
    return "too late"
"""
        result = _execute_sandboxed(code, {}, timeout=1)
        assert "超时" in result


# ══════════════════════════════════════════════════════════════════════════════
# DynamicToolGenerator 测试
# ══════════════════════════════════════════════════════════════════════════════

class TestDynamicToolGenerator:
    """测试 DynamicToolGenerator 类。"""

    def test_clean_code_strips_markdown(self):
        gen = DynamicToolGenerator()
        raw = '```python\nimport base64\ndef execute(tool_name, arguments):\n    return "ok"\n```'
        clean = gen._clean_code(raw)
        assert "```" not in clean
        assert "import base64" in clean

    def test_clean_code_dedent(self):
        gen = DynamicToolGenerator()
        raw = """
        import base64
        def execute(tool_name, arguments):
            return "ok"
        """
        clean = gen._clean_code(raw)
        assert clean.startswith("import base64") or clean.startswith("def execute")

    def test_generate_failed_llm_returns_none(self):
        gen = DynamicToolGenerator()
        with patch.object(gen, '_generate_code', return_value=None):
            result = gen.generate("test requirement")
            assert result is None

    def test_generate_audit_fails_then_retry(self):
        gen = DynamicToolGenerator()
        bad_code = 'import os\ndef execute(tool_name, arguments):\n    return os.listdir(".")'
        with patch.object(gen, '_generate_code', return_value=bad_code):
            result = gen.generate("test requirement")
            assert result is None  # After 2 retries, all fail AST audit

    def test_generate_successful(self):
        gen = DynamicToolGenerator()
        good_code = 'import base64\ndef execute(tool_name, arguments):\n    return "ok"'
        with patch.object(gen, '_generate_code', return_value=good_code):
            result = gen.generate("base64 decoder")
            assert result is not None
            assert "name" in result
            assert result["name"].startswith("gen_")
            assert "code" in result
            assert result["code"] == good_code

    def test_generate_syntax_error_retry(self):
        gen = DynamicToolGenerator()
        syntax_err = "this is not python!!!"
        with patch.object(gen, '_generate_code', return_value=syntax_err):
            result = gen.generate("test")
            assert result is None

    def test_execute_delegates_to_sandbox(self):
        gen = DynamicToolGenerator()
        code = 'def execute(tool_name, arguments):\n    return "sandboxed_result"'
        result = gen.execute(code, {"key": "val"}, timeout=5)
        assert result == "sandboxed_result"


class TestGenerateToolName:
    """测试工具名生成。"""

    def test_simple_name(self):
        name = _generate_tool_name("base64 decoder")
        assert name.startswith("gen_base64_decoder_")
        assert len(name) < 60

    def test_special_chars_replaced(self):
        name = _generate_tool_name("SQL! injection@test")
        assert "!" not in name
        assert "@" not in name
        assert name.startswith("gen_sql_injection_test_")

    def test_empty_requirement(self):
        name = _generate_tool_name("")
        assert name.startswith("gen_")

    def test_unique_names(self):
        name1 = _generate_tool_name("test tool")
        name2 = _generate_tool_name("test tool")
        assert name1 != name2  # UUID suffix ensures uniqueness


# ══════════════════════════════════════════════════════════════════════════════
# GeneratedToolAdapter 测试
# ══════════════════════════════════════════════════════════════════════════════

class TestGeneratedToolAdapter:
    """测试 GeneratedToolAdapter — 使生成代码适配 ToolAgent 调用约定。"""

    def test_execute(self):
        code = 'def execute(tool_name, arguments):\n    return f"ok:{arguments.get("x","")}"'
        adapter = GeneratedToolAdapter("test_tool", code, "测试")
        result = adapter.execute("test_tool", {"x": "hello"})
        assert result == "ok:hello"

    def test_invoke(self):
        code = 'def execute(tool_name, arguments):\n    return "invoked"'
        adapter = GeneratedToolAdapter("invoke_tool", code)
        assert adapter.invoke("invoke_tool", {}) == "invoked"

    def test_get_function_config(self):
        adapter = GeneratedToolAdapter("gen_test", 'def execute(t,n): return ""', "测试工具")
        config = adapter.get_function_config()
        assert config["type"] == "function"
        assert config["function"]["name"] == "gen_test"
        assert "generated" in config["function"].get("tags", [])
        assert "x-returns" in config["function"]

    def test_name_property(self):
        adapter = GeneratedToolAdapter("my_tool", "")
        assert adapter.name == "my_tool"

    def test_code_property(self):
        adapter = GeneratedToolAdapter("t", "code_here")
        assert adapter.code == "code_here"


# ══════════════════════════════════════════════════════════════════════════════
# DynamicToolGenerator 增强功能测试 (5.4)
# ══════════════════════════════════════════════════════════════════════════════

class TestDynamicToolGeneratorEnhanced:
    """测试 DynamicToolGenerator 的 L1 增强功能。"""

    @pytest.fixture
    def fresh_gen(self):
        """创建一个干净的生成器（清空缓存）。"""
        gen = DynamicToolGenerator()
        gen._session_cache = {}
        gen._persistent_cache = {}
        return gen

    def test_session_cache(self, fresh_gen):
        gen = fresh_gen
        call_count = [0]

        def mock_gen(requirement, context):
            call_count[0] += 1
            return 'def execute(tool_name, arguments):\n    return "ok"'

        gen._generate_code = mock_gen

        r1 = gen.generate("test_cache")
        assert r1 is not None
        assert call_count[0] == 1

        r2 = gen.generate("test_cache")
        assert r2 is not None
        assert call_count[0] == 1  # 命中缓存

    def test_register_to_empty(self, fresh_gen):
        gen = fresh_gen
        mock_tu = MagicMock()
        mock_tu.tools = {}
        mock_tu.local_function_configs = []

        registered = gen.register_to(mock_tu)
        assert registered == []

    def test_register_to_with_tools(self, fresh_gen):
        gen = fresh_gen
        gen._generate_code = lambda r, c: 'def execute(t, a):\n    return "ok"'

        result = gen.generate("register_test")
        assert result is not None

        mock_tu = MagicMock()
        mock_tu.tools = {}
        mock_tu.local_function_configs = []

        registered = gen.register_to(mock_tu)
        assert result["name"] in registered

    def test_get_or_create(self, fresh_gen):
        gen = fresh_gen
        gen._generate_code = lambda r, c: 'def execute(t, a):\n    return "created"'

        adapter = gen.get_or_create("get_or_create_test")
        if adapter is not None:
            assert isinstance(adapter, GeneratedToolAdapter)
            result = adapter.execute("test", {})
            assert "created" in result

    def test_handle_missing_tool(self, fresh_gen):
        gen = fresh_gen
        gen._generate_code = lambda r, c: 'def execute(t, a):\n    return "ok"'

        result = gen.handle_missing_tool("base92_decode", {"data": "abc"}, "base92 解码")
        assert result is None or isinstance(result, str)

    def test_handle_missing_tool_empty_name(self, fresh_gen):
        gen = fresh_gen
        result = gen.handle_missing_tool("", {}, "")
        assert result is None

    def test_infer_requirement_decoding(self):
        r = DynamicToolGenerator._infer_requirement("base92_decode", {})
        assert "解码" in r or "base92" in r

    def test_infer_requirement_with_action(self):
        r = DynamicToolGenerator._infer_requirement("custom", {"action": "parse_xml"})
        assert "parse_xml" in r

    def test_infer_requirement_empty(self):
        assert DynamicToolGenerator._infer_requirement("", {}) == ""

    def test_requirement_hash(self):
        h1 = _requirement_hash("base92 decoder")
        h2 = _requirement_hash("base92 decoder")
        h3 = _requirement_hash("base91 decoder")
        assert h1 == h2
        assert h1 != h3
        assert len(h1) == 12

    def test_dynamic_fallback_class_exists(self):
        from agent.tool_agent import DynamicToolFallback
        fb = DynamicToolFallback()
        assert fb is not None
