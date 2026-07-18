"""测试 5.2 工具自动组合 — L0 静态链 + L1 类型匹配引擎。"""
import pytest
from unittest.mock import MagicMock, patch
from dataclasses import dataclass, field
from typing import Dict, Any, List


@dataclass
class FakeToolResult:
    """模拟 utils.tool_result.ToolResult，供测试使用。"""
    tool_name: str = ""
    arguments: Dict[str, Any] = field(default_factory=dict)
    data: Dict[str, Any] = field(default_factory=dict)
    success: bool = True
    raw_output: str = ""


# ── Mock tools 工厂 ──────────────────────────────────────────────────

def _make_fake_tool(name: str, params: Dict[str, Any]) -> MagicMock:
    """制造一个带有 function_config 的假工具。"""
    t = MagicMock()
    t.function_config = {
        "type": "function",
        "function": {
            "name": name,
            "description": f"Fake {name} tool",
            "parameters": {
                "type": "object",
                "properties": params,
            },
        },
    }
    return t


def _make_mock_tools():
    """返回一组模拟真实工具的假工具字典。"""
    return {
        "network_tool": _make_fake_tool("network_tool", {
            "action": {"type": "string"},
            "url": {"type": "string"},
            "host": {"type": "string"},
            "ports": {"type": "string"},
            "hostname": {"type": "string"},
            "method": {"type": "string"},
        }),
        "web_tools": _make_fake_tool("web_tools", {
            "action": {"type": "string"},
            "url": {"type": "string"},
            "param": {"type": "string"},
            "template": {"type": "string"},
        }),
        "file_analyzer": _make_fake_tool("file_analyzer", {
            "action": {"type": "string"},
            "path": {"type": "string"},
            "pattern": {"type": "string"},
            "min_length": {"type": "integer"},
        }),
        "crypto_tools": _make_fake_tool("crypto_tools", {
            "action": {"type": "string"},
            "text": {"type": "string"},
            "params": {"type": "object"},
        }),
        "crypto_attacks": _make_fake_tool("crypto_attacks", {
            "action": {"type": "string"},
            "params": {"type": "object"},
        }),
        "codec_tool": _make_fake_tool("codec_tool", {
            "operation": {"type": "string"},
            "content": {"type": "string"},
            "format": {"type": "string"},
        }),
        "jwt_tools": _make_fake_tool("jwt_tools", {
            "action": {"type": "string"},
            "token": {"type": "string"},
            "secret": {"type": "string"},
        }),
        "exploit_templates": _make_fake_tool("exploit_templates", {
            "action": {"type": "string"},
            "template": {"type": "string"},
            "params": {"type": "object"},
        }),
        "stego_tools": _make_fake_tool("stego_tools", {
            "action": {"type": "string"},
            "path": {"type": "string"},
        }),
        "forensics_tools": _make_fake_tool("forensics_tools", {
            "action": {"type": "string"},
            "path": {"type": "string"},
            "out_dir": {"type": "string"},
        }),
        "execute_python_code": _make_fake_tool("execute_python_code", {
            "content": {"type": "string"},
        }),
        "execute_shell_command": _make_fake_tool("execute_shell_command", {
            "content": {"type": "string"},
        }),
        "binary_analysis": _make_fake_tool("binary_analysis", {
            "action": {"type": "string"},
            "path": {"type": "string"},
        }),
        "reverse_tools": _make_fake_tool("reverse_tools", {
            "action": {"type": "string"},
            "path": {"type": "string"},
        }),
        "challenge_classifier": _make_fake_tool("challenge_classifier", {
            "action": {"type": "string"},
            "description": {"type": "string"},
        }),
        "android_tools": _make_fake_tool("android_tools", {
            "action": {"type": "string"},
            "path": {"type": "string"},
        }),
    }


# ── Test: L0 静态链规则 ─────────────────────────────────────────────

class TestStaticChains:
    """测试 L0 静态 x-chains_to 规则。"""

    def test_network_dir_brute_to_web_tools(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="network_tool",
            arguments={"action": "dir_brute", "url": "http://test.com"},
            data={"found_paths": ["http://test.com/admin", "http://test.com/api"]},
        )
        suggestions = matcher.suggest(tr, tool_name="network_tool")
        tools_names = [s.tool for s in suggestions]
        assert "web_tools" in tools_names

    def test_network_port_scan_to_ssh(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="network_tool",
            arguments={"action": "port_scan", "host": "10.0.0.1"},
            data={"open_ports": ["80/tcp", "443/tcp", "22/tcp"]},
        )
        suggestions = matcher.suggest(tr, tool_name="network_tool")
        tools_names = [s.tool for s in suggestions]
        assert "execute_shell_command" in tools_names

    def test_network_http_to_web_tools(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="network_tool",
            arguments={"action": "http", "url": "http://test.com"},
            data={"status_code": 200, "server": "nginx"},
        )
        suggestions = matcher.suggest(tr, tool_name="network_tool")
        tools_names = [s.tool for s in suggestions]
        assert "web_tools" in tools_names

    def test_web_tools_vulnerable_to_exploit(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="web_tools",
            arguments={"action": "sqli_test", "url": "http://test.com?id=1"},
            data={"vulnerable": True, "vuln_type": "sqli", "dbms": "MySQL"},
        )
        suggestions = matcher.suggest(tr, tool_name="web_tools")
        tools_names = [s.tool for s in suggestions]
        assert "exploit_templates" in tools_names

    def test_file_analyzer_elf_to_binary_analysis(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="file_analyzer",
            arguments={"action": "identify", "path": "challenge.elf"},
            data={"file_type": "elf"},
        )
        suggestions = matcher.suggest(tr, tool_name="file_analyzer")
        tools_names = [s.tool for s in suggestions]
        assert "binary_analysis" in tools_names

    def test_file_analyzer_png_to_stego(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="file_analyzer",
            arguments={"action": "identify", "path": "challenge.png"},
            data={"file_type": "png"},
        )
        suggestions = matcher.suggest(tr, tool_name="file_analyzer")
        tools_names = [s.tool for s in suggestions]
        assert "stego_tools" in tools_names

    def test_file_analyzer_zip_to_self(self):
        """压缩包应建议再次使用 file_analyzer（archive_list）。"""
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="file_analyzer",
            arguments={"action": "identify", "path": "challenge.zip"},
            data={"file_type": "zip"},
        )
        suggestions = matcher.suggest(tr, tool_name="file_analyzer")
        tools_names = [s.tool for s in suggestions]
        assert "file_analyzer" in tools_names  # recursive: zip → archive_list

    def test_crypto_identify_to_crypto_attacks(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="crypto_tools",
            arguments={"action": "identify", "text": "d2VsY29tZQ=="},
            data={"cipher_type": "Base64"},
        )
        suggestions = matcher.suggest(tr, tool_name="crypto_tools")
        tools_names = [s.tool for s in suggestions]
        assert "crypto_attacks" in tools_names

    def test_codec_decode_to_crypto(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="codec_tool",
            arguments={"operation": "decode", "content": "d2VsY29tZQ=="},
            data={"decoded_text": "welcome", "encoding_type": "base64", "is_valid": True},
        )
        suggestions = matcher.suggest(tr, tool_name="codec_tool")
        tools_names = [s.tool for s in suggestions]
        assert "crypto_tools" in tools_names

    def test_jwt_vulnerable_to_exploit(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="jwt_tools",
            arguments={"action": "scan", "token": "eyJ..."},
            data={"algorithm": "HS256", "is_vulnerable": True},
        )
        suggestions = matcher.suggest(tr, tool_name="jwt_tools")
        tools_names = [s.tool for s in suggestions]
        assert "exploit_templates" in tools_names

    def test_challenge_web_to_network(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="challenge_classifier",
            arguments={"action": "classify", "description": "SQL injection in login page"},
            data={"category": "web", "subcategory": "sqli", "confidence": "high"},
        )
        suggestions = matcher.suggest(tr, tool_name="challenge_classifier")
        tools_names = [s.tool for s in suggestions]
        assert "network_tool" in tools_names

    def test_challenge_pwn_to_binary(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="challenge_classifier",
            arguments={"action": "classify"},
            data={"category": "pwn", "confidence": "high"},
        )
        suggestions = matcher.suggest(tr, tool_name="challenge_classifier")
        tools_names = [s.tool for s in suggestions]
        assert "binary_analysis" in tools_names

    def test_forensics_pcap_to_extract(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="forensics_tools",
            arguments={"action": "pcap_summary", "path": "capture.pcap"},
            data={"protocols_found": ["TCP", "HTTP", "DNS"]},
        )
        suggestions = matcher.suggest(tr, tool_name="forensics_tools")
        tools_names = [s.tool for s in suggestions]
        assert "forensics_tools" in tools_names  # pcap_summary → pcap_extract (same tool diff action)

    def test_forensics_carve_to_file_analyzer(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="forensics_tools",
            arguments={"action": "carve", "path": "dump.bin"},
            data={"files_extracted": 5},
        )
        suggestions = matcher.suggest(tr, tool_name="forensics_tools")
        tools_names = [s.tool for s in suggestions]
        assert "file_analyzer" in tools_names

    def test_exploit_generate_to_python(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="exploit_templates",
            arguments={"action": "generate", "template": "sqli_union_based"},
            data={"template_name": "sqli_union_based", "exploit_code": "import requests\n..."},
        )
        suggestions = matcher.suggest(tr, tool_name="exploit_templates")
        tools_names = [s.tool for s in suggestions]
        assert "execute_python_code" in tools_names

    def test_static_suggestions_have_correct_format(self):
        from agent.tool_chain_matcher import ToolChainMatcher, ToolSuggestion
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="network_tool",
            arguments={"action": "dir_brute", "url": "http://test.com"},
            data={"found_paths": ["/admin"]},
        )
        suggestions = matcher.suggest(tr, tool_name="network_tool")
        for s in suggestions:
            assert isinstance(s, ToolSuggestion)
            assert s.confidence > 0
            formatted = s.format_for_prompt()
            assert s.tool in formatted
            assert len(formatted) > 0
        # 至少有一个静态链建议
        static_ones = [s for s in suggestions if s.chain_type == "static"]
        assert len(static_ones) >= 1, f"Expected at least 1 static suggestion, got {[(s.tool, s.chain_type) for s in suggestions]}"


# ── Test: L1 类型匹配引擎 ────────────────────────────────────────────

class TestTypeMatch:
    """测试 L1 基于 x-returns → parameters 的类型匹配。"""

    def test_none_field_skipped(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="crypto_tools",
            arguments={"action": "identify", "text": ""},
            data={"cipher_type": None, "possible_hashes": None},
        )
        suggestions = matcher.suggest(tr, tool_name="crypto_tools")
        # L0 crypto_tools.* rules have field="cipher_type" → None values skip
        # L1 type match should also skip None values
        # Therefore no static suggestions when data fields are all None
        type_matched = [s for s in suggestions if s.chain_type == "type_match"]
        for s in type_matched:
            # L1 should not match on None fields
            assert s.field != "cipher_type", f"L1 matched on None field: {s}"
            assert s.field != "possible_hashes", f"L1 matched on None field: {s}"

    def test_empty_list_skipped(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="forensics_tools",
            arguments={"action": "pcap_summary", "path": "test.pcap"},
            data={"protocols_found": []},  # empty list
        )
        suggestions = matcher.suggest(tr, tool_name="forensics_tools")
        # L0 should work (static) but L1 should skip empty list
        for s in suggestions:
            if s.chain_type == "type_match":
                assert s.field != "protocols_found"

    def test_decoded_text_to_content_params(self):
        """解码后文本应能匹配到接受 content/text 参数的工具。"""
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="codec_tool",
            arguments={"operation": "decode"},
            data={"decoded_text": "flag{test}", "encoding_type": "base64"},
        )
        suggestions = matcher.suggest(tr, tool_name="codec_tool")
        tools_names = [s.tool for s in suggestions]
        # L0: codec_tool decode → crypto_tools
        assert "crypto_tools" in tools_names

    def test_type_tag_inference(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        assert ToolChainMatcher._type_tag(True) == "bool"
        assert ToolChainMatcher._type_tag(42) == "int"
        assert ToolChainMatcher._type_tag([]) == "list"
        assert ToolChainMatcher._type_tag("hello") == "str"

    def test_pick_best_param_exact(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        assert ToolChainMatcher._pick_best_param(["url", "path"], "url") == "url"

    def test_pick_best_param_fallback(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        assert ToolChainMatcher._pick_best_param(["host", "url"], "endpoint") == "host"

    def test_confidence_exact_match(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        conf = ToolChainMatcher._param_confidence("text", "text")
        assert conf == 0.75

    def test_confidence_synonym(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        conf = ToolChainMatcher._param_confidence("content", "decoded_text")
        assert conf == 0.65

    def test_confidence_default(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        conf = ToolChainMatcher._param_confidence("port", "server")
        assert conf == 0.5

    def test_coerce_list_single(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        result = ToolChainMatcher._coerce_value(["/admin"], "url", {})
        assert result == "/admin"

    def test_coerce_list_multi(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        result = ToolChainMatcher._coerce_value(["/admin", "/api"], "url", {})
        assert result == "/admin"  # first element

    def test_coerce_scalar(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        result = ToolChainMatcher._coerce_value(200, "status_code", {})
        assert result == 200

    def test_type_match_without_known_tool(self):
        """无已知规则的字段 + 无工具 schema → 不应报错。"""
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher()  # no tools
        tr = FakeToolResult(
            tool_name="unknown_tool",
            data={"custom_field": "some_value"},
        )
        suggestions = matcher.suggest(tr, tool_name="unknown_tool")
        assert isinstance(suggestions, list)

    def test_self_excluded_from_matches(self):
        """L1 不应推荐自身工具。"""
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="web_tools",
            arguments={"action": "recon"},
            data={"endpoints_found": ["/admin"]},
        )
        suggestions = matcher.suggest(tr, tool_name="web_tools")
        for s in suggestions:
            if s.chain_type == "type_match":
                assert s.tool != "web_tools"


# ── Test: 便捷函数 ───────────────────────────────────────────────────

class TestFormatting:
    """测试 format_chain_suggestions 等格式化函数。"""

    def test_format_empty(self):
        from agent.tool_chain_matcher import format_chain_suggestions
        assert format_chain_suggestions([]) == ""

    def test_format_single(self):
        from agent.tool_chain_matcher import ToolSuggestion, format_chain_suggestions
        s = ToolSuggestion(
            tool="web_tools", param="url", suggested_value="http://test.com",
            reason="测试推荐", chain_type="static", confidence=0.85,
        )
        result = format_chain_suggestions([s])
        assert "工具链推荐" in result
        assert "web_tools" in result
        assert "http://test.com" in result

    def test_format_multiple_sorted(self):
        from agent.tool_chain_matcher import ToolSuggestion, format_chain_suggestions
        s1 = ToolSuggestion(tool="tool_a", confidence=0.3)
        s2 = ToolSuggestion(tool="tool_b", confidence=0.9)
        result = format_chain_suggestions([s1, s2])
        assert result.index("tool_b") < result.index("tool_a")  # high confidence first

    def test_get_all_static_chains_summary(self):
        from agent.tool_chain_matcher import get_all_static_chains_summary
        summary = get_all_static_chains_summary()
        assert "network_tool" in summary
        assert "web_tools" in summary
        assert "file_analyzer" in summary
        assert "challenge_classifier" in summary


# ── Test: 最大建议数限制 ─────────────────────────────────────────────

class TestSuggestionLimit:
    """测试建议数量上限 (max 5)。"""

    def test_max_5_suggestions(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        # 构造一个触发大量建议的结果
        tr = FakeToolResult(
            tool_name="network_tool",
            arguments={"action": "http", "url": "http://test.com"},
            data={
                "status_code": 200,
                "content_length": 4096,
                "server": "nginx",
                "found_paths": ["/admin", "/api", "/login"],
                "open_ports": ["80/tcp", "443/tcp"],
                "dns_records": ["test.com"],
            },
        )
        suggestions = matcher.suggest(tr, tool_name="network_tool")
        assert len(suggestions) <= 5

    def test_reset_context(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher()
        matcher._context = matcher._context  # ensure non-None
        matcher._context.last_tool = "old_tool"
        matcher.reset_context()
        assert matcher._context.last_tool == ""


# ── Test: 边界条件 ───────────────────────────────────────────────────

class TestEdgeCases:
    """测试边界条件。"""

    def test_no_data_no_tools(self):
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher()
        tr = FakeToolResult(tool_name="", data={})
        suggestions = matcher.suggest(tr)
        assert isinstance(suggestions, list)
        assert len(suggestions) == 0

    def test_data_not_dict(self):
        """data 为非 dict 类型时不应崩溃。"""
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(tool_name="network_tool", data="not_a_dict")  # noqa - testing edge case
        suggestions = matcher.suggest(tr, tool_name="network_tool")
        assert isinstance(suggestions, list)

    def test_fake_tool_no_config(self):
        """工具没有 function_config 时 L1 应跳过。"""
        from agent.tool_chain_matcher import ToolChainMatcher
        fake_tool = MagicMock()
        del fake_tool.function_config  # triggers AttributeError
        matcher = ToolChainMatcher({"bad_tool": fake_tool})
        tr = FakeToolResult(
            tool_name="network_tool",
            data={"decoded_text": "hello"},
        )
        suggestions = matcher.suggest(tr)
        assert isinstance(suggestions, list)

    def test_empty_static_chain(self):
        """工具不在静态链表中 → 仅 L1 生效。"""
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="unknown_xyz_tool",
            data={"decoded_text": "some_base64_string"},
        )
        suggestions = matcher.suggest(tr, tool_name="unknown_xyz_tool")
        for s in suggestions:
            assert s.chain_type != "static"  # no static chain for unknown tool

    def test_suggest_with_action_from_arguments(self):
        """action 应从 ToolResult.arguments 中提取。"""
        from agent.tool_chain_matcher import ToolChainMatcher
        matcher = ToolChainMatcher(_make_mock_tools())
        tr = FakeToolResult(
            tool_name="network_tool",
            arguments={"action": "dir_brute", "url": "http://target.com"},
            data={"found_paths": ["/admin"]},
        )
        suggestions = matcher.suggest(tr)
        tools_names = [s.tool for s in suggestions]
        assert "web_tools" in tools_names


# ── Test: _STATIC_CHAINS 数据完整性 ─────────────────────────────────

class TestStaticChainsData:
    """验证 _STATIC_CHAINS 表引用的工具名与 TOOLS 一致。"""

    VALID_TOOLS = {
        "network_tool", "web_tools", "file_analyzer", "crypto_tools",
        "crypto_attacks", "codec_tool", "jwt_tools", "exploit_templates",
        "stego_tools", "forensics_tools", "binary_analysis", "reverse_tools",
        "challenge_classifier", "android_tools", "execute_python_code",
        "execute_shell_command",
    }

    def test_all_static_chain_tools_exist(self):
        from agent.tool_chain_matcher import _STATIC_CHAINS
        for tool_name, actions in _STATIC_CHAINS.items():
            assert tool_name in self.VALID_TOOLS, f"源工具 {tool_name} 不在已知道具中"
            for action, rules in actions.items():
                for rule in rules:
                    target = rule.get("tool", "")
                    assert target in self.VALID_TOOLS, (
                        f"静态链 {tool_name}[{action}] → {target} "
                        f"目标工具不在已知道具中"
                    )
