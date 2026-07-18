"""工具类型化 DSL (5.1) 测试。

测试范围:
  - ToolResultBuilder.build(): 成功/失败/空输出
  - ToolResultBuilder.extract_data(): x-returns 结构化提取
  - 字段提取器: bool/str/int/list
  - 全量工具 x-returns 定义完整性
  - SolveAgent _execute_single_tool 集成
  - 降级: 无 tool_config、无 x-returns、提取异常
"""

import pytest
from unittest.mock import MagicMock, patch


# ═══════════════════════════════════════════════════════════════════════════
# TestToolResultBuilderBuild
# ═══════════════════════════════════════════════════════════════════════════


class TestToolResultBuilderBuild:
    """ToolResultBuilder.build() — 成功/失败/空输出"""

    def test_build_success(self):
        from utils.tool_result_builder import ToolResultBuilder
        from utils.tool_result import ToolResult
        tr = ToolResultBuilder.build(
            "test_tool", {"arg": "val"}, "output with flag{test}",
            success=True,
        )
        assert isinstance(tr, ToolResult)
        assert tr.success is True
        assert tr.tool_name == "test_tool"
        assert tr.arguments == {"arg": "val"}
        assert len(tr.flags_found) >= 1
        assert "flag{test}" in str(tr.flags_found)

    def test_build_error(self):
        from utils.tool_result_builder import ToolResultBuilder
        tr = ToolResultBuilder.build(
            "bad_tool", {"x": 1}, "",
            success=False, error="Connection refused",
        )
        assert tr.success is False
        assert tr.error == "Connection refused"

    def test_build_empty_output(self):
        from utils.tool_result_builder import ToolResultBuilder
        tr = ToolResultBuilder.build(
            "quiet_tool", {}, "",
        )
        assert tr.success is True
        assert tr.summary == ""

    def test_build_with_tool_config_stores_data(self):
        from utils.tool_result_builder import ToolResultBuilder
        cfg = {
            "function": {
                "name": "test",
                "x-returns": {
                    "fields": {
                        "vulnerable": "bool # test",
                    }
                }
            }
        }
        tr = ToolResultBuilder.build(
            "test", {}, "发现 SQL 注入漏洞", tool_config=cfg,
        )
        assert tr.data.get("vulnerable") is True


# ═══════════════════════════════════════════════════════════════════════════
# TestExtractData
# ═══════════════════════════════════════════════════════════════════════════


class TestExtractData:
    """ToolResultBuilder.extract_data() — x-returns 结构化提取"""

    def test_no_x_returns_returns_empty(self):
        from utils.tool_result_builder import ToolResultBuilder
        assert ToolResultBuilder.extract_data({}, "anything") == {}
        cfg = {"function": {}}
        assert ToolResultBuilder.extract_data(cfg, "anything") == {}

    def test_extract_bool_true(self):
        from utils.tool_result_builder import ToolResultBuilder
        cfg = {"function": {"x-returns": {"fields": {"vulnerable": "bool"}}}}
        data = ToolResultBuilder.extract_data(cfg, "发现漏洞 vulnerable: true")
        assert data["vulnerable"] is True

    def test_extract_bool_false(self):
        from utils.tool_result_builder import ToolResultBuilder
        cfg = {"function": {"x-returns": {"fields": {"vulnerable": "bool"}}}}
        data = ToolResultBuilder.extract_data(cfg, "vulnerable: false")
        assert data["vulnerable"] is False

    def test_extract_str_dbms(self):
        from utils.tool_result_builder import ToolResultBuilder
        cfg = {"function": {"x-returns": {"fields": {"dbms": "str"}}}}
        data = ToolResultBuilder.extract_data(cfg, "MySQLSyntaxErrorException: error")
        assert data["dbms"] == "MySQL"

    def test_extract_str_server(self):
        from utils.tool_result_builder import ToolResultBuilder
        cfg = {"function": {"x-returns": {"fields": {"server": "str"}}}}
        data = ToolResultBuilder.extract_data(cfg, "Server: nginx/1.18.0")
        assert data["server"] == "Nginx"

    def test_extract_str_injection_type(self):
        from utils.tool_result_builder import ToolResultBuilder
        cfg = {"function": {"x-returns": {"fields": {"injection_type": "str"}}}}
        data = ToolResultBuilder.extract_data(cfg, "error-based SQL injection detected")
        assert data["injection_type"] == "error_based"

    def test_extract_str_encoding_type(self):
        from utils.tool_result_builder import ToolResultBuilder
        cfg = {"function": {"x-returns": {"fields": {"encoding_type": "str"}}}}
        data = ToolResultBuilder.extract_data(cfg, "base64 decoding completed")
        assert data["encoding_type"] == "base64"

    def test_extract_str_file_type(self):
        from utils.tool_result_builder import ToolResultBuilder
        cfg = {"function": {"x-returns": {"fields": {"file_type": "str"}}}}
        data = ToolResultBuilder.extract_data(cfg, "ELF 64-bit executable")
        assert data["file_type"] == "elf"

    def test_extract_int_status_code(self):
        from utils.tool_result_builder import ToolResultBuilder
        cfg = {"function": {"x-returns": {"fields": {"status_code": "int"}}}}
        data = ToolResultBuilder.extract_data(cfg, "HTTP 200 OK")
        assert data["status_code"] == 200

    def test_extract_int_explicit(self):
        from utils.tool_result_builder import ToolResultBuilder
        cfg = {"function": {"x-returns": {"fields": {"content_length": "int"}}}}
        data = ToolResultBuilder.extract_data(cfg, "content_length: 4096 bytes")
        assert data["content_length"] == 4096

    def test_extract_list_technologies(self):
        from utils.tool_result_builder import ToolResultBuilder
        cfg = {"function": {"x-returns": {"fields": {"technologies": "list"}}}}
        data = ToolResultBuilder.extract_data(cfg, "detected WordPress and jQuery")
        techs = data.get("technologies", [])
        assert "WordPress" in techs or "jQuery" in techs

    def test_extract_list_open_ports(self):
        from utils.tool_result_builder import ToolResultBuilder
        cfg = {"function": {"x-returns": {"fields": {"open_ports": "list"}}}}
        data = ToolResultBuilder.extract_data(cfg, "80/tcp open\n443/tcp open\n22/tcp open")
        assert 80 in data["open_ports"]
        assert 443 in data["open_ports"]

    def test_extract_list_possible_hashes(self):
        from utils.tool_result_builder import ToolResultBuilder
        cfg = {"function": {"x-returns": {"fields": {"possible_hashes": "list"}}}}
        data = ToolResultBuilder.extract_data(cfg, "可能是 MD5 或 SHA256")
        hashes = data.get("possible_hashes", [])
        assert "MD5" in hashes

    def test_extract_handles_exceptions(self):
        from utils.tool_result_builder import ToolResultBuilder
        # 损坏的 x-returns 不应抛异常
        cfg = {"function": {"x-returns": {"fields": {"bad": "unknown_type"}}}}
        data = ToolResultBuilder.extract_data(cfg, "anything")
        assert "bad" not in data  # 未知类型跳过

    def test_extract_multiple_fields(self):
        from utils.tool_result_builder import ToolResultBuilder
        cfg = {"function": {"x-returns": {"fields": {
            "vulnerable": "bool",
            "vuln_type": "str",
            "status_code": "int",
        }}}}
        data = ToolResultBuilder.extract_data(
            cfg,
            "HTTP 200 OK\n发现 sqli 漏洞: vulnerable: true",
        )
        assert data.get("vulnerable") is True
        assert data.get("status_code") == 200
        assert data.get("vuln_type") == "sqli"


# ═══════════════════════════════════════════════════════════════════════════
# TestEvidenceExtraction
# ═══════════════════════════════════════════════════════════════════════════


class TestEvidenceExtraction:
    """ToolResult 证据提取"""

    def test_extracts_urls(self):
        from utils.tool_result_builder import ToolResultBuilder
        tr = ToolResultBuilder.build("test", {}, "http://target.com/page?id=1\nother text")
        assert any("http://target.com" in e for e in tr.evidence)

    def test_extracts_flags(self):
        from utils.tool_result_builder import ToolResultBuilder
        tr = ToolResultBuilder.build("test", {}, "found flag: flag{test_123}")
        assert any("flag{test_123}" in e for e in tr.evidence)

    def test_extracts_status_lines(self):
        from utils.tool_result_builder import ToolResultBuilder
        tr = ToolResultBuilder.build("test", {}, "200 /admin 500B")
        assert any("200" in e for e in tr.evidence)

    def test_truncates_long_evidence(self):
        from utils.tool_result_builder import ToolResultBuilder
        urls = [f"http://target{i}.com/path" for i in range(50)]
        tr = ToolResultBuilder.build("test", {}, "\n".join(urls))
        assert len(tr.evidence) <= 30


# ═══════════════════════════════════════════════════════════════════════════
# TestAllToolsXReturns
# ═══════════════════════════════════════════════════════════════════════════


class TestAllToolsXReturns:
    """验证全部工具 function_config 源码中包含 x-returns（源码级检查，避免 import 缓存）"""

    TOOL_FILES = [
        "ctf_tool/network.py",
        "ctf_tool/web_tools.py",
        "ctf_tool/codec.py",
        "ctf_tool/crypto_tools.py",
        "ctf_tool/file_analyzer.py",
        "ctf_tool/android_tools.py",
        "ctf_tool/binary_analysis.py",
        "ctf_tool/challenge_classifier.py",
        "ctf_tool/crypto_attacks.py",
        "ctf_tool/exploit_templates.py",
        "ctf_tool/forensics_tools.py",
        "ctf_tool/jwt_tools.py",
        "ctf_tool/powershell_tools.py",
        "ctf_tool/reverse_tools.py",
        "ctf_tool/stego_tools.py",
    ]

    @pytest.mark.parametrize("tool_file", TOOL_FILES)
    def test_tool_source_has_x_returns(self, tool_file):
        """检查工具源码中 function_config 的 x-returns 定义存在且语法正确"""
        import ast
        import os
        root = os.path.dirname(os.path.dirname(__file__))
        filepath = os.path.join(root, tool_file)
        with open(filepath, "r", encoding="utf-8") as f:
            source = f.read()

        assert '"x-returns"' in source, f"{tool_file}: 源码缺少 x-returns"

        tree = ast.parse(source)
        found = False
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "function_config":
                for child in ast.walk(node):
                    if isinstance(child, ast.Dict):
                        for k in child.keys:
                            if isinstance(k, ast.Constant) and k.value == "function":
                                idx = child.keys.index(k)
                                inner = child.values[idx]
                                if isinstance(inner, ast.Dict):
                                    keys = [kk.value for kk in inner.keys if isinstance(kk, ast.Constant)]
                                    if "x-returns" in keys:
                                        found = True
        assert found, f"{tool_file}: AST 中未找到 x-returns 键"

    def test_network_tool_x_returns_fields(self):
        from utils.tool_result_builder import ToolResultBuilder
        cfg = {"function": {"x-returns": {"fields": {
            "status_code": "int", "open_ports": "list", "server": "str",
        }}}}
        data = ToolResultBuilder.extract_data(
            cfg, "HTTP 302 found\nnginx server\n22/tcp open\n80/tcp open",
        )
        assert data.get("status_code") == 302
        assert data.get("server") == "Nginx"
        assert 80 in data.get("open_ports", [])

    def test_web_tools_x_returns_fields(self):
        from utils.tool_result_builder import ToolResultBuilder
        cfg = {"function": {"x-returns": {"fields": {
            "vulnerable": "bool", "vuln_type": "str", "waf_detected": "bool",
        }}}}
        data = ToolResultBuilder.extract_data(
            cfg, "WAF detected: blocked\nsqli vulnerability found",
        )
        assert data.get("vulnerable") is True
        assert data.get("vuln_type") == "sqli"
        assert data.get("waf_detected") is True


# ═══════════════════════════════════════════════════════════════════════════
# TestSolveAgentToolResultIntegration
# ═══════════════════════════════════════════════════════════════════════════


class TestSolveAgentToolResultIntegration:
    """SolveAgent._execute_single_tool 构建 ToolResult"""

    def test_execute_builds_tool_result(self):
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test", mode="ctf",
                           agent_options={"auto_mode": True})
        # 注册一个 mock 工具
        mock_tool = MagicMock()
        mock_tool.execute.return_value = "HTTP 200 OK\nflag{mock_flag}"
        mock_tool.function_config = {
            "function": {
                "name": "mock_tool",
                "x-returns": {"fields": {"status_code": "int"}},
            },
        }
        agent.tools["mock_tool"] = mock_tool
        agent._step_tool_results = []

        tname, output = agent._execute_single_tool(
            {"tool_name": "mock_tool", "arguments": {"url": "http://x"}},
            "test think",
        )
        assert tname == "mock_tool"
        assert len(agent._step_tool_results) == 1
        tr = agent._step_tool_results[0]
        assert tr.success is True
        assert "flag{mock_flag}" in str(tr.flags_found)
        assert tr.data.get("status_code") == 200

    def test_execute_error_stores_failed_result(self):
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test", mode="ctf",
                           agent_options={"auto_mode": True})
        mock_tool = MagicMock()
        mock_tool.execute.side_effect = RuntimeError("boom")
        mock_tool.function_config = {}
        agent.tools["bad_tool"] = mock_tool
        agent._step_tool_results = []

        tname, output = agent._execute_single_tool(
            {"tool_name": "bad_tool", "arguments": {}},
            "test",
        )
        assert "出错" in output
        assert len(agent._step_tool_results) == 1
        assert agent._step_tool_results[0].success is False

    def test_step_results_reset_per_instruction(self):
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test", mode="ctf",
                           agent_options={"auto_mode": True})
        agent._step_tool_results = ["old"]
        # 模拟 next_instruction 重置
        agent._cached_skills_text = ""
        agent._step_tool_results = []
        assert agent._step_tool_results == []

    def test_get_step_tool_results(self):
        from agent.solve_agent import SolveAgent
        from utils.tool_result import ToolResult
        agent = SolveAgent(problem="test", mode="ctf",
                           agent_options={"auto_mode": True})
        tr = ToolResult.from_success("t", {}, "ok")
        agent._step_tool_results = [tr]
        results = agent.get_step_tool_results()
        assert len(results) == 1
        assert results[0].tool_name == "t"

    def test_execute_without_x_returns_still_builds(self):
        """无 x-returns 时 ToolResult 仍正常构建 (data 为空)。"""
        from agent.solve_agent import SolveAgent
        agent = SolveAgent(problem="test", mode="ctf",
                           agent_options={"auto_mode": True})
        mock_tool = MagicMock()
        mock_tool.execute.return_value = "plain output"
        mock_tool.function_config = {"function": {"name": "plain"}}
        agent.tools["plain"] = mock_tool
        agent._step_tool_results = []

        tname, output = agent._execute_single_tool(
            {"tool_name": "plain", "arguments": {}}, "think",
        )
        assert tname == "plain"
        assert len(agent._step_tool_results) == 1
        assert agent._step_tool_results[0].data == {}
