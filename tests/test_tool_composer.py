"""测试 5.2 — 工具自动组合。"""

import json
import pytest
from utils.tool_composer import (
    ToolComposer, IntentParser, Intent, ToolCall, ToolChain, ChainTemplate,
)


class TestIntentParser:
    def test_parse_sqli(self):
        intent = IntentParser.parse("测试这个 URL 的 SQL 注入漏洞 http://example.com")
        assert "sqli" in intent.techniques
        assert "example.com" in intent.targets[0]

    def test_parse_targets(self):
        intent = IntentParser.parse("扫描 192.168.1.1 的端口和服务")
        assert any("192.168.1.1" in t for t in intent.targets)

    def test_parse_xss(self):
        intent = IntentParser.parse("检测 XSS 跨站脚本攻击 http://test.com/search?q=1")
        assert "xss" in intent.techniques
        assert "http://test.com/search" in intent.targets[0]

    def test_parse_empty(self):
        intent = IntentParser.parse("")
        assert intent.goal == ""
        assert intent.targets == []

    def test_parse_port_param(self):
        intent = IntentParser.parse("扫描 10.0.0.1 的端口 port:8080")
        assert intent.params.get("port") == 8080

    def test_parse_crypto(self):
        intent = IntentParser.parse("RSA 加密破解 data.bin")
        assert "crypto" in intent.techniques


class TestToolComposer:
    def test_compose_sqli(self):
        composer = ToolComposer()
        chain = composer.compose("SQL 注入检测 http://test.com/login")
        assert len(chain.steps) > 0
        assert any("sqli_test" in s.tool_name or "sqli" in json.dumps(s.arguments).lower()
                    for s in chain.steps)

    def test_compose_with_target_override(self):
        composer = ToolComposer()
        chain = composer.compose("扫描 SQL 注入", target="http://target.com")
        assert len(chain.steps) > 0

    def test_compose_port_scan(self):
        composer = ToolComposer()
        chain = composer.compose("端口扫描 10.0.0.1")
        assert len(chain.steps) > 0

    def test_compose_empty(self):
        composer = ToolComposer()
        chain = composer.compose("")
        assert len(chain.steps) == 0 or chain.description.startswith("降级")

    def test_chain_to_commands(self):
        chain = ToolChain(
            intent=Intent(goal="test"),
            steps=[
                ToolCall(tool_name="a", arguments={"x": 1}),
                ToolCall(tool_name="b", arguments={"y": 2}),
            ],
        )
        cmds = chain.to_commands()
        assert len(cmds) == 2
        assert cmds[0]["tool_name"] == "a"

    def test_chain_validation(self):
        chain = ToolChain(
            intent=Intent(goal="test"),
            steps=[
                ToolCall(tool_name="a", arguments={}, step_id="s1", depends_on=["s2"]),
            ],
        )
        warnings = chain.validate()
        assert len(warnings) == 1

    def test_chain_to_prompt_block(self):
        chain = ToolChain(
            intent=Intent(goal="test"),
            steps=[ToolCall(tool_name="scan", arguments={"url": "http://x.com"})],
            description="测试链",
        )
        text = chain.to_prompt_block()
        assert "测试链" in text
        assert "scan" in text

    def test_get_applicable_templates(self):
        composer = ToolComposer()
        templates = composer.get_applicable_templates("XSS 漏洞检测")
        assert len(templates) >= 1

    def test_auth_bypass_chain(self):
        composer = ToolComposer()
        chain = composer.compose("认证绕过测试 http://admin.example.com/login")
        assert len(chain.steps) >= 1


