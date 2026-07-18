"""测试 5.3 工具输出结构化 — ToolResultFormatter + 增强证据提取。"""
import pytest
from utils.tool_result import ToolResult
from utils.tool_result_builder import (
    ToolResultFormatter,
    _extract_evidence_v2,
    _has_flag,
    _has_port_service,
)


class TestToolResultFormatter:
    """测试 ToolResultFormatter.format_for_llm()."""

    def test_empty_result_returns_empty(self):
        tr = ToolResult(success=True, tool_name="test", arguments={})
        result = ToolResultFormatter.format_for_llm(tr)
        assert result == ""

    def test_data_only(self):
        tr = ToolResult.from_success(
            "test", {"url": "http://x"}, "output",
            data={"status_code": 200, "server": "nginx"},
        )
        result = ToolResultFormatter.format_for_llm(tr)
        assert "[结构化数据]" in result
        assert "status_code: 200" in result
        assert "server: nginx" in result

    def test_data_bool(self):
        tr = ToolResult.from_success(
            "test", {}, "output",
            data={"is_vulnerable": True, "is_safe": False},
        )
        result = ToolResultFormatter.format_for_llm(tr)
        assert "是" in result  # True → 是
        assert "否" in result  # False → 否

    def test_data_list_with_truncation(self):
        tr = ToolResult.from_success(
            "test", {}, "output",
            data={"ports": [80, 443, 8080, 8443, 9090, 3000, 4000, 9090, 9443, 10000, 8443, 27017]},
        )
        result = ToolResultFormatter.format_for_llm(tr)
        assert "(+2项)" in result  # 12 items, show 10, truncation note

    def test_data_list_short_no_truncation(self):
        tr = ToolResult.from_success(
            "test", {}, "output",
            data={"ports": [80, 443]},
        )
        result = ToolResultFormatter.format_for_llm(tr)
        assert "(+2项)" not in result
        assert "(+0项)" not in result

    def test_data_none_skipped(self):
        tr = ToolResult.from_success(
            "test", {}, "output",
            data={"found": None, "status": "ok"},
        )
        result = ToolResultFormatter.format_for_llm(tr)
        assert "found" not in result
        assert "status: ok" in result

    def test_evidence_with_tags(self):
        tr = ToolResult.from_success(
            "test", {}, "output",
            evidence=[
                "flag{test_flag_here}",
                "eyJhbGciOiJIUzI1NiJ9.abc.xyz",
                "http://target.com/admin",
                "nginx/1.18.0 (Ubuntu)",
            ],
        )
        result = ToolResultFormatter.format_for_llm(tr)
        assert "[FLAG]" in result
        assert "[JWT]" in result or "[TOKEN]" in result
        assert "[URL]" in result
        assert "[VER]" in result

    def test_evidence_truncated_to_10(self):
        tr = ToolResult.from_success(
            "test", {}, "output",
            evidence=[f"evidence {i}" for i in range(15)],
        )
        result = ToolResultFormatter.format_for_llm(tr)
        assert "evidence 9" in result
        assert "evidence 10" not in result  # only first 10

    def test_flags_found(self):
        tr = ToolResult.from_success(
            "test", {}, "output",
            flags_found=["flag{abc123}"],
        )
        result = ToolResultFormatter.format_for_llm(tr)
        assert "[Flag检测]" in result
        assert "flag{abc123}" in result

    def test_error_when_failed(self):
        tr = ToolResult.from_error("test", {}, "连接超时")
        result = ToolResultFormatter.format_for_llm(tr)
        assert "[警告]" in result
        assert "连接超时" in result

    def test_all_sections_combined(self):
        tr = ToolResult.from_success(
            "test", {"url": "http://x"}, "output",
            data={"status_code": 200, "vulnerable": True},
            evidence=["flag{found}", "http://x/admin"],
            flags_found=["flag{found}"],
        )
        result = ToolResultFormatter.format_for_llm(tr)
        assert "[结构化数据]" in result
        assert "[关键证据]" in result
        assert "[Flag检测]" in result
        # Sections appear in order
        data_pos = result.index("[结构化数据]")
        ev_pos = result.index("[关键证据]")
        flag_pos = result.index("[Flag检测]")
        assert data_pos < ev_pos < flag_pos

    def test_format_evidence_only(self):
        tr = ToolResult.from_success(
            "test", {}, "output",
            evidence=["flag{test}", "http://a/b"],
            flags_found=["flag{test}"],
        )
        result = ToolResultFormatter.format_evidence_only(tr)
        assert "[证据]" in result
        assert "[Flag]" in result
        assert "flag{test}" in result

    def test_format_evidence_only_empty(self):
        tr = ToolResult(success=True, tool_name="test", arguments={})
        assert ToolResultFormatter.format_evidence_only(tr) == ""


class TestEvidenceTags:
    """测试证据标签分类。"""

    def test_flag_tag(self):
        from utils.tool_result_builder import _evidence_tag
        assert _evidence_tag("flag{abc} found") == "FLAG"
        assert _evidence_tag("ctf{xyz}") == "FLAG"

    def test_jwt_tag(self):
        from utils.tool_result_builder import _evidence_tag
        assert _evidence_tag("eyJhbGciOiJIUzI1NiJ9.abc.def") == "JWT"

    def test_token_tag(self):
        from utils.tool_result_builder import _evidence_tag
        assert _evidence_tag("Bearer token: xyz") == "TOKEN"
        assert _evidence_tag("jwt value here") == "TOKEN"

    def test_cred_tag(self):
        from utils.tool_result_builder import _evidence_tag
        assert _evidence_tag("password: admin123") == "CRED"
        assert _evidence_tag("api_key=sk-abc") == "CRED"

    def test_url_tag(self):
        from utils.tool_result_builder import _evidence_tag
        assert _evidence_tag("http://example.com/path") == "URL"

    def test_ver_tag(self):
        from utils.tool_result_builder import _evidence_tag
        assert _evidence_tag("nginx/1.18.0") == "VER"
        assert _evidence_tag("PHP/7.4.3") == "VER"

    def test_port_tag(self):
        from utils.tool_result_builder import _evidence_tag
        assert _evidence_tag("80/tcp open") == "PORT"

    def test_err_tag(self):
        from utils.tool_result_builder import _evidence_tag
        assert _evidence_tag("Traceback (most recent call last)") == "ERR"
        assert _evidence_tag("Fatal error: out of memory") == "ERR"

    def test_fallback_tag(self):
        from utils.tool_result_builder import _evidence_tag
        assert _evidence_tag("some random info line") == "INFO"


class TestEvidenceV2:
    """测试增强版证据提取。"""

    def test_flag(self):
        result = _extract_evidence_v2("found flag{test123} in output")
        assert any("flag{test123}" in e for e in result)

    def test_http_url(self):
        result = _extract_evidence_v2("http://target.com/admin")
        assert any("http://target.com/admin" in e for e in result)

    def test_jwt_token(self):
        result = _extract_evidence_v2(
            "some text\neyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.abc\nmore text"
        )
        assert any("eyJhbGci" in e for e in result)

    def test_credential_line(self):
        result = _extract_evidence_v2("password: admin123")
        assert any("password" in e for e in result)

    def test_version_line(self):
        result = _extract_evidence_v2("Server: nginx/1.18.0")
        assert any("nginx/1.18.0" in e for e in result)

    def test_error_traceback(self):
        result = _extract_evidence_v2("Traceback (most recent call last):\n  ...")
        assert any("Traceback" in e for e in result)

    def test_empty_input(self):
        assert _extract_evidence_v2("") == []
        assert _extract_evidence_v2(None) == []  # type: ignore

    def test_max_30_items(self):
        many_lines = "\n".join(f"http://target{i}.com/path" for i in range(50))
        result = _extract_evidence_v2(many_lines)
        assert len(result) <= 30

    def test_short_lines_skipped(self):
        assert _extract_evidence_v2("ab") == []


class TestHelperFunctions:
    """测试 _has_flag 和 _has_port_service 辅助函数。"""

    def test_has_flag(self):
        assert _has_flag("flag{abc}") is True
        assert _has_flag("CTF{xyz}") is True
        assert _has_flag("no flag here") is False

    def test_has_port_service(self):
        assert _has_port_service("open 80") is True
        assert _has_port_service("端口: 443") is True
        assert _has_port_service("port 8080") is True
        assert _has_port_service("no port") is False
