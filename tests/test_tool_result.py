"""ToolResult 测试 — 创建、工厂方法、属性、序列化。"""

import pytest
from utils.tool_result import ToolResult


class TestToolResultCreation:
    """ToolResult 基本创建。"""

    def test_default_creation(self):
        tr = ToolResult(success=True, tool_name="test_tool", arguments={})
        assert tr.success is True
        assert tr.tool_name == "test_tool"
        assert tr.arguments == {}
        assert tr.data == {}
        assert tr.raw_output == ""
        assert tr.summary == ""
        assert tr.evidence == []
        assert tr.error is None
        assert tr.flags_found == []

    def test_from_success(self):
        tr = ToolResult.from_success(
            tool_name="network_tool",
            arguments={"host": "10.0.0.1"},
            raw_output="port 80 open",
            summary="80: open",
            data={"ports": [80]},
            evidence=["port 80 open"],
            flags_found=["flag{test}"],
        )
        assert tr.success is True
        assert tr.error is None
        assert tr.tool_name == "network_tool"
        assert tr.data == {"ports": [80]}
        assert tr.flags_found == ["flag{test}"]
        assert tr.has_flag is True

    def test_from_error(self):
        tr = ToolResult.from_error(
            tool_name="bad_tool",
            arguments={},
            error="Connection refused",
            raw_output="ERR",
        )
        assert tr.success is False
        assert tr.error == "Connection refused"
        assert tr.summary == "Connection refused"
        assert tr.has_flag is False

    def test_timestamp_auto_set(self):
        tr = ToolResult(success=True, tool_name="t", arguments={})
        assert tr.timestamp > 0


class TestToolResultProperties:
    """ToolResult 属性计算。"""

    def test_total_size(self):
        tr = ToolResult.from_success("t", {}, raw_output="hello")
        assert tr.total_size == 5

    def test_summary_size(self):
        tr = ToolResult.from_success("t", {}, raw_output="hello world", summary="hi")
        assert tr.summary_size == 2

    def test_compression_ratio(self):
        tr = ToolResult.from_success("t", {}, raw_output="hello world", summary="hi")
        assert tr.compression_ratio == pytest.approx(2 / 11, rel=0.01)

    def test_compression_ratio_empty(self):
        tr = ToolResult(success=True, tool_name="t", arguments={})
        assert tr.compression_ratio == 0.0

    def test_has_flag_true(self):
        tr = ToolResult.from_success("t", {}, raw_output="", flags_found=["flag{x}"])
        assert tr.has_flag is True

    def test_has_flag_false(self):
        tr = ToolResult.from_success("t", {}, raw_output="")
        assert tr.has_flag is False


class TestToolResultSerialization:
    """ToolResult 序列化。"""

    def test_to_dict_basic(self):
        tr = ToolResult.from_success("net", {"h": "a"}, raw_output="ok")
        d = tr.to_dict()
        assert d["success"] is True
        assert d["tool_name"] == "net"
        assert d["arguments"] == {"h": "a"}

    def test_to_dict_with_error(self):
        tr = ToolResult.from_error("fail", {}, "boom")
        d = tr.to_dict()
        assert d["success"] is False
        assert d["error"] == "boom"

    def test_to_dict_truncates_long_output(self):
        long_output = "x" * 5000
        tr = ToolResult.from_success("t", {}, raw_output=long_output)
        d = tr.to_dict()
        assert len(d["raw_output"]) <= 2000
        assert len(d["summary"]) <= 2000


class TestToolResultRepr:
    """ToolResult __repr__。"""

    def test_repr_success(self):
        tr = ToolResult.from_success("net", {}, raw_output="ok")
        r = repr(tr)
        assert "OK" in r
        assert "net" in r

    def test_repr_error(self):
        tr = ToolResult.from_error("net", {}, raw_output="", error="fail")
        r = repr(tr)
        assert "FAIL" in r

    def test_repr_with_flag(self):
        tr = ToolResult.from_success("t", {}, raw_output="test",
                                     flags_found=["flag{x}"])
        r = repr(tr)
        assert "FLAG:flag{x}" in r
