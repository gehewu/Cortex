"""ToolAgent 测试 — 执行、缓存、flag 检测、写操作判定、资源锁。"""

import asyncio
import pytest
from agent.tool_agent import (
    ToolAgent, _is_write_operation, _extract_lock_key,
)
from utils.tool_result import ToolResult


class TestWriteDetection:
    """写操作判定。"""

    def test_exploit_tool_is_write(self):
        assert _is_write_operation("exploit_tool", {}) is True
        assert _is_write_operation("sql_exploit", {}) is True

    def test_http_post_is_write(self):
        assert _is_write_operation("network_tool",
                                   {"method": "POST", "action": "http"}) is True
        assert _is_write_operation("network_tool",
                                   {"method": "PUT", "action": "http"}) is True
        assert _is_write_operation("network_tool",
                                   {"method": "DELETE", "action": "http"}) is True
        assert _is_write_operation("network_tool",
                                   {"method": "PATCH", "action": "http"}) is True

    def test_http_get_is_not_write(self):
        assert _is_write_operation("network_tool",
                                   {"method": "GET", "action": "http"}) is False
        assert _is_write_operation("network_tool",
                                   {"method": "HEAD", "action": "http"}) is False

    def test_port_scan_is_not_write(self):
        assert _is_write_operation("network_tool",
                                   {"action": "port_scan"}) is False

    def test_dns_lookup_is_not_write(self):
        assert _is_write_operation("network_tool",
                                   {"action": "dns"}) is False

    def test_exploit_action_is_write(self):
        assert _is_write_operation("network_tool",
                                   {"action": "exploit"}) is True
        assert _is_write_operation("network_tool",
                                   {"action": "run_exploit"}) is True

    def test_command_exec_is_write(self):
        assert _is_write_operation("execute_shell_command",
                                   {"content": "whoami"}) is True

    def test_shell_command_no_content_is_not_write(self):
        assert _is_write_operation("execute_shell_command", {}) is False


class TestLockKeyExtraction:
    """资源锁键提取。"""

    def test_host_and_port(self):
        key = _extract_lock_key("net", {"host": "10.0.0.1", "port": 80})
        assert key == "10.0.0.1:80"

    def test_url_extraction(self):
        key = _extract_lock_key("net", {"url": "http://10.0.0.1:8080/path"})
        assert key == "10.0.0.1:8080"

    def test_host_only(self):
        key = _extract_lock_key("net", {"host": "10.0.0.1"})
        assert key == "10.0.0.1"

    def test_no_host(self):
        key = _extract_lock_key("net", {"action": "list"})
        assert key is None


class TestToolAgentCreation:
    """ToolAgent 创建。"""

    def test_default_creation(self):
        agent = ToolAgent()
        assert agent._tools_dict is None  # 延迟加载

    def test_has_tool_lazy_loads(self):
        agent = ToolAgent()
        # 延迟加载：即使未初始化也能查询
        result = agent.has_tool("network_tool")
        assert isinstance(result, bool)

    def test_get_available_tools(self):
        agent = ToolAgent()
        tools = agent.get_available_tools()
        assert isinstance(tools, list)
        assert len(tools) > 0  # 至少有一些工具


class TestToolAgentSyncExecution:
    """ToolAgent 同步执行（向后兼容）。"""

    def setup_method(self):
        self.agent = ToolAgent()

    def test_execute_sync_tool_not_found(self):
        result = self.agent.execute_sync("nonexistent_tool", {})
        assert result.success is False
        assert "未找到" in result.error

    def test_execute_sync_returns_tool_result(self):
        result = self.agent.execute_sync("codec_tool",
                                         {"operation": "encode",
                                          "content": "test",
                                          "format": "base64"})
        assert isinstance(result, ToolResult)
        assert result.success is True

    def test_execute_sync_detect_flag(self):
        result = self.agent.execute_sync("codec_tool",
                                         {"operation": "encode",
                                          "content": "flag{test123}",
                                          "format": "base64"})
        assert isinstance(result, ToolResult)

    def test_cache_hit_on_repeat_call(self):
        r1 = self.agent.execute_sync("codec_tool",
                                     {"operation": "decode",
                                      "content": "dGVzdA==",
                                      "format": "auto"})
        r2 = self.agent.execute_sync("codec_tool",
                                     {"operation": "decode",
                                      "content": "dGVzdA==",
                                      "format": "auto"})
        assert r1.summary == r2.summary


class TestToolAgentAsyncExecution:
    """ToolAgent 异步执行。"""

    def setup_method(self):
        self.agent = ToolAgent()

    @pytest.mark.asyncio
    async def test_execute_tool_not_found(self):
        result = await self.agent.execute("nonexistent_tool", {})
        assert result.success is False
        assert "未找到" in result.error

    @pytest.mark.asyncio
    async def test_execute_returns_tool_result(self):
        result = await self.agent.execute("codec_tool",
                                          {"operation": "encode",
                                           "content": "hello",
                                           "format": "base64"})
        assert isinstance(result, ToolResult)
        assert result.success is True
        assert len(result.raw_output) > 0

    @pytest.mark.asyncio
    async def test_cache_hit_async(self):
        r1 = await self.agent.execute("codec_tool",
                                      {"operation": "decode",
                                       "content": "dGVzdA==",
                                       "format": "auto"})
        r2 = await self.agent.execute("codec_tool",
                                      {"operation": "decode",
                                       "content": "dGVzdA==",
                                       "format": "auto"})
        assert r1.summary == r2.summary


class TestToolAgentCacheManagement:
    """ToolAgent 缓存管理。"""

    def setup_method(self):
        self.agent = ToolAgent()

    def test_clear_cache(self):
        self.agent.execute_sync("codec_tool",
                                {"operation": "decode",
                                 "content": "dGVzdA==",
                                 "format": "auto"})
        self.agent.clear_cache()
        result = self.agent.execute_sync("codec_tool",
                                         {"operation": "decode",
                                          "content": "dGVzdA==",
                                          "format": "auto"})
        assert result.success is True

    def test_invalidate_cache(self):
        self.agent.execute_sync("codec_tool",
                                {"operation": "decode",
                                 "content": "dGVzdA==",
                                 "format": "auto"})
        self.agent.invalidate_cache("codec_tool")
        result = self.agent.execute_sync("codec_tool",
                                         {"operation": "decode",
                                          "content": "dGVzdA==",
                                          "format": "auto"})
        assert result.success is True


class TestToolAgentEvidence:
    """ToolAgent 证据提取。"""

    def test_extract_flag_from_output(self):
        evidence = ToolAgent._extract_evidence(
            "some output with flag{test123_flag} in it"
        )
        assert "flag{test123_flag}" in evidence

    def test_extract_error_message(self):
        evidence = ToolAgent._extract_evidence(
            "Warning: SQL syntax error near ' UNION SELECT"
        )
        assert any("sql syntax error" in e.lower() for e in evidence)

    def test_extract_credential(self):
        evidence = ToolAgent._extract_evidence(
            "Found: password=admin123"
        )
        assert any("password=admin123" in e for e in evidence)

    def test_extract_vulnerability_type(self):
        evidence = ToolAgent._extract_evidence(
            "Detected SQL Injection vulnerability in /login"
        )
        assert any("sql injection" in e.lower() for e in evidence)

    def test_empty_output(self):
        evidence = ToolAgent._extract_evidence("")
        assert evidence == []

    def test_max_evidence_limit(self):
        text = " ".join([f"flag{{test{i}}}" for i in range(50)])
        evidence = ToolAgent._extract_evidence(text)
        assert len(evidence) <= 20


class TestToolAgentCompression:
    """ToolAgent 输出压缩。"""

    def setup_method(self):
        self.agent = ToolAgent()

    def test_short_output_not_compressed(self):
        result = self.agent._compress_output("some_tool", "short")
        assert result == "short"

    def test_port_scan_compressed(self):
        output = "端口检测完成:\n  80/tcp  open  Apache httpd\n  22/tcp  open  OpenSSH"
        result = self.agent._compress_output("network_tool", output)
        assert "80/tcp" in result
        assert "22/tcp" in result


class TestToolAgentResourceLocks:
    """ToolAgent 资源锁。"""

    def setup_method(self):
        self.agent = ToolAgent()

    def test_get_lock_creates_new(self):
        lock = self.agent._get_lock("10.0.0.1:80")
        assert isinstance(lock, asyncio.Lock)

    def test_same_key_returns_same_lock(self):
        lock1 = self.agent._get_lock("10.0.0.1:80")
        lock2 = self.agent._get_lock("10.0.0.1:80")
        assert lock1 is lock2

    def test_different_keys_different_locks(self):
        lock1 = self.agent._get_lock("10.0.0.1:80")
        lock2 = self.agent._get_lock("10.0.0.1:443")
        assert lock1 is not lock2
