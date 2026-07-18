"""ToolAgent (Layer 4) — 纯代码工具执行层，无 LLM。

职责:
  1. 执行工具调用（复用 ToolUtils 加载的工具实例）
  2. 规则驱动的输出压缩（output_parser）
  3. 自动 flag 检测（flag_detector）
  4. 工具结果缓存（ToolCache）
  5. 同 target:port 写操作资源锁（防止并发冲突）
  6. 返回结构化 ToolResult

在四层架构中的位置:
  Layer 1 CommanderAgent → 调度
  Layer 2 ReconAgent / ExploitAgent → 决策（带 LLM）
  Layer 3 SpecialistAgent → prompt 增强（无独立 LLM）
  Layer 4 ToolAgent → 纯执行（当前模块）
"""

import asyncio
import logging
import time
from functools import partial
from typing import Dict, List, Optional

from utils.output_parser import parse as parse_output
from utils.tool_result import ToolResult

logger = logging.getLogger(__name__)

# ── 写操作判定 ──────────────────────────────────────────────────────

# 需要资源锁的操作类型（破坏性 / 修改状态）
_WRITE_ACTIONS = {
    # HTTP 写方法
    "POST", "PUT", "DELETE", "PATCH",
    # 漏洞利用
    "exploit", "run_exploit", "sql_inject", "command_exec",
    "file_upload", "write_file",
    # 认证尝试
    "login", "auth_bypass",
    # SSH 命令执行
    "exec_command", "ssh_exec",
}

# HTTP 方法名（在 network_tool 的 method 参数中）
_HTTP_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "DELETE", "PATCH"}

_WRITE_HTTP_METHODS = {"POST", "PUT", "DELETE", "PATCH"}


def _is_write_operation(tool_name: str, arguments: dict) -> bool:
    """判断工具调用是否为破坏性写操作。"""
    # 1. 明确标记为 exploit 的工具
    if "exploit" in tool_name.lower():
        return True

    # 2. 检查 action 参数
    action = _normalize_action(arguments.get("action", ""))
    if action in _WRITE_ACTIONS:
        return True

    # 3. HTTP 写方法
    method = str(arguments.get("method", "")).upper()
    if method in _WRITE_HTTP_METHODS:
        return True

    # 4. 写文件操作
    if tool_name in ("file_analyzer", "file_tools") and arguments.get("action") == "write_file":
        return True

    # 5. execute_shell_command 执行命令（本地 Shell）
    if tool_name == "execute_shell_command" and arguments.get("content"):
        return True

    return False


def _normalize_action(action: str) -> str:
    """标准化 action 值（去除空白、统一大小写）。"""
    return action.strip().lower().replace(" ", "_").replace("-", "_")


def _extract_lock_key(tool_name: str, arguments: dict) -> Optional[str]:
    """从工具参数中提取资源锁键。

    仅对写操作有意义；格式: "host:port" 或 "host"。
    """
    host = None
    port = None

    # 从各种参数中提取 host
    for key in ("host", "hostname", "target", "ip"):
        val = arguments.get(key)
        if val and isinstance(val, str) and val.strip():
            host = val.strip()
            break

    # URL 中提取 host
    url = arguments.get("url", "")
    if not host and url:
        from urllib.parse import urlparse
        try:
            parsed = urlparse(url)
            host = parsed.hostname
            if parsed.port:
                port = parsed.port
        except Exception:
            pass

    # 提取 port
    if not port:
        port = arguments.get("port")

    if host and port:
        return f"{host}:{port}"
    if host:
        return host
    return None


# ── ToolAgent ───────────────────────────────────────────────────────

class DynamicToolFallback:
    """动态工具生成降级 — 当工具不存在时自动生成。

    包装 DynamicToolGenerator，提供统一的 fallback 接口。
    """

    def __init__(self, tool_utils=None):
        self._generator = None
        self._tool_utils = tool_utils

    @property
    def generator(self):
        if self._generator is None:
            from agent.dynamic_tool_generator import DynamicToolGenerator
            self._generator = DynamicToolGenerator()
        return self._generator

    def try_generate(self, tool_name: str, arguments: dict,
                     context: str = "", tools_dict: dict = None) -> Optional[str]:
        """尝试生成并执行缺失的工具。"""
        result = self.generator.generate(tool_name, context)
        if result is None:
            return None

        # 如果提供了 tools_dict，注册回去
        if tools_dict is not None:
            from agent.dynamic_tool_generator import GeneratedToolAdapter
            adapter = GeneratedToolAdapter(
                result["name"], result["code"], result["description"]
            )
            tools_dict[result["name"]] = adapter

        # 执行
        try:
            return self.generator.execute(result["code"], arguments)
        except Exception as e:
            logger.debug("生成工具执行失败 [%s]: %s", tool_name, e)
            return None

    def try_generate_from_requirement(self, requirement: str, arguments: dict,
                                      context: str = "",
                                      tools_dict: dict = None) -> Optional[str]:
        """从自然语言需求生成工具。"""
        result = self.generator.generate(requirement, context)
        if result is None:
            return None
        if tools_dict is not None:
            from agent.dynamic_tool_generator import GeneratedToolAdapter
            adapter = GeneratedToolAdapter(
                result["name"], result["code"], result["description"]
            )
            tools_dict[result["name"]] = adapter
        try:
            return self.generator.execute(result["code"], arguments)
        except Exception as e:
            logger.debug("需求生成工具执行失败 [%s]: %s", requirement, e)
            return None


class ToolAgent:
    """Layer 4 工具执行 Agent — 纯代码，无 LLM 依赖。

    使用方式:
        agent = ToolAgent(tool_utils_instance)
        result = await agent.execute("network_tool", {"action": "port_scan", "host": "10.0.0.1"})

    或同步模式（向后兼容）:
        result = agent.execute_sync("network_tool", {"action": "http", "url": "..."})
    """

    # 结果压缩阈值：超过此长度的输出才触发规则解析
    _COMPRESS_THRESHOLD = 200

    # LLM 摘要阈值：规则解析后仍超过此长度才用 LLM 压缩
    _LLM_SUMMARY_THRESHOLD = 4096

    def __init__(self, tool_utils=None, enable_dynamic_fallback: bool = True):
        """
        Args:
            tool_utils: ToolUtils 实例（可选，首次执行时延迟加载）
            enable_dynamic_fallback: 是否启用 LLM 自主生成工具降级 (5.4)
        """
        self._tool_utils = tool_utils
        self._tools_dict: Optional[Dict] = None
        self._cache = None          # 延迟加载
        self._flag_detector = None  # 延迟加载
        self._resource_locks: Dict[str, asyncio.Lock] = {}
        self._dynamic_fallback = DynamicToolFallback(tool_utils) if enable_dynamic_fallback else None

    # ── 延迟加载 ────────────────────────────────────────────────────

    @property
    def cache(self):
        if self._cache is None:
            from utils.tool_cache import ToolCache
            self._cache = ToolCache()
        return self._cache

    @property
    def flag_detector(self):
        if self._flag_detector is None:
            from ctf_tool.flag_detector import detect_flag, extract_all_flags
            # 返回模块引用而非单独函数
            self._flag_detector = (detect_flag, extract_all_flags)
        return self._flag_detector

    def _ensure_tools(self):
        """确保工具已加载。"""
        if self._tools_dict is not None:
            return
        if self._tool_utils is None:
            from utils.tools import ToolUtils
            self._tool_utils = ToolUtils()
        self._tools_dict, _ = self._tool_utils.load_tools()

    # ── 资源锁 ──────────────────────────────────────────────────────

    def _get_lock(self, lock_key: str) -> asyncio.Lock:
        """获取或创建指定键的资源锁。"""
        if lock_key not in self._resource_locks:
            self._resource_locks[lock_key] = asyncio.Lock()
        return self._resource_locks[lock_key]

    # ── 异步执行 ────────────────────────────────────────────────────

    async def execute(self, tool_name: str, arguments: dict,
                      think: str = "") -> ToolResult:
        """执行工具调用并返回结构化结果。

        Args:
            tool_name: 工具名称
            arguments: 工具参数
            think: LLM 思考内容（用于超大输出的 LLM 摘要）

        Returns:
            ToolResult — 包含成功/失败、数据、摘要、证据
        """
        start_time = time.time()

        # 1. 检查缓存
        cached = self.cache.get(tool_name, arguments)
        if cached is not None:
            logger.debug("工具缓存命中: %s", tool_name)
            flags = self._detect_flags(cached)
            return ToolResult.from_success(
                tool_name=tool_name,
                arguments=arguments,
                raw_output=cached,
                summary=cached,
                flags_found=flags,
            )

        # 2. 确保工具已加载
        self._ensure_tools()

        if tool_name not in self._tools_dict:
            # 5.4: LLM 自主生成工具降级
            if self._dynamic_fallback is not None:
                dyn_out = self._dynamic_fallback.try_generate(
                    tool_name, arguments,
                    context=think, tools_dict=self._tools_dict,
                )
                if dyn_out is not None:
                    raw_out = dyn_out
                    flags = self._detect_flags(str(raw_out))
                    evidence = self._extract_evidence(str(raw_out))
                    return ToolResult.from_success(
                        tool_name=tool_name,
                        arguments=arguments,
                        raw_output=str(raw_out),
                        summary=str(raw_out),
                        evidence=evidence,
                        flags_found=flags,
                    )
            return ToolResult.from_error(
                tool_name=tool_name,
                arguments=arguments,
                error=f"工具 '{tool_name}' 未找到",
            )

        # 3. 获取资源锁（仅写操作需要）
        lock = None
        if _is_write_operation(tool_name, arguments):
            lock_key = _extract_lock_key(tool_name, arguments)
            if lock_key:
                lock = self._get_lock(lock_key)

        # 4. 执行工具（同步调用在线程池中运行以避免阻塞事件循环）
        try:
            if lock:
                async with lock:
                    raw_output = await self._run_tool(tool_name, arguments)
            else:
                raw_output = await self._run_tool(tool_name, arguments)
        except Exception as e:
            logger.warning("工具执行异常 [%s]: %s", tool_name, e)
            return ToolResult.from_error(
                tool_name=tool_name,
                arguments=arguments,
                error=str(e),
            )

        if raw_output is None:
            raw_output = ""

        # 5. 缓存结果
        self.cache.set(tool_name, arguments, str(raw_output))

        # 6. 压缩输出
        summary = self._compress_output(tool_name, str(raw_output))

        # 7. LLM 摘要（超大输出）
        if len(summary) > self._LLM_SUMMARY_THRESHOLD and self._tool_utils:
            try:
                tool_arg_str = str(arguments)[:500]
                summary = await self._run_in_executor(
                    self._tool_utils.output_summary,
                    tool_name, tool_arg_str, think, summary,
                )
            except Exception:
                # LLM 摘要失败时保留规则压缩结果
                logger.debug("LLM 摘要失败，保留规则解析结果")

        # 8. 检测 flag
        flags = self._detect_flags(str(raw_output))

        # 9. 提取证据行
        evidence = self._extract_evidence(str(raw_output))

        elapsed = time.time() - start_time
        logger.debug("ToolAgent 执行完成 [%s] (%.2fs, %dB→%dB)",
                     tool_name, elapsed, len(str(raw_output)), len(summary))

        return ToolResult.from_success(
            tool_name=tool_name,
            arguments=arguments,
            raw_output=str(raw_output),
            summary=summary,
            evidence=evidence,
            flags_found=flags,
        )

    async def _run_tool(self, tool_name: str, arguments: dict) -> str:
        """在线程池中同步执行工具（避免阻塞 asyncio 事件循环）。"""
        tool = self._tools_dict[tool_name]
        # 部分工具通过 tool_utils 执行（MCP/动态工具）
        if hasattr(tool, 'invoke') and callable(tool.invoke):
            func = partial(tool.invoke, tool_name, arguments)
        else:
            func = partial(tool.execute, tool_name, arguments)
        return await self._run_in_executor(func)

    @staticmethod
    async def _run_in_executor(func, *args, **kwargs):
        """在线程池中运行同步函数。"""
        loop = asyncio.get_event_loop()
        if args or kwargs:
            func = partial(func, *args, **kwargs)
        return await loop.run_in_executor(None, func)

    # ── 同步执行（向后兼容） ────────────────────────────────────────

    def execute_sync(self, tool_name: str, arguments: dict,
                     think: str = "") -> ToolResult:
        """同步执行工具调用（向后兼容旧代码）。

        注意：此方法在调用线程中直接执行，无资源锁保护。
        """
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            # 无运行中的事件循环 → 直接同步执行
            return self._execute_sync_direct(tool_name, arguments, think)

        # 有运行中的事件循环 → 在线程池中运行以避免冲突
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(
                self._execute_sync_direct, tool_name, arguments, think
            )
            return future.result(timeout=300)

    def _execute_sync_direct(self, tool_name: str, arguments: dict,
                             think: str = "") -> ToolResult:
        """直接同步执行（无事件循环或线程池中）。"""
        # 检查缓存
        cached = self.cache.get(tool_name, arguments)
        if cached is not None:
            flags = self._detect_flags(cached)
            return ToolResult.from_success(
                tool_name=tool_name,
                arguments=arguments,
                raw_output=cached,
                summary=cached,
                flags_found=flags,
            )

        self._ensure_tools()

        if tool_name not in self._tools_dict:
            # 5.4: LLM 自主生成工具降级（同步路径）
            if self._dynamic_fallback is not None:
                dyn_out = self._dynamic_fallback.try_generate(
                    tool_name, arguments,
                    context=think, tools_dict=self._tools_dict,
                )
                if dyn_out is not None:
                    raw_out = dyn_out
                    self.cache.set(tool_name, arguments, str(raw_out))
                    flags = self._detect_flags(str(raw_out))
                    evidence = self._extract_evidence(str(raw_out))
                    return ToolResult.from_success(
                        tool_name=tool_name,
                        arguments=arguments,
                        raw_output=str(raw_out),
                        summary=str(raw_out),
                        evidence=evidence,
                        flags_found=flags,
                    )
            return ToolResult.from_error(
                tool_name=tool_name,
                arguments=arguments,
                error=f"工具 '{tool_name}' 未找到",
            )
        tool = self._tools_dict[tool_name]
        try:
            if hasattr(tool, 'invoke') and callable(tool.invoke):
                raw_output = tool.invoke(tool_name, arguments)
            else:
                raw_output = tool.execute(tool_name, arguments)
        except Exception as e:
            return ToolResult.from_error(
                tool_name=tool_name,
                arguments=arguments,
                error=str(e),
            )

        if raw_output is None:
            raw_output = ""

        raw_str = str(raw_output)
        self.cache.set(tool_name, arguments, raw_str)

        summary = self._compress_output(tool_name, raw_str)
        if len(summary) > self._LLM_SUMMARY_THRESHOLD and self._tool_utils:
            try:
                summary = self._tool_utils.output_summary(
                    tool_name, str(arguments)[:500], think, summary,
                )
            except Exception:
                pass

        flags = self._detect_flags(raw_str)
        evidence = self._extract_evidence(raw_str)

        return ToolResult.from_success(
            tool_name=tool_name,
            arguments=arguments,
            raw_output=raw_str,
            summary=summary,
            evidence=evidence,
            flags_found=flags,
        )

    # ── 输出压缩 ────────────────────────────────────────────────────

    def _compress_output(self, tool_name: str, output: str) -> str:
        """使用规则解析器压缩输出。"""
        if len(output) <= self._COMPRESS_THRESHOLD:
            return output
        try:
            return parse_output(tool_name, output)
        except Exception:
            logger.debug("输出解析失败 [%s]，返回原始输出", tool_name)
            return output

    # ── Flag 检测 ───────────────────────────────────────────────────

    def _detect_flags(self, output: str) -> List[str]:
        """检测输出中的 flag。"""
        try:
            detect, extract_all = self.flag_detector
            # 返回所有检测到的 flags（去重）
            return list(set(extract_all(output)))
        except Exception:
            return []

    # ── 证据提取 ────────────────────────────────────────────────────

    @staticmethod
    def _extract_evidence(output: str) -> List[str]:
        """从输出中提取关键证据行。"""
        if not output:
            return []
        evidence = []
        # 需要保留的关键模式
        import re
        patterns = [
            r'flag\{[^}]+\}',                     # CTF flag
            r'CTF\{[^}]+\}',                      # CTF flag 变体
            r'HTB\{[^}]+\}',                      # HTB flag
            r'(?i)(error|warning|fatal).{0,60}',  # 错误信息片段
            r'(?i)(vulnerability|vuln\w*).{0,40}', # 漏洞线索
            r'(?i)(password|passwd|secret|token|key)\s*[=:]\s*\S+',  # 凭据
            r'(?i)(sql\s*injection|xss|csrf|ssrf|lfi|rfi|rce|cmdi|ssti)',  # 漏洞类型
        ]
        for pattern in patterns:
            for match in re.finditer(pattern, output):
                line = match.group(0).strip()
                if line and line not in evidence:
                    evidence.append(line)
        return evidence[:20]  # 最多保留 20 条

    # ── 工具查询 ────────────────────────────────────────────────────

    def has_tool(self, tool_name: str) -> bool:
        """检查工具是否可用。"""
        self._ensure_tools()
        return tool_name in self._tools_dict

    def get_available_tools(self) -> List[str]:
        """返回所有可用工具名称。"""
        self._ensure_tools()
        return list(self._tools_dict.keys())

    # ── 清理 ────────────────────────────────────────────────────────

    def clear_cache(self):
        """清除工具结果缓存。"""
        if self._cache:
            self._cache.clear()

    def invalidate_cache(self, tool_name: str):
        """使指定工具的缓存失效。"""
        if self._cache:
            self._cache.invalidate(tool_name)
