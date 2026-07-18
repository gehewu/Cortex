"""LLM 自主生成工具 (5.4) — Agent 在运行时根据需求动态编写并执行 Python 工具。

L1 实现（增强版）:
  - LLM 根据需求描述生成单函数 Python 代码
  - AST 安全审计（禁止危险 import / 函数调用）
  - 受限 exec 沙箱执行（白名单 builtins + 资源限制）
  - 会话级缓存：相同需求不重复生成
  - 注册回 ToolUtils：一次生成，后续直接调用
  - 结构化返回：自动生成 x-returns 描述
  - 持久化缓存：跨会话复用已生成的工具
  - 最大重试 2 次，失败静默降级

触发场景:
  - ToolAgent 找不到工具名称时自动降级调用
  - Agent 明确要求生成新工具
  - 典型场景: "这个输出是 base92 编码的，但我没有 base92 解码工具"
"""

import ast
import hashlib
import json
import logging
import os
import re
import textwrap
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4

from utils.llm_request import LLMRequest
from utils.security import (
    SANDBOX_FORBIDDEN_MODULES, SANDBOX_FORBIDDEN_FUNCS,
    SANDBOX_ALLOWED_IMPORTS, SANDBOX_ALLOWED_THIRD_PARTY,
)

logger = logging.getLogger(__name__)

# ── AST 安全审计 — 使用统一的沙箱常量 ────────────────────────────────────────

_FORBIDDEN_MODULES = SANDBOX_FORBIDDEN_MODULES
_FORBIDDEN_FUNCS = SANDBOX_FORBIDDEN_FUNCS
_ALLOWED_IMPORTS = SANDBOX_ALLOWED_IMPORTS
_ALLOWED_THIRD_PARTY = SANDBOX_ALLOWED_THIRD_PARTY

_GENERATED_TOOLS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "generated_tools",
)


class _CodeAuditor(ast.NodeVisitor):
    """AST 遍历器 — 检查危险 import 和函数调用。"""

    def __init__(self):
        self.violations: list[str] = []

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            root = alias.name.split(".")[0]
            if root in _FORBIDDEN_MODULES:
                self.violations.append(f"禁止 import: {alias.name}")
            elif (alias.name not in _ALLOWED_IMPORTS
                  and root not in _ALLOWED_IMPORTS
                  and alias.name not in _ALLOWED_THIRD_PARTY
                  and root not in _ALLOWED_THIRD_PARTY):
                self.violations.append(f"未授权 import: {alias.name}")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        if node.module is None:
            self.generic_visit(node)
            return
        root = node.module.split(".")[0]
        if root in _FORBIDDEN_MODULES:
            self.violations.append(f"禁止 import from: {node.module}")
        elif (node.module not in _ALLOWED_IMPORTS
              and root not in _ALLOWED_IMPORTS
              and node.module not in _ALLOWED_THIRD_PARTY
              and root not in _ALLOWED_THIRD_PARTY):
            self.violations.append(f"未授权 import from: {node.module}")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        if isinstance(node.func, ast.Name) and node.func.id in _FORBIDDEN_FUNCS:
            self.violations.append(f"禁止函数调用: {node.func.id}()")
        self.generic_visit(node)


def _audit_code(code: str) -> tuple[bool, list[str]]:
    """AST 安全审计。返回 (通过, 违规列表)。"""
    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        return False, [f"语法错误: {e}"]
    auditor = _CodeAuditor()
    auditor.visit(tree)
    return len(auditor.violations) == 0, auditor.violations


# ── 沙箱执行 ─────────────────────────────────────────────────────────────────

def _safe_import(name: str, *args, **kwargs):
    """安全的 __import__ — 只允许白名单模块。"""
    root = name.split(".")[0]
    if root in _FORBIDDEN_MODULES:
        raise ImportError(f"禁止导入模块: {name}")
    if (name not in _ALLOWED_IMPORTS
            and root not in _ALLOWED_IMPORTS
            and name not in _ALLOWED_THIRD_PARTY
            and root not in _ALLOWED_THIRD_PARTY):
        raise ImportError(f"未授权导入: {name}")
    return __import__(name, *args, **kwargs)


def _execute_sandboxed(code: str, arguments: dict, timeout: int = 10) -> str:
    """在受限环境中执行 LLM 生成的代码。"""
    safe_builtins = {
        "True": True, "False": False, "None": None,
        "abs": abs, "all": all, "any": any, "bin": bin, "bool": bool,
        "bytes": bytes, "callable": callable, "chr": chr, "complex": complex,
        "dict": dict, "divmod": divmod, "enumerate": enumerate, "filter": filter,
        "float": float, "format": format, "frozenset": frozenset,
        "hash": hash, "hex": hex, "int": int,
        "isinstance": isinstance, "issubclass": issubclass,
        "iter": iter, "len": len, "list": list, "map": map, "max": max,
        "min": min, "next": next, "oct": oct, "ord": ord, "pow": pow,
        "print": print, "range": range, "repr": repr, "reversed": reversed,
        "round": round, "set": set, "slice": slice, "sorted": sorted,
        "str": str, "sum": sum, "tuple": tuple, "type": type, "zip": zip,
        "bytearray": bytearray, "memoryview": memoryview,
        "Exception": Exception, "ValueError": ValueError,
        "TypeError": TypeError, "KeyError": KeyError, "IndexError": IndexError,
        "RuntimeError": RuntimeError, "StopIteration": StopIteration,
        "object": object, "super": super, "hasattr": hasattr,
        "__import__": _safe_import,
        "bytearray": bytearray, "bytes": bytes,
    }

    restricted_globals = {
        "__builtins__": safe_builtins,
        "__name__": "__sandbox__",
    }

    try:
        compiled = compile(code, "<generated_tool>", "exec")
    except SyntaxError as e:
        return f"[生成工具] 代码编译失败: {e}"

    namespace = dict(restricted_globals)
    try:
        exec(compiled, namespace)
    except Exception as e:
        return f"[生成工具] 执行失败: {type(e).__name__}: {e}"

    execute_func = namespace.get("execute")
    if not callable(execute_func):
        return "[生成工具] 错误: 代码中未定义 execute(tool_name, arguments) 函数"

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(execute_func, "generated_tool", arguments)
        try:
            result = future.result(timeout=timeout)
            return str(result) if result is not None else "(无输出)"
        except FutureTimeoutError:
            return f"[生成工具] 执行超时 ({timeout}s)"
        except Exception as e:
            return f"[生成工具] 执行异常: {type(e).__name__}: {e}"


# ── LLM 代码生成 ─────────────────────────────────────────────────────────────

_GENERATION_PROMPT = textwrap.dedent("""\
你是一个 Python 工具编写专家。Agent 需要一个工具但系统中不存在，请根据需求编写实现。

需求: {requirement}
上下文: {context}

规则:
1. 函数签名: def execute(tool_name: str, arguments: dict) -> str
2. 只能使用 Python 标准库中的以下白名单模块:
   base64, hashlib, re, json, codecs, itertools, math, string, collections,
   functools, operator, random, urllib.parse, html, xml.etree.ElementTree,
   binascii, struct, io, textwrap, datetime, zlib, gzip, bz2, lzma, numbers, time
3. 禁止: import os/subprocess/socket/sys/requests/ctypes/shutil/pathlib
4. 禁止: eval/exec/compile/__import__/open/breakpoint/getattr/setattr
5. 参数通过 arguments dict 获取: arguments.get("key", default)
6. 整个脚本必须自包含，只输出纯 Python 代码，不要 markdown 代码块标记
7. 处理可能的错误（如参数缺失、格式异常），返回明确错误信息
8. 代码简洁，不超过 80 行

直接输出代码:""")


# ── 持久化缓存 ───────────────────────────────────────────────────────────────

def _requirement_hash(requirement: str) -> str:
    return hashlib.sha256(requirement.encode()).hexdigest()[:12]


def _load_persistent_cache() -> dict:
    """加载持久化缓存。"""
    cache_path = os.path.join(_GENERATED_TOOLS_DIR, "cache_index.json")
    if not os.path.exists(cache_path):
        return {}
    try:
        with open(cache_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        logger.warning("加载生成工具缓存失败: %s", e)
        return {}


def _save_persistent_cache(cache: dict):
    """保存持久化缓存。"""
    os.makedirs(_GENERATED_TOOLS_DIR, exist_ok=True)
    cache_path = os.path.join(_GENERATED_TOOLS_DIR, "cache_index.json")
    try:
        with open(cache_path, "w", encoding="utf-8") as f:
            json.dump(cache, f, ensure_ascii=False, indent=2)
    except Exception as e:
        logger.warning("保存生成工具缓存失败: %s", e)


def _save_generated_tool(tool_name: str, code: str, metadata: dict):
    """保存生成的工具代码到磁盘。"""
    os.makedirs(_GENERATED_TOOLS_DIR, exist_ok=True)
    file_path = os.path.join(_GENERATED_TOOLS_DIR, f"{tool_name}.py")
    try:
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(f'"""Auto-generated tool: {metadata.get("description", "")}"""\n\n')
            f.write(code)
    except Exception as e:
        logger.warning("保存生成工具文件失败: %s", e)


# ── 工具适配器（实现 BaseTool 接口） ──────────────────────────────────────────

class GeneratedToolAdapter:
    """使生成的代码适配 ToolAgent 的调用约定。"""

    def __init__(self, name: str, code: str, description: str = ""):
        self._name = name
        self._code = code
        self._description = description

    @property
    def name(self) -> str:
        return self._name

    @property
    def code(self) -> str:
        return self._code

    def execute(self, tool_name: str, arguments: dict) -> str:
        """执行生成的代码。"""
        return _execute_sandboxed(self._code, arguments)

    def invoke(self, tool_name: str, arguments: dict) -> str:
        return self.execute(tool_name, arguments)

    def get_function_config(self) -> dict:
        """生成 OpenAI function config。"""
        return {
            "type": "function",
            "function": {
                "name": self._name,
                "description": self._description or f"动态生成工具: {self._name}",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "data": {
                            "type": "string",
                            "description": f"输入数据（{self._description}）",
                        },
                    },
                },
                "tags": ["generated", "dynamic"],
                "x-returns": {
                    "description": f"{self._description} 的结果",
                    "fields": {
                        "result": "str # 处理结果",
                    },
                },
            },
        }


# ── 动态工具生成器（增强版） ──────────────────────────────────────────────────

class DynamicToolGenerator:
    """LLM 自主工具生成器 — 运行时按需编写和沙箱执行 Python 工具。

    L1 特性:
      - LLM 驱动的一次性代码生成，最多 2 次重试
      - AST 安全审计 + 受限 globals 沙箱执行
      - 会话级缓存：相同需求直接返回已生成的工具
      - 持久化缓存：跨会话复用
      - 注册到 ToolUtils：一次生成，后续直接调用
      - 失败静默降级（返回 None）
    """

    def __init__(self, llm_config_name: str = "solve_agent"):
        self._llm = LLMRequest(llm_config_name)
        self._max_retries = 2
        # 会话级缓存: requirement_hash -> tool_info
        self._session_cache: Dict[str, dict] = {}
        # 已注册到 ToolUtils 的工具适配器
        self._adapters: Dict[str, GeneratedToolAdapter] = {}
        # 加载持久化缓存索引
        self._persistent_cache = _load_persistent_cache()

    def generate(self, requirement: str, context: str = "") -> Optional[dict]:
        """LLM 根据需求生成工具代码。

        Args:
            requirement: 工具需求描述
            context: 当前解题上下文

        Returns:
            {"name": str, "code": str, "description": str} 或 None
        """
        req_hash = _requirement_hash(requirement)

        # 1. 检查会话缓存
        if req_hash in self._session_cache:
            cached = self._session_cache[req_hash]
            logger.info("会话缓存命中: %s (%s)", cached["name"], requirement[:50])
            return cached

        # 2. 检查持久化缓存
        if req_hash in self._persistent_cache:
            cached_info = self._persistent_cache[req_hash]
            tool_name = cached_info["name"]
            code_path = os.path.join(_GENERATED_TOOLS_DIR, f"{tool_name}.py")
            if os.path.exists(code_path):
                try:
                    with open(code_path, "r", encoding="utf-8") as f:
                        code = f.read()
                    # remove the docstring header we added
                    code = re.sub(r'^""".*?"""\n\n', '', code, count=1, flags=re.DOTALL)
                    result = {
                        "name": tool_name,
                        "code": code,
                        "description": cached_info.get("description", requirement),
                    }
                    self._session_cache[req_hash] = result
                    logger.info("持久化缓存命中: %s", tool_name)
                    return result
                except Exception as e:
                    logger.warning("持久化缓存读取失败: %s", e)

        # 3. 生成新工具
        for attempt in range(1, self._max_retries + 1):
            try:
                code = self._generate_code(requirement, context)
            except Exception as e:
                logger.warning("代码生成失败 (尝试 %d/%d): %s",
                               attempt, self._max_retries, e)
                continue

            if not code:
                continue

            code = self._clean_code(code)
            passed, violations = _audit_code(code)
            if not passed:
                logger.warning("AST 审计拒止 (尝试 %d/%d): %s",
                               attempt, self._max_retries, "; ".join(violations))
                if attempt < self._max_retries:
                    context += f"\n[上次被拒原因] {'; '.join(violations)}"
                continue

            tool_name = _generate_tool_name(requirement)
            result = {
                "name": tool_name,
                "code": code,
                "description": requirement,
            }

            # 更新会话缓存
            self._session_cache[req_hash] = result

            # 持久化到磁盘
            self._persistent_cache[req_hash] = {
                "name": tool_name,
                "description": requirement,
            }
            _save_persistent_cache(self._persistent_cache)
            _save_generated_tool(tool_name, code, result)

            # 创建适配器并注册
            self._create_and_register_adapter(result)

            logger.info("LLM 生成工具成功: %s (%d 行)", tool_name, len(code.split("\n")))
            return result

        return None

    def register_to(self, tool_utils) -> List[str]:
        """将所有已生成的工具注册到 ToolUtils。

        让后续工具调用可以直接使用已生成的工具。

        Args:
            tool_utils: ToolUtils 实例

        Returns:
            已注册的工具名列表
        """
        registered = []
        for result in self._session_cache.values():
            name = result["name"]
            if name not in tool_utils.tools:
                adapter = GeneratedToolAdapter(name, result["code"], result["description"])
                tool_utils.tools[name] = adapter
                tool_utils.local_function_configs.append(
                    adapter.get_function_config()
                )
                self._adapters[name] = adapter
                registered.append(name)
            elif name not in self._adapters:
                # 已有但未记录适配器
                self._adapters[name] = tool_utils.tools[name]

        # 也恢复持久化缓存中的工具
        for req_hash, info in self._persistent_cache.items():
            if req_hash in self._session_cache:
                continue  # 已处理
            tool_name = info["name"]
            code_path = os.path.join(_GENERATED_TOOLS_DIR, f"{tool_name}.py")
            if os.path.exists(code_path) and tool_name not in tool_utils.tools:
                try:
                    with open(code_path, "r", encoding="utf-8") as f:
                        raw = f.read()
                    code = re.sub(r'^""".*?"""\n\n', '', raw, count=1, flags=re.DOTALL)
                    adapter = GeneratedToolAdapter(tool_name, code, info.get("description", ""))
                    tool_utils.tools[tool_name] = adapter
                    tool_utils.local_function_configs.append(
                        adapter.get_function_config()
                    )
                    self._adapters[tool_name] = adapter
                    registered.append(tool_name)
                except Exception as e:
                    logger.warning("恢复持久化工具失败 [%s]: %s", tool_name, e)

        if registered:
            logger.info("已注册 %d 个生成工具到工具系统: %s", len(registered), registered)
        return registered

    def execute(self, code: str, arguments: dict, timeout: int = 10) -> str:
        """在沙箱中执行生成的代码。"""
        return _execute_sandboxed(code, arguments, timeout)

    def get_or_create(self, requirement: str, context: str = "") -> Optional["GeneratedToolAdapter"]:
        """获取或创建工具适配器。

        比 generate() 更高层的接口：返回可直接调用的适配器对象。
        """
        result = self.generate(requirement, context)
        if result is None:
            return None
        name = result["name"]
        if name in self._adapters:
            return self._adapters[name]
        adapter = GeneratedToolAdapter(name, result["code"], result["description"])
        self._adapters[name] = adapter
        return adapter

    def handle_missing_tool(self, tool_name: str, arguments: dict,
                            context: str = "") -> Optional[str]:
        """处理"工具未找到"的情况 — 尝试从需求生成。

        从 tool_name 和 arguments 推断需求，尝试生成对应工具。

        Args:
            tool_name: 未找到的工具名称
            arguments: 调用参数
            context: 解题上下文

        Returns:
            执行结果字符串，或 None（生成/执行失败）
        """
        # 从工具名和参数推断需求
        requirement = self._infer_requirement(tool_name, arguments)
        if not requirement:
            return None

        logger.info("尝试为缺失的工具生成代码: %s (%s)", tool_name, requirement)

        result = self.generate(requirement, context)
        if result is None:
            return None

        # 执行
        try:
            output = _execute_sandboxed(result["code"], arguments)
            logger.info("生成工具执行成功: %s", tool_name)
            return output
        except Exception as e:
            logger.warning("生成工具执行失败 [%s]: %s", tool_name, e)
            return None

    # ── 内部方法 ──────────────────────────────────────────────────────────

    def _create_and_register_adapter(self, result: dict):
        """创建适配器并记录。"""
        name = result["name"]
        if name not in self._adapters:
            adapter = GeneratedToolAdapter(name, result["code"], result["description"])
            self._adapters[name] = adapter

    def _generate_code(self, requirement: str, context: str) -> Optional[str]:
        """调用 LLM 生成代码。"""
        prompt = _GENERATION_PROMPT.format(
            requirement=requirement,
            context=context[:3000] if context else "(无额外上下文)",
        )
        try:
            response = self._llm.text_completion(prompt, json_check=False)
            return response.choices[0].message.content
        except Exception as e:
            logger.warning("LLM 代码生成调用失败: %s", e)
            return None

    @staticmethod
    def _clean_code(raw_code: str) -> str:
        """清洗 LLM 输出：去 markdown 标记、去前后空白、规范化缩进。"""
        code = raw_code.strip()

        # 去 ```python ... ``` 包裹
        code = re.sub(r'^```(?:python)?\s*\n', '', code)
        code = re.sub(r'\n```\s*$', '', code)

        # 去首尾空白行
        code = code.strip()

        # 确保不为空
        if not code or "def execute" not in code:
            return code

        # 尝试修复缩进
        try:
            ast.parse(code)
        except (SyntaxError, IndentationError):
            code = textwrap.dedent(code)
        return code

    @staticmethod
    def _infer_requirement(tool_name: str, arguments: dict) -> str:
        """从未找到的工具名和参数推断需求描述。"""
        # 清理工具名
        name = tool_name.lower().replace("_", " ").replace("-", " ").strip()
        if not name:
            return ""

        # 常见模式
        decode_patterns = [
            (r'(base\d+|base\d{2})\s*decode', lambda m: f"{m.group(1)} 解码"),
            (r'(base\d+|base\d{2})\s*encode', lambda m: f"{m.group(1)} 编码"),
            (r'(md4|md5|sha1|sha256|sha512|crc)\s*crack', lambda m: f"{m.group(1)} 哈希破解"),
            (r'(aes|des|rsa|blowfish|twofish)\s*(encrypt|decrypt)', lambda m: f"{m.group(1)} {m.group(2)}"),
        ]

        for pattern, formatter in decode_patterns:
            m = re.match(pattern, name)
            if m:
                return formatter(m)

        # 从参数推断
        action = arguments.get("action", "")
        if action:
            return f"{action} 工具 — 处理参数: {name}"

        data = arguments.get("data", "") or arguments.get("content", "")
        if data and len(data) < 100:
            return f"{name} — 处理: {data}"

        return f"{name} 工具"


def _generate_tool_name(requirement: str) -> str:
    """从需求描述生成唯一工具名。"""
    slug = re.sub(r'[^a-z0-9]+', '_', requirement.lower().strip())[:30]
    slug = slug.strip("_") or "gen_tool"
    return f"gen_{slug}_{uuid4().hex[:6]}"
