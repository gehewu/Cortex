import subprocess
import sys
import tempfile
import os
import logging
import textwrap
import ast
from typing import Optional, Dict, Set
from ctf_tool.base_tool import BaseTool
from utils.security import (
    get_blacklist, SANDBOX_FORBIDDEN_MODULES, SANDBOX_FORBIDDEN_FUNCS,
)

logger = logging.getLogger(__name__)

# 使用统一的沙箱模块黑名单（与 dynamic_tool_generator 保持同步）
_DANGEROUS_MODULES: Set[str] = SANDBOX_FORBIDDEN_MODULES

# 危险魔法属性 — 拒止字面量属性链绕过（如 "".__class__.__bases__[0].__subclasses__()）
DANGEROUS_ATTRS = {"__class__", "__bases__", "__subclasses__", "__globals__",
                   "__builtins__", "__mro__", "__code__",
                   "__func__", "__self__"}


def _check_attribute(node):
    """检查 ast.Attribute 节点的 attr 是否在危险属性集。"""
    if isinstance(node, ast.Attribute) and node.attr in DANGEROUS_ATTRS:
        raise ValueError(f"禁止访问危险属性: {node.attr}")


class PythonTool(BaseTool):
    """在本地执行 Python 代码片段（subprocess 或 Docker 沙箱）。"""

    @property
    def tags(self):
        return ("utility", "execution", "sandbox")

    _SANDBOX_MODES = ("subprocess", "docker")

    def __init__(self, tool_config: Optional[Dict] = None):
        tool_config = tool_config or {}
        # 沙箱模式：docker(默认) / subprocess
        self.sandbox_mode = self._resolve_sandbox(tool_config.get("sandbox_mode"))

    # ---- 模式解析 -----------------------------------------------------

    @staticmethod
    def _resolve_sandbox(mode: Optional[str] = None) -> str:
        """决定本地沙箱模式（仅本地执行有效）。

        优先级: 配置项 > 环境变量 AGENT_PYTHON_SANDBOX > 默认 docker。
        """
        effective = mode or os.getenv("AGENT_PYTHON_SANDBOX", "docker")
        if effective not in PythonTool._SANDBOX_MODES:
            logger.warning("未知的 sandbox_mode '%s', 回退到 docker", effective)
            return "docker"
        if effective == "docker" and not PythonTool._docker_available():
            logger.warning("Docker 不可用, 回退到 subprocess 沙箱（受限模式）")
            return "subprocess"
        return effective

    @staticmethod
    def _docker_available() -> bool:
        try:
            subprocess.run(
                ["docker", "info"],
                capture_output=True, timeout=5,
            )
            return True
        except Exception:
            return False

    @staticmethod
    def _fix_indentation(code: str) -> str:
        """自动修复 LLM 生成的 Python 代码缩进问题。"""
        code = textwrap.dedent(code)
        try:
            ast.parse(code)
            return code
        except IndentationError:
            pass
        lines = code.split("\n")
        fixed = []
        indent = 0
        for line in lines:
            stripped = line.strip()
            if not stripped:
                fixed.append("")
                continue
            if any(stripped.startswith(kw) for kw in ("elif ", "else:", "except", "finally:", "except ", "elif")):
                indent = max(0, indent - 1)
            fixed.append("    " * indent + stripped)
            if stripped.endswith(":") and not stripped.startswith("#"):
                indent += 1
        return "\n".join(fixed)

    @staticmethod
    def _audit_ast(code: str) -> Optional[str]:
        """AST 安全审计 — 检测危险模块导入、函数调用及常见绕过手法。

        检测:
          - import / from ... import 危险模块
          - __import__ / importlib.import_module 动态导入
          - getattr / setattr / delattr 访问敏感对象
          - eval / exec / compile / open 等危险内置函数
          - 字符串拼接/格式化绕过（如 __import__('o'+'s')）

        Returns:
            错误消息字符串（不安全时），或 None（安全时）。
        """
        try:
            tree = ast.parse(code)
        except SyntaxError as e:
            return f"代码语法错误，拒绝执行: {e}"

        for node in ast.walk(tree):
            # ── 检测危险 import ──
            if isinstance(node, ast.Import):
                for alias in node.names:
                    base = alias.name.split(".")[0]
                    if base in _DANGEROUS_MODULES:
                        return f"禁止导入危险模块: {base}"
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    base = node.module.split(".")[0]
                    if base in _DANGEROUS_MODULES:
                        return f"禁止从危险模块导入: {base}"

            # ── 检测危险函数调用 ──
            elif isinstance(node, ast.Call):
                # 直接调用: eval(...), exec(...), open(...), getattr(...)
                if isinstance(node.func, ast.Name):
                    if node.func.id in SANDBOX_FORBIDDEN_FUNCS:
                        return f"禁止调用危险函数: {node.func.id}()"

                # 属性调用: importlib.import_module(...), os.system(...)
                elif isinstance(node.func, ast.Attribute):
                    if isinstance(node.func.value, ast.Name):
                        base = node.func.value.id
                        if base in _DANGEROUS_MODULES:
                            return f"禁止使用危险模块的方法: {base}.{node.func.attr}()"
                        # 检测 importlib.import_module('os') 绕过
                        if base == "importlib" and node.func.attr == "import_module":
                            return f"禁止动态导入: importlib.import_module()"

                # __import__('os') 动态导入
                if isinstance(node.func, ast.Name) and node.func.id == "__import__":
                    if node.args:
                        arg0 = node.args[0]
                        if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                            base = arg0.value.split(".")[0]
                            if base in _DANGEROUS_MODULES:
                                return f"禁止动态导入危险模块: {base}"
                        # 字符串拼接绕过: __import__('o'+'s')
                        elif isinstance(arg0, ast.BinOp) and isinstance(arg0.op, ast.Add):
                            return "禁止通过字符串拼接绕过模块名检查"

            # ── 检测危险魔法属性链（如 "".__class__.__bases__ ...） ──
            # 注意：只拒止 attr 在 DANGEROUS_ATTRS 中的属性，不影响正常的 obj.method 访问
            elif isinstance(node, ast.Attribute):
                try:
                    _check_attribute(node)
                except ValueError as e:
                    return str(e)

        return None

    def execute(self, tool_name: str, arguments: dict) -> str:
        content = arguments.get("content", "")
        content = self._fix_indentation(content)
        get_blacklist().check_or_raise(content)
        if self.sandbox_mode == "docker":
            logger.info("使用 Docker 沙箱执行 Python 代码")
            audit_err = self._audit_ast(content)
            if audit_err:
                return f"安全审计拦截: {audit_err}"
            return self._execute_in_docker(content)
        # subprocess 回退模式：先审计再执行
        audit_err = self._audit_ast(content)
        if audit_err:
            return f"安全审计拦截: {audit_err}"
        logger.warning("Docker 不可用，以受限 subprocess 模式执行 Python 代码")
        return self._execute_locally(content)

    # ---- 本地执行 (subprocess) -----------------------------------------

    def _execute_locally(self, content: str) -> str:
        """在临时文件中执行 Python 代码，执行后立即清理。"""
        tmp_path = None
        try:
            tmp = tempfile.NamedTemporaryFile(suffix=".py", delete=False, mode="w", encoding="utf-8")
            tmp.write(content)
            tmp_path = tmp.name
            tmp.close()

            result = subprocess.run(
                [sys.executable, tmp_path],
                capture_output=True,
                text=False,
                timeout=30,
            )
            stdout = result.stdout.decode("utf-8", errors="replace") if result.stdout else ""
            stderr = result.stderr.decode("utf-8", errors="replace") if result.stderr else ""
            exit_code = result.returncode
            output = stdout
            if stderr:
                output += "\n[STDERR]\n" + stderr
            output += f"\n[EXIT_CODE]\n{exit_code}"
            return output
        except subprocess.TimeoutExpired:
            return "错误: Python 执行超时 (30s)"
        except Exception as e:
            logger.exception("本地 Python 执行失败")
            return f"错误: {e}"
        finally:
            if tmp_path is not None and os.path.exists(tmp_path):
                os.unlink(tmp_path)

    # ---- 本地执行 (Docker 沙箱) ---------------------------------------

    def _execute_in_docker(self, content: str) -> str:
        """在 Docker 容器中沙箱化执行，限制网络/内存/CPU。"""
        tmp_path = None
        try:
            tmp = tempfile.NamedTemporaryFile(suffix=".py", delete=False, mode="w", encoding="utf-8")
            tmp.write(content)
            tmp_path = tmp.name
            tmp.close()

            result = subprocess.run(
                [
                    "docker", "run", "--rm",
                    "-v", f"{tmp_path}:/script.py:ro",
                    "--network", "none",
                    "--memory", "256m",
                    "--cpus", "1",
                    "--pids-limit", "50",
                    "--read-only",
                    "python:3-alpine",
                    "python3", "/script.py",
                ],
                capture_output=True,
                text=False,
                timeout=30,
            )
            stdout = result.stdout.decode("utf-8", errors="replace") if result.stdout else ""
            stderr = result.stderr.decode("utf-8", errors="replace") if result.stderr else ""
            exit_code = result.returncode
            output = stdout
            if stderr:
                output += "\n[STDERR]\n" + stderr
            output += f"\n[EXIT_CODE]\n{exit_code}"
            return output
        except subprocess.TimeoutExpired:
            return "错误: Docker 执行超时 (30s)"
        except FileNotFoundError:
            return "错误: Docker 不可用，请安装 Docker 或切换 sandbox_mode 为 subprocess"
        except Exception as e:
            logger.exception("Docker 执行失败")
            return f"错误: {e}"
        finally:
            if tmp_path is not None and os.path.exists(tmp_path):
                os.unlink(tmp_path)

    # ---- 工具元数据 ---------------------------------------------------

    @property
    def function_config(self) -> Dict:
        return {
            "type": "function",
            "function": {
                "name": "execute_python_code",
                "description": "执行 Python 代码片段（默认本地 Docker 沙箱执行，Docker 不可用时回退到 subprocess）。本地执行无法访问远程文件系统",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "content": {
                            "type": "string",
                            "description": "要执行的 Python 代码。本地/Docker 模式下不能访问远程文件系统。文件操作也可用 execute_shell_command",
                        }
                    },
                    "required": ["content"],
                },
                "x-returns": {
                    "description": "Python 代码执行的结构化结果",
                    "fields": {
                        "output": "str # 标准输出",
                        "has_error": "bool # 是否有错误",
                    },
                },
            },
        }
