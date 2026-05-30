import subprocess
import sys
import tempfile
import os
import time
import logging
import textwrap
import ast
from typing import Optional, Dict
from ctf_tool.base_tool import BaseTool
from ctf_tool.ssh_client import SSHClient
from config import Config
from utils.security import get_blacklist

logger = logging.getLogger(__name__)


class PythonTool(BaseTool):
    """在本地或远程执行 Python 代码片段。"""

    _SANDBOX_MODES = ("subprocess", "docker")

    def __init__(self, tool_config: Optional[Dict] = None):
        tool_config = tool_config or {}
        self.remote = self._resolve_remote(tool_config.get("default_mode"))
        if self.remote:
            ssh_config: dict = Config.get_tool_config("ssh_shell")
            self.ssh = SSHClient(
                hostname=ssh_config.get("host", "127.0.0.1"),
                port=ssh_config.get("port", 22),
                username=ssh_config.get("username", ""),
                password=ssh_config.get("password", ""),
            )
        # 沙箱模式：subprocess / docker
        self.sandbox_mode = self._resolve_sandbox(tool_config.get("sandbox_mode"))

    # ---- 模式解析 -----------------------------------------------------

    @staticmethod
    def _resolve_remote(default_mode: Optional[str] = None) -> bool:
        """决定本地/远程执行模式。"""
        env_mode = os.getenv("AGENT_PYTHON_MODE")
        if env_mode in ("local", "remote"):
            return env_mode == "remote"
        if default_mode in ("local", "remote"):
            return default_mode == "remote"
        if os.getenv("AGENT_NON_INTERACTIVE") == "1":
            return False
        # 交互模式：询问用户
        print("\n--- Python 执行选项 ---")
        print("1. 本地执行")
        print("2. 远程执行")
        try:
            return input("请选择 (1/2): ").strip() == "2"
        except EOFError:
            logger.warning("非交互模式，默认使用本地执行")
            return False

    @staticmethod
    def _resolve_sandbox(mode: Optional[str] = None) -> str:
        """决定本地沙箱模式（仅本地执行有效）。

        优先级: 配置项 > 环境变量 AGENT_PYTHON_SANDBOX > 默认 subprocess。
        """
        effective = mode or os.getenv("AGENT_PYTHON_SANDBOX", "subprocess")
        if effective not in PythonTool._SANDBOX_MODES:
            logger.warning("未知的 sandbox_mode '%s', 回退到 subprocess", effective)
            return "subprocess"
        if effective == "docker" and not PythonTool._docker_available():
            logger.warning("Docker 不可用, 回退到 subprocess 沙箱")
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

    def execute(self, tool_name: str, arguments: dict) -> str:
        content = arguments.get("content", "")
        content = self._fix_indentation(content)
        get_blacklist().check_or_raise(content)
        if self.remote:
            return self._execute_remotely(content)
        if self.sandbox_mode == "docker":
            logger.info("使用 Docker 沙箱执行 Python 代码")
            return self._execute_in_docker(content)
        logger.warning("以 subprocess 模式执行任意 Python 代码 — 确保代码来源可信")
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
            return stdout + stderr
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
            return stdout + stderr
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

    # ---- 远程执行 -----------------------------------------------------

    def _execute_remotely(self, content: str) -> str:
        import base64
        temp_name = f"py_script_{int(time.time())}.py"
        try:
            encoded = base64.b64encode(content.encode()).decode()
            upload_cmd = f"echo '{encoded}' | base64 -d > {temp_name}"
            self.ssh.exec(upload_cmd)
            output = self.ssh.exec(f"python3 {temp_name}")
            return output
        finally:
            try:
                self.ssh.exec(f"rm -f {temp_name}")
            except Exception:
                pass

    # ---- 工具元数据 ---------------------------------------------------

    @property
    def function_config(self) -> Dict:
        return {
            "type": "function",
            "function": {
                "name": "execute_python_code",
                "description": "执行 Python 代码片段",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "content": {
                            "type": "string",
                            "description": "要执行的 Python 代码",
                        }
                    },
                    "required": ["content"],
                },
            },
        }
