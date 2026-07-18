"""本地 Shell 执行工具。

历史背景: 原为 SSH 远程 Shell 执行器（Windows 主机通过 SSH 连接 Kali）。
现已改为本地直接执行（项目直接运行于 Kali 系统），类名保留 SSHShell 以兼容
外部引用（如 tool_chain_matcher 静态规则、测试用例），但内部实现为本地 subprocess。
"""
import subprocess
import logging
from typing import Dict
from ctf_tool.base_tool import BaseTool
from utils.security import get_blacklist

logger = logging.getLogger(__name__)


class SSHShell(BaseTool):
    """在本地 Kali 系统执行 Shell 命令。"""

    @property
    def tags(self):
        return ("shell", "pentest")

    def __init__(self, tool_config: dict = None):
        # 本地执行，无需初始化任何连接
        pass

    def execute(self, tool_name: str, arguments: dict) -> str:
        command = arguments.get("content", "")
        if not command:
            return "错误：未提供命令内容"

        # 安全黑名单检查
        try:
            get_blacklist().check_or_raise(command)
        except Exception as e:
            return f"安全检查拦截: {e}"

        try:
            result = subprocess.run(
                command,
                shell=True,
                capture_output=True,
                text=True,
                timeout=60,
                executable="/bin/bash",
            )
            output = result.stdout or ""
            if result.stderr:
                output += "\n[STDERR]\n" + result.stderr
            output += f"\n[EXIT_CODE]\n{result.returncode}"
            return output
        except subprocess.TimeoutExpired:
            return "错误: Shell 命令执行超时 (60s)"
        except FileNotFoundError:
            return "错误: /bin/bash 不可用，请确认运行环境为 Linux"
        except Exception as e:
            logger.exception("命令执行失败")
            return f"命令执行错误: {e}"

    @property
    def function_config(self) -> Dict:
        return {
            "type": "function",
            "function": {
                "name": "execute_shell_command",
                "description": "在本地 Kali 系统执行 Shell 命令，可用 curl, sqlmap, nmap, openssl 等系统已安装的工具",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "content": {
                            "type": "string",
                            "description": "要执行的 Shell 命令",
                        }
                    },
                    "required": ["content"],
                },
                "x-returns": {
                    "description": "Shell 命令执行的结构化结果",
                    "fields": {
                        "output": "str # 命令输出",
                        "has_error": "bool # 是否包含错误",
                    },
                },
            },
        }
