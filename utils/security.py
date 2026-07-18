"""命令安全黑名单 + Python 沙箱模块白/黑名单。

拦截高危系统命令，保护运行环境不被意外破坏。
同时提供统一的 Python 沙箱模块列表，供 python.py 和 dynamic_tool_generator.py 共用。
"""

import re
import logging
from typing import List, Dict, Tuple, Set

logger = logging.getLogger(__name__)

# ═══════════════════════════════════════════════════════════════════════
# Python 沙箱 — 禁止导入/调用的模块与函数（供 AST 审计使用）
# ═══════════════════════════════════════════════════════════════════════

SANDBOX_FORBIDDEN_MODULES: Set[str] = {
    "os", "subprocess", "socket", "requests", "ctypes", "shutil",
    "sys", "pathlib", "glob", "tempfile", "pickle", "shelve", "marshal",
    "signal", "multiprocessing", "threading", "pty", "fcntl", "posix",
    "importlib", "builtins", "__builtins__",
}

SANDBOX_FORBIDDEN_FUNCS: Set[str] = {
    "eval", "exec", "compile", "__import__", "open", "breakpoint",
    "getattr", "setattr", "delattr",
}

SANDBOX_ALLOWED_IMPORTS: Set[str] = {
    "base64", "hashlib", "re", "json", "codecs", "itertools", "math",
    "string", "collections", "functools", "operator", "random",
    "urllib.parse", "html", "xml.etree.ElementTree", "binascii",
    "struct", "io", "textwrap", "datetime", "calendar", "fractions",
    "decimal", "statistics", "zlib", "gzip", "bz2", "lzma",
    "typing", "dataclasses", "enum", "copy", "numbers",
    "time",
}

SANDBOX_ALLOWED_THIRD_PARTY: Set[str] = {
    "Crypto", "Cryptodome", "gmpy2", "sympy", "numpy",
}

# 默认黑名单规则（面向 Linux 运行环境）。
# 每条规则包含 pattern（正则）和 reason（拦截原因）。
# 允许 CTF 攻击载荷通过（如反向 shell、提权 payload），
# 仅拦截会破坏 Agent 自身运行环境的高危操作。
_DEFAULT_BLACKLIST: List[Dict[str, str]] = [
    # ── 文件系统破坏 ──
    {
        "pattern": r"\brm\s+.*-rf\s*/?(\*|\s|$|\$|\"|')",
        "reason": "禁止递归删除根目录所有文件"
    },
    {
        "pattern": r"\brm\s+.*--no-preserve-root",
        "reason": "禁止绕过安全保护删除根目录"
    },
    {
        "pattern": r"\brm\s+.*-rf\s*~(\s|$|\"|')",
        "reason": "禁止递归删除用户主目录"
    },
    {
        "pattern": r"\brm\s+.*-rf\s*\$(\{|)\{?HOME\}?(\s|$|\"|')",
        "reason": "禁止递归删除用户主目录"
    },
    {
        "pattern": r"\brm\s+.*-r\s+-f\s*/?\s*(\*|\s|$|\$|\"|'|~)",
        "reason": "禁止递归删除根目录或主目录"
    },
    {
        "pattern": r"\bmkfs\.?\w*\s+/dev",
        "reason": "禁止格式化磁盘设备"
    },
    {
        "pattern": r"\bdd\s+if=\/dev\/(zero|urandom)\s+of=\/dev",
        "reason": "禁止覆写磁盘设备"
    },

    # ── 系统控制 ──
    {
        "pattern": r"\bshutdown\s+-",
        "reason": "禁止关闭/重启系统"
    },
    {
        "pattern": r"\breboot\b",
        "reason": "禁止重启系统"
    },
    {
        "pattern": r"\bpoweroff\b",
        "reason": "禁止关闭系统"
    },

    # ── Fork 炸弹 ──
    {
        "pattern": r":[()\s]*\{[()\s]*:[|&][^}]*\}[^;]*;",
        "reason": "疑似 Fork 炸弹（Shell 函数递归调用）"
    },
    {
        "pattern": r"\bperl\s+-e\b.*fork\s*\{.*fork\b",
        "reason": "疑似 Perl Fork 炸弹"
    },
    {
        "pattern": r"\bpython3?\s+-c\b.*['\"]__import__\(['\"]os['\"]\)\.fork\(\)",
        "reason": "疑似 Python Fork 炸弹"
    },

    # ── 管道 / 重定向破坏 ──
    {
        "pattern": r"\bcat\s+/dev/null\s*>\s*/dev/sd[a-z]+",
        "reason": "禁止清空磁盘设备"
    },
    {
        "pattern": r"\>\s*/dev/sd[a-z]+",
        "reason": "禁止覆写磁盘设备"
    },

    # ── 编码绕过（base64 / hex 编码后管道执行） ──
    {
        "pattern": r"\bbase64\s+.*-d\b.*\|",
        "reason": "禁止 base64 解码后管道执行（常见绕过手法）"
    },
    {
        "pattern": r"\bxxd\s+.*-r\b.*\|",
        "reason": "禁止 hex 解码后管道执行（常见绕过手法）"
    },
    {
        "pattern": r"\bopenssl\s+base64\s+-d\b.*\|",
        "reason": "禁止 OpenSSL base64 解码后管道执行"
    },

    # ── 管道到解释器（编码绕过最终执行路径） ──
    {
        "pattern": r"\|\s*(ba)?sh\b",
        "reason": "禁止管道到 shell 解释器"
    },
    {
        "pattern": r"\|\s*(d)?ash\b",
        "reason": "禁止管道到 dash 解释器"
    },
    {
        "pattern": r"\|\s*zsh\b",
        "reason": "禁止管道到 zsh 解释器"
    },
    {
        "pattern": r"\|\s*python3?\b",
        "reason": "禁止管道到 Python 解释器执行"
    },
    {
        "pattern": r"\|\s*perl\b",
        "reason": "禁止管道到 Perl 解释器执行"
    },
    {
        "pattern": r"\|\s*ruby\b",
        "reason": "禁止管道到 Ruby 解释器执行"
    },

    # ── 内联脚本执行（\b 替代 \s+ 防止 `python3 -c"code"` 绕过） ──
    {
        "pattern": r"\bpython3?\s+-c\b",
        "reason": "禁止 Python 内联脚本执行"
    },
    {
        "pattern": r"\bperl\s+-e\b",
        "reason": "禁止 Perl 内联脚本执行"
    },
    {
        "pattern": r"\bruby\s+-e\b",
        "reason": "禁止 Ruby 内联脚本执行"
    },
    {
        "pattern": r"\bphp\s+-r\b",
        "reason": "禁止 PHP 内联脚本执行"
    },
    {
        "pattern": r"\bnode\s+-e\b",
        "reason": "禁止 Node.js 内联脚本执行"
    },

    # ── rm 绕过变体 ──
    {
        "pattern": r"\brm\s+.*--no-preserve-root",
        "reason": "禁止绕过根目录保护删除"
    },

    # ── 权限提升后门 ──
    {
        "pattern": r"\becho\s+.*\s*>>\s*~/.ssh/authorized_keys",
        "reason": "禁止修改本地 SSH authorized_keys"
    },
    {
        "pattern": r"\becho\s+\S+\s+ALL=\(ALL\)\s+NOPASSWD:\s*ALL\s*>>\s*/etc/sudoers",
        "reason": "禁止修改 sudoers 文件"
    },
    {
        "pattern": r"\bcurl\s+\S+\s*\|?\s*(ba)?sh\b",
        "reason": "禁止 curl | sh 远程脚本执行（存在供应链风险）"
    },
    {
        "pattern": r"\bwget\s+\S+\s*-O\s*-?\s*\|?\s*(ba)?sh\b",
        "reason": "禁止 wget | sh 远程脚本执行（存在供应链风险）"
    },

    # ── 敏感服务停止 ──
    {
        "pattern": r"\bsystemctl\s+disable\s+sshd?\b",
        "reason": "禁止禁用 SSH 服务（会导致远程执行通道中断）"
    },
    {
        "pattern": r"\bsystemctl\s+stop\s+sshd?\b",
        "reason": "禁止停止 SSH 服务（会导致远程执行通道中断）"
    },
    {
        "pattern": r"\bkill(all|)\s+-9\s+[01]\b",
        "reason": "禁止 killer init 进程 (PID 0/1)"
    },
    {
        "pattern": r"\bkill(all|)\s+-s\s*9\s+[01]\b",
        "reason": "禁止 killer init 进程 (PID 0/1)"
    },
]


class CommandBlacklist:
    """命令安全黑名单。

    用法:
        bl = CommandBlacklist(config_rules)
        safe, reason = bl.check("rm -rf /")
        if not safe:
            raise RuntimeError(reason)
    """

    def __init__(self, extra_rules: List[Dict[str, str]] = None):
        self.rules: List[Tuple[re.Pattern, str]] = []

        for rule in _DEFAULT_BLACKLIST:
            try:
                self.rules.append((re.compile(rule["pattern"], re.IGNORECASE), rule["reason"]))
            except re.error as e:
                logger.warning("黑名单规则正则错误 '%s': %s", rule.get("pattern", ""), e)

        # 从配置中加载额外规则（可覆盖默认规则或追加新规则）
        if extra_rules:
            action_map = {"append": [], "replace": []}
            for r in extra_rules:
                action_map.setdefault(r.get("action", "append"), []).append(r)

            if action_map["replace"]:
                logger.info("配置指定了 replace 动作，使用自定义黑名单替换默认规则")
                self.rules = []
                for rule in action_map["replace"]:
                    self._add_rule(rule)
            else:
                for rule in action_map["append"]:
                    self._add_rule(rule)

    def _add_rule(self, rule: Dict[str, str]) -> None:
        try:
            self.rules.append((re.compile(rule["pattern"], re.IGNORECASE), rule["reason"]))
        except re.error as e:
            logger.warning("跳过无效黑名单规则 '%s': %s", rule.get("pattern", ""), e)

    def check(self, command: str) -> Tuple[bool, str]:
        """检查命令是否安全。

        Returns:
            (safe, reason): safe=True 表示命令可以执行；safe=False 时 reason 为拦截原因。
        """
        if not command or not isinstance(command, str):
            return True, ""

        for pattern, reason in self.rules:
            if pattern.search(command):
                return False, reason

        return True, ""

    def check_or_raise(self, command: str) -> None:
        """检查命令，不安全时抛出 RuntimeError。"""
        safe, reason = self.check(command)
        if not safe:
            msg = f"安全黑名单拦截: {reason}\n命令: {command[:200]}"
            logger.warning(msg)
            raise RuntimeError(msg)


# 全局单例（由 ToolUtils 或 solve_agent 初始化）
_global_blacklist: CommandBlacklist = None
_blacklist_lock = __import__('threading').Lock()


def get_blacklist() -> CommandBlacklist:
    """获取全局黑名单单例（线程安全）。"""
    global _global_blacklist
    if _global_blacklist is None:
        with _blacklist_lock:
            if _global_blacklist is None:
                _global_blacklist = CommandBlacklist()
    return _global_blacklist


def init_blacklist(extra_rules: List[Dict[str, str]] = None) -> CommandBlacklist:
    """初始化（或重新初始化）全局黑名单。"""
    global _global_blacklist
    with _blacklist_lock:
        _global_blacklist = CommandBlacklist(extra_rules)
    return _global_blacklist
