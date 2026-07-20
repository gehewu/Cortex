"""逆向自动化工具 — Ghidra Headless 反编译 + angr 符号执行 + r2pipe 交叉引用。

提供"重型"逆向能力(与 reverse_tools.py 中的轻量侦查互补):
  - Ghidra Headless 反编译单个函数 / 全量函数到文件
  - r2pipe 交叉引用分析(谁调用 X / X 调用谁) + 函数列表 + flag 检查点定位
  - angr 符号执行自动求解(到达目标地址 / 满足约束的输入)

设计原则:
  - 所有外部工具(Ghidra/r2/angr)在调用前用 shutil.which 检测,缺失时返回友好提示
  - subprocess.run 带 30-300s 超时,大输出截断到 8000 字符
  - 跨平台:Ghidra 在 Linux/Mac 用 analyzeHeadless,Windows 用 analyzeHeadless.bat
  - 无网络依赖:angr 脚本通过子进程执行,避免阻塞主进程
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional

from ctf_tool.base_tool import BaseTool

logger = logging.getLogger(__name__)

# ── 超时配置 ─────────────────────────────────────────────────────────
_GHIDRA_TIMEOUT = 180          # Ghidra Headless 加载+反编译较慢,给 3 分钟
_R2_TIMEOUT = 30               # r2 命令通常很快
_ANGR_TIMEOUT = 120            # angr 符号执行可能较慢
_DECOMPILE_ALL_TIMEOUT = 600   # 全量反编译大二进制可能很慢

# 输出截断阈值
_MAX_OUTPUT = 8000


def _truncate(text: str, limit: int = _MAX_OUTPUT) -> str:
    """截断过长输出,保留首尾并标注总长度。"""
    if len(text) <= limit:
        return text
    head = text[: limit // 2]
    tail = text[-(limit // 2) :]
    return f"{head}\n\n... (截断,共 {len(text)} 字节,仅显示前后各 {limit // 2} 字节) ...\n\n{tail}"


def _resolve_path(path: str) -> str:
    """路径解析:支持相对路径自动查找 attachments/ 目录。"""
    if not path:
        return path
    if os.path.exists(path):
        return path
    alt = os.path.join("attachments", path)
    if os.path.exists(alt):
        return alt
    return path


# ══════════════════════════════════════════════════════════════════════
# Ghidra Headless 检测
# ══════════════════════════════════════════════════════════════════════

def _find_ghidra() -> Optional[str]:
    """查找 Ghidra Headless 分析器可执行文件。

    优先级:
      1. 环境变量 GHIDRA_HOME 指向的安装目录
      2. PATH 中的 analyzeHeadless / analyzeHeadless.bat
      3. 常见安装路径(Windows / Linux / macOS)
    """
    # 1) GHIDRA_HOME 环境变量
    ghidra_home = os.environ.get("GHIDRA_HOME", "")
    if ghidra_home:
        if sys.platform == "win32":
            candidate = os.path.join(ghidra_home, "support", "analyzeHeadless.bat")
        else:
            candidate = os.path.join(ghidra_home, "support", "analyzeHeadless")
        if os.path.exists(candidate):
            return candidate

    # 2) PATH 中查找
    path_candidates = ["analyzeHeadless.bat", "analyzeHeadless"] if sys.platform == "win32" else ["analyzeHeadless"]
    for name in path_candidates:
        found = shutil.which(name)
        if found:
            return found

    # 3) 常见安装路径
    common_paths = []
    if sys.platform == "win32":
        common_paths = [
            r"C:\ghidra\support\analyzeHeadless.bat",
            r"C:\Program Files\ghidra\support\analyzeHeadless.bat",
            r"C:\tools\ghidra\support\analyzeHeadless.bat",
        ]
    else:
        common_paths = [
            "/opt/ghidra/support/analyzeHeadless",
            "/usr/local/share/ghidra/support/analyzeHeadless",
            "/usr/share/ghidra/support/analyzeHeadless",
            os.path.expanduser("~/ghidra/support/analyzeHeadless"),
        ]
    for p in common_paths:
        if os.path.exists(p):
            return p

    return None


def _find_ghidra_script_dir() -> str:
    """获取 Ghidra 脚本目录(内置脚本 + 自定义脚本)。"""
    # 项目内 scripts/ghidra 目录
    here = os.path.dirname(os.path.abspath(__file__))
    project_root = os.path.dirname(here)
    local_scripts = os.path.join(project_root, "scripts", "ghidra")
    if os.path.isdir(local_scripts):
        return local_scripts
    return ""


# ══════════════════════════════════════════════════════════════════════
# Action: decompile — Ghidra Headless 反编译单个函数
# ══════════════════════════════════════════════════════════════════════

_DECOMPILE_SCRIPT = """// Ghidra Headless Script: DecompileFunction
// @category CTF
// 反编译指定函数并输出到 stdout
import ghidra.app.decompiler.DecompInterface
import ghidra.app.decompiler.DecompileOptions
import ghidra.util.task.ConsoleTaskMonitor

def decompile_function(name):
    deco = DecompInterface()
    deco.setOptions(DecompileOptions())
    deco.openProgram(currentProgram)
    fm = currentProgram.getFunctionManager()
    func = fm.getFunctionAt(toAddr(name))
    if func is None:
        # 尝试按名字查找
        funcs = list(fm.getFunctions(True))
        for f in funcs:
            if f.getName() == name:
                func = f
                break
    if func is None:
        print("FUNCTION_NOT_FOUND:" + name)
        return
    monitor = ConsoleTaskMonitor()
    result = deco.decompileFunction(func, 60, monitor)
    if result and result.decompileCompleted():
        print("=== DECOMPILED " + func.getName() + " @ " + str(func.getEntryPoint()) + " ===")
        print(result.getDecompiledFunction().getC())
    else:
        print("DECOMPILE_FAILED:" + name)

target = getScriptArgs()[0] if len(getScriptArgs()) > 0 else "main"
decompile_function(target)
"""


def _ghidra_decompile(path: str, function_name: str = "main") -> str:
    """Ghidra Headless 反编译单个函数。

    Args:
        path: 二进制文件路径
        function_name: 函数名(如 main / check / verify)或地址(如 0x401234)

    Returns:
        反编译的 C 代码,或错误提示
    """
    analyzer = _find_ghidra()
    if not analyzer:
        return (
            "Ghidra 未安装或未配置。请选择以下任一方式:\n"
            "  1. 下载 Ghidra: https://ghidra-sre.org/\n"
            "  2. 设置环境变量 GHIDRA_HOME 指向安装目录\n"
            "  3. 或将 analyzeHeadless 加入 PATH\n"
            "  4. Linux: apt install ghidra (Kali/Debian)\n"
            "\n"
            "替代方案: 使用 reverse_tools 的 disassemble action (objdump 反汇编)"
        )

    path = _resolve_path(path)
    if not os.path.exists(path):
        return f"错误: 文件不存在: {path}"

    with tempfile.TemporaryDirectory(prefix="cortex_ghidra_") as tmpdir:
        # 写入反编译脚本
        script_path = os.path.join(tmpdir, "DecompileFunction.py")
        with open(script_path, "w", encoding="utf-8") as f:
            f.write(_DECOMPILE_SCRIPT)

        # 项目临时目录用于 Ghidra 工程
        project_dir = os.path.join(tmpdir, "project")
        project_name = "cortex_proj"
        os.makedirs(project_dir, exist_ok=True)

        cmd = [
            analyzer,
            project_dir,
            project_name,
            "-import", path,
            "-overwrite",
            "-scriptPath", tmpdir,
            "-postScript", "DecompileFunction.py", function_name,
            "-deleteProject",
            "-noanalysis",  # 我们让 postScript 自己处理
        ]
        # 注意: 实际上 Ghidra 默认会做分析,-noanalysis 用于跳过自动分析
        # 但反编译需要分析完成,所以去掉这个标志
        cmd = [c for c in cmd if c != "-noanalysis"]

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=_GHIDRA_TIMEOUT,
                stdin=subprocess.DEVNULL,
            )
            output = result.stdout + "\n" + result.stderr
            # 提取反编译结果
            if "=== DECOMPILED" in output:
                # 截取从 === DECOMPILED 到结尾
                idx = output.find("=== DECOMPILED")
                decompiled = output[idx:]
                return _truncate(decompiled)
            elif "FUNCTION_NOT_FOUND" in output:
                return (
                    f"函数 '{function_name}' 未找到。\n"
                    "建议:\n"
                    "  1. 先用 list_functions action 列出所有函数\n"
                    "  2. 检查函数名拼写(strip/leading underscore)\n"
                    "  3. 尝试用地址(如 0x401234)代替函数名\n"
                    f"\nGhidra 原始输出(前 2000 字符):\n{output[:2000]}"
                )
            elif "DECOMPILE_FAILED" in output:
                return f"Ghidra 反编译失败。原始输出(前 2000 字符):\n{output[:2000]}"
            else:
                return f"Ghidra 执行完成,但未找到反编译输出。原始输出(前 3000 字符):\n{output[:3000]}"
        except subprocess.TimeoutExpired:
            return f"Ghidra 反编译超时({_GHIDRA_TIMEOUT}s)。大二进制可能需要更长时间,请尝试反编译特定函数。"
        except Exception as e:
            return f"Ghidra 执行失败: {e}"


# ══════════════════════════════════════════════════════════════════════
# Action: decompile_all — 全量反编译到文件
# ══════════════════════════════════════════════════════════════════════

_DECOMPILE_ALL_SCRIPT = """// Ghidra Headless Script: DecompileAllFunctions
// @category CTF
// 反编译所有函数并写入指定输出文件
import ghidra.app.decompiler.DecompInterface
import ghidra.app.decompiler.DecompileOptions
import ghidra.util.task.ConsoleTaskMonitor
import java.io.File as File

deco = DecompInterface()
deco.setOptions(DecompileOptions())
deco.openProgram(currentProgram)
monitor = ConsoleTaskMonitor()

out_path = getScriptArgs()[0] if len(getScriptArgs()) > 0 else "decompiled.c"
writer = File(out_path).getAbsolutePath()
f_out = open(writer, "w", encoding="utf-8")

fm = currentProgram.getFunctionManager()
funcs = list(fm.getFunctions(True))
total = len(funcs)
count = 0
for func in funcs:
    try:
        result = deco.decompileFunction(func, 60, monitor)
        if result and result.decompileCompleted():
            f_out.write("// ====== Function: " + func.getName() + " @ " + str(func.getEntryPoint()) + " ======\\n")
            f_out.write(result.getDecompiledFunction().getC())
            f_out.write("\\n\\n")
            count += 1
    except Exception as e:
        f_out.write("// FAILED to decompile " + func.getName() + ": " + str(e) + "\\n")

f_out.close()
print("DECOMPILE_ALL_DONE: " + str(count) + "/" + str(total) + " functions written to " + out_path)
"""


def _ghidra_decompile_all(path: str, output_path: str = "") -> str:
    """Ghidra Headless 全量反编译到文件。

    Args:
        path: 二进制文件路径
        output_path: 输出 .c 文件路径(默认放在临时目录)

    Returns:
        操作结果,包含输出文件路径和反编译统计
    """
    analyzer = _find_ghidra()
    if not analyzer:
        return (
            "Ghidra 未安装或未配置。请参考 decompile action 的安装提示。\n"
            "替代方案: 使用 reverse_tools 的 disassemble action (objdump 反汇编)"
        )

    path = _resolve_path(path)
    if not os.path.exists(path):
        return f"错误: 文件不存在: {path}"

    if not output_path:
        # 默认输出到 attachments/ 目录下的同名 .c 文件
        base = os.path.basename(path)
        stem = os.path.splitext(base)[0]
        attachments_dir = "attachments"
        os.makedirs(attachments_dir, exist_ok=True)
        output_path = os.path.join(attachments_dir, f"{stem}_decompiled.c")

    with tempfile.TemporaryDirectory(prefix="cortex_ghidra_all_") as tmpdir:
        script_path = os.path.join(tmpdir, "DecompileAllFunctions.py")
        with open(script_path, "w", encoding="utf-8") as f:
            f.write(_DECOMPILE_ALL_SCRIPT)

        project_dir = os.path.join(tmpdir, "project")
        project_name = "cortex_proj"
        os.makedirs(project_dir, exist_ok=True)

        cmd = [
            analyzer,
            project_dir,
            project_name,
            "-import", path,
            "-overwrite",
            "-scriptPath", tmpdir,
            "-postScript", "DecompileAllFunctions.py", os.path.abspath(output_path),
            "-deleteProject",
        ]

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=_DECOMPILE_ALL_TIMEOUT,
                stdin=subprocess.DEVNULL,
            )
            output = result.stdout + "\n" + result.stderr

            if "DECOMPILE_ALL_DONE" in output:
                # 提取统计
                m = re.search(r"DECOMPILE_ALL_DONE: (\d+)/(\d+)", output)
                if m:
                    success, total = m.group(1), m.group(2)
                else:
                    success, total = "?", "?"

                # 检查输出文件
                if os.path.exists(output_path):
                    size = os.path.getsize(output_path)
                    return (
                        f"全量反编译完成\n"
                        f"  成功函数: {success}/{total}\n"
                        f"  输出文件: {output_path}\n"
                        f"  文件大小: {size:,} 字节\n"
                        f"\n提示: 可以让 solve_agent 阅读该文件进行进一步分析,"
                        f"或用 execute_python_code 读取并搜索关键函数。"
                    )
                else:
                    return f"反编译报告完成({success}/{total}),但输出文件未生成。原始输出:\n{output[:2000]}"
            else:
                return f"Ghidra 执行完成,但未找到完成标志。原始输出(前 3000 字符):\n{output[:3000]}"
        except subprocess.TimeoutExpired:
            return f"Ghidra 全量反编译超时({_DECOMPILE_ALL_TIMEOUT}s)。建议用 decompile action 反编译特定函数。"
        except Exception as e:
            return f"Ghidra 执行失败: {e}"


# ══════════════════════════════════════════════════════════════════════
# r2pipe 分析
# ══════════════════════════════════════════════════════════════════════

def _r2_run(path: str, commands: List[str], timeout: int = _R2_TIMEOUT) -> str:
    """执行 r2 命令序列。

    Args:
        path: 二进制文件路径
        commands: r2 命令列表(如 ["aaa", "afl", "pdf @ main"])
        timeout: 超时秒数

    Returns:
        r2 输出文本
    """
    # 检查 r2 是否可用
    r2_bin = shutil.which("r2") or shutil.which("radare2")
    if not r2_bin:
        return (
            "radare2 未安装。请安装:\n"
            "  Linux: apt install radare2\n"
            "  macOS: brew install radare2\n"
            "  Windows: https://github.com/radareorg/radare2/releases\n"
            "  或从源码: git clone https://github.com/radareorg/radare2 && cd radare2 && sys/install.sh\n"
            "\n替代方案: 使用 reverse_tools 的 disassemble action (objdump)"
        )

    path = _resolve_path(path)
    if not os.path.exists(path):
        return f"错误: 文件不存在: {path}"

    # 构建 r2 命令行(-q 退出, -e bin.relocs.apply=true 应用重定位)
    cmd_str = ";".join(commands)
    cmd = [r2_bin, "-q", "-e", "bin.relocs.apply=true", "-c", cmd_str, path]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
        )
        return (result.stdout or "") + (result.stderr or "")
    except subprocess.TimeoutExpired:
        return f"radare2 执行超时({timeout}s)"
    except Exception as e:
        return f"radare2 执行失败: {e}"


def _r2_list_functions(path: str) -> str:
    """r2 列出所有函数。"""
    output = _r2_run(path, ["aaa", "afl"])
    if output.startswith("radare2 未安装"):
        return output
    return _truncate(f"=== 函数列表: {path} ===\n{output}")


def _r2_xref(path: str, symbol: str) -> str:
    """r2 交叉引用分析 — 谁调用 symbol / symbol 调用谁。

    Args:
        symbol: 函数名或地址(如 main / 0x401234 / sym.imp.system)
    """
    commands = [
        "aaa",
        # 查找 symbol 地址
        f"?v {symbol}",
        # 谁调用 symbol (xref to)
        f"axt {symbol}",
        # symbol 调用谁 (xref from)
        f"axf {symbol}",
    ]
    output = _r2_run(path, commands)

    if output.startswith("radare2 未安装"):
        return output

    lines = [
        f"=== 交叉引用分析: {path} ===",
        f"目标: {symbol}",
        "",
        "--- 谁调用 {0} (xref to) ---".format(symbol),
    ]
    # r2 axt 输出已包含在 output 中,直接分段展示
    formatted = _format_r2_xref_output(output, symbol)
    return _truncate("\n".join(lines) + "\n" + formatted)


def _format_r2_xref_output(output: str, symbol: str) -> str:
    """格式化 r2 xref 输出。"""
    # r2 的 axt 和 axf 输出可能混在一起,简单按段返回
    return output


def _r2_find_flag_checks(path: str) -> str:
    """r2 自动定位 flag 检查点 — 搜索比较字符串和关键调用。

    策略:
      1. 搜索 "flag" "correct" "wrong" "success" "fail" 等关键字符串
      2. 找到字符串的 xref,定位比较点
      3. 输出比较点附近的反汇编
    """
    commands = [
        "aaa",
        # 搜索所有字符串引用
        "iz~flag,correct,wrong,success,fail,right,invalid,try,again,win,lose",
        # 搜索比较指令
        "/a cmp",
        "/a test",
    ]
    output = _r2_run(path, commands, timeout=60)

    if output.startswith("radare2 未安装"):
        return output

    lines = [
        f"=== Flag 检查点定位: {path} ===",
        "",
        "--- 关键字符串引用 ---",
        output,
        "",
        "--- 分析提示 ---",
        "1. 在字符串引用中查找 'Correct'/'Wrong'/'Success'/'Fail' 等",
        "2. 用 axt <字符串地址> 找到引用该字符串的代码位置",
        "3. 在该位置附近下断点,观察比较前的输入变换",
        "4. 典型 CTF 逆向: 输入 → 变换 → 与常量比较 → 输出正确/错误",
    ]
    return _truncate("\n".join(lines))


# ══════════════════════════════════════════════════════════════════════
# angr 符号执行
# ══════════════════════════════════════════════════════════════════════

_ANGR_SOLVE_TEMPLATE = """#!/usr/bin/env python3
# angr 符号执行求解脚本 - 由 Cortex reverse_automated 自动生成
import sys
import angr
import claripy

binary = {binary!r}
target_addr = {target_addr!r}
avoid_addrs = {avoid_addrs!r}
find_str = {find_str!r}
timeout = {timeout!r}

# 创建项目
proj = angr.Project(binary, auto_load_libs=False)
state = proj.factory.entry_state()

# 创建 simulation manager
simgr = proj.factory.simulation_manager(state)

# 确定目标
if isinstance(target_addr, int) and target_addr > 0:
    find_addr = target_addr
elif find_str:
    # 在内存中搜索字符串
    find_str_bytes = find_str.encode() if isinstance(find_str, str) else find_str
    # 用 lambda 在每次步骤检查内存中是否出现目标字符串
    def find_func(s):
        return find_str_bytes in s.posix.dumps(1)  # stdout
    find_addr = find_func
else:
    print("ERROR: 需要 target_addr 或 find_str")
    sys.exit(1)

print(f"[*] 开始符号执行...")
print(f"[*] 目标: {{target_addr if isinstance(target_addr, int) else find_str}}")
print(f"[*] 避免: {{avoid_addrs}}")

try:
    simgr.explore(find=find_addr, avoid=avoid_addrs or None)
except Exception as e:
    print(f"ERROR: explore 失败: {{e}}")
    sys.exit(1)

if simgr.found:
    found_state = simgr.found[0]
    solution = found_state.posix.dumps(0)  # stdin
    print(f"\\n[+] 找到解!")
    print(f"[+] 输入(stdin): {{solution}}")
    print(f"[+] 输入(hex): {{solution.hex()}}")
    print(f"[+] 输入(repr): {{solution!r}}")
    # 尝试解码为可打印
    try:
        printable = solution.decode('ascii', errors='replace')
        print(f"[+] 输入(ascii): {{printable}}")
    except Exception:
        pass
else:
    print(f"\\n[-] 未找到解")
    print(f"    active states: {{len(simgr.active)}}")
    print(f"    deadended: {{len(simgr.deadended)}}")
    print(f"    提示: 1) 尝试增加 timeout 2) 检查 avoid 地址 3) 简化 target 条件")
    sys.exit(1)
"""


def _angr_solve(
    path: str,
    target_addr: str = "",
    avoid_addrs: List[str] = None,
    find_str: str = "",
    timeout: int = _ANGR_TIMEOUT,
) -> str:
    """angr 符号执行求解。

    Args:
        path: 二进制文件路径
        target_addr: 目标地址(如 "0x401234") — 到达此地址即视为成功
        avoid_addrs: 要避免的地址列表(如错误处理路径)
        find_str: 目标字符串(如 "Correct") — stdout 出现此字符串即视为成功
        timeout: 超时秒数

    Returns:
        求解结果,包含满足条件的输入
    """
    # 检查 angr 是否可用
    try:
        import angr  # noqa: F401
    except ImportError:
        return (
            "angr 未安装。请安装: pip install angr\n"
            "  注意: angr 仅支持 Linux/macOS,Windows 用户请使用 WSL2\n"
            "  或参考: https://docs.angr.io/\n"
            "\n替代方案: 用 reverse_tools 的 disassemble action 手动分析,"
            "或用 Ghidra decompile 反编译后人工求解"
        )

    path = _resolve_path(path)
    if not os.path.exists(path):
        return f"错误: 文件不存在: {path}"

    # 解析地址
    target = 0
    if target_addr:
        try:
            target = int(target_addr, 0)  # 支持 0x 前缀
        except (ValueError, TypeError):
            return f"错误: target_addr 格式无效: {target_addr}(应为 0x401234 或 4194308)"

    avoid = []
    for a in (avoid_addrs or []):
        try:
            avoid.append(int(a, 0))
        except (ValueError, TypeError):
            pass

    # 生成求解脚本
    script_content = _ANGR_SOLVE_TEMPLATE.format(
        binary=os.path.abspath(path),
        target_addr=target,
        avoid_addrs=avoid,
        find_str=find_str,
        timeout=timeout,
    )

    # 写入临时文件并执行
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".py", prefix="cortex_angr_", delete=False, encoding="utf-8"
    ) as f:
        f.write(script_content)
        script_path = f.name

    try:
        result = subprocess.run(
            [sys.executable, script_path],
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=os.getcwd(),
            stdin=subprocess.DEVNULL,
        )
        output = result.stdout + "\n" + result.stderr
        return _truncate(f"=== angr 符号执行求解 ===\n{output}")
    except subprocess.TimeoutExpired:
        return (
            f"angr 求解超时({timeout}s)。\n"
            "建议:\n"
            "  1. 增加 timeout 参数\n"
            "  2. 提供 avoid_addrs 跳过错误路径,加速求解\n"
            "  3. 简化目标条件(用 find_str 代替 target_addr)\n"
            "  4. 检查二进制是否过大,angr 对小二进制效果最好"
        )
    except Exception as e:
        return f"angr 执行失败: {e}"
    finally:
        try:
            os.unlink(script_path)
        except Exception:
            pass


# ══════════════════════════════════════════════════════════════════════
# 工具类
# ══════════════════════════════════════════════════════════════════════

class ReverseAutomatedTool(BaseTool):
    """逆向自动化工具 — Ghidra Headless 反编译 + angr 符号执行 + r2pipe 分析。

    与 reverse_tools.py 互补:
      - reverse_tools: 轻量侦查(纯 Python,无外部依赖)
      - reverse_automated: 重型分析(需 Ghidra/r2/angr,但能反编译+自动求解)
    """

    @property
    def tags(self):
        return ("reverse", "decompile", "symbolic", "analysis")

    def execute(self, tool_name: str, arguments: dict) -> str:
        action = arguments.get("action", "")
        path = arguments.get("path", "")

        if not path:
            return "错误: 需要 path 参数(二进制文件路径)"

        if action == "decompile":
            return _ghidra_decompile(path, arguments.get("function", "main"))

        elif action == "decompile_all":
            return _ghidra_decompile_all(path, arguments.get("output_path", ""))

        elif action == "list_functions":
            return _r2_list_functions(path)

        elif action == "xref":
            symbol = arguments.get("symbol", "")
            if not symbol:
                return "错误: xref 操作需要 symbol 参数(函数名或地址)"
            return _r2_xref(path, symbol)

        elif action == "find_flag_checks":
            return _r2_find_flag_checks(path)

        elif action == "angr_solve":
            return _angr_solve(
                path,
                target_addr=arguments.get("target_addr", ""),
                avoid_addrs=arguments.get("avoid_addrs", []),
                find_str=arguments.get("find_str", ""),
                timeout=arguments.get("timeout", _ANGR_TIMEOUT),
            )

        else:
            return (
                f"未知 action: {action}\n"
                "可用:\n"
                "  decompile — Ghidra 反编译单个函数 (参数: function)\n"
                "  decompile_all — 全量反编译到文件 (参数: output_path)\n"
                "  list_functions — r2 列出所有函数\n"
                "  xref — r2 交叉引用分析 (参数: symbol)\n"
                "  find_flag_checks — r2 自动定位 flag 检查点\n"
                "  angr_solve — angr 符号执行求解 (参数: target_addr/avoid_addrs/find_str)"
            )

    @property
    def function_config(self) -> Dict:
        return {
            "type": "function",
            "function": {
                "name": "reverse_automated",
                "description": (
                    "逆向自动化工具(重型分析,需 Ghidra/r2/angr)。与 reverse_tools 互补:\n"
                    "1) decompile — Ghidra Headless 反编译单个函数为 C 代码(参数: function, 默认 main);\n"
                    "2) decompile_all — 全量反编译所有函数到 .c 文件(参数: output_path);\n"
                    "3) list_functions — r2 列出所有函数;\n"
                    "4) xref — r2 交叉引用分析(谁调用 X / X 调用谁,参数: symbol);\n"
                    "5) find_flag_checks — r2 自动定位 flag 检查点(搜索 Correct/Wrong 等关键字符串引用);\n"
                    "6) angr_solve — angr 符号执行自动求解(参数: target_addr 或 find_str, avoid_addrs)。"
                    "工具缺失时会返回安装提示并优雅降级。"
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": [
                                "decompile", "decompile_all", "list_functions",
                                "xref", "find_flag_checks", "angr_solve",
                            ],
                            "description": "操作类型",
                        },
                        "path": {
                            "type": "string",
                            "description": "二进制文件路径",
                        },
                        "function": {
                            "type": "string",
                            "description": "decompile 操作的目标函数名(如 main/check/verify)或地址(如 0x401234)",
                        },
                        "output_path": {
                            "type": "string",
                            "description": "decompile_all 的输出 .c 文件路径(默认 attachments/<binary>_decompiled.c)",
                        },
                        "symbol": {
                            "type": "string",
                            "description": "xref 操作的目标符号(函数名或地址)",
                        },
                        "target_addr": {
                            "type": "string",
                            "description": "angr_solve 的目标地址(如 0x401234),到达此地址即视为成功",
                        },
                        "avoid_addrs": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "angr_solve 要避免的地址列表(如错误处理路径)",
                        },
                        "find_str": {
                            "type": "string",
                            "description": "angr_solve 的目标字符串(如 'Correct'),stdout 出现即视为成功",
                        },
                        "timeout": {
                            "type": "integer",
                            "description": "angr_solve 超时秒数(默认 120)",
                        },
                    },
                    "required": ["action", "path"],
                },
                "x-returns": {
                    "description": "逆向自动化的结构化结果",
                    "fields": {
                        "decompiled_code": "str # 反编译的 C 代码(decompile)",
                        "output_file": "str # 全量反编译输出文件路径(decompile_all)",
                        "functions_list": "list # 函数列表(list_functions)",
                        "xref_callers": "list # 调用者列表(xref)",
                        "xref_callees": "list # 被调用者列表(xref)",
                        "flag_check_points": "list # flag 检查点地址(find_flag_checks)",
                        "solution_input": "str # angr 求解的输入(angr_solve)",
                        "tool_available": "bool # 工具是否可用(Ghidra/r2/angr)",
                    },
                },
            },
        }