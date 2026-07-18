"""ReverseSpecialist — 逆向工程领域专家知识注入。

覆盖: 静态分析, 动态调试, 反编译, 加壳脱壳, 代码混淆, 算法逆向。
"""

from agent.specialists.base import SpecialistBase


class ReverseSpecialist(SpecialistBase):
    category = "reverse"
    skill_dirs = []  # 暂无独立 SKILL.md 文件，使用内置方法论

    def get_methodology(self) -> str:
        return (
            "## 逆向工程方法论\n"
            "1. 静态分析: 文件格式识别, 反汇编/反编译, 字符串搜索, 导入表分析\n"
            "2. 动态分析: 断点跟踪, 内存检查, 输入追踪, 行为监控\n"
            "3. 关键定位: 错误消息交叉引用, 字符串回溯, API 调用点, 条件断点\n"
            "4. 反逆向对抗: 反调试(ptrace), 代码混淆, 虚拟化保护, 加壳\n"
            "5. 算法逆向: 加密/哈希/编码函数的识别与重实现\n"
        )

    def get_first_pass_payloads(self) -> str:
        return (
            "## 逆向快速检查清单\n"
            "- 文件识别: `file BINARY`, `strings BINARY | head -50`\n"
            "- 关键字符串: flag, password, success, error, correct, wrong\n"
            "- 导入函数: 加密(crypto), 网络(socket), 反调试(ptrace), 输入(scanf/read)\n"
            "- Python: pycdc/pycdas 反编译, marshal/uncompyle6\n"
            "- Java/Kotlin: jadx, CFR, apktool, dex2jar\n"
            "- .NET: dnSpy, ILSpy, de4dot\n"
            "- Go: 符号恢复(go_parser), 查找 main_main\n"
            "- Rust: 字符串在 .rodata, 关注 main 和 panic 路径\n"
            "- C/C++: Ghidra/IDA, 关注 cmp/jne 等条件分支后的跳转位置\n"
            "- 动态调试: 在关键比较处下断点, 观察输入如何变换\n"
            "- 常用工具: Ghidra, IDA, x64dbg, GDB, Frida, angr(符号执行)\n"
        )

    def filter_skills(self, blackboard=None, query: str = "") -> list:
        return []
