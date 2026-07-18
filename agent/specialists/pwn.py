"""PwnSpecialist — 二进制漏洞利用领域专家知识注入。

覆盖: 栈溢出, 堆利用, 格式化字符串, ROP, 沙箱逃逸, 内核利用。
"""

from agent.specialists.base import SpecialistBase


class PwnSpecialist(SpecialistBase):
    category = "pwn"
    skill_dirs = []  # 暂无独立 SKILL.md 文件，使用内置方法论

    def get_methodology(self) -> str:
        return (
            "## 二进制漏洞利用方法论\n"
            "1. 信息收集: file, checksec, strings, objdump, readelf\n"
            "2. 漏洞定位: 输入点分析, fuzz(模糊测试), 符号执行, 源码审计\n"
            "3. 利用开发: 控制流劫持 → 信息泄露 → ROP → shellcode/syscall\n"
            "4. 现代防御: ASLR/PIE(需泄露基址), NX(用 ROP/JOP), Stack Canary(泄露或跳板)\n"
            "5. CTF 常见考点: ret2libc, ret2syscall, heap(UAF/fastbin/tcache), fmtstr, seccomp\n"
        )

    def get_first_pass_payloads(self) -> str:
        return (
            "## PWN 快速检查清单\n"
            "- 保护检查: `checksec --file=binary` → PIE/NX/Canary/RELRO/Fortify\n"
            "- 栈溢出: `pattern create N`, `pattern offset ADDR`, ret2win/ret2libc/ROP\n"
            "- 格式化字符串: %p(泄露), %n(写), GOT 覆写\n"
            "- 堆利用: tcache poisoning, fastbin dup, unsorted bin attack, house of 系列\n"
            "- ret2libc: 泄露 libc 地址 → 计算基址 → system(\"/bin/sh\")\n"
            "- ROP: ROPgadget, one_gadget, syscall execve(0x3b)\n"
            "- 常见工具: pwntools, GDB+peda/pwndbg, Ghidra/IDA, ROPgadget, one_gadget\n"
            "- 关键: 先用 `cyclic N` + `cyclic -l ADDR` 确定偏移，再考虑利用链\n"
        )

    def filter_skills(self, blackboard=None, query: str = "") -> list:
        return []
