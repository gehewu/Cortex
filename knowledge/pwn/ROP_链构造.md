---
tags: pwn,rop,ret2libc,gadget
tools: binary_analysis, execute_python_code, execute_shell_command
---

# ROP 链构造

ROP (Return-Oriented Programming) 用于绕过 NX. 步骤: 1) 找 gadgets (pop rdi; ret, pop rsi; ret 等); 2) 在 libc 中找 system 和 /bin/sh; 3) 构造链: padding + pop_rdi + binsh_addr + system_addr. 工具: ROPgadget --binary, ropper, pwntools. 常用: ROPgadget --binary libc.so.6 --only 'pop|ret'. x64 传参: rdi, rsi, rdx, rcx, r8, r9. x86 传参: 栈传参. ret2libc: 泄露 puts@got → 计算 libc 基址 → 调用 system('/bin/sh').

## Checklist

1. 找溢出偏移; 2. 泄露 libc 地址; 3. 计算 libc 基址; 4. 找 system/binsh; 5. 构造 ROP 链