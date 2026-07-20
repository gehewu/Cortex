---
tags: pwn,checksec,elf,nx,canary,pie,relro
tools: binary_analysis, file_analyzer
---

# PWN 入门 — ELF 保护机制 checksec

ELF 保护检测: 使用 checksec 或 pwntools: ELF('./binary').checksec(). 保护机制: NX (No eXecute, 栈不可执行, 绕过: ROP); Canary (栈保护, 绕过: 泄露 canary 值); PIE (位置无关, 地址随机化, 绕过: 泄露基址); RELRO (只读重定位, Full RELRO 阻止 GOT 覆写, Partial RELRO 可覆写 GOT). 无保护时可直接注入 shellcode 到栈上执行. PIE 禁用时固定地址可直接使用 gadgets.

## Checklist

1. checksec 查看保护; 2. file/arch 识别架构; 3. strings 查看字符串; 4. 确定利用策略