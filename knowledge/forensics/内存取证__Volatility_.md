---
tags: forensics,memory,volatility,dump,取证
tools: execute_shell_command
---

# 内存取证 (Volatility)

Volatility 内存取证: 1) 识别镜像 (volatility -f mem.dmp imageinfo); 2) 列出进程 (volatility -f mem.dmp --profile=Win10 pslist); 3) 提取进程 (volatility -f mem.dmp procdump -p PID -D out/); 4) 扫描 cmdline (volatility cmdline); 5) 扫描网络 (volatility netscan); 6) 提取文件 (volatility filescan + dumpfiles); 7) 提取哈希 (volatility hashdump); 8) 剪贴板 (volatility clipboard). Volatility3 语法: vol -f mem.dmp windows.pslist. 注意: profile 正确选择是关键.

## Checklist

1. 识别镜像类型和 profile; 2. 进程列表分析; 3. 提取可疑进程; 4. 网络连接; 5. 命令行历史; 6. 密码哈希提取