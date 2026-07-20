---
name: reverse-anti-debug-bypass
description: >-
  Anti-debug/anti-VM bypass playbook. Use when binary refuses to run under debugger, exits early, or behaves differently when traced. Covers ptrace detection, TracerPid checks, timing checks, and Windows IsDebuggerPresent. Includes binary patching strategies and LD_PRELOAD hooking.
---

# SKILL: 反调试/反 VM 绕过 — 二进制补丁与 Hook

> **AI LOAD INSTRUCTION**: Use this skill when the binary detects debugging/VM and changes behavior (early exit, wrong output, infinite loop). Focus on (1) detecting anti-debug patterns, (2) patching binary to bypass, (3) LD_PRELOAD hooking for runtime bypass. Always run `reverse_tools anti_analysis` first to identify patterns.

## 1. 前置检查

```
reverse_tools anti_analysis path=./binary
# 输出反调试/反 VM 特征:
#   - ptrace 调用
#   - /proc/self/status (TracerPid 检测)
#   - IsDebuggerPresent (Windows)
#   - VMware/VirtualBox/QEMU 字符串
```

常见反调试模式:

| 模式 | 检测方法 | 绕过策略 |
|------|---------|---------|
| ptrace 自附加 | `ptrace(PTRACE_TRACEME, 0, 0, 0)` 返回 -1 表示被调试 | NOP 掉 ptrace 调用或 LD_PRELOAD |
| TracerPid 检查 | 读 /proc/self/status 找 TracerPid: 0 | LD_PRELOAD hook open/read |
| 时间检查 | 用 time/clock/gettimeofday 测量执行时间 | LD_PRELOAD hook 返回固定时间 |
| int3 检测 | 在关键位置插入 int3,被调试器断下时改变流程 | NOP 掉 int3 (0xCC → 0x90) |
| /proc/self/maps | 检查内存映射中是否有调试器 | LD_PRELOAD hook open |
| 调试器窗口 | 检查环境变量 LINES/COLUMNS (gdb 设置) | 清除环境变量 |
| 反 VM CPUID | CPUID 指令返回 VM 厂商字符串 | patch CPUID 后的跳转 |

## 2. 绕过流程（三策略,按复杂度递增）

### 策略一：静态补丁二进制（最直接）

#### 步骤 1: 定位反调试代码

```
reverse_automated decompile function=main
# 或
reverse_tools disassemble path=./binary function=main
```

寻找 `ptrace`、`TracerPid`、`gettimeofday` 调用及随后的条件跳转。

#### 步骤 2: 修改条件跳转

常见模式:
```asm
call ptrace
test eax, eax
jnz debug_detected     ; 0x75 0xXX → 0xEB 0xXX (改 JNZ 为 JMP,跳过反调试)
; 或
jz debug_detected      ; 0x74 0xXX → 0xEB 0xXX (改 JZ 为 JMP)
```

补丁方法:

```python
# 用 pwntools 修改
from pwn import *
elf = ELF('./binary')
# 假设反调试跳转在 0x401234
elf.write(0x401234, b'\x90\x90')  # NOP 掉 jnz (2 字节)
elf.save('./binary_patched')
```

```bash
# 或用 r2 直接修改
r2 -w ./binary
> s 0x401234
> wa ret         # 在反调试函数入口写 ret
> q
```

#### 步骤 3: 验证补丁

```bash
chmod +x ./binary_patched
./binary_patched   # 不带调试器运行,确认行为正常
gdb ./binary_patched  # 带调试器运行,确认不再检测
```

### 策略二：LD_PRELOAD Hook（不改二进制）

适合: 二进制太大/太复杂不便 patch,或需要多次调整。

#### Hook ptrace

```c
// bypass_ptrace.c
long ptrace(int request, int pid, void *addr, void *data) {
    return 0;  // 假装成功
}
```

```bash
gcc -shared -fPIC -o bypass.so bypass_ptrace.c
LD_PRELOAD=./bypass.so gdb ./binary
```

#### Hook 时间函数

```c
// bypass_time.c
#include <time.h>
time_t time(time_t *t) {
    if (t) *t = 0;
    return 0;
}
int gettimeofday(struct timeval *tv, void *tz) {
    if (tv) { tv->tv_sec = 0; tv->tv_usec = 0; }
    return 0;
}
```

#### Hook 文件读取 (绕过 /proc/self/status 检查)

```c
// bypass_proc.c
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
ssize_t read(int fd, void *buf, size_t count) {
    ssize_t ret = ((ssize_t (*)(int, void *, size_t))dlsym(RTLD_NEXT, "read"))(fd, buf, count);
    // 替换 TracerPid 行
    char *p = strstr(buf, "TracerPid:\t");
    if (p) {
        strcpy(p + 11, "0\n");
    }
    return ret;
}
```

### 策略三：调试器内置绕过

#### gdb 跳过反调试

```bash
gdb ./binary
(gdb) catch syscall ptrace        # 在 ptrace 系统调用处断下
(gdb) commands
> set $eax = 0                    # 强制返回 0
> continue
> end
(gdb) run
```

#### gdb 跳过 int3

```bash
(gdb) handle SIGTRAP noprint nostop
(gdb) run
```

## 3. 常见陷阱

| 问题 | 解决方案 |
|------|---------|
| 补丁后二进制无法运行 | 检查 ELF 头 CRC;用 `patchelf --set-interpreter` 修复 |
| LD_PRELOAD 不生效 | 1) 二进制是静态链接(无法 hook);2) 用 SUID 权限 |
| ptrace 检查在多线程中 | 用 `prctl(PR_SET_DUMPABLE, 0)` 或全进程 hook |
| 反调试用 inotify 监控 /proc/self | 改用 namespace 隔离或 hook inotify_add_watch |
| 时间检查用 RDTSC 指令 | LD_PRELOAD 无法 hook;必须 patch 二进制(NOP RDTSC) |
| 反 VM 用多重检查 | 用 `strace -e trace=all ./binary` 看系统调用,逐一绕过 |
| 二进制是 UPX 加壳 | 先 `upx -d ./binary` 脱壳再分析 |

## 4. 工具链

```
reverse_tools (anti_analysis) → 识别反调试模式
→ reverse_automated (decompile function=main) → 定位反调试代码地址
→ 策略选择:
   ├─ 简单 ptrace 检查 → pwntools ELF.write 补丁 → 运行验证
   ├─ 复杂多检查 → LD_PRELOAD hook → 运行验证
   └─ 调试器内置 → gdb catch syscall → 运行验证
→ 绕过后: reverse_automated (angr_solve) 或继续手动分析
```

## 5. 检测清单(排查顺序)

按以下顺序排查反调试机制,从最常见到最少见:

1. **ptrace 自附加** — `strings binary | grep ptrace` + 反汇编看 ptrace 调用
2. **TracerPid 检查** — `strings binary | grep -i tracerpid` + 看 open("/proc/self/status")
3. **时间检查** — `strings binary | grep -iE "time|clock"` + 看 gettimeofday/clock_gettime
4. **int3 陷阱** — `objdump -d binary | grep "int.*\$0x3"` (寻找孤立 int3)
5. **调试器环境** — `strings binary | grep -iE "LINES|COLUMNS|TERM"` + 看 getenv
6. **反 VM** — `strings binary | grep -iE "vmware|vbox|qemu|hyperv"` + 看 cpuid
7. **加壳检测** — `file binary` + `readelf -h binary` 看节区是否异常

## 6. Windows 反调试特有

| API | 检测方法 | 绕过 |
|-----|---------|------|
| IsDebuggerPresent | 直接调用,返回 1 表示被调试 | patch 返回值为 0 |
| CheckRemoteDebuggerPresent | 同上 | patch |
| NtQueryInformationProcess | 查询 ProcessDebugPort | hook ntdll |
| OutputDebugString | 异常处理差异 | patch |
| FindWindow | 查找 OllyDbg/IDA 窗口 | 改调试器窗口标题 |
| PEB.BeingDebugged | 直接读 PEB | patch PEB 或用 patch 工具 |

Windows 逆向推荐用 x64dbg + ScyllaHide 插件(自动绕过大多数反调试)。
