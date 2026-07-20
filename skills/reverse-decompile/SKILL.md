---
name: reverse-decompile
description: >-
  Binary decompilation playbook. Use when you need to recover C-like source from compiled binaries (ELF/PE/Mach-O). Covers Ghidra Headless workflow, IDA alternatives, function identification, and string xref-based flag check localization.
---

# SKILL: 反编译与代码恢复 — Ghidra Headless 工作流

> **AI LOAD INSTRUCTION**: Use this skill when facing a reverse engineering challenge with a compiled binary. Focus on (1) full decompilation to .c file, (2) targeted function decompilation, (3) string xref to locate flag checks. Prefer Ghidra Headless; fall back to objdump if Ghidra unavailable.

## 1. 前置检查

- `reverse_tools recon` → 确认文件格式 (ELF/PE/Mach-O) 和保护机制
- 确认 Ghidra 是否可用: 环境变量 `GHIDRA_HOME` 或 PATH 中的 `analyzeHeadless`
- 若不可用 → 降级用 `reverse_tools disassemble` (objdump 反汇编,无 C 代码但能看到指令)

## 2. 分析流程（三阶段）

### 阶段一：全量反编译（适合小二进制 < 5MB）

```
reverse_automated decompile_all path=./binary
# 输出: attachments/<binary>_decompiled.c
```

输出 .c 文件包含所有函数的反编译结果。可用 `execute_python_code` 读取并搜索:

```python
with open("attachments/binary_decompiled.c") as f:
    code = f.read()
# 搜索关键函数
import re
for m in re.finditer(r'// ====== Function: (\w+)', code):
    print(m.group(1))
# 定位 flag 检查函数
for keyword in ["flag", "correct", "check", "verify", "compare"]:
    idx = code.lower().find(keyword)
    if idx > 0:
        print(f"Found '{keyword}' at offset {idx}")
        print(code[max(0,idx-200):idx+500])
```

### 阶段二：定向反编译（适合大二进制或已知目标函数）

先用 `list_functions` 列出所有函数:

```
reverse_automated list_functions path=./binary
# r2 输出函数表,从中找到 main / check / verify 等关键函数
```

然后反编译特定函数:

```
reverse_automated decompile path=./binary function=check
reverse_automated decompile path=./binary function=0x401234
```

### 阶段三：定位 Flag 检查点

```
# 自动搜索关键字符串引用
reverse_automated find_flag_checks path=./binary
```

或在 Ghidra GUI 中运行 `scripts/ghidra/FindStringXrefs.py`:

```
# Headless 方式
analyzeHeadless /tmp/proj cortex_proj \
  -import ./binary -overwrite \
  -scriptPath scripts/ghidra \
  -postScript FindStringXrefs.py \
  -deleteProject
```

找到引用 "Correct"/"Wrong" 等字符串的地址后:

```
# 反编译该地址所在函数
reverse_automated decompile path=./binary function=0x401234
# 或查看交叉引用
reverse_automated xref path=./binary symbol=0x401234
```

## 3. 常见陷阱

| 问题 | 解决方案 |
|------|---------|
| Ghidra 反编译输出为空 | 二进制可能 stripped;用 `list_functions` 看是否有识别的函数 |
| 函数名找不到 | stripped 二进制无符号;用地址(0x401234)代替函数名 |
| 反编译结果包含 `FUN_401234` | Ghidra 对无符号函数自动命名,地址即函数地址 |
| angr/gdb 显示地址与 Ghidra 不一致 | PIE 二进制基址不同;Ghidra 用 0x100000 基址,gdb 用 0x555555554000 |
| C 代码有 `undefinedX` 类型 | 函数原型未识别;手动设置函数签名提升可读性 |
| 反编译超时(180s) | 二进制过大;改用 `decompile` 反编译特定函数而非 `decompile_all` |

## 4. 工具链

```
reverse_tools (recon) → reverse_automated (list_functions)
→ reverse_automated (find_flag_checks) → reverse_automated (decompile function=X)
→ execute_python_code (读取 .c 文件分析逻辑)
→ 若需自动求解: reverse_automated (angr_solve)
```

## 5. 反编译后分析模式

### 模式 A: 输入变换 + 常量比较

```c
// 典型 CTF 逆向模式
int check(char *input) {
    for (int i = 0; i < strlen(input); i++) {
        input[i] ^= 0x42;  // XOR 变换
    }
    return strcmp(input, "lrnexs}c`zr") == 0;  // 与常量比较
}
// 解法: 对常量字符串做反向 XOR
```

### 模式 B: 多分支条件

```c
if (input[0] == 'f' && input[1] == 'l' && ...) {
    print("Correct");
}
// 解法: 直接读取比较字符,或用 angr_solve find_str="Correct"
```

### 模式 C: 数学运算验证

```c
if (input[0] * 2 + input[1] == 0x123) {
    print("Success");
}
// 解法: 用 z3 约束求解,或用 angr_solve
```
