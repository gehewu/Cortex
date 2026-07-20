---
name: reverse-symbolic-execution
description: >-
  Symbolic execution playbook using angr. Use when binary has a clear "Correct"/"Wrong" branch or target address to reach, and manual analysis of the transformation is complex. Covers explore() with find/avoid, stdin extraction, and common performance pitfalls.
---

# SKILL: 符号执行自动求解 — angr 工作流

> **AI LOAD INSTRUCTION**: Use this skill when the binary takes user input, transforms it, and compares against a target (printing "Correct"/"Wrong"). Symbolic execution can automatically find the input that reaches the "Correct" branch. Requires angr installed (Linux/macOS only; Windows users need WSL2).

## 1. 前置检查

- `reverse_tools recon` → 确认是 ELF/PE 二进制,检查是否 stripped
- `reverse_automated decompile function=main` → 了解输入处理逻辑
- 确认 angr 已安装: `pip install angr` (仅 Linux/macOS)
- 若 angr 不可用 → 降级为手动分析 (模式 A/B/C 见 reverse-decompile SKILL)

## 2. 求解流程（两阶段）

### 阶段一：定位目标地址/字符串

先用反汇编/反编译找到:

1. **目标地址**: 输出 "Correct" 的代码地址 (用 `reverse_automated find_flag_checks`)
2. **避免地址**: 输出 "Wrong"/"Error" 的代码地址
3. **目标字符串**: 也可直接用 "Correct" 字符串作为 find 条件

```
reverse_automated find_flag_checks path=./binary
# 输出关键字符串引用地址,从中识别:
#   - find_addr: "Correct!" 输出位置
#   - avoid_addr: "Wrong!" 输出位置
```

### 阶段二：运行 angr 求解

#### 方式 A: 用 find_str (最简单,推荐先试)

```
reverse_automated angr_solve
  path=./binary
  find_str=Correct
  avoid_addrs=["0x401256"]
  timeout=120
```

#### 方式 B: 用 target_addr (更精确)

```
reverse_automated angr_solve
  path=./binary
  target_addr=0x4011a0
  avoid_addrs=["0x4011c8", "0x4011d4"]
  timeout=120
```

#### 方式 C: 自定义复杂脚本 (用 execute_python_code)

```python
import angr
import claripy

proj = angr.Project('./binary', auto_load_libs=False)

# 符号化输入 (32 字节)
flag = claripy.BVS('flag', 32 * 8)
state = proj.factory.entry_state(stdin=flag)

# 添加约束: 输入是可打印 ASCII
for i in range(32):
    byte = flag.get_byte(i)
    state.solver.add(byte >= 0x20)
    state.solver.add(byte <= 0x7e)

simgr = proj.factory.simulation_manager(state)
simgr.explore(find=0x4011a0, avoid=[0x4011c8])

if simgr.found:
    s = simgr.found[0]
    solution = s.solver.eval(flag, cast_to=bytes)
    print(f"Flag: {solution.decode()}")
```

## 3. 常见陷阱

| 问题 | 解决方案 |
|------|---------|
| 求解超时 (120s) | 1) 增加 timeout;2) 提供 avoid_addrs 跳过错误路径;3) 限制输入长度 |
| 状态爆炸 (active states 数千) | 1) 加 `avoid` 减少分支;2) 用 `auto_load_libs=False`;3) 限制 stdin 长度 |
| angr 找不到解但代码逻辑简单 | 1) 检查 find/avoid 地址是否正确;2) 用 find_str 代替;3) 确认输入长度 |
| 解出来的输入包含非可打印字符 | 添加 ASCII 约束 (见方式 C) |
| 二进制有反调试拖慢 angr | 先用 patch 绕过 (见 reverse-anti-debug-bypass SKILL) |
| angr 报错 "no state" | 二进制可能用 mmap/threads,angr 不支持;改手动分析 |
| Windows 上 angr 无法安装 | angr 仅支持 Linux/macOS;用 WSL2 或 Docker |

## 4. 工具链

```
reverse_tools (recon) → reverse_automated (decompile function=main)
→ reverse_automated (find_flag_checks) → 确定 find_addr + avoid_addrs
→ reverse_automated (angr_solve target_addr=X avoid_addrs=[Y,Z])
→ 若求解成功: 输入即为 flag 或可推出 flag
→ 若求解失败: 改用 execute_python_code 写自定义 z3/angr 脚本
```

## 5. 性能优化技巧

### 技巧 1: 限制输入长度

```python
# 只允许 32 字节输入(常见 flag 长度)
flag = claripy.BVS('flag', 32 * 8)
state = proj.factory.entry_state(stdin=flag)
# 添加约束避免无关状态
state.libc.buf_size = 32
```

### 技巧 2: 用 hook 跳过复杂函数

```python
# 跳过 sleep/rand 等 angr 难以处理的函数
class SkipHook(angr.SimProcedure):
    def run(self, *args):
        return 0

proj.hook_symbol('sleep', SkipHook())
proj.hook_symbol('rand', SkipHook())
```

### 技巧 3: 用 avoid 大幅减少分支

```python
# 错误处理路径通常是 avoid 候选
simgr.explore(
    find=0x4011a0,
    avoid=[0x4011c8, 0x4011d4, 0x4011e0]  # 所有 "Wrong" 分支
)
```

### 技巧 4: 步数限制

```python
simgr.explore(find=..., avoid=..., n=10000)  # 最多 10000 步
```

## 6. 何时放弃 angr (转手动)

- 二进制 > 10MB (符号执行状态爆炸)
- 大量使用 threads / fork / mmap
- 自定义 VM / 模拟器 (angr 无法解释)
- 复杂数学运算 (改用 z3 SMT 求解器更高效)
- 反调试 + 时间检查 (先 patch 再 angr)
