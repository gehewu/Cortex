---
tags: reverse,angr,symbolic execution,automation
tools: execute_python_code
---

# angr 符号执行入门

angr 用于自动化逆向分析: 1) 建立项目: proj = angr.Project('./binary'); 2) 找目标地址: flag 验证成功的地址; 3) 避开失败地址; 4) 执行符号执行: simgr = proj.factory.simulation_manager(entry); simgr.explore(find=success_addr, avoid=fail_addr); 5) 获取输入: simgr.found[0].posix.dumps(0). 注意: angr 处理复杂路径可能消耗大量内存, 建议设置 time_limit. 适用于: flag 验证逻辑简单的题目 (逐个字符比较, 线性路径).

## Checklist

1. 找成功/失败地址; 2. 建立 angr 项目; 3. 设置 find/avoid; 4. 执行符号执行; 5. 提取 flag