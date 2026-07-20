---
tags: crypto,dh,diffie-hellman,discrete log,pohlig-hellman
tools: execute_python_code, execute_shell_command (sage)
---

# 离散对数与 Diffie-Hellman

离散对数问题: 给定 g, p, g^x mod p = h, 求 x. 攻击方法: 1) 小步大步 (Baby-step giant-step): O(√p) 时间; 2) Pollard's rho: O(√p) 时间, 内存更小; 3) Pohlig-Hellman: p-1 有小因子时有效; 4) 静态 DH: 如果 g=1 或 g=p-1, 可轻松求解. 工具: SageMath (discrete_log), Python sympy. CTF 常用: p 很小直接暴力, 或 p-1 平滑用 Pohlig-Hellman.

## Checklist

1. 检查 p 大小; 2. 检查 p-1 因子分解; 3. 选择合适的攻击; 4. 计算私钥 → 解密