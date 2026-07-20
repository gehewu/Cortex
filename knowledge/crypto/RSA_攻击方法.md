---
tags: crypto,rsa,wiener,fermat,共模攻击,hastad
tools: crypto_attacks, execute_python_code, execute_shell_command
---

# RSA 攻击方法

RSA 常见攻击: 1) Wiener 攻击: d < N^0.25 时通过连分数求 d; 2) Fermat 分解: p 和 q 接近时 N 可分解; 3) 共模攻击: 相同 n 不同 e, 通过扩展欧几里得求明文; 4) Hastad 广播攻击: 相同 e 多个 n, 用 CRT 组合后开 e 次方; 5) 低指数攻击: e 很小 (如 e=3) 且 m 较小时 m^e < N, 直接开方; 6) Boneh-Durfee: d < N^0.292 时改进 Wiener; 7) 选择密文攻击: 利用 RSA 的同态性质. 常用工具: RsaCtfTool, openssl, Python (gmpy2, pycryptodome).

## Checklist

1. 获取 n,e,c; 2. 检查 n 是否可分解 (factor.n, factordb); 3. 尝试常见攻击; 4. 检查 e 大小 (小指数/大指数); 5. 检查有无额外信息 (p,q,d 泄露)