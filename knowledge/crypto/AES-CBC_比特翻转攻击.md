---
tags: crypto,cbc,bit flipping,aes,padding oracle
tools: crypto_attacks, execute_python_code
---

# AES-CBC 比特翻转攻击

CBC 模式: C_i = E(P_i XOR C_{i-1}), P_i = D(C_i) XOR C_{i-1}. 比特翻转原理: 修改 C_{i-1} 的第 j 字节会改变 P_i 的第 j 字节. 可精确控制解密后的明文内容. 应用: 修改 Cookie/Token 中的用户角色. 公式: new_C_{i-1}[j] = C_{i-1}[j] XOR old_P_i[j] XOR new_P_i[j]. 注意: 修改第一个块 (IV) 会影响 P_1. 工具: Python 自定义脚本, crypto_attacks 工具的 cbc_flip 动作.

## Checklist

1. 获取密文; 2. 识别目标明文位置; 3. 计算翻转后的密文; 4. 发送验证