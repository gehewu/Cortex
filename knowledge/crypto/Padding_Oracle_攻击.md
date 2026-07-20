---
tags: crypto,padding oracle,aes-cbc
tools: execute_python_code, network_tool
---

# Padding Oracle 攻击

Padding Oracle: 服务器泄露 padding 是否正确的信息 (如 200 vs 500,  'invalid padding' 错误). 利用: 逐字节爆破密文块的中间值 (intermediate value). 流程: 对 C_{n-1}[i] 从 0x00 到 0xff 逐字节尝试, 观察 padding 错误变化. 第 1 字节爆破完成后 padding 为 0x01, 第 2 字节为 0x02, 以此类推. 工具: padbuster, Python 自定义实现. 所有现代加密库都已防御此攻击, 但 CTF 中仍会出现.

## Checklist

1. 检测是否暴露 padding 错误信息; 2. 获取密文; 3. 逐字节爆破中间值; 4. 解密全部数据