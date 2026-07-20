---
tags: stego,lsb,隐写,zsteg,png,bmp
tools: stego_tools, execute_shell_command
---

# LSB 隐写提取

LSB (Least Significant Bit) 隐写: 将数据隐藏在像素的最低有效位. 提取方法: 1) zsteg (PNG/BMP 自动检测): zsteg -a file.png; 2) Python PIL 手工提取: 取每个像素 R/G/B 通道的 bit 0, 拼合为字节. 技巧: 提取时需考虑通道顺序和比特顺序 (MSB first / LSB first). 全通道扫描: 分别提取 R0, G0, B0, R1, G1, B1 等组合. 调色板隐写: 索引色 PNG 可在调色板中隐藏数据. 工具: zsteg (gem install zsteg), stegsolve (GUI 手动扫描), StegoToolKit.

## Checklist

1. 确认图片类型; 2. zsteg 自动扫描; 3. PIL 手工提取各通道; 4. 检查调色板; 5. 检查文件末尾附加数据