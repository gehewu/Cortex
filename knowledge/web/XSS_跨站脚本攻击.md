---
tags: web,xss,cross-site,scripting
tools: network_tool, execute_shell_command
---

# XSS 跨站脚本攻击

XSS 分类: 1) 反射型: 参数中注入脚本, 如 <script>alert(1)</script>; 2) 存储型: 持久化在服务器端; 3) DOM 型: 客户端 JS 动态执行. 常用 payload: <img src=x onerror=alert(1)>, <svg onload=alert(1)>, "><script>alert(1)</script>, ';alert(1)//. 绕过技巧: 大小写混合, 双写关键字, 使用 HTML 实体编码, 利用事件处理器 (onfocus/onmouseover/onload), 使用 javascript: 伪协议.

## Checklist

1. 检查所有输入点; 2. 测试常见 payload; 3. 确认上下文 (HTML属性/JS/CSS); 4. 绕过 WAF; 5. 构造 PoC (Cookie窃取/CSRF)