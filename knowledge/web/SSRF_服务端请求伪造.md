---
tags: web,ssrf,server-side request forgery
tools: exploit_templates, network_tool
---

# SSRF 服务端请求伪造

SSRF 检测: 修改 URL 参数指向内网地址. 内网探测: http://127.0.0.1:${port}, http://localhost:${port}, http://10.0.0.1:${port}. 云元数据: AWS: http://169.254.169.254/latest/meta-data/, GCP: http://metadata.google.internal/computeMetadata/v1/, Azure: http://169.254.169.254/metadata/instance. bypass 技巧: 使用 127.1/0x7f.0.0.1/0177.0.0.1 等 IP 变体, DNS rebinding, 使用 http://[::]:80/ 绕过 IPv6 过滤, 使用 302 跳转.

## Checklist

1. 检测 URL 参数; 2. 尝试内网地址; 3. 云元数据攻击; 4. 绕过限制; 5. 通过 file:// 读文件