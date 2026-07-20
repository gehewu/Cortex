---
tags: web,jwt,token,authentication
tools: network_tool, execute_python_code, execute_shell_command
---

# JWT 攻击技术

JWT 结构: Header.Payload.Signature (base64url 编码). 攻击技术: 1) 修改算法为 none (将 alg 改为 'none', 去掉签名部分); 2) 修改算法为 HS256 但使用公钥签名 (RS256→HS256 密钥混淆, 需获取公钥); 3) 暴力破解弱密钥 (使用 jwt_tool / hashcat); 4) kid 注入 (kid: '../../etc/passwd' 或 SQLi); 5) jku 头部指向恶意 JWK Set; 6) 子机交换混淆. 工具: jwt.io, jwt_tool, PyJWT.

## Checklist

1. 解码 JWT 查看 payload; 2. 检查 alg 头部; 3. 尝试 none 算法; 4. 尝试密钥混淆; 5. 暴力破解密钥