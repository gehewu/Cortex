---
tags: web,sqli,sql injection,database
tools: sqlmap, network_tool, execute_shell_command
---

# SQL 注入检测与利用

SQL 注入检测: 1) 使用引号/双引号触发错误; 2) 使用 and 1=1 / and 1=2 判断页面差异; 3) 使用 ORDER BY 探测列数; 4) 报错注入函数: MySQL: extractvalue(1,concat(0x7e,(SELECT...))), updatexml(1,concat(0x7e,(SELECT...)),1); 5) 联合查询: UNION SELECT 1,2,...,n--; 6) 布尔盲注: 通过 SUBSTR/ASCII 逐字符判断; 7) 时间盲注: IF(condition, SLEEP(5), 0); 8) 常见 bypass: 注释符 --, #, /*+/, 大小写混合, 双写关键字, URL编码, 十六进制编码, 使用 AND 替代 OR.

## Checklist

1. 检测注入点 (参数/Header/Cookie); 2. 确认数据库类型; 3. 探测列数; 4. 获取库名 → 表名 → 列名 → 数据; 5. 尝试提权 (INTO OUTFILE, 读文件)