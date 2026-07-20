---
tags: reverse,mobile,apk,android,jadx,frida,apktool
tools: execute_shell_command
---

# APK 逆向分析

APK 逆向: 1) apktool d app.apk — 解包得到 smali 和资源; 2) jadx-gui app.apk — 直接反编译为 Java 代码; 3) dex2jar + jd-gui: classes.dex → jar → Java 源码. 关键分析点: AndroidManifest.xml (入口 Activity, 权限, 组件导出), res/values/strings.xml (硬编码字符串), lib/ (native so 库). Hook 框架: Frida (跨平台), Xposed (Java 层), Objection (免 Root). 常用 Frida 命令: frida -U -l script.js com.example.app, frida-ps -U 列出进程.

## Checklist

1. apktool 解包; 2. jadx 反编译; 3. 检查 AndroidManifest; 4. 分析关键代码; 5. Hook/Frida 动态分析