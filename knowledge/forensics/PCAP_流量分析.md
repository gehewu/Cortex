---
tags: forensics,pcap,traffic,tshark,wireshark
tools: forensics_tools, execute_shell_command
---

# PCAP 流量分析

PCAP 分析流程: 1) 查看协议统计 (tshark -z io,phs -r file.pcap); 2) HTTP 请求提取 (tshark -Y 'http.request' -T fields -e http.request.uri); 3) 提取文件 (foremost -i file.pcap, binwalk -e file.pcap); 4) 过滤特定 IP/端口 (tshark -Y 'ip.addr==IP'); 5) TCP 流重组 (follow TCP stream in Wireshark); 6) DNS 查询分析 (tshark -Y 'dns.flags.response==0'); 7) 检测异常流量 (大包、端口扫描、SQL 注入请求). 工具: tshark/wireshark, scapy, forensics_tools (pcap_summary).

## Checklist

1. 协议总览; 2. 筛选 HTTP/DNS; 3. 提取文件对象; 4. 跟踪 TCP 流; 5. 关注异常包