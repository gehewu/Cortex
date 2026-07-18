"""NetworkSpecialist — 网络渗透/内网领域专家知识注入。

覆盖: 端口扫描, 服务枚举, 网络协议攻击, 内网横向, 权限维持。
用于渗透测试模式（非纯 CTF 模式）。
"""

from agent.specialists.base import SpecialistBase


class NetworkSpecialist(SpecialistBase):
    category = "network"
    skill_dirs = [
        "recon-for-sec",
        "recon-and-methodology",
        "insecure-source-code-management",
        "dependency-confusion",
    ]

    def get_methodology(self) -> str:
        return (
            "## 网络渗透方法论\n"
            "1. 资产发现: 域名枚举 → IP 扫描 → 端口扫描 → 服务识别\n"
            "2. 服务枚举: 对每个开放端口做版本检测、默认凭据尝试、已知漏洞匹配\n"
            "3. 漏洞利用: 优先尝试已知 CVE，再考虑配置缺陷和自定义利用\n"
            "4. 横向移动: 凭据收集 → 信任关系利用 → 内网扫描 → 跳板\n"
            "5. 权限维持: 后门 WebShell, SSH key, 计划任务, 自启动\n"
            "6. 痕迹清除: 日志清理, 历史记录擦除\n"
        )

    def get_first_pass_payloads(self) -> str:
        return (
            "## 网络渗透快速检查清单\n"
            "- 端口扫描: TCP TOP 1000 + UDP 常见端口(nmap -sS -sU)\n"
            "- 服务版本: nmap -sV -sC, whatweb, wappalyzer\n"
            "- Web 路径: dirsearch, gobuster, ffuf\n"
            "- SMB: 空会话枚举(smbclient -N -L), 共享访问, CVE 列表\n"
            "- FTP: 匿名登录(anonymous), 版本漏洞, brute-force\n"
            "- SSH: 版本检测, 弱口令, 密钥泄露\n"
            "- 数据库: 默认端口+默认凭据(mysql:3306, mssql:1433, postgres:5432, redis:6379)\n"
            "- SNMP: 默认 community string(public/private), snmpwalk\n"
            "- DNS: 区域传输(AXFR), 子域爆破, DNS 隧道检测\n"
            "- 内网: ARP 扫描, 端口转发(chisel/socat), 隧道(SSH/ICMP/DNS)\n"
        )

    def filter_skills(self, blackboard=None, query: str = "") -> list:
        skills = super().filter_skills(blackboard, query)
        return skills[:self._MAX_SKILLS_PER_INJECTION]
