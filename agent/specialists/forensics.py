"""ForensicsSpecialist — 电子取证/隐写领域专家知识注入。

覆盖: 文件分析, 流量分析, 内存取证, 日志分析, 隐写术, 数据恢复。
"""

from agent.specialists.base import SpecialistBase


class ForensicsSpecialist(SpecialistBase):
    category = "forensics"
    skill_dirs = []  # 暂无独立 SKILL.md 文件，使用内置方法论

    def get_methodology(self) -> str:
        return (
            "## 电子取证方法论\n"
            "1. 文件分析: 文件头识别, 隐藏数据提取, 文件拼接/分割, 文件修复\n"
            "2. 流量分析: pcap 解析, 协议识别, 数据提取, 流重组\n"
            "3. 内存取证: volatility/volatility3 插件, 进程/文件/注册表/网络连接\n"
            "4. 隐写术: LSB, 频谱, 图像元数据, 文件末尾追加\n"
            "5. 日志分析: 时间线重建, 异常行为检测, 攻击链追踪\n"
        )

    def get_first_pass_payloads(self) -> str:
        return (
            "## 取证快速检查清单\n"
            "- 文件识别: `file`, `binwalk`, `xxd | head`\n"
            "- 字符串搜索: `strings FILE | grep -iE 'flag|ctf|key|passwd|secret'`\n"
            "- 文件提取: binwalk -e, foremost, dd, scalpel\n"
            "- 图片隐写: strings, exiftool, zsteg, steghide, steghide extract -sf\n"
            "- 音频隐写: audacity(频谱), Sonic Visualiser, DTMF 解码\n"
            "- 压缩包: zip2john/rar2john + john/hashcat, 伪加密, CRC32 碰撞\n"
            "- 流量分析: Wireshark/tcpdump, `strings PCAP | grep flag`\n"
            "- 内存取证: volatility3 -f MEMORY.raw windows.pslist / cmdline / filescan\n"
            "- 磁盘镜像: 7z/挂载, $MFT 解析, 已删除文件恢复\n"
            "- PDF/Office: pdf-parser, oletools, olefile\n"
            "- 常用工具: strings, binwalk, foremost, volatility3, Wireshark, zsteg, exiftool\n"
        )

    def filter_skills(self, blackboard=None, query: str = "") -> list:
        return []
