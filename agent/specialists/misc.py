"""MiscSpecialist — 杂项/综合领域专家知识注入。

覆盖: 编码/解码, 编程题, 游戏/模拟, 沙箱逃逸, 其他非标准题型。
"""

from agent.specialists.base import SpecialistBase


class MiscSpecialist(SpecialistBase):
    category = "misc"
    skill_dirs = [
        "hack",  # 通用攻击方法论
    ]

    def get_methodology(self) -> str:
        return (
            "## Misc 杂项方法论\n"
            "1. 编码识别: 观察密文特征，逐一尝试常见编码\n"
            "2. 编程/算法: 理解题目逻辑，识别算法漏洞或规律\n"
            "3. 游戏/模拟: 分析游戏机制，寻找可利用的漏洞或自动化\n"
            "4. 环境限制: 被限制的 shell/解释器/环境，利用允许的操作组合\n"
            "5. 综合题: 分步骤拆解，每步独立解决再串联\n"
        )

    def get_first_pass_payloads(self) -> str:
        return (
            "## Misc 快速检查清单\n"
            "- 编码: base64/32/16/85, hex, url_encode, rot13, caesar, morse, binary, octal\n"
            "- 多步编码: 检查是否有嵌套编码（base64→base32→hex→...）\n"
            "- Python jail: `__class__.__mro__[1].__subclasses__()`, `__builtins__`\n"
            "- 图片: 检查像素、调色板、alpha 通道中的隐藏数据\n"
            "- 固件: binwalk 解包, 文件系统分析\n"
            "- 二维码: 修复/重建, 数据矩阵, Aztec, PDF417\n"
            "- 协议: 自定义协议分析, 逆向协议格式\n"
            "- 社工: OSINT 信息收集, 社交媒体分析\n"
        )

    def filter_skills(self, blackboard=None, query: str = "") -> list:
        skills = super().filter_skills(blackboard, query)
        return skills[:self._MAX_SKILLS_PER_INJECTION]
