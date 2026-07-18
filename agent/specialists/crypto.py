"""CryptoSpecialist — 密码学领域专家知识注入。

覆盖: 古典密码, 对称/非对称加密, 哈希, 签名, PRNG, 侧信道, 数学攻击。
"""

from agent.specialists.base import SpecialistBase


class CryptoSpecialist(SpecialistBase):
    category = "crypto"
    skill_dirs = []  # 暂无独立 SKILL.md 文件，使用内置方法论

    def get_methodology(self) -> str:
        return (
            "## 密码学攻击方法论\n"
            "1. 信息收集: 识别加密算法类型（密文长度、格式、已知前缀/后缀）\n"
            "2. 弱密钥攻击: 检查是否使用了已知弱密钥、默认密钥、硬编码密钥\n"
            "3. 数学脆弱性: 小指数(e=3)、共模攻击、Wiener/Coppersmith、光滑数\n"
            "4. 实现缺陷: padding oracle、时序侧信道、IV 重用、nonce 重用\n"
            "5. 协议攻击: 重放攻击、降级攻击、中间人、签名伪造\n"
            "6. CTF 密码题特征: RSA 相关占 60%+，关注 factorDB、铜匠、格基约化\n"
        )

    def get_first_pass_payloads(self) -> str:
        return (
            "## 密码学快速检查清单\n"
            "- 编码识别: base64(长度4倍数,A-Za-z0-9+/), hex(0-9a-f), base32(A-Z2-7)\n"
            "- RSA: 检查 e 是否过小(3/5/17/65537), N 是否可分解(factordb.com)\n"
            "- AES/DES: 检查 ECB 模式(相同明文块→相同密文块), padding oracle\n"
            "- XOR: 已知明文攻击(crib dragging), 多时间密钥(如果 key_len 可猜)\n"
            "- 哈希: 检查长度扩展攻击(MD5/SHA1/SHA256), 彩虹表(弱密码)\n"
            "- LCG/PRNG: 已知连续输出可恢复内部状态\n"
            "- 共模攻击: 相同 N 不同 e, 利用扩展欧几里得\n"
            "- Wiener 攻击: e/N 近似为连续分数收敛\n"
            "- Coppersmith: 已知部分明文/部分因子，利用格基约化\n"
        )

    def filter_skills(self, blackboard=None, query: str = "") -> list:
        """Crypto 暂无外部技能文件，返回空列表——改用内置方法论。"""
        return []
