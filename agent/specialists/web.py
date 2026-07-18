"""WebSpecialist — Web 安全领域专家知识注入。

覆盖: SQLi, XSS, SSRF, SSTI, CMDI, LFI/RFI, 文件上传, 反序列化,
      认证绕过, JWT/OAuth, CSRF, CORS, XXE, 请求走私, WebSocket, GraphQL 等。
"""

from agent.specialists.base import SpecialistBase, Skill
from typing import List


class WebSpecialist(SpecialistBase):
    category = "web"

    skill_dirs = [
        # 注入类
        "sqli-sql-injection",
        "xss-cross-site-scripting",
        "ssrf-server-side-request-forgery",
        "ssti-server-side-template-injection",
        "cmdi-command-injection",
        "crlf-injection",
        "http-parameter-pollution",
        "expression-language-injection",
        "jndi-injection",
        "xslt-injection",
        "csv-formula-injection",
        # 文件/路径
        "path-traversal-lfi",
        "file-access-vuln",
        "upload-insecure-files",
        # 序列化
        "deserialization-insecure",
        "prototype-pollution",
        "type-juggling",
        # 认证/授权
        "auth-sec",
        "authbypass-authentication-flaws",
        "api-auth-and-jwt-abuse",
        "api-authorization-and-bola",
        "idor-broken-object-authorization",
        "jwt-oauth-token-attacks",
        "oauth-oidc-misconfiguration",
        "saml-sso-assertion-attacks",
        # API
        "api-sec",
        "api-recon-and-docs",
        "graphql-and-hidden-parameters",
        # 跨域/前端
        "cors-cross-origin-misconfiguration",
        "csrf-cross-site-request-forgery",
        "clickjacking",
        "websocket-security",
        # 服务端
        "request-smuggling",
        "web-cache-deception",
        "open-redirect",
        "ssrf-server-side-request-forgery",
        "xxe-xml-external-entity",
        # 业务逻辑
        "business-logic-vuln",
        "business-logic-vulnerabilities",
        "race-condition",
        "dependency-confusion",
        # 侦察/方法论
        "recon-for-sec",
        "recon-and-methodology",
        "injection-checking",
        "insecure-source-code-management",
    ]

    def get_methodology(self) -> str:
        return (
            "## Web 安全方法论\n"
            "1. 先侦察后利用: 端点发现 → 技术栈识别 → 参数分析 → 漏洞测试\n"
            "2. 注入类漏洞: 先确认 sink 存在，再用针对性的 DBMS/模板引擎 payload\n"
            "3. 认证类: 检查 token 生成、会话管理、权限边界\n"
            "4. 业务逻辑: 关注多步骤流程、角色边界、竞态条件\n"
            "5. 每次发现漏洞入口后，追踪完整攻击链直至 flag 或 RCE\n"
        )

    def get_first_pass_payloads(self) -> str:
        return (
            "## Web 快速验证 Payload\n"
            "- SQLi: `'`, `' or 1=1--`, `1' AND SLEEP(5)--`\n"
            "- XSS: `<script>alert(1)</script>`, `\"><svg onload=alert(1)>`\n"
            "- LFI: `../../../etc/passwd`, `....//....//etc/passwd`\n"
            "- SSTI: `{{7*7}}`, `${7*7}`, `{{config}}`\n"
            "- SSRF: `http://127.0.0.1/`, `http://169.254.169.254/latest/meta-data/`\n"
            "- CMDI: `;id`, `|id`, `` `id` ``\n"
        )

    def filter_skills(self, blackboard=None, query: str = "") -> List[Skill]:
        """智能筛选: 根据当前攻击面选择相关技能。"""
        skills = super().filter_skills(blackboard, query)

        # 如果 Blackboard 提供了服务信息，优先匹配相关技能
        if blackboard and blackboard.targets:
            skills = self._filter_by_attack_surface(skills, blackboard)

        return skills[:self._MAX_SKILLS_PER_INJECTION]

    @staticmethod
    def _filter_by_attack_surface(skills: List[Skill], blackboard) -> List[Skill]:
        """根据已发现的技术栈/端口/端点提升相关技能优先级。"""
        # 收集攻击面关键词
        keywords = set()
        for target in blackboard.targets.values():
            for tech in target.technologies:
                keywords.update(tech.lower().split())
            for port, svc in target.services.items():
                if svc.service_name:
                    keywords.add(svc.service_name.lower())
                if svc.banner:
                    keywords.update(svc.banner.lower().split())

        for finding in blackboard.findings:
            keywords.add(finding.type.lower())
            if finding.affected_component:
                keywords.update(finding.affected_component.lower().split("/"))

        if not keywords:
            return skills

        # 技能名称到服务/组件的关键词映射
        _SIGNAL_MAP = {
            "sqli-sql-injection": ["mysql", "mariadb", "postgresql", "mssql", "oracle", "sqlite", "database", "db"],
            "xss-cross-site-scripting": ["html", "javascript", "react", "vue", "angular", "dom"],
            "ssrf-server-side-request-forgery": ["proxy", "fetch", "curl", "wget", "webhook", "callback"],
            "ssti-server-side-template-injection": ["jinja", "twig", "freemarker", "velocity", "template"],
            "path-traversal-lfi": ["file", "download", "include", "php"],
            "jwt-oauth-token-attacks": ["jwt", "jwe", "jws", "oidc", "openid"],
            "deserialization-insecure": ["java", "serialize", "pickle", "yaml", "marshal"],
            "auth-sec": ["login", "session", "cookie", "token", "jwt"],
            "upload-insecure-files": ["upload", "file", "image", "avatar"],
            "xxe-xml-external-entity": ["xml", "soap", "wsdl", "svg"],
        }

        scored = []
        for skill in skills:
            score = 0
            signals = _SIGNAL_MAP.get(skill.name, [])
            for kw in keywords:
                if kw in signals or any(s in kw for s in signals):
                    score += 5
                if skill.name.replace("-", " ") in kw:
                    score += 3
            scored.append((score, skill))

        scored.sort(key=lambda x: -x[0])
        return [s for _, s in scored]
