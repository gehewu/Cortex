"""工具结果构建器 — 将原始输出包装为 ToolResult，支持 x-returns 结构化提取。

L0: 统一用 ToolResult 包装所有 execute() 返回值
L1: 根据 function_config 中的 x-returns 定义，规则提取结构化 data 字段
"""

import logging
import re
from typing import Dict, List, Optional

from utils.tool_result import ToolResult
from utils.output_parser import parse as parse_tool_output
from ctf_tool.flag_detector import detect_flag

logger = logging.getLogger(__name__)


class ToolResultBuilder:
    """从原始工具输出构建 ToolResult。"""

    @staticmethod
    def build(tool_name: str, arguments: dict, raw_output: str,
              tool_config: Optional[dict] = None,
              success: bool = True, error: Optional[str] = None) -> ToolResult:
        """构建完整的 ToolResult。

        Args:
            tool_name: 工具名称
            arguments: 调用参数
            raw_output: 工具 execute() 原始返回值
            tool_config: function_config dict（含 x-returns 定义）
            success: 是否执行成功
            error: 失败时的错误信息
        """
        # 规则压缩
        summary = parse_tool_output(tool_name, raw_output) if raw_output else ""
        if not summary and error:
            summary = error

        # 提取 evidence（V2 增强版）
        evidence = _extract_evidence_v2(raw_output)

        # 检测 flag
        raw_flags = detect_flag(raw_output) or []
        if isinstance(raw_flags, str):
            raw_flags = [raw_flags]
        flags = [f for f in raw_flags if f]

        # L1: x-returns 结构化提取
        data = {}
        if tool_config and raw_output:
            data = ToolResultBuilder.extract_data(tool_config, raw_output)

        if success:
            return ToolResult.from_success(
                tool_name=tool_name,
                arguments=arguments,
                raw_output=raw_output or "",
                summary=summary,
                data=data,
                evidence=evidence,
                flags_found=flags,
            )
        else:
            return ToolResult.from_error(
                tool_name=tool_name,
                arguments=arguments,
                error=error or "未知错误",
                raw_output=raw_output or "",
            )

    @staticmethod
    def extract_data(tool_config: dict, raw_output: str) -> dict:
        """根据 x-returns 定义从原始输出中提取结构化数据。"""
        x_returns = tool_config.get("function", {}).get("x-returns", {})
        if not x_returns:
            return {}

        fields = x_returns.get("fields", {})
        if not fields:
            return {}

        data = {}
        for field_name, field_desc in fields.items():
            ftype = field_desc.split("#")[0].strip().split(" ")[0] if "#" in field_desc else field_desc.strip()

            extractor = _FIELD_EXTRACTORS.get(ftype)
            if extractor:
                try:
                    value = extractor(field_name, raw_output)
                    if value is not None:
                        data[field_name] = value
                except Exception:
                    pass

        return data

    @staticmethod
    def _extract_evidence(raw_output: str) -> list:
        """从原始输出中提取关键证据行。"""
        if not raw_output:
            return []

        evidence = []
        for line in raw_output.split("\n"):
            line_stripped = line.strip()
            if not line_stripped:
                continue
            # URL/端点
            if line_stripped.startswith(("http://", "https://")):
                evidence.append(line_stripped[:200])
            # Flag
            elif _has_flag(line_stripped):
                evidence.append(line_stripped[:200])
            # 状态码行
            elif any(f" {code} " in line_stripped or line_stripped.startswith(f"{code} ")
                     for code in [200, 301, 302, 401, 403, 404, 500]):
                evidence.append(line_stripped[:200])
            # 端口/服务信息
            elif _has_port_service(line_stripped):
                evidence.append(line_stripped[:200])

        return evidence[:20]


def _has_flag(text: str) -> bool:
    return bool(re.search(r"flag\{|ctf\{|FLAG\{|CTF\{", text))


def _has_port_service(text: str) -> bool:
    return bool(re.search(r"(open|开放|端口|port)\s*[:：]?\s*\d+", text, re.IGNORECASE))


# ── 字段提取器 ────────────────────────────────────────────────────────


def _extract_bool(field_name: str, text: str) -> Optional[bool]:
    text_lower = text.lower()
    positive = [
        rf"{field_name}\s*[:=]\s*true",
        rf"{field_name}\s*[:=]\s*yes",
        rf"{field_name}\s*[:=]\s*1",
        rf"存在.*{field_name}",
        rf"{field_name}.*发现",
        rf"{field_name}.*已确认",
        rf"已确认.*{field_name}",
        rf"vulnerable.*yes",
        rf"注入.*存在",
        rf"发现.*漏洞",
        rf"发现.*{field_name}",
        rf"waf.*detected",
        rf"waf.*拦截",
        rf"blocked.*waf",
        rf"success.*{field_name}",
    ]
    for pat in positive:
        if re.search(pat, text_lower):
            return True
    negative = [
        rf"{field_name}\s*[:=]\s*false",
        rf"{field_name}\s*[:=]\s*no",
        rf"{field_name}\s*[:=]\s*0",
        rf"未发现.*{field_name}",
        rf"不存在.*{field_name}",
        rf"{field_name}.*不存在",
        rf"{field_name}.*未发现",
        rf"no.*{field_name}",
    ]
    for pat in negative:
        if re.search(pat, text_lower):
            return False
    if re.search(rf"(发现|确认|检测到|成功|存在).*{field_name}|{field_name}.*(发现|确认|检测到|成功)", text_lower):
        return True
    return None


def _extract_str(field_name: str, text: str) -> Optional[str]:
    # 特殊匹配优先（比通用 key:value 模式更精确）
    special = _extract_str_special(field_name, text)
    if special is not None:
        return special

    # 通用 "key: value" / "key=value" / "key：value"
    patterns = [
        rf"{field_name}\s*[:：]\s*(\S+?)(?:\s|$)",
        rf"{field_name}\s*=\s*(\S+?)(?:\s|$)",
    ]
    for pat in patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            val = m.group(1).strip().rstrip(".,;")
            if val and len(val) < 80:
                return val
    return None


def _extract_str_special(field_name: str, text: str) -> Optional[str]:
    """特殊语义匹配 — 比通用 key:value 模式更精确。"""
    # dbms / server_type 特殊匹配
    if field_name in ("dbms", "database_type", "server_type", "server"):
        for pat, db_type in [
            (r"MySQL|mysql|MySQLSyntaxErrorException", "MySQL"),
            (r"PostgreSQL|postgresql|pg_query", "PostgreSQL"),
            (r"SQL\s*Server|mssql|ODBC.*SQL\s*Server", "MSSQL"),
            (r"SQLite|sqlite", "SQLite"),
            (r"Oracle|oracle|ORA-\d{5}", "Oracle"),
            (r"MariaDB|mariadb", "MariaDB"),
            (r"nginx|Nginx", "Nginx"),
            (r"apache|Apache", "Apache"),
            (r"IIS|iis", "IIS"),
        ]:
            if re.search(pat, text):
                return db_type

    # injection_type / vuln_type 特殊匹配
    if field_name in ("injection_type", "vuln_type"):
        for pat, inj in [
            (r"boolean.*blind|boolean-based", "boolean_blind"),
            (r"time.*blind|time-based|sleep", "time_blind"),
            (r"error.*based|error-based|报错", "error_based"),
            (r"union.*select|union-based", "union"),
            (r"stacked|堆叠", "stacked"),
            (r"sqli|sql\s*injection|SQL\s*注入", "sqli"),
            (r"xss|cross.*site", "xss"),
            (r"lfi|local.*file|文件包含", "lfi"),
            (r"ssti|server.*side.*template|模板注入", "ssti"),
            (r"cmdi|command.*injection|命令注入", "cmdi"),
            (r"ssrf|server.*side.*request", "ssrf"),
            (r"idor|不安全的直接对象引用", "idor"),
        ]:
            if re.search(pat, text, re.IGNORECASE):
                return inj

    # encoding_type 特殊匹配
    if field_name in ("encoding_type", "cipher_type"):
        for pat, enc in [
            (r"base64|Base64", "base64"),
            (r"base32|Base32", "base32"),
            (r"base85|Base85|ascii85", "base85"),
            (r"hex\s*(编码|encode)|十六进制|hexadecimal", "hex"),
            (r"url\s*(编码|encode)|percent.*encoding", "url"),
            (r"html\s*(实体|entity)|HTML.*entity", "html_entity"),
            (r"rot13|ROT13", "rot13"),
            (r"morse|摩斯|Morse", "morse"),
            (r"caesar|凯撒|Caesar", "caesar"),
            (r"vigenere|维吉尼亚", "vigenere"),
            (r"aes|AES", "aes"),
            (r"rsa|RSA", "rsa"),
            (r"xor|XOR", "xor"),
            (r"md5|MD5", "md5"),
            (r"sha256|SHA256|sha-256", "sha256"),
            (r"sha1|SHA1|sha-1", "sha1"),
        ]:
            if re.search(pat, text):
                return enc

    # file_type 特殊匹配
    if field_name == "file_type":
        for pat, ft in [
            (r"ELF|elf.*executable", "elf"),
            (r"PE.*executable|Windows.*executable|PE32|PE64", "pe"),
            (r"PNG|png.*image", "png"),
            (r"JPEG|jpeg|jpg", "jpeg"),
            (r"PDF|pdf.*document", "pdf"),
            (r"ZIP|zip.*archive", "zip"),
            (r"text|plain.*text|ASCII", "text"),
            (r"Mach-O|mach.*object", "macho"),
            (r"GIF|gif", "gif"),
        ]:
            if re.search(pat, text):
                return ft

    return None


def _extract_int(field_name: str, text: str) -> Optional[int]:
    patterns = [
        rf"{field_name}\s*[:：]\s*(\d+)",
        rf"{field_name}\s*=\s*(\d+)",
        rf"(\d+)\s*个?\s*{field_name}",
    ]
    for pat in patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            try:
                return int(m.group(1))
            except ValueError:
                continue

    # status_code: HTTP 状态码特殊处理
    if field_name == "status_code":
        m = re.search(r"HTTP\s+(\d{3})", text)
        if m:
            return int(m.group(1))

    # content_length: 响应体大小
    if field_name in ("content_length", "decoded_length"):
        m = re.search(r"(\d+)\s*(bytes|字节|B)", text, re.IGNORECASE)
        if m:
            return int(m.group(1))

    return None


def _extract_list(field_name: str, text: str) -> Optional[list]:
    # 查找 "field_name:" 后的内容块
    m = re.search(rf"{field_name}\s*[:：]\s*(.+?)(?:\n\n|\n\w|\Z)", text, re.IGNORECASE | re.DOTALL)
    if m:
        items_text = m.group(1).strip()
        items = [i.strip() for i in items_text.split(",") if i.strip()]
        if len(items) > 1:
            return [i for i in items if len(i) < 120][:10]
        items = [i.strip() for i in items_text.split("\n") if i.strip() and not i.startswith("#")]
        if len(items) > 1:
            return [i for i in items if len(i) < 120][:10]

    # open_ports: 端口号特殊提取
    if field_name == "open_ports":
        ports = re.findall(r"(\d+)\s*(?:/tcp|/udp)?\s*(?:open|开放)", text, re.IGNORECASE)
        if ports:
            return [int(p) for p in ports[:20]]

    # found_paths / endpoints_found: URL 路径
    if field_name in ("found_paths", "endpoints_found"):
        paths = re.findall(r"(?:https?://\S+?|/\S+)", text)
        if paths:
            return [p for p in paths if len(p) < 200][:15]

    # technologies: 技术栈
    if field_name == "technologies":
        techs = []
        for pat, tech in [
            (r"WordPress|wp-content", "WordPress"),
            (r"phpMyAdmin", "phpMyAdmin"),
            (r"Drupal", "Drupal"),
            (r"Joomla", "Joomla"),
            (r"Laravel", "Laravel"),
            (r"Vue\.js|vuejs", "Vue.js"),
            (r"React|react\.js", "React"),
            (r"Angular|angular", "Angular"),
            (r"jQuery|jquery", "jQuery"),
            (r"Bootstrap|bootstrap", "Bootstrap"),
            (r"Flask|Jinja2|jinja", "Flask/Jinja2"),
            (r"Django|django", "Django"),
            (r"Spring|spring", "Spring"),
            (r"Express|express", "Express.js"),
            (r"Tomcat|tomcat", "Tomcat"),
            (r"nginx|Nginx", "Nginx"),
            (r"Apache|apache", "Apache"),
        ]:
            if re.search(pat, text):
                techs.append(tech)
        return techs[:10] if techs else None

    # dns_records: DNS 记录
    if field_name == "dns_records":
        records = re.findall(r"(?:IPv[46]:\s*\S+|A\s+record.*|AAAA\s+record.*)", text)
        if records:
            return records[:10]

    # strings_interesting: 感兴趣的字符串
    if field_name == "strings_interesting":
        strings = re.findall(r"(?:flag|key|token|secret|password|admin|root)\S*", text, re.IGNORECASE)
        if strings:
            return list(set(strings))[:15]

    # possible_hashes: 可能的哈希类型
    if field_name == "possible_hashes":
        hashes = []
        for pat, htype in [
            (r"MD5|md5", "MD5"),
            (r"SHA-?1|sha1", "SHA1"),
            (r"SHA-?256|sha256", "SHA256"),
            (r"SHA-?512|sha512", "SHA512"),
            (r"bcrypt|blowfish", "bcrypt"),
            (r"SHA-?224", "SHA224"),
            (r"SHA-?384", "SHA384"),
        ]:
            if re.search(pat, text):
                hashes.append(htype)
        return hashes[:10] if hashes else None

    return None


_FIELD_EXTRACTORS = {
    "bool": _extract_bool,
    "str": _extract_str,
    "int": _extract_int,
    "list": _extract_list,
}


# ═══════════════════════════════════════════════════════════════════════════════
# ToolResultFormatter — 将 ToolResult 格式化为 LLM prompt 可消费的结构化文本
# ═══════════════════════════════════════════════════════════════════════════════

class ToolResultFormatter:
    """将 ToolResult 的 data/evidence/flags_found 格式化为紧凑的结构化文本块。

    设计目标：
      - 替代原始输出注入 prompt，显著减少 token 消耗
      - 保留结构化字段（来自 x-returns 的 data）+ 关键证据行
      - LLM 可同时看到规则压缩的输出 + 结构化提取，双重信息源
    """

    @staticmethod
    def format_for_llm(tr: "ToolResult") -> str:
        """从 ToolResult 生成结构化摘要文本。

        Returns:
            结构化文本块（无结构化数据时返回空字符串）。
        """
        parts = []

        # 结构化数据（来自 x-returns 字段提取）
        if tr.data:
            data_lines = []
            for key, value in tr.data.items():
                if value is None:
                    continue
                if isinstance(value, list):
                    displayed = [str(v)[:150] for v in value[:10]]
                    value_str = ", ".join(displayed)
                    if len(value) > 10:
                        value_str += f" ... (+{len(value) - 10}项)"
                elif isinstance(value, bool):
                    value_str = "是" if value else "否"
                elif isinstance(value, int):
                    value_str = str(value)
                else:
                    value_str = str(value)[:300]
                data_lines.append(f"  {key}: {value_str}")
            if data_lines:
                parts.append("[结构化数据]\n" + "\n".join(data_lines))

        # 关键证据
        if tr.evidence:
            ev_lines = []
            for e in tr.evidence[:10]:
                s = str(e)[:300]
                ev_lines.append(f"  [{_evidence_tag(s)}] {s}")
            parts.append("[关键证据]\n" + "\n".join(ev_lines))

        # Flag 检测
        if tr.flags_found:
            parts.append(f"[Flag检测] 发现 {len(tr.flags_found)} 个候选: " +
                         ", ".join(str(f)[:200] for f in tr.flags_found[:5]))

        # 执行状态
        if not tr.success and tr.error:
            parts.append(f"[警告] 执行失败: {tr.error[:500]}")

        return "\n".join(parts) if parts else ""

    @staticmethod
    def format_evidence_only(tr: "ToolResult") -> str:
        """仅输出证据行（极简模式，适合 token 敏感场景）。"""
        if not tr.evidence:
            return ""
        lines = [f"[证据] {e[:300]}" for e in tr.evidence[:10]]
        if tr.flags_found:
            lines.append(f"[Flag] {tr.flags_found[0][:200]}")
        return "\n".join(lines)


def _evidence_tag(evidence_text: str) -> str:
    """给证据行打简短标签。"""
    t = evidence_text.lower()
    if re.search(r"flag\{|ctf\{", t):
        return "FLAG"
    if re.search(r"eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+", evidence_text):
        return "JWT"
    if re.search(r"jwt|token|bearer", t):
        return "TOKEN"
    if re.search(r"password|passwd|secret|api[_-]?key|credential", t):
        return "CRED"
    if re.search(r"https?://", t):
        return "URL"
    if re.search(r"\d{3}\s", evidence_text[:10]):
        return f"HTTP"
    if re.search(r"nginx|apache|iis|tomcat|php/|python/|django|flask|spring|express",
                 t):
        return "VER"
    if re.search(r"open|开放|端口|port\s*[:：]?\s*\d+", t):
        return "PORT"
    if re.search(r"traceback|error|exception|fatal|stack", t):
        return "ERR"
    return "INFO"


# ── 增强证据提取器 ──────────────────────────────────────────────────────────

def _extract_evidence_v2(raw_output: str) -> list:
    """增强版证据提取 — 覆盖更多关键信息类型。

    在基础版 (URL/flag/status/port) 基础上增加:
      - JWT token 行
      - 凭证泄露行
      - 版本/技术栈信息行
      - 栈追踪/报错行
    """
    if not raw_output:
        return []

    evidence = []
    for line in raw_output.split("\n"):
        s = line.strip()
        if not s or len(s) < 3:
            continue

        # URL/端点
        if s.startswith(("http://", "https://")):
            evidence.append(s[:200])
            continue

        # Flag
        if _has_flag(s):
            evidence.append(s[:200])
            continue

        # HTTP 状态码行
        if re.match(r"HTTP/\d\.\d\s+\d{3}", s):
            evidence.append(s[:200])
            continue
        if any(re.match(rf"^{code}\s", s) for code in [200, 301, 302, 401, 403, 404, 500]):
            evidence.append(s[:200])
            continue

        # 端口/服务信息
        if _has_port_service(s):
            evidence.append(s[:200])
            continue

        # JWT token
        if re.search(r"eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+", s):
            evidence.append(s[:200])
            continue

        # 凭证泄露
        if re.search(r"(?:password|passwd|secret|api[_-]?key|access[_-]?key)\s*[=:]\s*\S+", s, re.IGNORECASE):
            evidence.append(s[:200])
            continue

        # 版本/技术栈
        if re.search(r"(?:nginx|apache|iis|tomcat|php|python|django|flask|spring|express|node\.js|ruby|perl)[\s/]*\d+\.\d+",
                     s, re.IGNORECASE):
            evidence.append(s[:200])
            continue

        # 栈追踪/报错
        if re.search(r"(?:Traceback|Fatal error|Stack trace|Exception in|Error:|Warning:)\s",
                     s, re.IGNORECASE):
            evidence.append(s[:200])
            continue

        # 文件权限/列表行（binwalk/foremost 输出）
        if re.match(r"[-drwx]{10}\s", s) or re.search(r"\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}\s+", s):
            evidence.append(s[:200])
            continue

    return evidence[:30]  # 上限提高到 30 条
