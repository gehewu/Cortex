"""工具自动组合 (5.2) — 将自然语言意图自动展开为工具调用链。

核心思想:
  Agent 描述意图 → IntentParser 解析关键实体 → ToolComposer 匹配工具链模板
  → 填充参数 → 按依赖排序 → 生成可执行的 ToolCall 列表

内置场景链:
  - "web审计/扫描" → recon → dir_brute → specific_vuln_scan
  - "认证绕过" → identify_endpoints → http_request → jwt/cookie analysis → exploit
  - "SQL注入检测" → param_discovery → sqli_test → data_extraction
  - "文件包含" → lfi_test → file_read → rce_test
  - "端口扫描" → port_scan → service_identify → vuln_scan
"""

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)


# ── 数据结构 ───────────────────────────────────────────────────────────────────


@dataclass
class ToolCall:
    """组合链中的一个工具调用步骤。"""
    tool_name: str
    arguments: Dict[str, Any]
    step_id: str = ""
    description: str = ""
    depends_on: List[str] = field(default_factory=list)  # 前置步骤 ID
    fallback: Optional["ToolCall"] = None  # 当前步失败时的降级


@dataclass
class Intent:
    """解析后的用户意图。"""
    goal: str                         # 原始意图描述
    targets: List[str] = field(default_factory=list)   # 目标 (URL/主机/文件等)
    techniques: List[str] = field(default_factory=list) # 检测技术
    params: Dict[str, Any] = field(default_factory=dict) # 额外参数
    confidence: float = 1.0


@dataclass
class ToolChain:
    """完整的工具链。"""
    intent: Intent
    steps: List[ToolCall] = field(default_factory=list)
    description: str = ""

    def to_commands(self) -> List[Dict]:
        """转为 [{tool_name, arguments}] 列表。"""
        return [
            {"tool_name": s.tool_name, "arguments": s.arguments}
            for s in self.steps
        ]

    def to_prompt_block(self) -> str:
        """生成注入 Prompt 的工具链描述。"""
        if not self.steps:
            return "(空工具链)"
        lines = [f"工具链: {self.description}", ""]
        for i, step in enumerate(self.steps, 1):
            deps = f" [依赖: {', '.join(step.depends_on)}]" if step.depends_on else ""
            lines.append(f"  {i}. {step.tool_name}({json.dumps(step.arguments, ensure_ascii=False)[:200]}){deps}")
            if step.description:
                lines.append(f"     → {step.description}")
        return "\n".join(lines)

    def validate(self) -> List[str]:
        """校验链的完整性。返回告警列表。"""
        warnings = []
        known_ids = {s.step_id for s in self.steps}
        for step in self.steps:
            for dep in step.depends_on:
                if dep not in known_ids:
                    warnings.append(f"步骤 {step.step_id} 依赖 {dep}，但未定义")
        return warnings


# ── 意图解析器 ──────────────────────────────────────────────────────────────────


class IntentParser:
    """解析自然语言为结构化 Intent。

    支持从两种来源解析:
      1. Agent think 文本
      2. 直接传入工具需求字符串
    """

    # 关键词 → 技术栈映射
    _TECHNIQUE_PATTERNS: Dict[str, List[str]] = {
        "sqli|sql.*注入|sql injection|sqlmap": ["sqli"],
        "xss|cross.?site": ["xss"],
        "csrf|cross.?site.?request": ["csrf"],
        "ssrf|server.?side.?request": ["ssrf"],
        "ssti|template.*injection|模板注入": ["ssti"],
        "lfi|local.*file.*include|文件包含": ["lfi"],
        "rfi|remote.*file.*include": ["rfi"],
        "rce|command.*exec|远程执行|代码执行": ["rce", "cmdi"],
        "cmdi|command.*inject|命令注入": ["cmdi"],
        "jwt|json.*web.*token": ["jwt"],
        "upload|文件上传": ["upload"],
        "auth|login|认证|登录|bypass": ["auth"],
        "port.*scan|端口|nmap": ["port_scan"],
        "dir.*brute|directory|目录|路径": ["dir_brute"],
        "recon|侦察|信息收集|fingerprint": ["recon"],
        "crypto|rsa|aes|md5|sha|哈希|加密": ["crypto"],
        "stego|隐写|lsb|图片隐写": ["stego"],
        "encode|base64|hex|解码|编码": ["encode"],
        "forensic|流量|pcap|内存|取证": ["forensic"],
        "reverse|逆向|反编译|apk": ["reverse"],
        "pwn|binary|溢出|rop|shellcode": ["pwn"],
    }

    # 目标提取正则
    _TARGET_PATTERNS = [
        re.compile(r'(https?://[^\s,，。]+)'),
        re.compile(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d+)?)'),
        re.compile(r'([a-zA-Z0-9][-a-zA-Z0-9.]*\.[a-zA-Z]{2,}(?::\d+)?)'),
    ]

    @classmethod
    def parse(cls, text: str) -> Intent:
        """将自然语言文本解析为结构化的 Intent。"""
        text_lower = text.lower()

        # 提取目标 URL/IP
        targets: List[str] = []
        for pattern in cls._TARGET_PATTERNS:
            for m in pattern.finditer(text):
                val = m.group(1).rstrip("/.")
                if val not in targets:
                    targets.append(val)

        # 提取技术栈
        techniques: List[str] = []
        for pattern, tags in cls._TECHNIQUE_PATTERNS.items():
            if re.search(pattern, text_lower):
                for tag in tags:
                    if tag not in techniques:
                        techniques.append(tag)

        # 提取额外参数
        params: Dict[str, Any] = {}
        port_m = re.search(r'port[:\s]*(\d+)', text_lower)
        if port_m:
            params["port"] = int(port_m.group(1))

        timeout_m = re.search(r'timeout[:\s]*(\d+)', text_lower)
        if timeout_m:
            params["timeout"] = int(timeout_m.group(1))

        return Intent(
            goal=text.strip()[:200],
            targets=targets,
            techniques=techniques,
            params=params,
        )


# ── 工具链模板 ──────────────────────────────────────────────────────────────────


@dataclass
class ChainTemplate:
    """工具链模板 — 将意图匹配映射为具体的工具调用序列。"""
    name: str
    description: str
    triggers: List[str]                 # 触发的技术标签
    steps: List[Dict]                   # 步骤定义 (含 tool_name, arguments_template, deps)
    priority: int = 0                   # 匹配优先级

    def instantiate(self, intent: Intent) -> ToolChain:
        """将模板实例化为具体的 ToolChain。"""
        calls: List[ToolCall] = []
        for i, step_def in enumerate(self.steps):
            args = _fill_template(step_def.get("arguments", {}), intent)
            step_id = f"{self.name}_step{i}"
            calls.append(ToolCall(
                tool_name=step_def["tool_name"],
                arguments=args,
                step_id=step_id,
                description=step_def.get("description", ""),
                depends_on=step_def.get("depends_on", []),
            ))
        return ToolChain(
            intent=intent,
            steps=calls,
            description=self.description,
        )


def _fill_template(template: dict, intent: Intent) -> dict:
    """用 Intent 中的数据填充参数模板。"""
    result = {}
    for key, val in template.items():
        if isinstance(val, str):
            # 变量替换
            val = val.replace("{target}", intent.targets[0] if intent.targets else "")
            val = val.replace("{port}", str(intent.params.get("port", "")))
            val = val.replace("{timeout}", str(intent.params.get("timeout", 5)))
        result[key] = val
    return result


# ── 内置模板 ────────────────────────────────────────────────────────────────────

_BUILTIN_TEMPLATES = [
    ChainTemplate(
        name="web_recon",
        description="Web 侦察 — 端点发现 + 指纹识别 + 技术栈分析",
        triggers=["recon", "dir_brute", "web"],
        priority=10,
        steps=[
            {
                "tool_name": "network_tool",
                "arguments": {"action": "http", "url": "{target}", "method": "GET"},
                "description": "首页请求，获取响应头和基本结构",
            },
            {
                "tool_name": "network_tool",
                "arguments": {"action": "dir_brute", "url": "{target}"},
                "description": "目录爆破，发现隐藏路径",
                "depends_on": ["web_recon_step0"],
            },
            {
                "tool_name": "web_tools",
                "arguments": {"action": "recon", "url": "{target}"},
                "description": "全面 Web 侦察",
                "depends_on": ["web_recon_step0"],
            },
        ],
    ),
    ChainTemplate(
        name="sqli_scan",
        description="SQL 注入检测 — 参数发现 → 注入测试 → 数据提取",
        triggers=["sqli"],
        priority=10,
        steps=[
            {
                "tool_name": "network_tool",
                "arguments": {"action": "http", "method": "GET", "url": "{target}"},
                "description": "获取页面和参数",
            },
            {
                "tool_name": "web_tools",
                "arguments": {"action": "sqli_test", "url": "{target}"},
                "description": "SQL 注入检测扫描",
                "depends_on": ["sqli_scan_step0"],
            },
        ],
    ),
    ChainTemplate(
        name="auth_bypass",
        description="认证绕过 — 端点发现 → JWT/Cookie 分析 → 绕过尝试",
        triggers=["auth", "jwt"],
        priority=8,
        steps=[
            {
                "tool_name": "network_tool",
                "arguments": {"action": "dir_brute", "url": "{target}"},
                "description": "发现认证端点",
            },
            {
                "tool_name": "network_tool",
                "arguments": {"action": "http", "method": "GET", "url": "{target}"},
                "description": "获取认证页面",
                "depends_on": ["auth_bypass_step0"],
            },
            {
                "tool_name": "web_tools",
                "arguments": {"action": "auth_test", "url": "{target}"},
                "description": "认证绕过测试",
                "depends_on": ["auth_bypass_step1"],
            },
        ],
    ),
    ChainTemplate(
        name="xss_scan",
        description="XSS 检测 — 参数发现 → 反射型测试 → 存储型测试",
        triggers=["xss"],
        priority=8,
        steps=[
            {
                "tool_name": "network_tool",
                "arguments": {"action": "http", "url": "{target}", "method": "GET"},
                "description": "获取页面分析输入点",
            },
            {
                "tool_name": "web_tools",
                "arguments": {"action": "xss_test", "url": "{target}"},
                "description": "XSS 漏洞测试",
                "depends_on": ["xss_scan_step0"],
            },
        ],
    ),
    ChainTemplate(
        name="port_scan",
        description="端口扫描 — TCP 扫描 → 服务识别",
        triggers=["port_scan", "network", "scanning"],
        priority=6,
        steps=[
            {
                "tool_name": "network_tool",
                "arguments": {"action": "port_scan", "host": "{target}", "timeout": "{timeout}"},
                "description": "TCP 端口扫描",
            },
        ],
    ),
    ChainTemplate(
        name="full_web_audit",
        description="全面 Web 审计 — 侦察 → 漏洞扫描 → 深度测试",
        triggers=["web", "scanning"],
        priority=4,
        steps=[
            {
                "tool_name": "web_tools",
                "arguments": {"action": "full_scan", "url": "{target}"},
                "description": "全自动 Web 漏洞扫描",
            },
        ],
    ),
    ChainTemplate(
        name="crypto_analysis",
        description="密码分析 — 识别 → 破解",
        triggers=["crypto"],
        priority=6,
        steps=[
            {
                "tool_name": "crypto_tools",
                "arguments": {"action": "full_scan", "data": "{target}"},
                "description": "密码学全面检测",
            },
            {
                "tool_name": "codec",
                "arguments": {"action": "detect", "data": "{target}"},
                "description": "编码/解码检测",
            },
        ],
    ),
    ChainTemplate(
        name="lfi_rfi_scan",
        description="文件包含检测 — LFI 测试 → 文件读取",
        triggers=["lfi", "rfi"],
        priority=8,
        steps=[
            {
                "tool_name": "network_tool",
                "arguments": {"action": "http", "url": "{target}", "method": "GET"},
                "description": "获取目标页面分析参数",
            },
            {
                "tool_name": "web_tools",
                "arguments": {"action": "lfi_test", "url": "{target}"},
                "description": "LFI/RFI 漏洞测试",
                "depends_on": ["lfi_rfi_scan_step0"],
            },
        ],
    ),
    ChainTemplate(
        name="stego_decode",
        description="隐写分析 — 识别 → 提取",
        triggers=["stego"],
        priority=6,
        steps=[
            {
                "tool_name": "file_analyzer",
                "arguments": {"action": "identify", "path": "{target}"},
                "description": "文件类型识别",
            },
            {
                "tool_name": "file_analyzer",
                "arguments": {"action": "analyze", "path": "{target}"},
                "description": "深入分析",
                "depends_on": ["stego_decode_step0"],
            },
        ],
    ),
]


# ── 组合器 ──────────────────────────────────────────────────────────────────────


class ToolComposer:
    """工具自动组合器 — 意图 → 工具链。

    用法:
        composer = ToolComposer()
        chain = composer.compose("扫描 10.0.0.1 的 SQL 注入漏洞")
        for cmd in chain.to_commands():
            ToolAgent.execute(cmd["tool_name"], cmd["arguments"])
    """

    def __init__(self, custom_templates: Optional[List[ChainTemplate]] = None):
        self._templates = _BUILTIN_TEMPLATES.copy()
        if custom_templates:
            self._templates.extend(custom_templates)
        self._templates.sort(key=lambda t: t.priority, reverse=True)

    def compose(self, intent_text: str, target: str = "") -> ToolChain:
        """将意图文本展开为工具链。

        Args:
            intent_text: Agent 的意图描述 (如 "审计这个 Web 应用的认证逻辑")
            target: 可选的目标覆盖 (URL/IP)

        Returns:
            ToolChain — 包含按依赖排序的步骤列表
        """
        intent = IntentParser.parse(intent_text)

        # 如果传入了 target，覆盖 intent 中的 targets
        if target and not intent.targets:
            intent.targets = [target]

        # 如果没有目标，无法实例化
        if not intent.targets:
            return ToolChain(intent=intent, description="未指定目标，无法生成工具链")

        # 匹配最合适的模板
        best_chain: Optional[ToolChain] = None
        best_score = 0

        for template in self._templates:
            score = self._match_score(template, intent)
            if score > best_score:
                best_score = score
                best_chain = template.instantiate(intent)

        if best_chain is None or best_score <= 0:
            # 回退: 生成一个最小工具链
            return self._fallback_chain(intent)

        # 校验完整性
        warnings = best_chain.validate()
        for w in warnings:
            logger.warning("工具链告警: %s", w)

        best_chain.description = f"{best_chain.description} (目标: {intent.targets[0]})"
        return best_chain

    @staticmethod
    def _match_score(template: ChainTemplate, intent: Intent) -> float:
        """计算模板与意图的匹配分数。"""
        if not intent.techniques:
            # 无明确技术标签 → 用通用模板
            return 0.5 if "web" in template.triggers else 0.0

        score = 0.0
        intent_tags = set(t.lower() for t in intent.techniques)
        for trigger in template.triggers:
            if trigger in intent_tags:
                score += 1.0

        # 归一化
        if score > 0:
            score = score / max(len(intent_tags), 1)
            score = min(score * template.priority / 5, 1.0)
        return score

    @staticmethod
    def _fallback_chain(intent: Intent) -> ToolChain:
        """降级 — 生成最小工具链。"""
        steps: List[ToolCall] = []
        target = intent.targets[0] if intent.targets else ""

        if re.match(r'https?://', target) or "web" in intent.techniques:
            steps.append(ToolCall(
                tool_name="network_tool",
                arguments={"action": "http", "url": target, "method": "GET"},
                step_id="fallback_http",
                description="HTTP 请求探测",
            ))
        elif re.match(r'\d+\.\d+\.\d+\.\d+', target):
            steps.append(ToolCall(
                tool_name="network_tool",
                arguments={"action": "port_scan", "host": target},
                step_id="fallback_port",
                description="端口扫描",
            ))
        else:
            steps.append(ToolCall(
                tool_name="file_analyzer",
                arguments={"action": "identify", "path": target},
                step_id="fallback_file",
                description="文件识别",
            ))

        return ToolChain(
            intent=intent,
            steps=steps,
            description=f"降级工具链 (目标: {target})",
        )

    def get_applicable_templates(self, intent_text: str) -> List[ChainTemplate]:
        """返回匹配的模板列表（不实例化）。"""
        intent = IntentParser.parse(intent_text)
        scored = []
        for template in self._templates:
            score = self._match_score(template, intent)
            if score > 0:
                scored.append((score, template))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [t for _, t in scored]
