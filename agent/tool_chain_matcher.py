"""工具自动组合引擎 — L0 静态链规则 + L1 类型匹配引擎。

实现优化方案 5.2:
- L0: 预定义的 x-chains_to 静态规则，覆盖最常见工具链 (~10条)
- L1: 基于 x-returns 输出类型 ↔ parameters 输入类型的自动匹配

Usage:
    matcher = ToolChainMatcher(all_tools_dict)
    suggestions = matcher.suggest(previous_tool_result, previous_tool_name)
    # suggestions → List[ToolSuggestion]
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# ══════════════════════════════════════════════════════════════════════
# L0: 静态链规则 — 最常见工具链（10 条高频链）
# ══════════════════════════════════════════════════════════════════════

# 格式: {tool_name: {action (or "*" for all): [ChainRule, ...]}}
_STATIC_CHAINS: Dict[str, Dict[str, List[Dict]]] = {
    "network_tool": {
        "dir_brute": [
            {"tool": "web_tools", "param": "url", "field": "found_paths",
             "description": "发现路径后立即进行 Web 渗透测试"},
        ],
        "port_scan": [
            {"tool": "execute_shell_command", "param": "content",
             "description": "发现开放端口后可用本地 Shell 执行 nmap/sqlmap 深度扫描"},
        ],
        "http": [
            {"tool": "web_tools", "param": "url",
             "description": "HTTP 响应后可进行 Web 侦查/注入检测"},
            {"tool": "jwt_tools", "param": "token",
             "description": "如响应中含 JWT token 可进行分析"},
        ],
    },
    "web_tools": {
        "*": [
            {"tool": "exploit_templates", "param": "template",
             "field": "vulnerable", "description": "确认漏洞后生成利用代码"},
        ],
    },
    "file_analyzer": {
        "identify": [
            {"tool": "binary_analysis", "param": "path",
             "field": "file_type", "match_value": ["elf", "pe"],
             "description": "ELF/PE 文件 → 二进制保护检测"},
            {"tool": "reverse_tools", "param": "path",
             "field": "file_type", "match_value": ["elf", "pe", "macho"],
             "description": "可执行文件 → 逆向工程分析"},
            {"tool": "stego_tools", "param": "path",
             "field": "file_type", "match_value": ["png", "jpeg", "bmp", "gif", "webp"],
             "description": "图片文件 → 隐写分析"},
            {"tool": "file_analyzer", "param": "path",
             "field": "file_type", "match_value": ["zip", "tar", "gz", "bz2"],
             "description": "压缩包 → 递归分析（用 archive_list action 查看内容）"},
        ],
        "strings": [
            {"tool": "crypto_tools", "param": "text",
             "field": "strings_interesting",
             "description": "提取的字符串含密码特征 → 密码分析"},
            {"tool": "codec_tool", "param": "content",
             "field": "strings_interesting",
             "description": "提取的字符串含编码格式 → 解码"},
        ],
    },
    "crypto_tools": {
        "*": [
            {"tool": "codec_tool", "param": "content",
             "field": "cipher_type",
             "description": "密码/编码识别后 → 解码处理"},
            {"tool": "crypto_attacks", "param": "params",
             "field": "cipher_type",
             "description": "识别密码类型后 → 定向攻击 (RSA/Hash/古典)"},
        ],
    },
    "codec_tool": {
        "decode": [
            {"tool": "crypto_tools", "param": "text",
             "field": "decoded_text",
             "description": "解码后文本 → 密码分析识别"},
        ],
    },
    "jwt_tools": {
        "*": [
            {"tool": "exploit_templates", "param": "template",
             "field": "is_vulnerable",
             "description": "JWT 发现漏洞 → 生成利用代码"},
        ],
    },
    "challenge_classifier": {
        "classify": [
            {"tool": "network_tool", "param": "url",
             "field": "category", "match_value": ["web"],
             "description": "Web 题 → 网络扫描和 Web 渗透"},
            {"tool": "binary_analysis", "param": "path",
             "field": "category", "match_value": ["pwn"],
             "description": "PWN 题 → 二进制安全检查"},
            {"tool": "reverse_tools", "param": "path",
             "field": "category", "match_value": ["reverse"],
             "description": "逆向题 → 逆向工程分析"},
            {"tool": "crypto_tools", "param": "text",
             "field": "category", "match_value": ["crypto"],
             "description": "密码题 → 密码分析"},
            {"tool": "stego_tools", "param": "path",
             "field": "category", "match_value": ["stego"],
             "description": "隐写题 → 隐写分析"},
            {"tool": "forensics_tools", "param": "path",
             "field": "category", "match_value": ["forensics"],
             "description": "取证题 → 取证分析"},
        ],
    },
    "crypto_attacks": {
        "*": [
            {"tool": "codec_tool", "param": "content",
             "field": "recovered_plaintext",
             "description": "恢复明文后 → 解码/进一步分析"},
            {"tool": "jwt_tools", "param": "token",
             "field": "recovered_key",
             "description": "恢复密钥后 → 可能用于 JWT 伪造"},
        ],
    },
    "binary_analysis": {
        "*": [
            {"tool": "reverse_tools", "param": "path",
             "field": "is_packed",
             "description": "检测到加壳 → 逆向脱壳分析"},
            {"tool": "exploit_templates", "param": "template",
             "field": "has_nx",
             "description": "了解保护配置 → 选择对应利用模板"},
        ],
    },
    "forensics_tools": {
        "pcap_summary": [
            {"tool": "forensics_tools", "param": "path",
             "field": "protocols_found",
             "description": "发现协议后 → 提取 HTTP 文件对象 (pcap_extract)"},
        ],
        "carve": [
            {"tool": "file_analyzer", "param": "path",
             "field": "files_extracted",
             "description": "文件雕刻后 → 逐个分析提取文件"},
        ],
    },
    "stego_tools": {
        "*": [
            {"tool": "codec_tool", "param": "content",
             "field": "extracted_data",
             "description": "隐写提取后 → 解码处理"},
            {"tool": "file_analyzer", "param": "path",
             "field": "has_hidden_data",
             "description": "发现隐藏数据 → 文件分析"},
        ],
    },
    "android_tools": {
        "decompile": [
            {"tool": "reverse_tools", "param": "path",
             "field": "has_native_code",
             "description": "APK 含 native 代码 → 逆向分析 .so"},
        ],
    },
    "exploit_templates": {
        "generate": [
            {"tool": "execute_python_code", "param": "content",
             "field": "exploit_code",
             "description": "生成的利用代码 → 本地 Python 执行"},
            {"tool": "execute_shell_command", "param": "content",
             "field": "exploit_code",
             "description": "生成的利用代码 → 远程 Shell 执行"},
        ],
    },
}


# ══════════════════════════════════════════════════════════════════════
# L1: 类型兼容表 — x-returns output field → downstream parameter names
# ══════════════════════════════════════════════════════════════════════

# 映射: (x_returns_field, field_type_tag) → [compatible_param_names]
_TYPE_COMPAT: Dict[tuple, List[str]] = {
    # Network outputs → downstream inputs
    ("open_ports", "list"): ["host", "port", "ports"],
    ("found_paths", "list"): ["url", "path"],
    ("dns_records", "list"): ["hostname", "url"],
    ("status_code", "int"): [],
    ("content_length", "int"): [],
    ("server", "str"): [],

    # Web outputs
    ("vulnerable", "bool"): [],
    ("vuln_type", "str"): ["template"],
    ("dbms", "str"): [],
    ("injection_type", "str"): [],
    ("waf_detected", "bool"): [],
    ("endpoints_found", "list"): ["url", "path"],
    ("technologies", "list"): [],

    # File outputs
    ("file_type", "str"): ["path"],
    ("is_packed", "bool"): [],
    ("has_embedded", "bool"): [],
    ("strings_interesting", "list"): ["text", "content", "ciphertext"],

    # Crypto outputs
    ("cipher_type", "str"): ["params", "text"],
    ("possible_hashes", "list"): ["text", "content"],
    ("is_multi_layer", "bool"): [],

    # Codec outputs
    ("decoded_text", "str"): ["content", "text", "ciphertext", "token"],
    ("encoding_type", "str"): [],
    ("is_valid", "bool"): [],
    ("decoded_length", "int"): [],

    # JWT outputs
    ("algorithm", "str"): [],
    ("is_vulnerable", "bool"): [],
    ("header_fields", "list"): [],
    ("payload_fields", "list"): [],

    # Challenge classifier outputs
    ("category", "str"): [],
    ("subcategory", "str"): [],
    ("confidence", "str"): [],
    ("recommended_tools", "list"): [],

    # Crypto attacks outputs
    ("attack_type", "str"): [],
    ("success", "bool"): [],
    ("recovered_key", "str"): ["key", "secret"],
    ("recovered_plaintext", "str"): ["content", "text", "ciphertext"],

    # Exploit template outputs
    ("template_name", "str"): [],
    ("exploit_code", "str"): ["content"],
    ("target_vuln_type", "str"): ["template"],

    # Forensics outputs
    ("protocols_found", "list"): [],
    ("files_extracted", "int"): ["path"],
    ("suspicious_patterns", "list"): ["text", "content"],
    ("has_exfil_data", "bool"): [],

    # Android outputs
    ("permissions", "list"): [],
    ("activities", "list"): [],
    ("services", "list"): [],
    ("is_debuggable", "bool"): [],
    ("has_native_code", "bool"): ["path"],

    # Binary outputs
    ("arch", "str"): [],
    ("has_nx", "bool"): [],
    ("has_canary", "bool"): [],
    ("has_pie", "bool"): [],
    ("has_relro", "bool"): [],
    ("is_packed", "bool"): ["path"],

    # Reverse outputs
    ("architecture", "str"): [],
    ("protection_level", "str"): [],
    ("anti_debug_detected", "bool"): [],
    ("interesting_strings", "list"): ["text", "content"],

    # Stego outputs
    ("has_hidden_data", "bool"): [],
    ("stego_method", "str"): [],
    ("extracted_data", "str"): ["content", "text", "ciphertext"],
    ("exif_fields", "list"): [],

    # SSH/Python outputs
    ("output", "str"): ["content", "text"],
    ("has_error", "bool"): [],

    # PowerShell outputs
    ("command_category", "str"): [],
    ("encoded_command", "str"): ["content"],
    ("commands_list", "list"): [],
}


# ══════════════════════════════════════════════════════════════════════
# Data structures
# ══════════════════════════════════════════════════════════════════════

@dataclass
class ToolSuggestion:
    """工具链推荐。"""
    tool: str                          # 推荐的工具名
    param: str = ""                    # 建议填入的参数名
    suggested_value: Any = None        # 从上一输出提取的值
    field: str = ""                    # 触发推荐的 x-returns 字段
    reason: str = ""                   # 推荐理由
    chain_type: str = "static"        # "static" (L0) 或 "type_match" (L1)
    confidence: float = 0.5           # 0-1

    def format_for_prompt(self) -> str:
        """格式化为给 LLM 看的建议文本。"""
        parts = [f"建议: {self.tool}"]
        if self.param:
            parts.append(f"(参数 {self.param}")
            if self.suggested_value is not None:
                val_str = str(self.suggested_value)
                if len(val_str) > 80:
                    val_str = val_str[:77] + "..."
                parts[-1] += f"={val_str}"
            parts[-1] += ")"
        if self.reason:
            parts.append(f"- {self.reason}")
        else:
            parts.append("- 基于工具链自动推导")
        return " ".join(parts)


@dataclass
class ChainContext:
    """工具链执行的上下文快照，用于跨步跟踪。"""
    last_tool: str = ""
    last_action: str = ""
    last_data: Dict[str, Any] = field(default_factory=dict)


# ══════════════════════════════════════════════════════════════════════
# ToolChainMatcher
# ══════════════════════════════════════════════════════════════════════

class ToolChainMatcher:
    """L0 静态链 + L1 类型匹配 的混合工具链引擎。

    每次工具执行后调用 suggest()，返回推荐的下一步工具列表。
    零 LLM 成本，纯确定性规则匹配。
    """

    def __init__(self, tools: Optional[Dict[str, Any]] = None):
        """初始化匹配器。

        Args:
            tools: {tool_name: tool_instance} 字典，用于查询参数 schema。
                   不传则仅使用 L0 静态规则，L1 类型匹配不可用。
        """
        self._tools = tools or {}
        self._context = ChainContext()

    # ── 公共接口 ──────────────────────────────────────────────────────

    def suggest(
        self,
        tool_result: Any,           # ToolResult from tool_result.py
        tool_name: str = "",
        action: str = "",
    ) -> List[ToolSuggestion]:
        """根据上一步工具结果推荐下一步工具。

        Args:
            tool_result: 上一步的 ToolResult 对象（含 data/evidence 字段）
            tool_name: 上一步工具名
            action: 上一步的 action 参数

        Returns:
            ToolSuggestion 列表（最多 5 条，按 confidence 降序）
        """
        suggestions: List[ToolSuggestion] = []

        # 提取 data
        data = getattr(tool_result, 'data', {}) or {}
        if not isinstance(data, dict):
            data = {}

        tool_name = tool_name or getattr(tool_result, 'tool_name', '')
        if hasattr(tool_result, 'arguments') and isinstance(tool_result.arguments, dict):
            action = action or tool_result.arguments.get('action', '')

        # 更新上下文
        self._context = ChainContext(
            last_tool=tool_name,
            last_action=action,
            last_data=data,
        )

        # L0: 静态链规则
        static = self._match_static(tool_name, action, data)
        suggestions.extend(static)

        # L1: 类型匹配引擎
        type_matched = self._match_type(data, tool_name)
        # 去重: 如果 L1 的结果也出现在 L0 中，跳过
        static_tools = {s.tool for s in static}
        for s in type_matched:
            if s.tool not in static_tools:
                suggestions.append(s)

        # 按 confidence 降序，最多 5 条
        suggestions.sort(key=lambda x: x.confidence, reverse=True)
        return suggestions[:5]

    def reset_context(self):
        """重置链上下文（新题目开始时调用）。"""
        self._context = ChainContext()

    # ── L0: 静态链规则匹配 ────────────────────────────────────────────

    def _match_static(
        self, tool_name: str, action: str, data: Dict[str, Any]
    ) -> List[ToolSuggestion]:
        """匹配 x-chains_to 静态规则。"""
        suggestions: List[ToolSuggestion] = []
        tool_chains = _STATIC_CHAINS.get(tool_name, {})
        if not tool_chains:
            return suggestions

        # 先尝试精确 action 匹配，再尝试 "*" 通配
        candidates = []
        if action in tool_chains:
            candidates.extend(tool_chains[action])
        if "*" in tool_chains:
            candidates.extend(tool_chains["*"])

        seen = set()
        for rule in candidates:
            tool = rule.get("tool", "")
            if tool in seen:
                continue
            seen.add(tool)

            field = rule.get("field")
            # 有条件字段：检查是否满足
            if field:
                value = data.get(field)
                if value is None:
                    continue
                # match_value 过滤: 字段值必须在列表中
                match_values = rule.get("match_value", [])
                if match_values:
                    if isinstance(value, str):
                        if value.lower() not in [m.lower() for m in match_values]:
                            continue
                    elif isinstance(value, list):
                        if not any(v.lower() in [m.lower() for m in match_values]
                                   for v in value if isinstance(v, str)):
                            continue
                    else:
                        continue

            suggestions.append(ToolSuggestion(
                tool=tool,
                param=rule.get("param", ""),
                suggested_value=data.get(field, "") if field else "",
                field=field or "",
                reason=rule.get("description", ""),
                chain_type="static",
                confidence=0.85,
            ))

        return suggestions

    # ── L1: 类型匹配引擎 ──────────────────────────────────────────────

    def _match_type(
        self, data: Dict[str, Any], source_tool: str
    ) -> List[ToolSuggestion]:
        """基于 x-returns 输出类型自动匹配下游工具。

        核心逻辑:
        1. 对 data 中每个字段，查 TYPE_COMPAT 表找到兼容的参数名
        2. 遍历所有工具，检查哪些工具的 parameters 包含兼容参数
        3. 排除自身，返回匹配结果
        """
        suggestions: List[ToolSuggestion] = []
        if not data or not self._tools:
            return suggestions

        for field_name, field_value in data.items():
            if field_value is None or (isinstance(field_value, (list, str)) and not field_value):
                continue

            ftype = self._type_tag(field_value)
            compat_params = _TYPE_COMPAT.get((field_name, ftype), [])

            if not compat_params:
                # 尝试泛化类型匹配（不区分具体 tag）
                for (fn, ft), params in _TYPE_COMPAT.items():
                    if fn == field_name and params:
                        compat_params = params
                        break

            if not compat_params:
                continue

            for target_name, tool in self._tools.items():
                if target_name == source_tool:
                    continue
                try:
                    func_cfg = tool.function_config.get("function", {})
                except Exception:
                    continue
                params_schema = func_cfg.get("parameters", {}).get("properties", {})

                matched_params = []
                for cp in compat_params:
                    if cp in params_schema:
                        matched_params.append(cp)

                if matched_params:
                    # 选最佳匹配参数
                    best_param = self._pick_best_param(matched_params, field_name)
                    suggestions.append(ToolSuggestion(
                        tool=target_name,
                        param=best_param,
                        suggested_value=self._coerce_value(field_value, best_param,
                                                           params_schema.get(best_param, {})),
                        field=field_name,
                        reason=f"上一步 {source_tool} 输出 {field_name} 可用于 {target_name}.{best_param}",
                        chain_type="type_match",
                        confidence=self._param_confidence(best_param, field_name),
                    ))

        return suggestions

    # ── 辅助方法 ──────────────────────────────────────────────────────

    @staticmethod
    def _type_tag(value: Any) -> str:
        """推断值的类型标签。"""
        if isinstance(value, bool):
            return "bool"
        if isinstance(value, int):
            return "int"
        if isinstance(value, list):
            return "list"
        return "str"

    @staticmethod
    def _pick_best_param(matched: List[str], field: str) -> str:
        """从匹配的参数名中选最佳的一个。"""
        # 优先精确对应的参数名
        field_to_param = {
            "url": "url",
            "path": "path",
            "text": "text",
            "content": "content",
            "key": "secret",
            "token": "token",
            "ciphertext": "text",
        }
        preferred = field_to_param.get(field)
        if preferred and preferred in matched:
            return preferred
        return matched[0]

    @staticmethod
    def _param_confidence(param: str, field: str) -> float:
        """根据参数名匹配度估算置信度。"""
        if param == field:
            return 0.75
        # 语义近似分
        synonyms = {
            "text": {"content", "ciphertext", "decoded_text", "output"},
            "content": {"text", "output", "decoded_text"},
            "path": {"file_path", "path"},
            "url": {"endpoint", "url"},
            "secret": {"key", "password", "recovered_key"},
            "token": {"token"},
        }
        for base, related in synonyms.items():
            if param == base and field in related:
                return 0.65
        return 0.5

    @staticmethod
    def _coerce_value(value: Any, param_name: str, param_schema: Dict) -> Any:
        """将输出值转换为下游参数的预期类型。"""
        if isinstance(value, list):
            if len(value) == 1:
                return value[0]
            # 多条值 → 返回第一个（LLM 可从多值中选）
            if value:
                return value[0]
            return None
        return value


# ══════════════════════════════════════════════════════════════════════
# 便捷函数
# ══════════════════════════════════════════════════════════════════════

def format_chain_suggestions(suggestions: List[ToolSuggestion]) -> str:
    """将建议列表格式化为 prompt 可注入的文本块。"""
    if not suggestions:
        return ""
    sorted_suggestions = sorted(suggestions, key=lambda x: x.confidence, reverse=True)
    lines = ["## 工具链推荐（自动推导）"]
    for i, s in enumerate(sorted_suggestions, 1):
        lines.append(f"{i}. {s.format_for_prompt()}")
    return "\n".join(lines)


def get_all_static_chains_summary() -> str:
    """返回所有静态链的可读摘要（调试用）。"""
    lines = []
    for tool_name, actions in _STATIC_CHAINS.items():
        lines.append(f"\n{tool_name}:")
        for action, rules in actions.items():
            lines.append(f"  [{action}]")
            for r in rules:
                lines.append(f"    → {r['tool']} ({r.get('description', '')})")
    return "\n".join(lines)
