"""Meta-Prompting 轻量实现 (3.7) — Prompt 弱点自动收集 + 手动优化触发。

阶段 1 — 弱点收集:
  解题结束后，规则引擎检测确定性指标（工具名编造、JSON解析失败、
  重复操作、参数幻觉），命中 ≥1 条则 LLM 分析根因 → 存入 ChromaDB。

阶段 2 — 手动优化:
  /metaprompt 命令触发，LLM 审查所有弱点 → 按模板聚合 → 生成改进建议。

设计原则:
  - 规则引擎负责检测（不会"忘记"），LLM 负责归因和建议
  - 所有操作 try/except 静默降级
  - 不修改现有 Prompt 模板（只读分析）
"""

import logging
from typing import Dict, List, Optional, Tuple

from rag.memory_base import MemorySystem
from utils.llm_request import LLMRequest

logger = logging.getLogger(__name__)


# ── 规则引擎: 确定性检测 ──

def _detect_format_violations(step_history: List[Dict]) -> List[Dict]:
    """检测工具名编造和 JSON 格式错误。"""
    violations = []
    for step in step_history:
        invalid_tools = step.get("invalid_tool_calls", [])
        for tc in invalid_tools:
            violations.append({
                "weakness_type": "format_violation",
                "template_key": "think_next",
                "trigger_context": f"Step {step.get('step_num', '?')}: LLM 编造了不在可用列表中的工具 '{tc}'",
                "root_cause": "输出规则中对工具名精确匹配的约束不够强，或工具列表太长导致 LLM 注意力分散",
                "suggested_fix": "在输出规则中增加'工具名必须从上方可用工具列表中逐字复制'的强化表述",
            })
    return violations


def _detect_repetitions(step_history: List[Dict]) -> List[Dict]:
    """检测连续重复操作（相同工具+相同参数）。"""
    violations = []
    recent = {}
    for step in step_history:
        tools_used = step.get("tools_used", [])
        for tool_name, args in tools_used:
            key = f"{tool_name}:{str(args)}"
            if key in recent and (step.get("step_num", 0) - recent[key] <= 2):
                violations.append({
                    "weakness_type": "repetition",
                    "template_key": "think_next",
                    "trigger_context": f"Step {step.get('step_num')}: 工具 '{tool_name}' 使用了与 Step {recent[key]} 完全相同的参数",
                    "root_cause": "策略约束中'连续2次无进展则切换'的表述不够显眼，LLM 未感知到重复",
                    "suggested_fix": "在策略约束中增加'禁止与上一步完全相同的工具+参数组合'的硬约束",
                })
                break  # one violation per step
        for tool_name, args in tools_used:
            key = f"{tool_name}:{str(args)}"
            recent[key] = step.get("step_num", 0)
    return violations


def _detect_param_hallucination(step_history: List[Dict]) -> List[Dict]:
    """检测参数幻觉（工具返回 404 / Connection refused / 文件不存在）。"""
    violations = []
    for step in step_history:
        output = (step.get("combined_output") or "").lower()
        if not output:
            continue
        if any(e in output for e in ["404 not found", "connection refused",
                                       "no such file", "cannot resolve",
                                       "name or service not known"]):
            violations.append({
                "weakness_type": "hallucination",
                "template_key": "think_next",
                "trigger_context": f"Step {step.get('step_num')}: 工具返回了 '{output[:120]}'，参数可能来自 LLM 编造",
                "root_cause": "LLM 倾向于猜测常见文件名/路径/URL，而非从历史输出中提取实际存在的值",
                "suggested_fix": "在输出规则中增加'URL/路径/文件名必须从上方已知信息中引用，禁止凭空构造'的约束",
            })
    return violations


def _detect_json_parse_failures(step_history: List[Dict]) -> List[Dict]:
    """检测 step_analysis JSON 解析失败。"""
    violations = []
    for step in step_history:
        if step.get("json_parse_failed"):
            violations.append({
                "weakness_type": "format_violation",
                "template_key": "step_analysis",
                "trigger_context": f"Step {step.get('step_num')}: step_analysis 返回了非 JSON 格式的输出",
                "root_cause": "step_analysis 模板缺少 JSON 格式的强制约束（如 response_format 或更强的格式示例）",
                "suggested_fix": "在 step_analysis 模板末尾增加'你必须输出严格合法的 JSON，不要包含任何 JSON 之外的文字'的约束，"
                                 "并增加一个完整的 JSON 示例",
            })
    return violations


# ── PromptWeaknessCollector ──

class PromptWeaknessCollector:
    """规则引擎 + LLM 归因: 解题结束后自动收集 Prompt 弱点。"""

    ALL_RULES = [
        _detect_format_violations,
        _detect_repetitions,
        _detect_param_hallucination,
        _detect_json_parse_failures,
    ]

    def __init__(self, memory_system: MemorySystem,
                 llm_config_name: str = "solve_agent"):
        self.ms = memory_system
        self.llm = LLMRequest(llm_config_name)

    def collect(self, step_history: List[Dict]) -> int:
        """运行所有规则检测 → 命中 ≥1 则 LLM 归因 → 存储。

        Args:
            step_history: [{"step_num": int, "tools_used": [(name, args)],
                            "combined_output": str, "invalid_tool_calls": [str],
                            "json_parse_failed": bool}, ...]

        Returns:
            存储的弱点数量，失败返回 0。
        """
        try:
            all_violations = []
            for rule in self.ALL_RULES:
                try:
                    result = rule(step_history)
                    all_violations.extend(result)
                except Exception:
                    continue

            if not all_violations:
                return 0

            count = 0
            for v in all_violations:
                try:
                    self.ms.add_prompt_weakness(
                        weakness_type=v["weakness_type"],
                        template_key=v["template_key"],
                        trigger_context=v["trigger_context"],
                        root_cause=v["root_cause"],
                        suggested_fix=v["suggested_fix"],
                    )
                    count += 1
                except Exception:
                    continue

            if count > 0:
                logger.info("已收集 %d 条 Prompt 弱点", count)
            return count
        except Exception as e:
            logger.warning("Prompt 弱点收集失败 (不影响核心流程): %s", e)
            return 0


# ── PromptOptimizer (阶段 2 — /metaprompt) ──

class PromptOptimizer:
    """手动触发: 审查所有弱点 → 按模板聚合 → 生成改进建议。"""

    _WEAKNESS_TYPE_CN = {
        "format_violation": "格式违规",
        "repetition": "重复操作",
        "hallucination": "参数幻觉",
        "missing_context": "上下文不足",
        "strategy_bias": "策略偏差",
    }

    def __init__(self, memory_system: MemorySystem,
                 llm_config_name: str = "solve_agent"):
        self.ms = memory_system
        self.llm = LLMRequest(llm_config_name)

    def review(self, limit: int = 20) -> str:
        """获取所有弱点的可读汇总。"""
        return self.ms.get_prompt_weaknesses_for_review(limit=limit)

    def generate_optimization(self, weakness_type: str = "",
                               limit: int = 20) -> str:
        """LLM 审查弱点 → 生成具体 Prompt 改进方案。

        Returns:
            改进方案文本（Markdown），供人工审查后手动应用。
        """
        try:
            weaknesses = self.ms.search_prompt_weaknesses(
                weakness_type=weakness_type, n_results=limit,
            )
            if not weaknesses:
                return "暂无 Prompt 弱点记录，无需优化。"

            weakness_text = self._format_weaknesses_for_llm(weaknesses)
            prompt = (
                "你是 Prompt 工程专家。以下是 CTF 解题 Agent 在执行过程中暴露的 "
                "Prompt 弱点记录（已按类型聚合）。\n\n"
                f"{weakness_text}\n\n"
                "请为每个模板（template_key）生成具体的 Prompt 改进方案。要求：\n"
                "1. 指出当前 Prompt 中缺失的约束或表述不当之处\n"
                "2. 给出具体的修改文本（直接可替换或插入）\n"
                "3. 按优先级排序（format_violation > hallucination > repetition > 其他）\n"
                "4. 每个修改标注影响范围（只影响一个模板还是多个）\n\n"
                "输出 Markdown 格式，不要输出无关内容。"
            )
            response = self.llm.text_completion(
                prompt=prompt, json_check=False, max_tokens=1500,
            )
            return response.choices[0].message.content.strip()
        except Exception as e:
            logger.warning("生成 Prompt 优化方案失败: %s", e)
            return f"生成优化方案时出错: {e}"

    def _format_weaknesses_for_llm(self, weaknesses: List[Dict]) -> str:
        """将弱点记录格式化为 LLM 审查文本，按 template_key 聚合。"""
        by_template: Dict[str, List[Dict]] = {}
        for w in weaknesses:
            tkey = w.get("metadata", {}).get("template_key", "unknown")
            by_template.setdefault(tkey, []).append(w)

        lines = []
        for tkey, items in by_template.items():
            lines.append(f"## 模板: {tkey} ({len(items)} 条弱点)")
            for i, item in enumerate(items, 1):
                wtype = item.get("metadata", {}).get("weakness_type", "")
                cn = self._WEAKNESS_TYPE_CN.get(wtype, wtype)
                content = item.get("content", "")
                lines.append(f"### {i}. [{cn}]")
                lines.append(content)
                lines.append("")
        return "\n".join(lines)
