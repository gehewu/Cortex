"""工具反馈学习系统（优化方案 5.5）。

每次工具调用后记录成功/有用性，提取输出特征，
支撑工具筛选排序、参数推荐、链匹配置信度加权。

Usage:
    learner = ToolFeedbackLearner(memory_system)
    learner.record("port_scan", {"host": "10.0.0.1"}, True, True, "Nmap output...")
    stats = learner.get_tool_stats()           # → {"port_scan": {"total": 10, "success_rate": 0.8, ...}}
    prompt = learner.format_for_prompt(["port_scan", "http_request"])  # → 标注后的工具描述
"""

import re
import time
import logging
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Tuple
from collections import defaultdict

logger = logging.getLogger(__name__)


# ══════════════════════════════════════════════════════════════════════
# 数据模型
# ══════════════════════════════════════════════════════════════════════

@dataclass
class ToolFeedbackEntry:
    """单次工具调用的反馈记录。"""
    tool_name: str
    params: dict
    success: bool              # 工具自身执行无报错
    useful: bool               # analysis 判定对解题有实质帮助
    output_features: List[str] = field(default_factory=list)
    output_length: int = 0
    problem_type: str = ""
    step_index: int = 0
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "ToolFeedbackEntry":
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})


# ══════════════════════════════════════════════════════════════════════
# 输出特征提取
# ══════════════════════════════════════════════════════════════════════

# 可导出的特征列表（用于测试断言）
KNOWN_FEATURES = {
    "empty_output", "short_output", "medium_output", "long_output", "very_long_output",
    "has_flag_pattern", "has_error", "has_exception",
    "has_found_keyword", "has_discovered_keyword",
    "empty_result", "has_port_info", "json_output",
    "has_http_url", "has_base64", "has_hex_data",
}


def extract_output_features(output: str, max_len: int = 5000) -> List[str]:
    """从工具原始输出中提取可匹配的特征标签。

    特征用于后续搜索相似场景（当前输出特征 → 历史相似输出的参数推荐）。
    纯规则（零 LLM 成本），单次 < 1ms。
    """
    features: List[str] = []
    if not output or not output.strip():
        features.append("empty_output")
        return features

    # 截断以控制正则开销
    head = output[:max_len]
    lower_head = head.lower()
    length = len(output)

    # 长度特征
    if length < 100:
        features.append("short_output")
    elif length < 1000:
        features.append("medium_output")
    elif length < 10000:
        features.append("long_output")
    else:
        features.append("very_long_output")

    # 内容特征
    if "flag{" in head or "CTF{" in head or "HTB{" in head:
        features.append("has_flag_pattern")
    if re.search(r'(?i)\berror\b', head[:500]):
        features.append("has_error")
    if re.search(r'(?i)exception', head[:500]):
        features.append("has_exception")
    if re.search(r'(?i)\b(?:found|discovered)\b', head[:200]):
        features.append("has_found_keyword")
    if re.search(r'(?i)\b(?:no\s+result|not\s+found|nothing|empty)\b', head[:300]):
        features.append("empty_result")
    if re.search(r'\d+/tcp|\d+/udp|open\s+port', lower_head):
        features.append("has_port_info")
    if head.strip().startswith(("{", "[")):
        features.append("json_output")
    if re.search(r'https?://', lower_head):
        features.append("has_http_url")
    if re.search(r'[A-Za-z0-9+/]{40,}={0,2}', head):
        features.append("has_base64")
    if re.search(r'(?:[0-9a-fA-F]{2}\s?){8,}', head):
        features.append("has_hex_data")

    return features


# ══════════════════════════════════════════════════════════════════════
# ToolFeedbackLearner
# ══════════════════════════════════════════════════════════════════════

FIRST_SEEN_KEY = "__feedback_first_seen__"


class ToolFeedbackLearner:
    """工具反馈学习核心类。

    存储策略:
      - ChromaDB: 持久化每条 ToolFeedbackEntry（跨解题会话保留）
      - 内存 LRU: 增量聚合统计，初始化时从 ChromaDB 冷启动重建

    关键设计:
      - record() 写入 ChromaDB + 增量更新内存统计
      - get_tool_stats() / suggest_params() 从内存统计读取（<1ms）
      - 启动时从 ChromaDB 重建历史统计，之后全增量
    """

    def __init__(self, memory_system, llm_config_name: str = "solve_agent"):
        self._ms = memory_system
        # 内存统计: {tool_name: {"total": N, "success": N, "useful": N, "by_feature": {feat: count}}}
        self._stats: Dict[str, Dict] = {}
        self._all_entries: List[ToolFeedbackEntry] = []  # 最近 500 条原始记录
        # 冷启动: 从 ChromaDB 重建历史统计
        try:
            self._rebuild_stats()
        except Exception:
            pass

    # ── 公共接口 ──────────────────────────────────────────────────────

    def record(self, tool_name: str, params: dict, success: bool, useful: bool,
               output: str = "", step_index: int = 0, problem_type: str = "") -> None:
        """记录一次工具调用的反馈（fire-and-forget，不阻塞主循环）。"""
        try:
            features = extract_output_features(output) if output else []
            entry = ToolFeedbackEntry(
                tool_name=tool_name,
                params=params,
                success=success,
                useful=useful,
                output_features=features,
                output_length=len(output),
                problem_type=problem_type,
                step_index=step_index,
            )
            self._all_entries.append(entry)
            if len(self._all_entries) > 500:
                self._all_entries.pop(0)

            # ChromaDB 持久化（后台）
            if self._ms is not None:
                doc_id = f"fb_{tool_name}_{int(time.time() * 1000)}_{step_index}"
                content = (
                    f"[{tool_name}] {'OK' if success else 'FAIL'} "
                    f"{'有用' if useful else '无用'} "
                    f"题型={problem_type} 特征={','.join(features)} "
                    f"参数={str(params)[:200]}"
                )
                metadata = {
                    "type": "tool_feedback",
                    "tool_name": tool_name,
                    "success": int(success),
                    "useful": int(useful),
                    "problem_type": problem_type,
                    "step_index": step_index,
                    "timestamp": entry.timestamp,
                }
                try:
                    self._ms._add(
                        contents=[content],
                        metadatas=[metadata],
                        ids=[doc_id],
                    )
                except Exception as e:
                    logger.debug("tool_feedback ChromaDB 存储失败: %s", e)

            # 增量更新内存统计
            self._update_stats_incremental(entry)
        except Exception as e:
            logger.debug("ToolFeedback.record() 失败 (不影响核心流程): %s", e)

    def get_tool_stats(self, min_samples: int = 1) -> Dict[str, Dict]:
        """获取所有工具的聚合统计。

        Returns:
            {tool_name: {
                "total": N, "success": N, "success_rate": float,
                "useful": N, "useful_rate": float,
                "last_seen": float,
            }}
        """
        result = {}
        for tname, s in self._stats.items():
            if s["total"] < min_samples:
                continue
            result[tname] = {
                "total": s["total"],
                "success": s["success"],
                "success_rate": round(s["success"] / s["total"], 2) if s["total"] else 0.0,
                "useful": s["useful"],
                "useful_rate": round(s["useful"] / s["total"], 2) if s["total"] else 0.0,
            }
        return result

    def get_tool_stats_for_prompt(self, tool_names: List[str]) -> Dict[str, str]:
        """获取指定工具的短标注文本（供 prompt 工具列表追加）。"""
        stats = self.get_tool_stats(min_samples=2)
        result = {}
        for tname in tool_names:
            if tname not in stats:
                continue
            s = stats[tname]
            parts = []
            if s["useful_rate"] >= 0.6:
                parts.append(f"推荐度={s['useful_rate']:.0%}")
            elif s["useful_rate"] <= 0.2 and s["total"] >= 3:
                parts.append("低效")
            if s["success_rate"] < 0.5 and s["total"] >= 3:
                parts.append(f"易出错({s['success']}/{s['total']})")
            if parts:
                result[tname] = " | ".join(parts)
        return result

    def suggest_params(self, tool_name: str, context_features: List[str],
                       top_k: int = 3) -> List[Tuple[dict, float]]:
        """基于历史相似场景推荐参数。

        Args:
            tool_name: 目标工具名
            context_features: 当前上下文的输出特征（由 extract_output_features 得到）
            top_k: 最多返回几条推荐

        Returns:
            [(推荐参数 dict, 置信度 0-1), ...]
        """
        matches: List[Tuple[dict, float]] = []

        for entry in self._all_entries:
            if entry.tool_name != tool_name:
                continue
            if not entry.useful:
                continue

            # 计算特征相似度
            if not context_features or not entry.output_features:
                sim = 0.5
            else:
                a = set(context_features)
                b = set(entry.output_features)
                sim = len(a & b) / len(a | b) if a | b else 0.0

            if sim >= 0.3:
                matches.append((entry.params, sim))

        # 按相似度降序，去重（相同 params 取最高分）
        seen = set()
        deduped: List[Tuple[dict, float]] = []
        for params, sim in sorted(matches, key=lambda x: x[1], reverse=True):
            key = str(sorted(params.items()))
            if key in seen:
                continue
            seen.add(key)
            deduped.append((params, sim))

        return deduped[:top_k]

    def format_for_prompt(self, tool_names: List[str] = None, max_entries: int = 5) -> str:
        """将反馈统计格式化为 prompt 可注入的短文本。

        Args:
            tool_names: 限制输出的工具列表（None = 全部）
            max_entries: 最多展示几个工具的统计

        Returns:
            空字符串（无数据时）或格式化的统计文本。
        """
        stats = self.get_tool_stats(min_samples=2)
        if not stats:
            return ""

        # 按 total 降序排列
        sorted_tools = sorted(stats.items(), key=lambda x: x[1]["total"], reverse=True)
        if tool_names:
            sorted_tools = [(n, s) for n, s in sorted_tools if n in tool_names]

        if not sorted_tools:
            return ""

        lines = ["📊 工具历史表现:"]
        count = 0
        for tname, s in sorted_tools:
            if count >= max_entries:
                break
            if s["useful_rate"] >= 0.6:
                tag = "✅ 高效"
            elif s["useful_rate"] >= 0.3:
                tag = "📌 可用"
            else:
                tag = "⚠️ 低效"
            lines.append(
                f"  {tag} {tname}: "
                f"成功率 {s['success']}/{s['total']} "
                f"({s['success_rate']:.0%}), "
                f"有用率 {s['useful_rate']:.0%}"
            )
            count += 1

        return "\n".join(lines)

    # ── 内部方法 ──────────────────────────────────────────────────────

    def _rebuild_stats(self):
        """从 ChromaDB 拉取全部 tool_feedback 记录重建统计（冷启动用）。"""
        if self._ms is None:
            return
        try:
            results = self._ms.search_memories(
                "tool feedback",
                n_results=1000,
                filters={"type": "tool_feedback"},
            )
        except Exception:
            results = []

        fresh: Dict[str, Dict] = {}
        for r in results:
            meta = r.get("metadata", {}) or {}
            tname = meta.get("tool_name", "")
            if not tname:
                continue
            if tname not in fresh:
                fresh[tname] = {"total": 0, "success": 0, "useful": 0, "by_feature": defaultdict(int)}
            fresh[tname]["total"] += 1
            fresh[tname]["success"] += meta.get("success", 0)
            fresh[tname]["useful"] += meta.get("useful", 0)

        self._stats = fresh

    def _update_stats_incremental(self, entry: ToolFeedbackEntry):
        """增量更新内存统计（无需全量重建）。"""
        tname = entry.tool_name
        if tname not in self._stats:
            self._stats[tname] = {"total": 0, "success": 0, "useful": 0, "by_feature": defaultdict(int)}
        s = self._stats[tname]
        s["total"] += 1
        if entry.success:
            s["success"] += 1
        if entry.useful:
            s["useful"] += 1
        for feat in entry.output_features:
            s["by_feature"][feat] += 1
