"""ContextWindowManager — 上下文窗口分层管理（优化方案 1.3）。

实现 hot/warm/cold 三层压缩策略：
  - Hot（最近 N 步完整保留）：保持决策连贯性
  - Warm（中间步骤结构化摘要）：保留关键发现和转折点
  - Cold（早期步骤仅保留关键发现和决策点）：最小化 token 占用

特性：
  - 重要性评分：自动识别"关键转折点"（flag、新服务、凭据、漏洞）
  - Token 预算感知：根据 max_tokens 动态分配各层内容量
  - 按需检索：LLM 可主动查询自身历史
  - 与现有 Memory 兼容：可包装 Memory 实例或独立使用
"""

import logging
import re
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# ═══════════════════════════════════════════════════════════════════════
# StepRecord — 带重要性评分的步骤记录
# ═══════════════════════════════════════════════════════════════════════


@dataclass
class StepRecord:
    """一个带重要性评分和层级归属的步骤记录。

    与 Memory.history 中的 raw dict 互补：
      - raw: 原始步骤数据（think, tool_name, tool_args, output, analysis）
      - importance: 0.0~1.0 重要性评分
      - is_turning_point: 是否为关键转折点（永久保留）
      - tier: "hot" / "warm" / "cold"（由 ContextWindowManager 分配）
    """

    step_id: int
    raw: dict  # 来自 Memory.add_step() 的原始数据
    importance: float = 0.0
    is_turning_point: bool = False
    turning_reason: str = ""
    tier: str = "hot"  # hot / warm / cold
    timestamp: float = field(default_factory=time.time)

    @property
    def think(self) -> str:
        return self.raw.get("think", "")

    @property
    def tool_name(self) -> str:
        return self.raw.get("tool_name", "")

    @property
    def tool_args(self):
        return self.raw.get("tool_args", {})

    @property
    def output(self) -> str:
        return str(self.raw.get("output", ""))

    @property
    def analysis(self) -> dict:
        return self.raw.get("analysis", {})

    def format_full(self) -> str:
        """完整格式化（hot 层使用）。"""
        parts = [
            f"## 步骤 {self.step_id}",
        ]
        if self.think:
            parts.append(f"思考: {self.think[:600]}")
        parts.append(f"工具: {self.tool_name}")
        parts.append(f"参数: {self._truncate_args(400)}")
        if self.output:
            parts.append(f"输出: {self.output[:1000]}")
        if self.analysis:
            analysis_text = self.analysis.get("analysis", "")
            if analysis_text:
                parts.append(f"分析: {analysis_text[:500]}")
        return "\n".join(parts)

    def format_summary(self) -> str:
        """结构化摘要（warm 层使用）。约 80-120 chars。"""
        outcome = self._classify_outcome()
        output_snip = self.output[:120].replace("\n", " ")

        lines = [
            f"[步骤{self.step_id}] {self.tool_name} → {outcome}",
        ]
        if output_snip.strip():
            lines.append(f"  {output_snip}")
        if self.is_turning_point:
            lines.append(f"  ★ 转折: {self.turning_reason}")

        return "\n".join(lines)

    def format_keypoint(self) -> str:
        """关键发现（cold 层使用）。仅保留最高价值信息。"""
        if not self.is_turning_point:
            return ""
        return f"[关键#{self.step_id}] {self.turning_reason} | {self.tool_name}"

    def _classify_outcome(self) -> str:
        """将步骤结果分类为简短标签。"""
        output_lower = self.output.lower()
        analysis_dict = self.analysis if isinstance(self.analysis, dict) else {}

        if any(kw in output_lower for kw in ("flag{", "ctf{", "htb{")):
            return "FLAG"
        if analysis_dict.get("success") is False:
            return "失败"
        if any(kw in output_lower for kw in ("error", "exception", "traceback", "refused", "timeout")):
            return "错误"
        if any(kw in output_lower for kw in ("open", "port", "service", "nginx", "apache", "iis", "ssh")):
            return "发现服务"
        if any(kw in output_lower for kw in ("sql", "injection", "xss", "ssti", "vulnerab")):
            return "发现漏洞"
        if any(kw in output_lower for kw in ("password", "credential", "token", "key", "admin")):
            return "发现凭据"
        if output_lower.strip() in ("", "null", "none", "[]", "{}"):
            return "空输出"
        return "信息收集"

    def _truncate_args(self, max_len: int) -> str:
        text = str(self.tool_args)
        return text[:max_len] + ("..." if len(text) > max_len else "")


# ═══════════════════════════════════════════════════════════════════════
# ImportanceScorer — 基于规则的重要性评分
# ═══════════════════════════════════════════════════════════════════════


class ImportanceScorer:
    """基于规则的重要性评分器（零 LLM 依赖）。

    评分维度：
      - 发现类（flag/服务/凭据/漏洞） → 高重要性
      - 暴露类（错误信息/堆栈跟踪） → 中高重要性
      - 常规类（扫描/探测） → 低重要性
      - 失败类 → 最低重要性
    """

    # (关键词集合, 权重, 类别标签)
    _SIGNALS: List[Tuple[List[str], float, str]] = [
        (["flag{", "ctf{", "htb{", "flag_found", "flag found"], 1.0, "flag_detected"),
        (["new service", "port open", "open port", "listening", "discovered service",
          "banner:", "server:"], 0.9, "new_service"),
        (["vulnerability", "vulnerable", "sqli", "sql injection", "xss", "ssti",
          "rce", "lfi", "rfi", "command injection", "deserializ",
          "exploit success", "shell obtained"], 0.85, "vulnerability_found"),
        (["password", "credential", "username:", "login:", "token",
          "api_key", "secret", "key found", "hash:"], 0.8, "credential_found"),
        (["sql error", "stack trace", "traceback", "exception in",
          "syntax error", "fatal error", "mysql_", "pgsql_",
          "warning:", "notice:"], 0.7, "error_revealing"),
        (["directory found", "endpoint:", "path:", "route:",
          "new endpoint", "discovered url"], 0.6, "new_endpoint"),
        (["technology", "tech stack", "framework", "version:",
          "powered by", "x-powered-by", "server header"], 0.5, "tech_identified"),
        (["scan", "enumerat", "dirb", "gobuster", "nmap",
          "fingerprint", "whatweb"], 0.2, "routine_scan"),
        (["failed", "error", "blocked", "denied", "timeout",
          "not found (404)", "403 forbidden"], 0.1, "failed_attempt"),
    ]

    # 转折点触发条件
    _TURNING_POINT_SIGNALS = [
        ("flag_detected", "发现 flag"),
        ("vulnerability_found", "确认漏洞存在"),
        ("new_service", "发现新服务/端口"),
        ("credential_found", "获取凭据"),
    ]

    @classmethod
    def score(cls, record: StepRecord) -> float:
        """对一个步骤记录计算重要性评分。

        取所有匹配信号中的最高分。
        """
        text = f"{record.output} {record.think} {record._truncate_args(500)}".lower()
        best_score = 0.0

        for keywords, weight, _ in cls._SIGNALS:
            if any(kw in text for kw in keywords):
                best_score = max(best_score, weight)

        # 从 analysis 中提取额外信号
        analysis = record.analysis
        if isinstance(analysis, dict):
            if analysis.get("success") is True and best_score < 0.3:
                best_score = max(best_score, 0.3)
            if analysis.get("flag_found"):
                best_score = 1.0

        return best_score

    @classmethod
    def detect_turning_point(cls, record: StepRecord) -> Tuple[bool, str]:
        """判断一个步骤是否为关键转折点。

        Returns:
            (is_turning_point, reason)
        """
        text = f"{record.output} {record.think}".lower()

        for signal_category, reason in cls._TURNING_POINT_SIGNALS:
            # 找到对应信号的关键词
            for keywords, _, cat in cls._SIGNALS:
                if cat == signal_category:
                    if any(kw in text for kw in keywords):
                        return True, reason

        return False, ""


# ═══════════════════════════════════════════════════════════════════════
# ContextWindowManager — hot/warm/cold 三层管理
# ═══════════════════════════════════════════════════════════════════════


class ContextWindowManager:
    """上下文窗口分层管理器。

    使用方式:
        ctx = ContextWindowManager(hot_size=5, warm_size=15, max_tokens=3000)

        # 每步执行后添加
        ctx.add_step({"think": "...", "tool_name": "http", ...})

        # 构建分层上下文
        context = ctx.build_context(max_tokens=3000)
        # → hot 层完整 5 步 + warm 层摘要 + cold 层关键点

        # 搜索历史
        results = ctx.search("port 80")

    与 Memory 的关系:
      - ContextWindowManager 是呈现层（如何展示历史给 LLM）
      - Memory 是存储层（如何保存和持久化历史）
      - 两者互补，不做相互替换
    """

    def __init__(
        self,
        hot_size: int = 5,
        warm_size: int = 15,
        max_tokens: int = 3000,
        hot_token_ratio: float = 0.50,
        warm_token_ratio: float = 0.30,
        cold_token_ratio: float = 0.15,
    ):
        """
        Args:
            hot_size: Hot 层保留的步骤数（完整内容）
            warm_size: Warm 层保留的步骤数（结构化摘要）
            max_tokens: 默认最大 token 预算
            hot_token_ratio: Hot 层 token 预算占比
            warm_token_ratio: Warm 层 token 预算占比
            cold_token_ratio: Cold 层 token 预算占比
        """
        self.hot_size = hot_size
        self.warm_size = warm_size
        self.max_tokens = max_tokens
        self.hot_token_ratio = hot_token_ratio
        self.warm_token_ratio = warm_token_ratio
        self.cold_token_ratio = cold_token_ratio

        self._steps: List[StepRecord] = []
        self._turning_points: List[StepRecord] = []
        self._step_counter = 0

    # ── 添加步骤 ──────────────────────────────────────────────────────

    def add_step(self, raw_step: dict):
        """添加一个新步骤，自动评分并分配层级。"""
        self._step_counter += 1
        record = StepRecord(step_id=self._step_counter, raw=raw_step)

        # 重要性评分
        record.importance = ImportanceScorer.score(record)

        # 转折点检测
        is_tp, reason = ImportanceScorer.detect_turning_point(record)
        if is_tp or record.importance >= 0.8:
            record.is_turning_point = True
            record.turning_reason = reason or "高重要性发现"
            self._turning_points.append(record)

        record.timestamp = time.time()
        self._steps.append(record)

        # 重新分配层级
        self._reassign_tiers()

        logger.debug(
            "步骤 %d 已记录 (importance=%.2f, tp=%s, tier=%s)",
            record.step_id, record.importance,
            record.is_turning_point, record.tier,
        )

    def _reassign_tiers(self):
        """根据位置重新分配 hot/warm/cold 层级。

        hot: 最近 hot_size 步 → 完整保留
        warm: 第 (hot_size+1) 到 (hot_size+warm_size) 步 → 结构化摘要
        cold: 更早的步骤 → 仅关键转折点

        Hot 层总是最新的 N 步（即使重要性低）。
        """
        total = len(self._steps)
        for i, record in enumerate(self._steps):
            pos_from_end = total - i

            if pos_from_end <= self.hot_size:
                record.tier = "hot"
            elif pos_from_end <= self.hot_size + self.warm_size:
                record.tier = "warm"
            else:
                record.tier = "cold"

    # ── 构建上下文 ────────────────────────────────────────────────────

    def build_context(self, max_tokens: int = None) -> str:
        """构建分层上下文提示字符串。

        Token 分配策略:
          1. Hot 层优先填充（最多 hot_token_ratio * budget）
          2. Warm 层其次（最多 warm_token_ratio * budget）
          3. Cold 层兜底（最多 cold_token_ratio * budget）
          4. 预算内尽可能多包含内容

        Args:
            max_tokens: 最大 token 预算，None 使用默认值

        Returns:
            分层的上下文字符串
        """
        budget = max_tokens or self.max_tokens
        sections: List[str] = []
        used = 0

        # ── Hot 层 ──
        hot_budget = int(budget * self.hot_token_ratio)
        hot_steps = [s for s in self._steps if s.tier == "hot"]
        hot_sections = []
        hot_used = 0

        for record in reversed(hot_steps):  # 最新的在前
            text = record.format_full() + "\n"
            est = self._estimate_tokens(text)
            if hot_used + est > hot_budget and hot_sections:
                break
            hot_sections.append(text)
            hot_used += est

        if hot_sections:
            sections.append("## 最近步骤\n" + "\n".join(reversed(hot_sections)))
            used += hot_used

        # ── Warm 层 ──
        warm_budget = int(budget * self.warm_token_ratio)
        warm_steps = [s for s in self._steps if s.tier == "warm"]
        warm_sections = []
        warm_used = 0

        for record in reversed(warm_steps):
            text = record.format_summary() + "\n"
            est = self._estimate_tokens(text)
            if warm_used + est > warm_budget and warm_sections:
                break
            warm_sections.append(text)
            warm_used += est

        if warm_sections:
            sections.append("## 中间步骤摘要\n" + "\n".join(reversed(warm_sections)))
            used += warm_used

        # ── Cold 层 ──
        cold_budget = min(int(budget * self.cold_token_ratio), budget - used)
        if cold_budget > 0 and self._turning_points:
            cold_items = []
            cold_used = 0
            # 仅包含不在 hot/warm 中的转折点
            hot_warm_tps = {s.step_id for s in hot_steps + warm_steps if s.is_turning_point}
            for tp in reversed(self._turning_points):
                if tp.step_id in hot_warm_tps:
                    continue
                text = tp.format_keypoint() + "\n"
                if not text.strip():
                    continue
                est = self._estimate_tokens(text)
                if cold_used + est > cold_budget:
                    break
                cold_items.append(text)
                cold_used += est

            if cold_items:
                sections.append("## 早期关键发现\n" + "\n".join(cold_items))
                used += cold_used

        # ── 统计行 ──
        stats_line = (
            f"[上下文: {len(self._steps)}步 | "
            f"hot={len(hot_steps)} warm={len(warm_steps)} cold={len(self._turning_points)}tp | "
            f"~{used} tokens]"
        )
        sections.insert(0, stats_line)

        return "\n\n".join(sections)

    # ── 搜索 ──────────────────────────────────────────────────────────

    def search(self, query: str, max_results: int = 5) -> List[dict]:
        """在历史步骤中搜索相关内容（关键词匹配，零 LLM 依赖）。

        LLM 可以通过内部工具调用此方法来主动检索历史片段。
        搜索范围：think + output + analysis。
        """
        query_lower = query.lower()
        query_words = [w for w in query_lower.split() if len(w) >= 2]

        scored = []
        for record in self._steps:
            text = f"{record.think} {record.output} {record._truncate_args(500)}"
            text_lower = text.lower()

            # 计算匹配分数
            full_match = 1.0 if query_lower in text_lower else 0.0
            word_matches = sum(1 for w in query_words if w in text_lower)
            word_score = word_matches / max(len(query_words), 1)

            combined = full_match * 0.6 + word_score * 0.4

            if combined > 0.1:
                scored.append((combined, record))

        scored.sort(key=lambda x: x[0], reverse=True)
        top = scored[:max_results]

        return [
            {
                "step_id": record.step_id,
                "relevance": round(score, 2),
                "tool": record.tool_name,
                "output_snippet": record.output[:200],
                "think_snippet": record.think[:200],
            }
            for score, record in top
        ]

    # ── 获取摘要 ──────────────────────────────────────────────────────

    def get_turning_points(self) -> List[StepRecord]:
        """获取所有已识别的关键转折点。"""
        return list(self._turning_points)

    def get_step(self, step_id: int) -> Optional[StepRecord]:
        """通过步数获取记录。"""
        for s in self._steps:
            if s.step_id == step_id:
                return s
        return None

    @property
    def step_count(self) -> int:
        return len(self._steps)

    def clear(self):
        """清空所有步骤记录。"""
        self._steps.clear()
        self._turning_points.clear()
        self._step_counter = 0

    # ── 内部 ──────────────────────────────────────────────────────────

    @staticmethod
    def _estimate_tokens(text: str) -> int:
        """简单的中文/英文混合 token 估算。

        英文: ~4 chars/token, 中文: ~1.5 chars/token。
        这是近似值，实际 tokenization 由模型决定。
        """
        chinese_chars = sum(1 for c in text if '一' <= c <= '鿿')
        other_chars = len(text) - chinese_chars
        return int(chinese_chars / 1.5 + other_chars / 4)
