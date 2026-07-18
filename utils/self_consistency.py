"""Self-Consistency + Best-of-N 投票。

在关键决策点用 N 次并行 LLM 调用 + 投票替代单次 LLM 输出。
低置信度时升级到更强模型做深度分析。
"""

import asyncio
import json
import logging
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Dict, List, Optional

from config import Config

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════════════
# 数据类型
# ═══════════════════════════════════════════════════════════════════════════


class DecisionType(Enum):
    FLAG_VERIFICATION = "flag_verification"
    VULNERABILITY_CONFIRMATION = "vuln_confirm"
    ATTACK_SURFACE_RANKING = "attack_surface"
    STUCK_ASSESSMENT = "stuck_assessment"


@dataclass
class DecisionResult:
    decision: str
    confidence: float
    all_votes: Dict[str, int] = field(default_factory=dict)
    individual_responses: List[str] = field(default_factory=list)
    escalated: bool = False
    deep_analysis: Optional[str] = None


# ═══════════════════════════════════════════════════════════════════════════
# 核心类
# ═══════════════════════════════════════════════════════════════════════════


class SelfConsistencyVoter:
    """关键决策点的 Best-of-N 投票 + 深度分析回退。"""

    def __init__(
        self,
        voter_config_name: str = "voter",
        deep_voter_config_name: str = "deep_voter",
        confidence_threshold: float = 0.6,
        default_temperature: float = 0.7,
    ):
        self._voter_config_name = voter_config_name
        self._deep_voter_config_name = deep_voter_config_name
        self._confidence_threshold = confidence_threshold
        self._default_temperature = default_temperature
        self._voter_llm = None
        self._deep_llm = None

    # ── LLM 懒加载 ─────────────────────────────────────────────────────

    @property
    def voter_llm(self):
        if self._voter_llm is None:
            from utils.llm_request import LLMRequest
            self._voter_llm = LLMRequest(self._voter_config_name)
        return self._voter_llm

    @property
    def deep_llm(self):
        if self._deep_llm is None:
            from utils.llm_request import LLMRequest
            self._deep_llm = LLMRequest(self._deep_voter_config_name)
        return self._deep_llm

    # ── 核心方法 ────────────────────────────────────────────────────────

    async def decide(
        self,
        prompt: str,
        decision_type: DecisionType,
        n: int = 5,
        parser: Optional[Callable[[str], str]] = None,
    ) -> DecisionResult:
        """N 次并行 LLM 调用 → 投票 → 低置信度时深度分析。

        Args:
            prompt: 发送给 LLM 的 prompt
            decision_type: 决策类型
            n: 并行调用次数
            parser: 自定义解析函数，接收 LLM 原始输出，返回标签字符串。
                    为 None 时使用 _default_parser。

        Returns:
            DecisionResult，包含获胜决策、置信度、投票分布等信息。
        """
        try:
            # Phase 1: N 次并行 LLM 调用
            tasks = [
                asyncio.to_thread(
                    self.voter_llm.text_completion,
                    prompt,
                    json_check=False,
                    temperature=self._default_temperature,
                )
                for _ in range(n)
            ]
            responses = await asyncio.gather(*tasks, return_exceptions=True)

            # 提取内容，过滤异常响应
            contents = []
            for r in responses:
                if isinstance(r, Exception):
                    logger.warning("[SC] 单次 LLM 调用失败: %s", r)
                    continue
                try:
                    contents.append(r.choices[0].message.content)
                except (AttributeError, IndexError) as e:
                    logger.warning("[SC] 无法提取 LLM 响应内容: %s", e)

            if not contents:
                return DecisionResult(
                    decision="unknown",
                    confidence=0.0,
                    escalated=False,
                )

            # Phase 2: 解析 → 投票
            resolve = parser if parser else self._default_parser(decision_type)
            labels = [resolve(c) for c in contents]
            votes = Counter(labels)
            winner, count = votes.most_common(1)[0]
            confidence = count / len(labels)

            # Phase 3: 置信度判断
            if confidence < self._confidence_threshold:
                deep = await self._deep_analysis(prompt, contents, votes)
                # 从深度分析中重新提取决策
                deep_decision = resolve(deep) if deep else winner
                return DecisionResult(
                    decision=deep_decision,
                    confidence=confidence,
                    all_votes=dict(votes),
                    individual_responses=contents,
                    escalated=True,
                    deep_analysis=deep,
                )

            return DecisionResult(
                decision=winner,
                confidence=confidence,
                all_votes=dict(votes),
                individual_responses=contents,
                escalated=False,
            )

        except Exception as e:
            logger.warning("[SC] decide() 整体失败: %s", e)
            return DecisionResult(decision="unknown", confidence=0.0, escalated=False)

    def decide_sync(
        self,
        prompt: str,
        decision_type: DecisionType,
        n: int = 5,
        parser: Optional[Callable[[str], str]] = None,
    ) -> DecisionResult:
        """decide() 的同步包装器，供 sync 循环使用。"""
        try:
            return asyncio.run(self.decide(prompt, decision_type, n=n, parser=parser))
        except RuntimeError as e:
            # 可能在已有 event loop 的上下文中调用（如 Jupyter）
            logger.warning("[SC] decide_sync RuntimeError: %s", e)
            return DecisionResult(decision="unknown", confidence=0.0, escalated=False)

    # ── 深度分析 ─────────────────────────────────────────────────────────

    async def _deep_analysis(
        self,
        original_prompt: str,
        responses: List[str],
        votes: Dict[str, int],
    ) -> str:
        """置信度不足时，用强模型审查所有独立判断并给出最终裁决。"""
        deep_prompt = (
            f"## 原始问题\n{original_prompt[:2000]}\n\n"
            f"## 独立判断结果（共识不足，投票分布: {votes}）\n\n"
            + "\n---\n".join(
                f"判断 {i + 1}:\n{r[:800]}" for i, r in enumerate(responses)
            )
            + "\n\n## 任务\n"
            "上述独立判断存在分歧。请基于原始问题上下文，审查各判断的推理逻辑，"
            "给出最终结论。明确说明你的选择及理由。"
        )
        try:
            response = await asyncio.to_thread(
                self.deep_llm.text_completion, deep_prompt, json_check=False
            )
            return response.choices[0].message.content
        except Exception as e:
            logger.warning("[SC] 深度分析失败: %s", e)
            return ""

    # ── 默认解析器 ───────────────────────────────────────────────────────

    @staticmethod
    def _default_parser(decision_type: DecisionType) -> Callable[[str], str]:
        """根据决策类型返回对应的默认解析器。"""
        mapping = {
            DecisionType.FLAG_VERIFICATION: SelfConsistencyVoter._parse_binary_flag,
            DecisionType.VULNERABILITY_CONFIRMATION: SelfConsistencyVoter._parse_ternary_vuln,
            DecisionType.STUCK_ASSESSMENT: SelfConsistencyVoter._parse_binary_stuck,
            DecisionType.ATTACK_SURFACE_RANKING: SelfConsistencyVoter._parse_ranking,
        }
        return mapping.get(decision_type, lambda t: t.strip()[:50])

    @staticmethod
    def _parse_binary_flag(text: str) -> str:
        """is_flag | not_flag"""
        t = text.lower().strip()
        if any(kw in t for kw in ("is_flag", "是 flag", "真 flag", "有效的 flag",
                                    "确认是 flag", "是有效", "yes", "true_flag")):
            return "is_flag"
        return "not_flag"

    @staticmethod
    def _parse_ternary_vuln(text: str) -> str:
        """confirmed | uncertain | false_positive"""
        t = text.lower().strip()
        if any(kw in t for kw in ("confirmed", "确认", "漏洞存在", "存在漏洞",
                                    "confirmed_vulnerability", "真实漏洞")):
            return "confirmed"
        if any(kw in t for kw in ("false_positive", "false positive", "误报",
                                    "不存在", "非漏洞", "不是漏洞")):
            return "false_positive"
        return "uncertain"

    @staticmethod
    def _parse_binary_stuck(text: str) -> str:
        """stuck | continue"""
        t = text.lower().strip()
        if any(kw in t for kw in ("stuck", "僵局", "卡住", "无进展", "终止",
                                    "terminate", "切换策略", "死胡同")):
            return "stuck"
        return "continue"

    @staticmethod
    def _parse_ranking(text: str, candidate_ids: Optional[List[str]] = None) -> str:
        """从 LLM 输出中提取排名最高的 candidate_id。"""
        if candidate_ids:
            for cid in candidate_ids:
                if cid in text:
                    return cid
            return candidate_ids[0] if candidate_ids else "unknown"
        # 无 ID 列表时，尝试匹配 strategy_id 模式
        import re
        ids = re.findall(r'STRATEGY-[a-f0-9]{8}', text)
        return ids[0] if ids else text.strip()[:50]

    # ── 四门便捷方法 ──────────────────────────────────────────────────────

    async def verify_flag(self, flag_candidate: str, context_text: str) -> DecisionResult:
        """Gate 1: 验证正则匹配到的候选是否为真 CTF flag。"""
        prompt = (
            f"判断以下文本是否为 CTF 竞赛中有效的 flag。\n\n"
            f"候选 flag: {flag_candidate}\n\n"
            f"上下文（工具输出中该 flag 出现的位置）:\n{context_text[:2000]}\n\n"
            f"判断标准:\n"
            f"- 真 flag: 格式为 flag{{xxx}}/CTF{{xxx}}/HTB{{xxx}}，内容为不可猜测的随机字符串或有意义短语\n"
            f"- 假 flag: 示例文本/占位符/教程内容/代码模板中的 flag 字样\n\n"
            f"请回答: is_flag 或 not_flag，并简要说明理由。"
        )
        return await self.decide(prompt, DecisionType.FLAG_VERIFICATION, n=7,
                                 parser=self._parse_binary_flag)

    async def confirm_vulnerability(
        self, vuln_description: str, evidence: str
    ) -> DecisionResult:
        """Gate 2: 确认疑似漏洞是否真实存在。"""
        prompt = (
            f"评估以下疑似漏洞是否真实存在。\n\n"
            f"漏洞描述: {vuln_description}\n\n"
            f"相关证据（工具输出）:\n{evidence[:3000]}\n\n"
            f"判断标准:\n"
            f"- confirmed: 证据明确支持漏洞存在\n"
            f"- uncertain: 信息不足以确认或否定\n"
            f"- false_positive: 证据表明是误报\n\n"
            f"请回答: confirmed / uncertain / false_positive，并简要说明理由。"
        )
        return await self.decide(
            prompt, DecisionType.VULNERABILITY_CONFIRMATION, n=5,
            parser=self._parse_ternary_vuln,
        )

    async def resolve_stuck(
        self, history_summary: str, stuck_signals: str
    ) -> DecisionResult:
        """Gate 4: 判断是否真的陷入僵局（当规则检测信号弱时）。"""
        prompt = (
            f"判断当前 CTF 解题过程是否已陷入僵局。\n\n"
            f"## 近期解题历史\n{history_summary[:3000]}\n\n"
            f"## 规则检测到的僵局信号\n{stuck_signals}\n\n"
            f"判断标准:\n"
            f"- stuck: 确实应该切换策略或终止当前方向\n"
            f"- continue: 虽然有些重复，但仍有进展空间或刚发现新线索\n\n"
            f"请回答: stuck 或 continue，并简要说明理由。"
        )
        return await self.decide(
            prompt, DecisionType.STUCK_ASSESSMENT, n=5,
            parser=self._parse_binary_stuck,
        )

    async def validate_scores(self, candidates_json: str) -> DecisionResult:
        """Gate 3: ToT 候选评分歧义时，SC 独立投票选出最优候选。"""
        # 提取候选 ID 用于精确匹配
        ids = []
        try:
            data = json.loads(candidates_json)
        except json.JSONDecodeError:
            import re
            m = re.search(r'\[.*\]', candidates_json, re.DOTALL)
            data = json.loads(m.group(0)) if m else []
        if isinstance(data, list):
            ids = [c.get("strategy_id", "") for c in data]

        prompt = (
            f"以下是一组 CTF 解题策略候选及其初步评分（评分可能不够准确）。\n"
            f"请独立判断哪一个候选最值得优先执行。\n\n"
            f"{candidates_json[:4000]}\n\n"
            f"请输出你认为最优的候选 strategy_id，并简要说明选择理由。"
        )
        parser = lambda t: self._parse_ranking(t, ids)
        return await self.decide(
            prompt, DecisionType.ATTACK_SURFACE_RANKING, n=5, parser=parser,
        )


# ═══════════════════════════════════════════════════════════════════════════
# 工厂函数
# ═══════════════════════════════════════════════════════════════════════════


def create_voter_from_config() -> SelfConsistencyVoter:
    """从 config.json 创建 SelfConsistencyVoter 实例。"""
    try:
        config = Config.load_config()
    except Exception:
        config = {}
    sc = config.get("self_consistency", {})
    return SelfConsistencyVoter(
        voter_config_name=sc.get("voter_model", "voter"),
        deep_voter_config_name=sc.get("deep_analysis_model", "deep_voter"),
        confidence_threshold=sc.get("confidence_threshold", 0.6),
        default_temperature=sc.get("temperature", 0.7),
    )
