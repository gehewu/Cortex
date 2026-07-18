"""ToTThinker — Agent 层轻量级候选工具选择（优化方案 2.1）。

在 TaskAgent._think() 内部展开多条工具调用候选：
  - 生成 N=3 个候选工具调用方案（高 temperature）
  - LLM 批量评估 → 返回最高分方案
  - 不做真 Beam Search（不创建状态分支），只做"生成+评估+选最优"

设计原则:
  - 轻量：每步额外 2 次 LLM 调用（生成 + 评估）
  - 可插拔：use_tot=False 时完全不走此路径
  - 与 _think() 接口兼容：返回 (think_text, tool_calls_list)
"""

import json
import logging
import re
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from utils.llm_request import LLMRequest

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════════
# 数据结构
# ═══════════════════════════════════════════════════════════════════════


@dataclass
class CandidateToolCalls:
    """一个候选工具调用方案。"""

    candidate_id: str = field(default_factory=lambda: f"CTC-{uuid.uuid4().hex[:8]}")
    think: str = ""  # LLM 推理文本
    tool_calls: List[dict] = field(default_factory=list)
    # 每条: {"tool_name": "...", "arguments": {...}}
    score: float = 0.0
    reasoning: str = ""


# ═══════════════════════════════════════════════════════════════════════
# ToTThinker
# ═══════════════════════════════════════════════════════════════════════


class ToTThinker:
    """Agent 层轻量级候选工具选择器。

    在 TaskAgent._think() 中替代单次 LLM 调用：

        thinker = ToTThinker(candidate_count=3)

        # 替代原来的:
        #   think, tool_calls = await agent._think(system, context, task)

        think, tool_calls = await thinker.think(
            system_prompt, context, task, step_count, agent.llm
        )
    """

    def __init__(self, candidate_count: int = 3,
                 candidate_temperature: float = 0.8,
                 ui=None):
        """
        Args:
            candidate_count: 每步生成的候选数（3-5 推荐）
            candidate_temperature: 候选生成 temperature
            ui: 可选的用户界面（Web UI / CLI），用于推送候选/评估过程
        """
        self.candidate_count = candidate_count
        self.candidate_temperature = candidate_temperature
        self.ui = ui

    # ── 主入口 ────────────────────────────────────────────────────────

    async def think(
        self,
        system_prompt: str,
        context: str,
        task_instruction: str,
        step_count: int,
        llm: LLMRequest,
    ) -> Tuple[str, List[dict]]:
        """生成多个候选工具调用方案 → 评估 → 返回最优。

        Args:
            system_prompt: Agent 角色系统提示
            context: 分层历史上下文
            task_instruction: 当前任务指令
            step_count: 当前步数
            llm: LLMRequest 实例

        Returns:
            (think_text, tool_calls_list) — 与 _think() 兼容
        """
        # Step 1: 生成 N 个候选
        candidates = await self._generate_candidates(
            system_prompt, context, task_instruction, step_count, llm,
        )

        if not candidates:
            logger.warning("[ToTThinker] 无有效候选生成")
            return "", []

        if len(candidates) == 1:
            logger.debug("[ToTThinker] 仅 1 个候选，直接返回")
            return candidates[0].think, candidates[0].tool_calls

        # Step 2: 批量评估
        await self._evaluate_candidates(candidates, context, llm)

        # Step 3: 返回最高分
        candidates.sort(key=lambda c: c.score, reverse=True)
        best = candidates[0]
        logger.debug(
            "[ToTThinker] 步 %d: %d 候选 → 最优 score=%.2f: %s",
            step_count, len(candidates), best.score,
            ", ".join(tc.get("tool_name", "?") for tc in best.tool_calls),
        )

        return best.think, best.tool_calls

    # ── 候选生成 ──────────────────────────────────────────────────────

    async def _generate_candidates(
        self, system_prompt: str, context: str,
        task_instruction: str, step_count: int, llm: LLMRequest,
    ) -> List[CandidateToolCalls]:
        """LLM 生成 N 个候选工具调用方案（高 temperature）。"""
        prompt = (
            f"{system_prompt}\n\n"
            f"## 历史上下文\n{context}\n\n"
            f"## 当前任务\n{task_instruction}\n\n"
            f"## 第 {step_count} 步\n\n"
            f"请输出 **{self.candidate_count} 个不同的** 下一步操作方案。\n"
            f"每个方案包含:\n"
            f"1. think: 分析当前状态和选择该方案的理由\n"
            f"2. tool_calls: 工具调用列表\n\n"
            f"要求: 方案之间要有显著差异（如不同的工具、不同的目标、不同的策略）。\n\n"
            f"**输出格式**: JSON 数组\n"
            f'[\n'
            f'  {{"think": "分析...", '
            f'"tool_calls": [{{"name": "工具名", "arguments": {{}}}}]}},\n'
            f'  ...\n'
            f']'
        )

        response = llm.text_completion(
            prompt=prompt, json_check=False,
            temperature=self.candidate_temperature,
        )
        content = response.choices[0].message.content
        logger.debug("[ToTThinker] 候选生成: %s", content[:300])

        candidates = self._parse_candidates(content)

        # ── 推送候选生成事件到 UI ──
        if self.ui is not None and candidates:
            try:
                items = []
                for c in candidates:
                    tools_desc = ", ".join(
                        tc.get("tool_name", "?") for tc in c.tool_calls
                    )
                    items.append(f"{tools_desc}: {c.think[:80]}")
                self.ui.emit_phase(
                    "info",
                    f"ToT 生成 {len(candidates)} 个候选",
                    detail="; ".join(items),
                    agent="ToTThinker",
                )
            except Exception as e:
                logger.debug("ToT emit_phase(candidates) failed: %s", e)

        return candidates

    def _parse_candidates(self, content: str) -> List[CandidateToolCalls]:
        """解析 LLM 输出的候选数组。"""
        m = re.search(r'\[.*\]', content, re.DOTALL)
        if not m:
            # 如果无法解析数组，将整个输出作为单个候选
            tool_calls = self._extract_tool_calls(content)
            if tool_calls:
                return [
                    CandidateToolCalls(
                        think=content[:500],
                        tool_calls=tool_calls,
                        score=0.5,
                    )
                ]
            return []

        try:
            data = json.loads(m.group(0))
        except json.JSONDecodeError:
            return []

        if not isinstance(data, list):
            return []

        candidates = []
        for item in data[:self.candidate_count]:
            if not isinstance(item, dict):
                continue

            think = item.get("think", "")
            raw_calls = item.get("tool_calls", [])
            tool_calls = self._normalize_tool_calls(raw_calls)

            if tool_calls or think:
                candidates.append(CandidateToolCalls(
                    think=think,
                    tool_calls=tool_calls,
                ))

        return candidates

    @staticmethod
    def _normalize_tool_calls(raw_calls: list) -> List[dict]:
        """规范化工具调用列表。"""
        result = []
        for tc in raw_calls:
            if not isinstance(tc, dict):
                continue
            name = tc.get("name") or tc.get("tool_name", "")
            if not name:
                continue
            args = tc.get("arguments", {})
            if not isinstance(args, dict):
                args = {}
            result.append({"tool_name": name, "arguments": args})
        return result

    @staticmethod
    def _extract_tool_calls(content: str) -> List[dict]:
        """从任意文本中提取工具调用（回退方法）。"""
        # 尝试 JSON
        m = re.search(
            r'\{[^{}]*"tool_calls"\s*:\s*\[.*?\][^{}]*\}',
            content, re.DOTALL,
        )
        if m:
            try:
                data = json.loads(m.group(0))
                calls = []
                for tc in data.get("tool_calls", []):
                    name = tc.get("name") or tc.get("tool_name", "")
                    if name:
                        calls.append({
                            "tool_name": name,
                            "arguments": tc.get("arguments", {}),
                        })
                return calls
            except json.JSONDecodeError:
                pass

        # 尝试 XML
        xml_pattern = re.compile(
            r'<tool_call>\s*<name>(.*?)</name>\s*'
            r'<arguments>(.*?)</arguments>\s*</tool_call>',
            re.DOTALL,
        )
        calls = []
        for m in xml_pattern.finditer(content):
            tname = m.group(1).strip()
            try:
                args = json.loads(m.group(2).strip())
            except json.JSONDecodeError:
                args = {}
            calls.append({"tool_name": tname, "arguments": args})
        return calls

    # ── 候选评估 ──────────────────────────────────────────────────────

    async def _evaluate_candidates(
        self, candidates: List[CandidateToolCalls],
        context: str, llm: LLMRequest,
    ) -> None:
        """LLM 批量评估候选方案（1 次调用），将分数写回。"""
        if len(candidates) <= 1:
            if candidates:
                candidates[0].score = 0.8
                candidates[0].reasoning = "唯一候选"
            return

        items = []
        for i, c in enumerate(candidates):
            tools_desc = ", ".join(
                tc.get("tool_name", "?") for tc in c.tool_calls
            )
            items.append(
                f"### 候选 {i} (ID: {c.candidate_id})\n"
                f"思考: {c.think[:200]}\n"
                f"工具: {tools_desc}\n"
                f"参数摘要: {self._summarize_args(c.tool_calls)}"
            )

        prompt = (
            "你是一个工具选择评估专家。对以下候选工具调用方案评分 (0-1)。\n\n"
            + "\n\n".join(items) +
            f"\n\n## 历史上下文\n{context[-500:]}\n\n"
            "## 评分标准\n"
            "- 相关性 (40%): 工具选择是否匹配当前任务需求\n"
            "- 信息增益 (30%): 执行后能获得多少有价值信息\n"
            "- 效率 (20%): 是否避免了重复或无效操作\n"
            "- 安全性 (10%): 是否会破坏目标或触发封禁\n\n"
            "**输出格式**: JSON 数组\n"
            '[{"candidate_id": "...", "score": 0.X, "reasoning": "理由"}]'
        )

        response = llm.text_completion(prompt=prompt, json_check=False)
        content = response.choices[0].message.content
        logger.debug("[ToTThinker] 评估输出: %s", content[:200])

        scores = self._parse_evaluation(content)
        for c in candidates:
            if c.candidate_id in scores:
                c.score = scores[c.candidate_id][0]
                c.reasoning = scores[c.candidate_id][1]

        # ── 推送评估结果到 UI ──
        if self.ui is not None and scores:
            try:
                score_items = []
                for c in sorted(candidates, key=lambda x: x.score, reverse=True):
                    tools_desc = ", ".join(
                        tc.get("tool_name", "?") for tc in c.tool_calls
                    )
                    score_items.append(
                        f"score={c.score:.2f} {tools_desc}: {c.reasoning[:60]}"
                    )
                self.ui.emit_phase(
                    "info",
                    "ToT 评估完成",
                    detail=" | ".join(score_items),
                    agent="ToTThinker",
                )
            except Exception as e:
                logger.debug("ToT emit_phase(eval) failed: %s", e)

    @staticmethod
    def _parse_evaluation(content: str) -> Dict[str, Tuple[float, str]]:
        """解析评分输出。"""
        m = re.search(r'\[.*\]', content, re.DOTALL)
        if not m:
            return {}

        try:
            data = json.loads(m.group(0))
        except json.JSONDecodeError:
            return {}

        if not isinstance(data, list):
            return {}

        result = {}
        for item in data:
            if not isinstance(item, dict):
                continue
            cid = item.get("candidate_id", "")
            if not cid:
                continue
            score = float(item.get("score", 0.5))
            score = max(0.0, min(1.0, score))
            result[cid] = (score, item.get("reasoning", ""))
        return result

    @staticmethod
    def _summarize_args(tool_calls: List[dict]) -> str:
        """生成工具参数的简短摘要。"""
        parts = []
        for tc in tool_calls[:3]:
            name = tc.get("tool_name", "?")
            args = tc.get("arguments", {})
            # 提取关键参数
            key_args = {}
            for k in ("url", "host", "port", "param", "action", "data",
                      "payload", "file", "technique"):
                if k in args:
                    val = str(args[k])
                    key_args[k] = val[:40]
            if key_args:
                parts.append(f"{name}({key_args})")
            else:
                parts.append(name)
        return "; ".join(parts)
