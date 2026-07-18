"""Memory — 基于解题日志的持续记忆，定期整合不截断，零信息损失。

采用 Journal + 叙事整合架构：
  - 每步通过 LLM (pre_processor) 写入结构化叙事日志
  - 积累到阈值时 LLM 整合早期日志到 consolidated_narrative
  - LLM 整合失败降级为直接拼接，永不丢失信息
  - 内置去重，防止 LLM 循环污染记忆
"""

import hashlib
import logging
from concurrent.futures import ThreadPoolExecutor
from config import Config
from typing import List, Dict

logger = logging.getLogger(__name__)

_CONSOLIDATION_INTERVAL = 5  # 每 N 条新日志触发一次历史整合


class Memory:
    def __init__(self, max_steps: int = 15, compression_threshold: int = 7):
        """初始化记忆系统。

        max_steps / compression_threshold 保留向后兼容，但不再执行硬截断。
        记忆管理由 Journal + 叙事整合架构负责。
        """
        self.config = Config.load_config()

        # ── Journal 叙事记忆（核心，永不截断）──
        self.journal_entries: List[str] = []            # 最近 N 条日志（保持原样）
        self.consolidated_narrative: str = ""           # 早期日志的整合叙事

        # ── 历史步骤 ──
        self.history: List[Dict] = []                   # 所有步骤（内存持有，写到磁盘由 checkpoint 负责）

        # ── 辅助字段 ──
        self.key_facts: Dict[str, str] = {}             # 关键事实（向后兼容）
        self.failed_attempts: Dict[str, int] = {}       # 失败计数
        self._external_facts: List[str] = []            # 外部注入事实
        self.compressed_memory: List[Dict] = []         # 旧版压缩块（不再主动写入，向后兼容）

        self._compression_pool = ThreadPoolExecutor(max_workers=1)

    # ── 写入接口 ──────────────────────────────────────────────────

    def add_fact(self, fact: str):
        """添加外部注入事实。"""
        self._external_facts.append(fact)

    def add_step(self, step: Dict) -> None:
        """添加步骤到记忆系统。

        1. 去重检查（防止 LLM 循环）
        2. 写入 history
        3. 记录失败尝试
        注意：日志（journal）由外部 _write_journal_entry() 负责，不在此处写入。
        """
        # 1. 去重
        if self._is_duplicate_step(step):
            logger.warning(
                "步骤与上一步完全相同 (tool=%s)，跳过写入",
                step.get("tool_name", "?"),
            )
            return

        # 2. 写入 history
        self.history.append(step)

        # 3. 记录失败尝试
        if "analysis" in step and isinstance(step["analysis"], dict):
            if not step["analysis"].get("success", True):
                command = str(step.get("tool_args", ""))
                if command:
                    self.failed_attempts[command] = (
                        self.failed_attempts.get(command, 0) + 1
                    )

    def add_journal_entry(self, step_num: int, journal_text: str):
        """添加解题日志条目，超过阈值时触发轻度整合。

        由 solve_agent._write_journal_entry() 调用，
        使用 pre_processor LLM 生成的叙事、无硬截断。
        """
        entry = f"## 步{step_num}\n{journal_text}"
        self.journal_entries.append(entry)

        # 积累超过 2 倍间隔时触发整合（保留最近 INTERVAL 条，其余合并入叙事）
        if len(self.journal_entries) >= _CONSOLIDATION_INTERVAL * 2:
            self._consolidate_journal()

    # ── 读取接口 ──────────────────────────────────────────────────

    def get_summary(self, include_key_facts: bool = True) -> str:
        """获取综合记忆摘要 — 整合叙事 + 最近日志 + 关键事实 + 最近详情。"""
        summary = ""

        # 1. 整合叙事 — 早期步骤的完整技术记录
        if self.consolidated_narrative:
            summary += "## 历史解题叙事\n\n"
            summary += self.consolidated_narrative + "\n\n"

        # 2. 最近日志 — 保持原样，不整合
        if self.journal_entries:
            summary += "## 最近步骤日志\n\n"
            for entry in self.journal_entries:
                summary += entry + "\n\n"

        # 3. 外部注入事实（策略切换提示等）
        if include_key_facts and self._external_facts:
            summary += "## 策略提示\n"
            for fact in self._external_facts[-5:]:
                summary += f"- {fact}\n"
            summary += "\n"

        # 4. 关键事实（向后兼容）
        if include_key_facts and self.key_facts:
            summary += "## 关键事实\n"
            for _, value in list(self.key_facts.items())[-10:]:
                summary += f"- {value}\n"
            summary += "\n"

        # 5. 最近详细步骤（补充具体命令和输出）
        if self.history:
            summary += "## 最近详细步骤\n"
            recent = self.history[-6:]
            for i, step in enumerate(recent):
                actual_num = len(self.history) - len(recent) + i + 1
                summary += f"步骤 {actual_num}:\n"
                summary += f"- 目的: {step.get('think', '未指定')}\n"
                summary += f"- 命令: {step['tool_args']}\n"

                if "output_summary" in step and step["output_summary"]:
                    summary += f"- 输出: {step['output_summary']}\n"
                elif "output" in step:
                    raw = str(step["output"])
                    summary += (
                        f"- 输出: {raw[:2048]}"
                        f"{'...' if len(raw) > 2048 else ''}\n"
                    )

                if "analysis" in step:
                    analysis_dict = step.get("analysis", {})
                    if isinstance(analysis_dict, dict):
                        analysis = analysis_dict.get("analysis", "无分析")
                    else:
                        analysis = str(analysis_dict)
                    summary += f"- 分析: {analysis}\n"

                tool_cmd = str(step.get("tool_args", ""))
                if tool_cmd and tool_cmd in self.failed_attempts:
                    summary += (
                        f"- 历史失败次数: {self.failed_attempts[tool_cmd]}\n"
                    )

                summary += "\n"

        return summary if summary else "无历史记录"

    # ── 内部：日志整合 ────────────────────────────────────────────

    def _consolidate_journal(self):
        """将早期日志整合进叙事，保留最近 N 条原样。

        整合不是截断 — LLM 语义提炼，但必须保留所有技术细节。
        压缩度小：宁可叙事稍长，不可丢失任何端口/路径/凭据/payload/失败记录。
        """
        to_consolidate = self.journal_entries[:-_CONSOLIDATION_INTERVAL]
        self.journal_entries = self.journal_entries[-_CONSOLIDATION_INTERVAL:]

        new_entries_text = "\n\n".join(to_consolidate)
        prev_narrative = self.consolidated_narrative or "（首次整合，无历史叙事）"

        prompt = (
            "你是一个CTF解题日志整合器。请将历史叙事和新日志条目合并为一个连贯的技术叙事。\n\n"
            "## 整合原则（非常重要）\n"
            "1. **宁可长，不可丢** — 所有技术细节必须保留\n"
            "2. 以下信息一个都不能少：IP地址/端口号/服务版本/URL路径/文件名/返回码\n"
            "3. 具体命令和有效 payload 必须保留原文\n"
            "4. 发现的凭据/哈希/flag/敏感文件内容必须完整保留\n"
            "5. 失败尝试也要保留，注明失败原因（避免后人踩坑）\n"
            "6. 重复信息合并为一条，但不要因此删除任何独特细节\n"
            "7. 按时间线组织，用 Markdown 格式输出\n\n"
            f"## 历史叙事\n{prev_narrative}\n\n"
            f"## 新日志条目\n{new_entries_text}\n\n"
            "## 整合后叙事\n请输出整合后的完整叙事（Markdown，不要JSON包裹）："
        )

        try:
            from utils.llm_request import LLMRequest
            from utils.text import optimize_text
            llm = LLMRequest("solve_agent")
            response = llm.text_completion(
                prompt=optimize_text(prompt), json_check=False, use_cache=False,
            )
            self.consolidated_narrative = response.choices[0].message.content.strip()
            logger.info(
                "日志整合完成: %d 条 → 叙事 %d 字",
                len(to_consolidate), len(self.consolidated_narrative),
            )
        except Exception as e:
            # 降级：直接拼接，不做语义整合
            logger.warning("日志整合 LLM 调用失败，使用直接拼接: %s", e)
            self.consolidated_narrative = (
                (prev_narrative + "\n\n" + new_entries_text)
                if prev_narrative != "（首次整合，无历史叙事）"
                else new_entries_text
            )

    # ── 内部：去重 ────────────────────────────────────────────────

    def _is_duplicate_step(self, step: Dict) -> bool:
        """检测步骤是否与上一步重复（think+tool+output 三重复核）。"""
        if not self.history:
            return False
        last = self.history[-1]
        same_think = (
            str(step.get("think", ""))[:200] == str(last.get("think", ""))[:200]
        )
        same_tool = (
            str(step.get("tool_args", "")) == str(last.get("tool_args", ""))
        )
        same_output = (
            str(step.get("output", ""))[:500] == str(last.get("output", ""))[:500]
        )
        return same_think and same_tool and same_output