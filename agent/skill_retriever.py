"""动态技能检索 — 每步检索最相关的安全技能，注入完整方法论到 Prompt。

检索: 基于当前上下文向量搜索 ChromaDB KnowledgeBase → top-k 技能
摘要: 从 SKILL.md 自动提取 triggers/methodology/payloads（优先 frontmatter）
注入: Jinja2 模板中 {% if relevant_skills_text %} 条件块
"""

import logging
import re
from typing import Dict, List, Optional

from rag.knowledge_base import KnowledgeBase
from utils.skill_loader import get_skill_summary

logger = logging.getLogger(__name__)


class SkillRetriever:
    """动态技能检索器 — 从知识库检索相关攻击方法论，注入 Prompt 辅助决策。"""

    def __init__(self, knowledge_base: KnowledgeBase):
        self.kb = knowledge_base
        self._summary_cache: Dict[str, Dict] = {}

    # ── 检索 ──

    def retrieve(self, context: str, problem_type: str = "",
                 k: int = 3) -> List[Dict]:
        """检索与当前上下文最相关的技能摘要。

        Args:
            context: 当前解题上下文（历史摘要 + 最近输出）
            problem_type: 题型分类，用于构建更精准的查询
            k: 返回的技能数

        Returns:
            [{"name": ..., "description": ..., "triggers": ...,
              "methodology": ..., "payloads": ..., "tools": ...}, ...]
        """
        try:
            query = self._build_query(context, problem_type)
            results = self.kb.search_knowledge(
                query, n_results=k * 2, hybrid=True,
            )
            if not results:
                return []

            summaries = []
            seen = set()
            for r in results:
                summary = self._extract_summary(r)
                if summary and summary["name"] not in seen:
                    seen.add(summary["name"])
                    summaries.append(summary)
                if len(summaries) >= k:
                    break
            return summaries
        except Exception as e:
            logger.warning("SkillRetriever.retrieve() 失败 (不影响核心流程): %s", e)
            return []

    def _build_query(self, context: str, problem_type: str = "") -> str:
        """构建用于技能检索的查询文本。"""
        parts = []
        if problem_type:
            type_map = {
                "web": "Web安全 SQL注入 XSS SSRF 文件上传 命令注入 SSTI",
                "crypto": "密码学 RSA AES 解密 编码 XOR",
                "reverse": "逆向工程 反编译 二进制分析 脱壳",
                "pwn": "二进制漏洞 栈溢出 堆溢出 ROP 格式化字符串",
                "stego": "隐写术 文件分析 元数据",
                "misc": "流量分析 取证 编码转换",
            }
            if problem_type in type_map:
                parts.append(type_map[problem_type])
        parts.append(context[-800:])
        return " ".join(parts)

    def _extract_summary(self, search_result: Dict) -> Optional[Dict]:
        """从 ChromaDB 搜索结果中提取结构化技能摘要。"""
        content = search_result.get("content", "")
        metadata = search_result.get("metadata", {})

        tags_str = metadata.get("tags", "")
        tags = [t.strip() for t in tags_str.split(",") if t.strip()] if tags_str else []

        skill_name = None
        for tag in tags:
            if tag not in ("skill", "general_knowledge") and len(tag) > 2:
                skill_name = tag
                break

        if not skill_name:
            if "【安全技能】" in content:
                m = re.search(r"【安全技能】(\S+)", content)
                if m:
                    skill_name = m.group(1)

        if not skill_name:
            return None

        if skill_name in self._summary_cache:
            return self._summary_cache[skill_name]

        summary = get_skill_summary(skill_name)
        if not summary:
            return None

        self._summary_cache[skill_name] = summary
        return summary

    # ── 格式化 ──

    def format_for_prompt(self, skill_summaries: List[Dict]) -> str:
        """将检索到的技能摘要格式化为 prompt 注入文本。"""
        if not skill_summaries:
            return ""
        lines = [
            "## 当前推荐攻击方法 (Relevant Skills)",
            "以下是与当前上下文最匹配的安全技能方法论，优先参考这些方向：",
            "",
        ]
        for i, s in enumerate(skill_summaries, 1):
            lines.append(f"### 技能 {i}: {s['name']}")
            if s.get("triggers"):
                lines.append(f"- 适用场景: {s['triggers'][:200]}")
            if s.get("tools"):
                lines.append(f"- 推荐工具: {s['tools'][:150]}")
            if s.get("methodology"):
                lines.append(f"- 攻击步骤:\n{s['methodology'][:500]}")
            if s.get("payloads"):
                lines.append(f"- 首发 payload: {s['payloads'][:300]}")
            lines.append("")
        return "\n".join(lines)
