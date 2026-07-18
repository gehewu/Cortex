import hashlib
import time
import logging
from datetime import datetime
from rag.rag_service import BaseVectorStore
from typing import List, Dict, Any

logger = logging.getLogger(__name__)


class MemorySystem(BaseVectorStore):
    """记忆系统 - 存储解题过程中的步骤、观察和结论，供长期复用。"""

    def __init__(self, persist_directory: str = "./rag_db"):
        self.persist_directory = persist_directory
        super().__init__(
            collection_name="agent_memory",
            collection_description="存储智能体在任务执行过程中的记忆和经验",
        )
        logger.info(f"记忆系统已就绪，集合 '{self.collection_name}' 存在，"
                     f"当前文档数: {self.collection.count() if self.collection else '?'}")

    def add_problem_solution_memory(
        self,
        problem: str,
        solution: str,
        problem_type: str,
    ) -> str:
        """记录一个已完成问题的完整解决方案作为长期记忆"""
        content = f"问题: {problem}\n解决方案: {solution}"
        metadata = {
            "type": "problem_solution",
            "problem_type": problem_type,
            "timestamp": datetime.now().isoformat(),
        }
        doc_id = hashlib.md5((content + str(time.time_ns())).encode()).hexdigest()
        self._add(contents=[content], metadatas=[metadata], ids=[doc_id])
        return doc_id

    def add_step_memory(
        self, step: int, action: str, observation: str, thought: str
    ) -> str:
        """记录任务执行过程中的单步记忆"""
        content = f"步骤 {step}:\n思考: {thought}\n行动: {action}\n观察: {observation}"
        metadata = {
            "type": "step_memory",
            "step": step,
            "timestamp": datetime.now().isoformat(),
        }
        doc_id = hashlib.md5((content + str(time.time_ns())).encode()).hexdigest()
        self._add(contents=[content], metadatas=[metadata], ids=[doc_id])
        return doc_id

    def search_memories(
        self, query: str, n_results: int = 3, filters: Dict[str, Any] = None
    ) -> List[Dict[str, Any]]:
        """从记忆中搜索相关事件"""
        try:
            return self._search(query, n_results, filters)
        except Exception as e:
            logger.warning(f"记忆搜索失败 (不影响核心流程): {e}")
            return []

    def get_relevant_memories_for_prompt(
        self, current_problem: str, n_results: int = 3
    ) -> str:
        """获取与当前问题相关的过往记忆，用于构建提示"""
        try:
            results = self.search_memories(
                f"与 '{current_problem}' 类似的问题", n_results
            )
            if not results:
                return "从记忆中未找到相关记忆。"

            memory_text = "相关过往记忆:\n"
            for i, result in enumerate(results, 1):
                content = result.get("content", "内容未知")
                memory_text += f"{i}. {content}\n"
            logger.debug(memory_text)
            return memory_text
        except Exception as e:
            logger.warning(f"获取相关记忆失败 (不影响核心流程): {e}")
            return "从记忆中未找到相关记忆。"

    # ── Few-Shot 示例 ──────────────────────────────────────────────

    def add_few_shot_example(self, problem_desc: str, problem_type: str,
                             trajectory: str, flag: str = "") -> str:
        """存储一个成功解题轨迹作为 Few-Shot 示例。

        Args:
            problem_desc: 题目描述（用于检索匹配）
            problem_type: 题型分类 (web/crypto/reverse/stego/pwn)
            trajectory: 完整解题轨迹文本（摘要后的关键步骤）
            flag: 最终 flag（可选）

        Returns:
            doc_id，失败时返回空字符串。
        """
        try:
            content = f"[{problem_type}] {problem_desc}\n\n{trajectory}"
            metadata = {
                "type": "few_shot_example",
                "problem_type": problem_type,
                "problem_desc": problem_desc[:200],
                "has_flag": bool(flag),
                "timestamp": datetime.now().isoformat(),
            }
            doc_id = hashlib.md5(
                (content + str(time.time_ns())).encode()
            ).hexdigest()
            self._add(contents=[content], metadatas=[metadata], ids=[doc_id])
            logger.info("Few-Shot 示例已存储: type=%s, id=%s", problem_type, doc_id)
            return doc_id
        except Exception as e:
            logger.warning("Few-Shot 示例存储失败: %s", e)
            return ""

    def search_few_shot_examples(self, query: str, problem_type: str = "",
                                 n_results: int = 2) -> List[Dict[str, Any]]:
        """检索与当前题目最相关的 Few-Shot 示例。"""
        filters = {"type": "few_shot_example"}
        if problem_type:
            filters["problem_type"] = problem_type
        try:
            return self.search_memories(query, n_results=n_results, filters=filters)
        except Exception as e:
            logger.warning("Few-Shot 检索失败: %s", e)
            return []

    # ── Prompt 弱点 (3.7 Meta-Prompting) ──────────────────────────

    def add_prompt_weakness(self, weakness_type: str, template_key: str,
                            trigger_context: str, root_cause: str,
                            suggested_fix: str) -> str:
        """存储一个 Prompt 弱点分析结果。

        Args:
            weakness_type: format_violation | repetition | hallucination | missing_context | strategy_bias
            template_key: 触发问题的模板键 (think_next/step_analysis/reflection/...)
            trigger_context: 触发场景描述
            root_cause: prompt 中缺少什么约束/指引导致了问题
            suggested_fix: 具体的 prompt 修改建议
        """
        try:
            content = (
                f"[{weakness_type}] 模板: {template_key}\n"
                f"触发场景: {trigger_context}\n"
                f"根因: {root_cause}\n"
                f"修改建议: {suggested_fix}"
            )
            metadata = {
                "type": "prompt_weakness",
                "weakness_type": weakness_type,
                "template_key": template_key,
                "timestamp": datetime.now().isoformat(),
            }
            doc_id = hashlib.md5(
                (content + str(time.time_ns())).encode()
            ).hexdigest()
            self._add(contents=[content], metadatas=[metadata], ids=[doc_id])
            logger.info("Prompt 弱点已记录: type=%s, template=%s", weakness_type, template_key)
            return doc_id
        except Exception as e:
            logger.warning("Prompt 弱点存储失败: %s", e)
            return ""

    def search_prompt_weaknesses(self, weakness_type: str = "",
                                  n_results: int = 10) -> List[Dict[str, Any]]:
        """检索 Prompt 弱点记录，可按类型过滤。"""
        filters = {"type": "prompt_weakness"}
        if weakness_type:
            filters["weakness_type"] = weakness_type
        try:
            return self.search_memories("", n_results=n_results, filters=filters)
        except Exception as e:
            logger.warning("Prompt 弱点检索失败: %s", e)
            return []

    # ── 工具反馈 (5.5 Tool Feedback Learning) ──────────────────────

    def search_tool_feedback(self, tool_name: str = "",
                              n_results: int = 50) -> List[Dict[str, Any]]:
        """检索工具反馈记录，可按工具名过滤。"""
        filters = {"type": "tool_feedback"}
        if tool_name:
            filters["tool_name"] = tool_name
        try:
            return self.search_memories("", n_results=n_results, filters=filters)
        except Exception as e:
            logger.warning("工具反馈检索失败: %s", e)
            return []

    def get_tool_feedback_stats(self, min_samples: int = 1) -> dict:
        """聚合工具反馈统计（全部记录，按工具名分组）。"""
        try:
            results = self.search_tool_feedback(n_results=2000)
        except Exception:
            return {}
        from collections import defaultdict
        stats: dict = defaultdict(lambda: {"total": 0, "success": 0, "useful": 0})
        for r in results:
            meta = r.get("metadata", {}) or {}
            tname = meta.get("tool_name", "")
            if not tname:
                continue
            stats[tname]["total"] += 1
            stats[tname]["success"] += meta.get("success", 0)
            stats[tname]["useful"] += meta.get("useful", 0)
        return {
            t: s for t, s in stats.items()
            if s["total"] >= min_samples
        }

    def get_prompt_weaknesses_for_review(self, limit: int = 20) -> str:
        """获取所有 Prompt 弱点，格式化为审查文本。"""
        try:
            results = self.search_prompt_weaknesses(n_results=limit)
            if not results:
                return "暂无 Prompt 弱点记录。"
            lines = [f"## Prompt 弱点汇总 (共 {len(results)} 条)\n"]
            for i, r in enumerate(results, 1):
                content = r.get("content", "")
                wtype = r.get("metadata", {}).get("weakness_type", "")
                tkey = r.get("metadata", {}).get("template_key", "")
                lines.append(f"### {i}. [{wtype}] {tkey}")
                lines.append(content)
                lines.append("")
            return "\n".join(lines)
        except Exception as e:
            logger.warning("Prompt 弱点汇总失败: %s", e)
            return "获取 Prompt 弱点失败。"
