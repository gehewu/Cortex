"""SpecialistBase — Layer 3 抽象基类。

职责:
  1. 加载技能目录下的 SKILL.md 文件
  2. 解析 frontmatter (name, description) + 正文内容
  3. 根据 Blackboard 状态判断相关性
  4. 格式化技能知识为 Prompt 片段（注入 Layer 2 Agent 的 system prompt）

Specialist 不持有 LLM 实例，仅做文本检索与格式化。
"""

import logging
import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

# ── Skill 数据结构 ──────────────────────────────────────────────────

@dataclass
class Skill:
    """一个已加载的技能条目。"""
    name: str                   # frontmatter name
    description: str            # frontmatter description
    content: str                # 正文内容（不含 frontmatter）
    file_path: str = ""         # SKILL.md 文件路径
    category: str = ""          # 归属 Specialist 类别

    @property
    def token_estimate(self) -> int:
        """粗略 token 估算（4 字符 ≈ 1 token）。"""
        return len(self.content) // 4

    @property
    def summary(self) -> str:
        """简短摘要。"""
        title = self._extract_title()
        return f"[{self.name}] {title}"

    def _extract_title(self) -> str:
        """提取一级标题。"""
        m = re.search(r'^#\s+(.+)$', self.content, re.MULTILINE)
        return m.group(1).strip() if m else self.description[:80]


# ── SpecialistBase ──────────────────────────────────────────────────

class SpecialistBase:
    """Layer 3 抽象基类 — Prompt 增强插件。

    子类需定义:
      - category: str          — 题型类别 (web/crypto/pwn/...)
      - skill_dirs: List[str]  — 技能目录名列表（相对于 skills/）

    使用方式:
        spec = WebSpecialist()
        if spec.is_relevant(blackboard):
            enhanced_prompt = spec.enhance_prompt(base_prompt, context)
    """

    category: str = "unknown"
    skill_dirs: List[str] = []

    # 每次注入的技能数量上限（控制 token 消耗）
    _MAX_SKILLS_PER_INJECTION = 8
    # 单个技能内容长度上限（字符）
    _MAX_SKILL_CONTENT_LENGTH = 4000

    def __init__(self, skills_root: str = None):
        """
        Args:
            skills_root: skills/ 目录的绝对路径，默认自动推导
        """
        if skills_root is None:
            skills_root = os.path.join(
                os.path.dirname(__file__), "..", "..", "skills"
            )
        self._skills_root = os.path.abspath(skills_root)
        self._skills: Optional[Dict[str, Skill]] = None  # 延迟加载

    # ── 技能加载 ────────────────────────────────────────────────────

    @property
    def skills(self) -> Dict[str, Skill]:
        """懒加载所有技能（首次访问时触发）。"""
        if self._skills is None:
            self._skills = self._load_all_skills()
        return self._skills

    def _load_all_skills(self) -> Dict[str, Skill]:
        """加载 skill_dirs 中所有 SKILL.md 文件。"""
        loaded: Dict[str, Skill] = {}
        for dir_name in self.skill_dirs:
            skill_path = os.path.join(self._skills_root, dir_name, "SKILL.md")
            if not os.path.isfile(skill_path):
                logger.debug("技能文件不存在: %s", skill_path)
                continue
            try:
                skill = self._parse_skill_file(skill_path)
                if skill:
                    skill.category = self.category
                    loaded[skill.name] = skill
            except Exception:
                logger.warning("解析技能文件失败: %s", skill_path)
        logger.debug("[%s] 已加载 %d 个技能", self.category, len(loaded))
        return loaded

    @staticmethod
    def _parse_skill_file(file_path: str) -> Optional[Skill]:
        """解析 SKILL.md 文件，分离 frontmatter 和正文。"""
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                text = f.read()
        except (FileNotFoundError, OSError):
            return None

        # 解析 YAML frontmatter (--- ... ---)
        name = ""
        description = ""
        content_start = 0

        if text.startswith("---"):
            end = text.find("---", 3)
            if end != -1:
                frontmatter = text[3:end].strip()
                for line in frontmatter.split("\n"):
                    line = line.strip()
                    if line.startswith("name:"):
                        name = line[5:].strip()
                    elif line.startswith("description:"):
                        desc = line[12:].strip()
                        # 处理 YAML 多行 > 语法
                        if desc == ">-" or desc == ">":
                            # 多行折叠，后续行拼接
                            continue
                        description = desc
                content_start = end + 3

        content = text[content_start:].strip()

        # 如果没有 frontmatter name，用目录名
        if not name:
            name = os.path.basename(os.path.dirname(file_path))

        return Skill(
            name=name,
            description=description,
            content=content,
            file_path=file_path,
        )

    def get_skill(self, name: str) -> Optional[Skill]:
        """按名称获取单个技能。"""
        return self.skills.get(name)

    def get_skill_names(self) -> List[str]:
        """返回所有已加载技能名称。"""
        return list(self.skills.keys())

    # ── 相关性判断 ──────────────────────────────────────────────────

    def is_relevant(self, blackboard=None) -> bool:
        """判断此 Specialist 是否与当前题目相关。

        默认策略: 有加载到技能即认为相关。
        子类可覆盖为基于 Blackboard 状态的精确判断。

        Args:
            blackboard: Blackboard 实例（可选）
        """
        return len(self.skills) > 0

    def filter_skills(self, blackboard=None, query: str = "") -> List[Skill]:
        """根据当前状态筛选最相关的技能。

        默认策略: 返回所有技能，按名称排序。
        子类可覆盖为基于关键词/类型/attack_surface 的智能筛选。

        Args:
            blackboard: Blackboard 实例（可选）
            query: 当前上下文查询文本

        Returns:
            筛选后的技能列表（最多 _MAX_SKILLS_PER_INJECTION 个）
        """
        all_skills = list(self.skills.values())
        if query:
            all_skills = self._rank_by_relevance(all_skills, query)
        return all_skills[:self._MAX_SKILLS_PER_INJECTION]

    @staticmethod
    def _rank_by_relevance(skills: List[Skill], query: str) -> List[Skill]:
        """基于关键词重叠的简单相关性排序。"""
        query_lower = query.lower()
        scored = []
        for skill in skills:
            score = 0
            name_lower = skill.name.lower()
            desc_lower = skill.description.lower()
            # 名称命中权重最高
            for word in query_lower.split():
                if word in name_lower:
                    score += 3
                if word in desc_lower:
                    score += 2
                if word in skill.content[:2000].lower():
                    score += 1
            scored.append((score, skill))
        scored.sort(key=lambda x: -x[0])
        return [s for _, s in scored]

    # ── Prompt 增强 ─────────────────────────────────────────────────

    def enhance_prompt(self, base_prompt: str, context: dict = None,
                       blackboard=None) -> str:
        """将技能知识注入 base_prompt，返回增强后的 prompt。

        Args:
            base_prompt: Layer 2 Agent 的基础 system prompt
            context: 上下文信息 {'query': str, 'hypothesis': str, ...}
            blackboard: Blackboard 实例（可选）

        Returns:
            增强后的 prompt 字符串
        """
        context = context or {}
        query = context.get("query", "")

        skills = self.filter_skills(blackboard, query)
        if not skills:
            return base_prompt

        injection = self._format_injection(skills)
        return base_prompt + "\n\n" + injection

    def _format_injection(self, skills: List[Skill]) -> str:
        """将技能列表格式化为 Prompt 注入片段。"""
        header = (
            f"## [Specialist: {self.category.upper()}] 专项知识注入\n"
            f"以下为 {self.category} 领域的专家攻击知识，优先参考这些方法论:\n"
        )
        parts = [header]

        for i, skill in enumerate(skills, 1):
            content = skill.content
            if len(content) > self._MAX_SKILL_CONTENT_LENGTH:
                # 截断：保留开头（quick start/方法论）+ 截断中间细节
                head = content[:1500]
                tail = content[-800:] if len(content) > 2300 else ""
                content = head + f"\n\n... (中间 {len(skill.content) - 2300} 字符已省略) ...\n\n" + tail

            parts.append(
                f"### {i}. {skill.name}\n"
                f"{content}\n"
            )

        # Token 预算信息
        total_chars = sum(len(s.content) for s in skills)
        parts.append(f"<!-- Specialist 注入: {len(skills)} 技能, ~{total_chars // 4} tokens -->")

        return "\n".join(parts)

    def get_methodology(self) -> str:
        """返回此类别的通用方法论（简短，始终注入）。"""
        return ""

    def get_first_pass_payloads(self) -> str:
        """返回此类别的第一轮 payload（极短，始终注入）。"""
        return ""

    # ── 存储摘要 ────────────────────────────────────────────────────

    def get_summary(self) -> str:
        """返回此 Specialist 的摘要信息。"""
        skill_count = len(self.skills)
        names = ", ".join(list(self.skills.keys())[:8])
        if skill_count > 8:
            names += f" ... 及其他 {skill_count - 8} 个"
        return f"[{self.category}] {skill_count} 技能: {names}"
