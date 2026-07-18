"""技能加载器 — 扫描 skills/ 目录，生成索引和提取内容。"""

import os
import re
import yaml
import logging
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

SKILLS_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "skills")


def _parse_skill_md(filepath: str) -> Optional[Dict]:
    """解析 SKILL.md 文件的 YAML frontmatter 和 markdown 正文。"""
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            content = f.read()
    except Exception as e:
        logger.warning(f"读取 {filepath} 失败: {e}")
        return None

    m = re.match(r"^---\s*\n(.*?)\n---\s*\n(.*)", content, re.DOTALL)
    if not m:
        logger.warning(f"{filepath} 缺少有效的 YAML frontmatter")
        return None

    try:
        frontmatter = yaml.safe_load(m.group(1))
    except yaml.YAMLError as e:
        logger.warning(f"{filepath} YAML 解析失败: {e}")
        return None

    return {
        "name": frontmatter.get("name", ""),
        "description": frontmatter.get("description", ""),
        "body": m.group(2).strip(),
    }


def list_skills() -> List[str]:
    """列出所有可用的 skill 名称。"""
    if not os.path.isdir(SKILLS_DIR):
        return []
    skills = []
    for dirname in sorted(os.listdir(SKILLS_DIR)):
        filepath = os.path.join(SKILLS_DIR, dirname, "SKILL.md")
        if os.path.isfile(filepath):
            skills.append(dirname)
    return skills


def load_skill_index() -> str:
    """生成轻量技能索引（注入 Prompt 用，约 50 行）。"""
    if not os.path.isdir(SKILLS_DIR):
        return ""

    lines = []
    for dirname in sorted(os.listdir(SKILLS_DIR)):
        filepath = os.path.join(SKILLS_DIR, dirname, "SKILL.md")
        if not os.path.isfile(filepath):
            continue
        parsed = _parse_skill_md(filepath)
        if not parsed:
            continue
        desc = parsed["description"].replace("\n", " ").strip()
        if len(desc) > 120:
            desc = desc[:117] + "..."
        lines.append(f"- {parsed['name']}: {desc}")

    if not lines:
        return ""
    return "\n".join(lines)


def load_hack_router() -> str:
    """加载 hack/SKILL.md 的现象→漏洞类型路由表。"""
    filepath = os.path.join(SKILLS_DIR, "hack", "SKILL.md")
    if not os.path.isfile(filepath):
        return ""

    parsed = _parse_skill_md(filepath)
    if not parsed:
        return ""

    body = parsed["body"]
    m = re.search(
        r"(\| 现象 \| 优先方向 \|.*?)(?:\n\n##|\n###|\n\n\*\*|\Z)",
        body, re.DOTALL,
    )
    if m:
        return m.group(1).strip()
    return ""


def load_skill_context() -> str:
    """组装完整的技能上下文块（索引 + 路由表 + 使用说明），注入到 Prompt。"""
    index = load_skill_index()
    router = load_hack_router()

    if not index:
        return ""

    parts = [
        "## 可用安全技能库",
        "",
        "以下技能库包含结构化的漏洞检测和利用方法论。",
        "需要某个技能的详细知识时，在知识库中搜索对应技能名即可获取完整的手册。",
        "",
        index,
    ]

    if router:
        parts.extend([
            "",
            "## 现象→漏洞路由表",
            "",
            "根据观察到的现象，优先选择对应的攻击方向:",
            "",
            router,
        ])

    parts.extend([
        "",
        "使用原则:",
        "1. 先根据现象查路由表，确定最可能的漏洞类型",
        "2. 再加载对应技能的方法论指导具体测试步骤",
        "3. 不要盲目尝试所有技能——优先测试与已观察到的现象匹配的方向",
        "4. 如果当前方向连续 2 次无进展，查阅路由表切换到下一个可能方向",
    ])

    return "\n".join(parts)


def load_all_skills() -> List[Dict]:
    """加载所有 skill 的完整数据（供 seed 使用）。"""
    if not os.path.isdir(SKILLS_DIR):
        return []

    skills = []
    for dirname in sorted(os.listdir(SKILLS_DIR)):
        filepath = os.path.join(SKILLS_DIR, dirname, "SKILL.md")
        if not os.path.isfile(filepath):
            continue
        parsed = _parse_skill_md(filepath)
        if not parsed:
            continue
        skills.append(parsed)
    return skills


def load_single_skill(skill_name: str) -> Optional[Dict]:
    """加载单个 skill 的完整数据（含 frontmatter + body）。"""
    filepath = os.path.join(SKILLS_DIR, skill_name, "SKILL.md")
    if not os.path.isfile(filepath):
        return None
    return _parse_skill_md(filepath)


# ── 结构化摘要提取（3.5 动态技能注入） ──

def _extract_triggers(skill: Dict) -> str:
    """从 skill 数据中提取触发条件。优先 frontmatter，否则自动提取。"""
    if "triggers" in skill:
        triggers = skill["triggers"]
        if isinstance(triggers, list):
            return ", ".join(triggers)
        return str(triggers)
    body = skill.get("body", "")
    desc = skill.get("description", "")
    keywords = []
    for line in (desc + "\n" + body[:1500]).split("\n"):
        line = line.strip()
        if line.lower().startswith("use when") or line.lower().startswith("trigger"):
            keywords.append(line[:120])
    if not keywords:
        keywords.append(desc[:120])
    return "; ".join(keywords[:3]) if keywords else desc[:120]


def _extract_methodology(skill: Dict) -> str:
    """从 skill body 提取核心攻击方法论的简短摘要。"""
    frontmatter_method = skill.get("methodology_summary", "")
    if frontmatter_method:
        return str(frontmatter_method)[:500]
    body = skill.get("body", "")
    lines = []
    in_section = False
    for line in body.split("\n"):
        stripped = line.strip()
        if re.match(r"^##\s+(0\.|QUICK|DETECTION|CORE)", stripped, re.IGNORECASE):
            in_section = True
            continue
        if in_section and re.match(r"^##\s", stripped):
            break
        if in_section and stripped and not stripped.startswith(">"):
            lines.append(stripped)
            if len("\n".join(lines)) > 500:
                break
    if not lines:
        for line in body.split("\n"):
            stripped = line.strip()
            if stripped and not stripped.startswith("#") and not stripped.startswith(">"):
                lines.append(stripped)
                if len("\n".join(lines)) > 400:
                    break
    return "\n".join(lines)[:500]


def _extract_payloads(skill: Dict) -> str:
    """从 skill body 提取首发 payload 列表。"""
    frontmatter_payloads = skill.get("key_payloads", "")
    if frontmatter_payloads:
        if isinstance(frontmatter_payloads, list):
            return ", ".join(frontmatter_payloads[:10])
        return str(frontmatter_payloads)[:300]
    body = skill.get("body", "")
    payloads = []
    in_code = False
    for line in body[:2000].split("\n"):
        stripped = line.strip()
        if stripped.startswith("```"):
            in_code = not in_code
            continue
        if in_code and stripped and not stripped.startswith("#"):
            if len(stripped) < 120 and len(payloads) < 6:
                payloads.append(stripped)
    return ", ".join(payloads[:6]) if payloads else ""


def get_skill_summary(skill_name: str) -> Optional[Dict]:
    """获取单个 skill 的结构化摘要 (name, triggers, methodology, payloads, tools)。"""
    skill = load_single_skill(skill_name)
    if not skill:
        return None
    tools = skill.get("tools", "")
    if isinstance(tools, list):
        tools = ", ".join(tools)
    return {
        "name": skill.get("name", skill_name),
        "description": skill.get("description", "")[:150],
        "triggers": _extract_triggers(skill),
        "methodology": _extract_methodology(skill),
        "payloads": _extract_payloads(skill),
        "tools": str(tools) if tools else "",
    }
