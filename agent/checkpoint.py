"""断点续跑 — Checkpoint 存档/读档系统。

保存和恢复 SolveAgent 的完整运行时状态，支持意外中断后从断点继续。
持久化层使用 SQLite（utils/database.py），替代旧的 JSON 文件方案。
"""

import hashlib
import logging
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


class CheckpointManager:
    """Checkpoint 管理器 — 以 problem 内容哈希为键，存档/恢复 agent 状态。

    所有持久化操作通过 Database 单例完成，不再直接读写文件。
    对外接口保持兼容：save/load/list_checkpoints/remove/clear_key。
    """

    @staticmethod
    def _problem_key(problem: str, mode: str) -> str:
        """生成存档键：mode + problem 原文的 MD5 前 12 位。"""
        h = hashlib.md5(problem.encode("utf-8")).hexdigest()[:12]
        return f"{mode}_{h}"

    @classmethod
    def save(cls, agent, step_count: int, problem: str, mode: str,
             extra: Optional[dict] = None) -> Optional[int]:
        """将 SolveAgent 当前状态保存到 checkpoint。

        Args:
            agent: SolveAgent 实例
            step_count: 当前步数
            problem: 预处理后的题目文本
            mode: "ctf" 或 "pentest"
            extra: 额外状态（如攻击面数据），会合并到 agent_state 中

        Returns:
            checkpoint id（int），失败返回 None
        """
        key = cls._problem_key(problem, mode)

        # 构建结构化摘要
        phase = getattr(agent, 'current_phase', 'unknown')
        findings_count = "?"
        targets_count = "?"
        if hasattr(agent, 'attack_surface') and agent.attack_surface:
            findings_count = str(len(agent.attack_surface.findings))
            targets_count = str(len(agent.attack_surface.targets))
        summary = (
            f"[{mode.upper()}] 阶段: {phase} | "
            f"步数: {step_count} | "
            f"发现: {findings_count} | "
            f"目标: {targets_count}"
        )

        agent_state = {
            "auto_mode": agent.auto_mode,
            "stuck_counter": agent._stuck_counter,
            "recent_tools": agent._recent_tools,
            "recent_output_samples": agent._recent_output_samples,
            "recent_raw_bodies": agent._recent_raw_bodies,
            "tried_strategies": agent._tried_strategies,
            "strategy_switch_count": agent._strategy_switch_count,
            "recent_thoughts": agent._recent_thoughts,
            "consecutive_none_progress": agent._consecutive_none_progress,
            **(extra or {}),
        }

        memory = {
            "history": agent.memory.history,
            "compressed_memory": agent.memory.compressed_memory,
            "key_facts": agent.memory.key_facts,
            "failed_attempts": agent.memory.failed_attempts,
            "journal_entries": agent.memory.journal_entries,
            "consolidated_narrative": agent.memory.consolidated_narrative,
        }

        try:
            from utils.database import get_db
            db = get_db()
            cp_id = db.save_checkpoint(
                problem_key=key, mode=mode, problem_text=problem,
                step_count=step_count, phase=phase, summary=summary,
                agent_state=agent_state, memory=memory,
            )
            logger.info("Checkpoint 已保存: id=%d (步数 %d)", cp_id, step_count)
            db.cleanup_old_checkpoints(key, keep=3)
            return cp_id
        except Exception as e:
            logger.warning("Checkpoint 保存失败: %s", e)
            return None

    @classmethod
    def load(cls, problem: str, mode: str) -> Optional[dict]:
        """查找并加载匹配的 checkpoint。

        Args:
            problem: 题目/授权范围原文（未预处理）
            mode: "ctf" 或 "pentest"

        Returns:
            包含 checkpoint 数据的 dict（meta + agent_state + memory），未找到返回 None
        """
        key = cls._problem_key(problem, mode)
        try:
            from utils.database import get_db
            data = get_db().load_latest_checkpoint(key)
            if data:
                logger.info("Checkpoint 已加载: key=%s (步数 %d)",
                            key, data["meta"]["step_count"])
            return data
        except Exception as e:
            logger.warning("Checkpoint 加载失败: %s", e)
            return None

    @classmethod
    def list_checkpoints(cls) -> List[Dict]:
        """列出所有 checkpoint。

        返回的 dict 中 `file` 字段格式为 `cp_{id}`，保持与旧 API 兼容。
        """
        try:
            from utils.database import get_db
            rows = get_db().list_checkpoints()
            results = []
            for r in rows:
                results.append({
                    "file": f"cp_{r['id']}",
                    "path": str(r["id"]),
                    "id": r["id"],
                    "mode": r.get("mode", "?"),
                    "step_count": r.get("step_count", 0),
                    "phase": r.get("phase", ""),
                    "summary": r.get("summary", ""),
                    "created_at": r.get("created_at", 0),
                    "problem_key": r.get("problem_key", ""),
                })
            return results
        except Exception as e:
            logger.warning("列出 checkpoint 失败: %s", e)
            return []

    @classmethod
    def remove(cls, checkpoint_ref: str):
        """删除指定 checkpoint。

        Args:
            checkpoint_ref: 可以是 `cp_{id}` 格式的标识符，也可以是纯数字 id。
        """
        cp_id = cls._parse_id(checkpoint_ref)
        if cp_id is None:
            logger.warning("无法解析 checkpoint id: %s", checkpoint_ref)
            return
        try:
            from utils.database import get_db
            get_db().delete_checkpoint(cp_id)
            logger.debug("Checkpoint 已删除: id=%d", cp_id)
        except Exception as e:
            logger.warning("Checkpoint 删除失败: id=%d: %s", cp_id, e)

    @classmethod
    def clear_key(cls, problem: str, mode: str):
        """清除某个 problem 的所有 checkpoint（解题成功后调用）。"""
        key = cls._problem_key(problem, mode)
        try:
            from utils.database import get_db
            get_db().clear_checkpoints_by_key(key)
        except Exception as e:
            logger.warning("清除 checkpoint 失败: %s: %s", key, e)

    @classmethod
    def load_by_id(cls, cp_id: int) -> Optional[dict]:
        """按 id 加载 checkpoint（供 Web UI restore 使用）。"""
        try:
            from utils.database import get_db
            return get_db().load_checkpoint_by_id(cp_id)
        except Exception as e:
            logger.warning("Checkpoint 按 id 加载失败: %d: %s", cp_id, e)
            return None

    # ── 内部辅助 ───────────────────────────────────────────────

    @staticmethod
    def _parse_id(ref: str) -> Optional[int]:
        """从 `cp_{id}` 或纯数字中解析 checkpoint id。"""
        if not ref:
            return None
        ref = ref.strip()
        if ref.startswith("cp_"):
            ref = ref[3:]
        try:
            return int(ref)
        except (ValueError, TypeError):
            return None
