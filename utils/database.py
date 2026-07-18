"""统一 SQLite 数据库管理器 — 单例，线程安全，WAL 模式。

替代项目中散落的 JSON 文件持久化（web_sessions.json / checkpoint_*.json /
semantic_cache.json / tool_embeddings_cache.json），提供 ACID 事务、
结构化查询和崩溃恢复能力。

设计参考 CyberStrikeAI 的 SQLite 方案：
  - WAL 模式 + foreign_keys + busy_timeout + synchronous=NORMAL
  - 后台 PASSIVE checkpoint 线程（每 300s）
  - pragma_table_info 幂等迁移机制
  - JSON 列存储复杂嵌套数据

ChromaDB 保留不动（知识库 + Few-Shot 向量检索专用）。
"""

import atexit
import json
import logging
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_DB_PATH = _PROJECT_ROOT / "data" / "cortex.db"

# WAL pragma 组合（参考 CyberStrikeAI database.go）
_PRAGMAS = [
    "journal_mode=WAL",
    "foreign_keys=1",
    "busy_timeout=5000",
    "synchronous=NORMAL",
    "wal_autocheckpoint=1000",
    "journal_size_limit=268435456",  # 256MB
    "temp_store=MEMORY",
]

_PASSIVE_CHECKPOINT_INTERVAL = 300.0  # 秒


class _Txn:
    """显式事务上下文。WAL 下 BEGIN IMMEDIATE 立即获取写锁。"""

    def __init__(self, db: "Database"):
        self._db = db

    def __enter__(self):
        self._db._conn.execute("BEGIN IMMEDIATE")
        return self._db

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            self._db._conn.execute("COMMIT")
        else:
            self._db._conn.execute("ROLLBACK")
        return False


class Database:
    """SQLite 单例管理器。

    所有写操作经 self._lock 串行化；读操作在 WAL 下可并发。
    对外提供领域特定方法，避免业务模块直接写 SQL。
    """

    _instance: Optional["Database"] = None
    _init_lock = threading.Lock()

    def __new__(cls):
        if cls._instance is None:
            with cls._init_lock:
                if cls._instance is None:
                    obj = super().__new__(cls)
                    obj._initialize()
                    cls._instance = obj
        return cls._instance

    # ── 初始化 ──────────────────────────────────────────────

    def _initialize(self):
        self._lock = threading.RLock()
        self._conn = self._open_connection()
        self._apply_pragmas()
        self._init_schema()
        self._migrate_schema()
        self._start_checkpoint_loop()
        self._migrate_legacy_json()
        atexit.register(self.close)

    def _open_connection(self) -> sqlite3.Connection:
        _DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            str(_DB_PATH),
            check_same_thread=False,
            isolation_level=None,  # 自动提交，事务显式管理
            cached_statements=128,
        )
        conn.row_factory = sqlite3.Row
        return conn

    def _apply_pragmas(self):
        with self._lock:
            for p in _PRAGMAS:
                self._conn.execute(f"PRAGMA {p}")

    # ── 通用执行入口 ────────────────────────────────────────

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._conn.execute(sql, params)

    def executemany(self, sql: str, params_seq) -> sqlite3.Cursor:
        with self._lock:
            return self._conn.executemany(sql, params_seq)

    def transaction(self):
        """上下文管理器：显式事务。"""
        return _Txn(self)

    def query_one(self, sql: str, params: tuple = ()) -> Optional[sqlite3.Row]:
        with self._lock:
            cur = self._conn.execute(sql, params)
            return cur.fetchone()

    def query_all(self, sql: str, params: tuple = ()) -> list:
        with self._lock:
            cur = self._conn.execute(sql, params)
            return cur.fetchall()

    # ── Schema 初始化 ───────────────────────────────────────

    def _init_schema(self):
        """创建所有表和索引（IF NOT EXISTS 幂等）。"""
        with self._lock:
            for ddl in _ALL_DDL:
                self._conn.execute(ddl)

    def _migrate_schema(self):
        """幂等迁移：用 pragma_table_info 检查列是否存在。"""
        migrations = [
            ("checkpoints", "session_id",
             "ALTER TABLE checkpoints ADD COLUMN session_id TEXT REFERENCES sessions(id) ON DELETE SET NULL"),
        ]
        for table, column, ddl in migrations:
            try:
                row = self._conn.execute(
                    f"SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name=?",
                    (column,)
                ).fetchone()
                if row and row[0] == 0:
                    self._conn.execute(ddl)
                    logger.info("Schema 迁移: %s.%s 已添加", table, column)
            except sqlite3.OperationalError as e:
                if "duplicate column" not in str(e).lower():
                    logger.warning("Schema 迁移 %s.%s 失败: %s", table, column, e)

        self._conn.execute(
            "INSERT OR REPLACE INTO schema_meta(key, value) VALUES('schema_version', '1')"
        )

    # ── 后台 PASSIVE Checkpoint ─────────────────────────────

    def _start_checkpoint_loop(self):
        """每 300s 执行 PRAGMA wal_checkpoint(PASSIVE)，回收 WAL 文件。"""
        def _loop():
            while True:
                time.sleep(_PASSIVE_CHECKPOINT_INTERVAL)
                try:
                    with self._lock:
                        cur = self._conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
                        busy, log_frames, checkpointed = cur.fetchone()
                    logger.debug(
                        "WAL checkpoint: busy=%d log_frames=%d checkpointed=%d",
                        busy, log_frames, checkpointed
                    )
                except Exception as e:
                    logger.warning("WAL checkpoint 失败: %s", e)

        t = threading.Thread(target=_loop, daemon=True, name="db-wal-checkpoint")
        t.start()

    # ── Sessions ────────────────────────────────────────────

    def upsert_session(self, sid: str, fields: dict):
        """INSERT OR REPLACE 单个 session。"""
        self.execute("""
            INSERT INTO sessions (id, problem, mode, python_mode, auto_mode, hint,
                                  category, status, created_at, flag, summary,
                                  log_file, updated_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET
                problem=excluded.problem, mode=excluded.mode,
                python_mode=excluded.python_mode, auto_mode=excluded.auto_mode,
                hint=excluded.hint, category=excluded.category,
                status=excluded.status, flag=excluded.flag,
                summary=excluded.summary, log_file=excluded.log_file,
                updated_at=excluded.updated_at
        """, (
            sid,
            fields.get("problem", "")[:2000],
            fields.get("mode", "ctf"),
            fields.get("python_mode", "local"),
            int(fields.get("auto_mode", True)),
            fields.get("hint", ""),
            fields.get("category", ""),
            fields.get("status", "pending"),
            fields.get("created_at", time.time()),
            fields.get("flag"),
            fields.get("summary", ""),
            fields.get("log_file", ""),
            time.time(),
        ))

    def load_all_sessions(self) -> list:
        """启动时批量加载所有 session 元数据。"""
        rows = self.query_all("SELECT * FROM sessions ORDER BY created_at DESC")
        return [dict(r) for r in rows]

    def delete_session(self, sid: str):
        """删除 session（CASCADE 自动删 session_logs）。"""
        self.execute("DELETE FROM sessions WHERE id=?", (sid,))

    def mark_session_restore(self, sid: str, cp_id: int):
        """标记某 session 在下次启动时从指定 checkpoint 恢复。

        用 schema_meta 表的 `restore:{sid}` 键做轻量标记，避免给 sessions 表加冗余列。
        会话启动时由 consume_session_restore 一次性消费，自动清理。
        """
        self.execute(
            "INSERT OR REPLACE INTO schema_meta(key, value) VALUES(?, ?)",
            (f"restore:{sid}", str(cp_id)),
        )

    def consume_session_restore(self, sid: str) -> Optional[int]:
        """读取并清除恢复标记，返回 cp_id（无标记返回 None）。"""
        row = self.query_one(
            "SELECT value FROM schema_meta WHERE key=?", (f"restore:{sid}",))
        if not row:
            return None
        self.execute("DELETE FROM schema_meta WHERE key=?", (f"restore:{sid}",))
        try:
            return int(row[0])
        except (ValueError, TypeError):
            return None

    # ── Session Logs ────────────────────────────────────────

    def append_session_log(self, sid: str, entry: dict):
        """追加一条日志，保持每 session 最多 500 条。"""
        self.execute("""
            INSERT INTO session_logs (session_id, log_time, level, logger_name,
                                      message, created_at)
            VALUES (?,?,?,?,?,?)
        """, (
            sid,
            entry.get("time", ""),
            entry.get("level", "INFO"),
            entry.get("logger", ""),
            entry.get("message", ""),
            time.time(),
        ))
        # 截断到 500 条
        self.execute("""
            DELETE FROM session_logs WHERE session_id=? AND id NOT IN (
                SELECT id FROM session_logs WHERE session_id=?
                ORDER BY created_at DESC LIMIT 500
            )
        """, (sid, sid))

    def load_session_logs(self, sid: str) -> list:
        rows = self.query_all(
            "SELECT log_time, level, logger_name, message FROM session_logs "
            "WHERE session_id=? ORDER BY created_at ASC", (sid,))
        return [{"time": r["log_time"], "level": r["level"],
                 "logger": r["logger_name"], "message": r["message"]} for r in rows]

    def clear_session_logs(self, sid: str):
        self.execute("DELETE FROM session_logs WHERE session_id=?", (sid,))

    # ── Checkpoints ─────────────────────────────────────────

    def save_checkpoint(self, problem_key: str, mode: str, problem_text: str,
                        step_count: int, phase: str, summary: str,
                        agent_state: dict, memory: dict,
                        session_id: str = None) -> int:
        """插入新 checkpoint，返回 id。"""
        ts = int(time.time())
        cur = self.execute("""
            INSERT INTO checkpoints (problem_key, mode, problem_text, step_count,
                                     phase, summary, created_at, agent_state,
                                     memory, format_version, session_id)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)
        """, (
            problem_key, mode, problem_text, step_count, phase, summary, ts,
            json.dumps(agent_state, ensure_ascii=False),
            json.dumps(memory, ensure_ascii=False),
            "v2", session_id,
        ))
        return cur.lastrowid

    def load_latest_checkpoint(self, problem_key: str) -> Optional[dict]:
        row = self.query_one(
            "SELECT * FROM checkpoints WHERE problem_key=? "
            "ORDER BY created_at DESC LIMIT 1", (problem_key,))
        if not row:
            return None
        return {
            "meta": {
                "mode": row["mode"],
                "problem_key": row["problem_key"],
                "step_count": row["step_count"],
                "created_at": row["created_at"],
                "problem_text": row["problem_text"],
                "phase": row["phase"],
                "summary": row["summary"],
                "__checkpoint_format__": row["format_version"],
            },
            "agent_state": json.loads(row["agent_state"]),
            "memory": json.loads(row["memory"]),
        }

    def load_checkpoint_by_id(self, cp_id: int) -> Optional[dict]:
        row = self.query_one("SELECT * FROM checkpoints WHERE id=?", (cp_id,))
        if not row:
            return None
        return {
            "meta": {
                "mode": row["mode"],
                "problem_key": row["problem_key"],
                "step_count": row["step_count"],
                "created_at": row["created_at"],
                "problem_text": row["problem_text"],
                "phase": row["phase"],
                "summary": row["summary"],
                "__checkpoint_format__": row["format_version"],
            },
            "agent_state": json.loads(row["agent_state"]),
            "memory": json.loads(row["memory"]),
        }

    def list_checkpoints(self) -> list:
        rows = self.query_all(
            "SELECT id, problem_key, mode, step_count, phase, summary, created_at "
            "FROM checkpoints ORDER BY created_at DESC")
        return [dict(r) for r in rows]

    def cleanup_old_checkpoints(self, problem_key: str, keep: int = 3):
        """保留最近 keep 个，删除更旧的。"""
        self.execute("""
            DELETE FROM checkpoints WHERE problem_key=? AND id NOT IN (
                SELECT id FROM checkpoints WHERE problem_key=?
                ORDER BY created_at DESC LIMIT ?
            )
        """, (problem_key, problem_key, keep))

    def delete_checkpoint(self, cp_id: int):
        self.execute("DELETE FROM checkpoints WHERE id=?", (cp_id,))

    def clear_checkpoints_by_key(self, problem_key: str):
        self.execute("DELETE FROM checkpoints WHERE problem_key=?", (problem_key,))

    # ── Token Usage ─────────────────────────────────────────

    def record_token_usage(self, model_id: str, prompt_tokens: int,
                           completion_tokens: int, total_tokens: int,
                           input_price: float, output_price: float,
                           session_id: str = None):
        cost = (prompt_tokens / 1_000_000 * input_price +
                completion_tokens / 1_000_000 * output_price)
        self.execute("""
            INSERT INTO token_usage (model_id, prompt_tokens, completion_tokens,
                                     total_tokens, input_price, output_price,
                                     cost, session_id, recorded_at)
            VALUES (?,?,?,?,?,?,?,?,?)
        """, (model_id, prompt_tokens, completion_tokens, total_tokens,
              input_price, output_price, cost, session_id, time.time()))

    def token_snapshot(self) -> dict:
        """聚合查询。"""
        rows = self.query_all("""
            SELECT model_id,
                   SUM(prompt_tokens) AS p_in,
                   SUM(completion_tokens) AS p_out,
                   SUM(total_tokens) AS total,
                   COUNT(*) AS calls,
                   SUM(cost) AS cost
            FROM token_usage GROUP BY model_id
        """)
        per_model = {}
        total_prompt = total_completion = total_tokens = total_calls = 0
        total_cost = 0.0
        for r in rows:
            mid = r["model_id"]
            p_in = r["p_in"] or 0
            p_out = r["p_out"] or 0
            tot = r["total"] or 0
            calls = r["calls"] or 0
            c = r["cost"] or 0.0
            total_prompt += p_in
            total_completion += p_out
            total_tokens += tot
            total_calls += calls
            total_cost += c
            per_model[mid] = {
                "prompt_tokens": p_in,
                "completion_tokens": p_out,
                "total_tokens": tot,
                "call_count": calls,
                "cost": round(c, 4),
            }
        return {
            "prompt_tokens": total_prompt,
            "completion_tokens": total_completion,
            "total_tokens": total_tokens,
            "call_count": total_calls,
            "cost": round(total_cost, 4),
            "per_model": per_model,
        }

    def reset_token_usage(self):
        self.execute("DELETE FROM token_usage")

    # ── Semantic Cache ──────────────────────────────────────

    def load_semantic_cache_entries(self) -> list:
        rows = self.query_all(
            "SELECT prompt_hash, prompt, response, embedding, ts FROM semantic_cache")
        return [{"prompt_hash": r["prompt_hash"], "prompt": r["prompt"],
                 "response": r["response"],
                 "embedding": json.loads(r["embedding"]),
                 "ts": r["ts"]} for r in rows]

    def store_semantic_cache_entry(self, prompt_hash: str, prompt: str,
                                   response: str, embedding: list):
        self.execute("""
            INSERT INTO semantic_cache (prompt_hash, prompt, response, embedding, ts)
            VALUES (?,?,?,?,?)
            ON CONFLICT(prompt_hash) DO NOTHING
        """, (prompt_hash, prompt, response,
              json.dumps(embedding, ensure_ascii=False), time.time()))

    def clear_semantic_cache(self):
        self.execute("DELETE FROM semantic_cache")

    def trim_semantic_cache(self, max_entries: int):
        """保留最近 max_entries 条。"""
        self.execute("""
            DELETE FROM semantic_cache WHERE id NOT IN (
                SELECT id FROM semantic_cache ORDER BY ts DESC LIMIT ?
            )
        """, (max_entries,))

    # ── Tool Embeddings ─────────────────────────────────────

    def load_tool_embeddings(self) -> dict:
        rows = self.query_all(
            "SELECT tool_name, tool_hash, embedding FROM tool_embeddings")
        return {r["tool_name"]: {"hash": r["tool_hash"],
                                 "embedding": json.loads(r["embedding"])}
                for r in rows}

    def upsert_tool_embedding(self, tool_name: str, tool_hash: str,
                              embedding: list, description: str = ""):
        self.execute("""
            INSERT INTO tool_embeddings (tool_name, tool_hash, embedding, description, updated_at)
            VALUES (?,?,?,?,?)
            ON CONFLICT(tool_name) DO UPDATE SET
                tool_hash=excluded.tool_hash, embedding=excluded.embedding,
                description=excluded.description, updated_at=excluded.updated_at
        """, (tool_name, tool_hash,
              json.dumps(embedding, ensure_ascii=False), description, time.time()))

    # ── Tool Executions / Stats ─────────────────────────────

    def record_tool_execution(self, exec_id: str, tool_name: str, arguments: dict,
                              status: str, result: str = None, error: str = None,
                              start_time: float = None, end_time: float = None,
                              session_id: str = None):
        duration_ms = int((end_time - start_time) * 1000) if start_time and end_time else None
        self.execute("""
            INSERT INTO tool_executions (id, session_id, tool_name, arguments, status,
                                         result, error, start_time, end_time, duration_ms)
            VALUES (?,?,?,?,?,?,?,?,?,?)
        """, (exec_id, session_id, tool_name,
              json.dumps(arguments, ensure_ascii=False),
              status, result, error, start_time, end_time, duration_ms))
        self._update_tool_stats(tool_name, status, duration_ms)

    def _update_tool_stats(self, tool_name: str, status: str, duration_ms: int):
        success = 1 if status == "success" else 0
        failed = 1 if status != "success" else 0
        self.execute("""
            INSERT INTO tool_stats (tool_name, total_calls, success_calls, failed_calls,
                                    avg_duration_ms, last_call_time, updated_at)
            VALUES (?, 1, ?, ?, ?, ?, ?)
            ON CONFLICT(tool_name) DO UPDATE SET
                total_calls=total_calls+1,
                success_calls=success_calls+?,
                failed_calls=failed_calls+?,
                last_call_time=excluded.last_call_time,
                updated_at=excluded.updated_at
        """, (tool_name, success, failed, duration_ms or 0, time.time(), time.time(),
              success, failed))

    def get_tool_stats(self) -> list:
        rows = self.query_all("SELECT * FROM tool_stats ORDER BY total_calls DESC")
        return [dict(r) for r in rows]

    # ── Attack Chain（攻击链图谱） ──────────────────────────

    def save_attack_chain_node(self, session_id: str, node_id: str,
                               node_type: str, label: str,
                               metadata: Optional[dict] = None,
                               risk_score: int = 0) -> bool:
        """保存攻击链节点（幂等：INSERT OR IGNORE）。返回 True 表示新增。"""
        meta_json = json.dumps(metadata, ensure_ascii=False) if metadata else None
        cur = self.execute(
            """INSERT OR IGNORE INTO attack_chain_nodes
               (session_id, node_id, node_type, label, metadata, risk_score, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (session_id, node_id, node_type, label, meta_json, risk_score, time.time()),
        )
        return cur is not None and cur.rowcount > 0

    def save_attack_chain_edge(self, session_id: str, source: str, target: str,
                               edge_type: str, weight: int = 1) -> bool:
        """保存攻击链边（幂等：INSERT OR IGNORE）。返回 True 表示新增。"""
        cur = self.execute(
            """INSERT OR IGNORE INTO attack_chain_edges
               (session_id, source_node_id, target_node_id, edge_type, weight, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (session_id, source, target, edge_type, weight, time.time()),
        )
        return cur is not None and cur.rowcount > 0

    def load_attack_chain(self, session_id: str) -> dict:
        """加载某 session 的完整攻击链 {nodes, edges}。"""
        node_rows = self.query_all(
            """SELECT node_id, node_type, label, metadata, risk_score
               FROM attack_chain_nodes WHERE session_id=? ORDER BY id ASC""",
            (session_id,),
        )
        edge_rows = self.query_all(
            """SELECT source_node_id, target_node_id, edge_type, weight
               FROM attack_chain_edges WHERE session_id=? ORDER BY id ASC""",
            (session_id,),
        )
        nodes = []
        for r in node_rows:
            meta = {}
            if r["metadata"]:
                try:
                    meta = json.loads(r["metadata"])
                except Exception:
                    meta = {}
            nodes.append({
                "node_id": r["node_id"],
                "node_type": r["node_type"],
                "label": r["label"],
                "metadata": meta,
                "risk_score": r["risk_score"],
            })
        edges = [{
            "source": r["source_node_id"],
            "target": r["target_node_id"],
            "edge_type": r["edge_type"],
            "weight": r["weight"],
        } for r in edge_rows]
        return {"nodes": nodes, "edges": edges}

    def delete_attack_chain(self, session_id: str):
        """手动清空某 session 的攻击链（CASCADE 删除时无需手动调）。"""
        self.execute("DELETE FROM attack_chain_edges WHERE session_id=?", (session_id,))
        self.execute("DELETE FROM attack_chain_nodes WHERE session_id=?", (session_id,))

    # ── Fact Graph（知识图谱） ──────────────────────────────

    def save_fact_graph_node(self, session_id: str, node_id: str,
                             node_type: str, category: str, label: str,
                             metadata: Optional[dict] = None) -> bool:
        """保存知识图谱节点（幂等：INSERT OR IGNORE）。返回 True 表示新增。"""
        meta_json = json.dumps(metadata, ensure_ascii=False) if metadata else None
        cur = self.execute(
            """INSERT OR IGNORE INTO fact_graph_nodes
               (session_id, node_id, node_type, category, label, metadata, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (session_id, node_id, node_type, category, label, meta_json, time.time()),
        )
        return cur is not None and cur.rowcount > 0

    def save_fact_graph_edge(self, session_id: str, source: str, target: str,
                             edge_type: str, weight: float = 1.0) -> bool:
        """保存知识图谱边（幂等：INSERT OR IGNORE）。返回 True 表示新增。"""
        cur = self.execute(
            """INSERT OR IGNORE INTO fact_graph_edges
               (session_id, source_node_id, target_node_id, edge_type, weight, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (session_id, source, target, edge_type, weight, time.time()),
        )
        return cur is not None and cur.rowcount > 0

    def load_fact_graph(self, session_id: str) -> dict:
        """加载某 session 的完整知识图谱 {nodes, edges}。"""
        node_rows = self.query_all(
            """SELECT node_id, node_type, category, label, metadata
               FROM fact_graph_nodes WHERE session_id=? ORDER BY id ASC""",
            (session_id,),
        )
        edge_rows = self.query_all(
            """SELECT source_node_id, target_node_id, edge_type, weight
               FROM fact_graph_edges WHERE session_id=? ORDER BY id ASC""",
            (session_id,),
        )
        nodes = []
        for r in node_rows:
            meta = {}
            if r["metadata"]:
                try:
                    meta = json.loads(r["metadata"])
                except Exception:
                    meta = {}
            nodes.append({
                "node_id": r["node_id"],
                "node_type": r["node_type"],
                "category": r["category"],
                "label": r["label"],
                "metadata": meta,
            })
        edges = [{
            "source": r["source_node_id"],
            "target": r["target_node_id"],
            "edge_type": r["edge_type"],
            "weight": r["weight"],
        } for r in edge_rows]
        return {"nodes": nodes, "edges": edges}

    def delete_fact_graph(self, session_id: str):
        """手动清空某 session 的知识图谱（CASCADE 删除时无需手动调）。"""
        self.execute("DELETE FROM fact_graph_edges WHERE session_id=?", (session_id,))
        self.execute("DELETE FROM fact_graph_nodes WHERE session_id=?", (session_id,))

    # ── JSON 迁移 ───────────────────────────────────────────

    def _migrate_legacy_json(self):
        """首次启动时迁移旧 JSON 文件到 SQLite。幂等。"""
        row = self.query_one(
            "SELECT value FROM schema_meta WHERE key='json_migrated'")
        if row and row[0] == "1":
            return

        migrated = []

        # 1. web_sessions.json → sessions 表
        sessions_file = _PROJECT_ROOT / "checkpoints" / "web_sessions.json"
        if sessions_file.exists():
            try:
                data = json.loads(sessions_file.read_text(encoding="utf-8"))
                with self.transaction():
                    for item in data:
                        self.upsert_session(item["id"], {
                            "problem": item.get("problem", ""),
                            "mode": item.get("mode", "ctf"),
                            "python_mode": item.get("python_mode", "local"),
                            "auto_mode": item.get("auto_mode", True),
                            "hint": item.get("hint", ""),
                            "category": item.get("category", ""),
                            "status": item.get("status", "pending"),
                            "created_at": item.get("created_at", 0.0),
                            "flag": item.get("flag"),
                            "summary": item.get("summary", ""),
                            "log_file": item.get("log_file", ""),
                        })
                migrated.append(sessions_file)
                logger.info("迁移 web_sessions.json: %d 条", len(data))
            except Exception as e:
                logger.warning("迁移 web_sessions.json 失败: %s", e)

        # 2. checkpoint_*.json → checkpoints 表
        ckpt_dir = _PROJECT_ROOT / "checkpoints"
        if ckpt_dir.exists():
            ckpt_count = 0
            for ckpt_file in ckpt_dir.glob("checkpoint_*.json"):
                if ckpt_file.name == "web_sessions.json":
                    continue
                try:
                    data = json.loads(ckpt_file.read_text(encoding="utf-8"))
                    meta = data.get("meta", {})
                    self.save_checkpoint(
                        problem_key=meta.get("problem_key", ""),
                        mode=meta.get("mode", "ctf"),
                        problem_text=meta.get("problem_text", ""),
                        step_count=meta.get("step_count", 0),
                        phase=meta.get("phase", ""),
                        summary=meta.get("summary", ""),
                        agent_state=data.get("agent_state", {}),
                        memory=data.get("memory", {}),
                    )
                    migrated.append(ckpt_file)
                    ckpt_count += 1
                except Exception as e:
                    logger.warning("迁移 %s 失败: %s", ckpt_file.name, e)
            if ckpt_count:
                logger.info("迁移 checkpoint 文件: %d 个", ckpt_count)

        # 3. semantic_cache.json → semantic_cache 表
        sem_file = _PROJECT_ROOT / "semantic_cache.json"
        if sem_file.exists():
            try:
                data = json.loads(sem_file.read_text(encoding="utf-8"))
                entries = data if isinstance(data, list) else data.get("entries", [])
                with self.transaction():
                    for entry in entries:
                        self.store_semantic_cache_entry(
                            prompt_hash=entry.get("prompt_hash", ""),
                            prompt=entry.get("prompt", ""),
                            response=entry.get("response", ""),
                            embedding=entry.get("embedding", []),
                        )
                migrated.append(sem_file)
                logger.info("迁移 semantic_cache.json: %d 条", len(entries))
            except Exception as e:
                logger.warning("迁移 semantic_cache.json 失败: %s", e)

        # 4. tool_embeddings_cache.json → tool_embeddings 表
        te_file = _PROJECT_ROOT / "tool_embeddings_cache.json"
        if te_file.exists():
            try:
                data = json.loads(te_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    with self.transaction():
                        for tool_name, cached in data.items():
                            self.upsert_tool_embedding(
                                tool_name=tool_name,
                                tool_hash=cached.get("hash", ""),
                                embedding=cached.get("embedding", []),
                            )
                    migrated.append(te_file)
                    logger.info("迁移 tool_embeddings_cache.json: %d 条", len(data))
            except Exception as e:
                logger.warning("迁移 tool_embeddings_cache.json 失败: %s", e)

        # 5. 重命名迁移后的文件
        for f in migrated:
            try:
                dest = f.with_suffix(f.suffix + ".migrated")
                f.rename(dest)
            except Exception as e:
                logger.warning("重命名 %s 失败: %s", f.name, e)

        # 6. 标记迁移完成
        self.execute(
            "INSERT OR REPLACE INTO schema_meta(key, value) VALUES('json_migrated', '1')"
        )
        if migrated:
            logger.info("JSON → SQLite 迁移完成，共 %d 个文件", len(migrated))

    # ── 关闭 ────────────────────────────────────────────────

    def close(self):
        """进程退出时调用。"""
        try:
            with self._lock:
                if self._conn:
                    self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    self._conn.close()
                    self._conn = None
        except Exception as e:
            logger.warning("关闭数据库失败: %s", e)


# ── DDL 定义 ────────────────────────────────────────────────

_ALL_DDL = [
    # sessions
    """CREATE TABLE IF NOT EXISTS sessions (
        id            TEXT PRIMARY KEY,
        problem       TEXT NOT NULL DEFAULT '',
        mode          TEXT NOT NULL DEFAULT 'ctf',
        python_mode   TEXT NOT NULL DEFAULT 'local',
        auto_mode     INTEGER NOT NULL DEFAULT 1,
        hint          TEXT NOT NULL DEFAULT '',
        category      TEXT NOT NULL DEFAULT '',
        status        TEXT NOT NULL DEFAULT 'pending',
        created_at    REAL NOT NULL,
        flag          TEXT,
        summary       TEXT NOT NULL DEFAULT '',
        log_file      TEXT NOT NULL DEFAULT '',
        updated_at    REAL NOT NULL DEFAULT 0
    )""",
    "CREATE INDEX IF NOT EXISTS idx_sessions_created_at ON sessions(created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status)",

    # session_logs
    """CREATE TABLE IF NOT EXISTS session_logs (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id    TEXT NOT NULL,
        log_time      TEXT NOT NULL,
        level         TEXT NOT NULL,
        logger_name   TEXT NOT NULL,
        message       TEXT NOT NULL,
        created_at    REAL NOT NULL,
        FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_session_logs_session ON session_logs(session_id, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_session_logs_level ON session_logs(level)",

    # checkpoints
    """CREATE TABLE IF NOT EXISTS checkpoints (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        problem_key   TEXT NOT NULL,
        mode          TEXT NOT NULL,
        problem_text  TEXT NOT NULL DEFAULT '',
        step_count    INTEGER NOT NULL DEFAULT 0,
        phase         TEXT NOT NULL DEFAULT 'unknown',
        summary       TEXT NOT NULL DEFAULT '',
        created_at    INTEGER NOT NULL,
        agent_state   TEXT NOT NULL DEFAULT '{}',
        memory        TEXT NOT NULL DEFAULT '{}',
        format_version TEXT NOT NULL DEFAULT 'v2',
        session_id    TEXT
    )""",
    "CREATE INDEX IF NOT EXISTS idx_checkpoints_key ON checkpoints(problem_key, created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_checkpoints_mode ON checkpoints(mode)",

    # token_usage
    """CREATE TABLE IF NOT EXISTS token_usage (
        id                 INTEGER PRIMARY KEY AUTOINCREMENT,
        model_id           TEXT NOT NULL,
        prompt_tokens      INTEGER NOT NULL DEFAULT 0,
        completion_tokens  INTEGER NOT NULL DEFAULT 0,
        total_tokens       INTEGER NOT NULL DEFAULT 0,
        input_price        REAL NOT NULL DEFAULT 0,
        output_price       REAL NOT NULL DEFAULT 0,
        cost               REAL NOT NULL DEFAULT 0,
        session_id         TEXT,
        recorded_at        REAL NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_token_usage_model ON token_usage(model_id)",
    "CREATE INDEX IF NOT EXISTS idx_token_usage_recorded ON token_usage(recorded_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_token_usage_session ON token_usage(session_id)",

    # tool_executions
    """CREATE TABLE IF NOT EXISTS tool_executions (
        id            TEXT PRIMARY KEY,
        session_id    TEXT,
        tool_name     TEXT NOT NULL,
        arguments     TEXT NOT NULL DEFAULT '{}',
        status        TEXT NOT NULL,
        result        TEXT,
        error         TEXT,
        start_time    REAL,
        end_time      REAL,
        duration_ms   INTEGER,
        created_at    REAL NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_tool_exec_tool ON tool_executions(tool_name)",
    "CREATE INDEX IF NOT EXISTS idx_tool_exec_session ON tool_executions(session_id)",
    "CREATE INDEX IF NOT EXISTS idx_tool_exec_status ON tool_executions(status)",

    # tool_stats
    """CREATE TABLE IF NOT EXISTS tool_stats (
        tool_name      TEXT PRIMARY KEY,
        total_calls    INTEGER NOT NULL DEFAULT 0,
        success_calls  INTEGER NOT NULL DEFAULT 0,
        failed_calls   INTEGER NOT NULL DEFAULT 0,
        avg_duration_ms REAL NOT NULL DEFAULT 0,
        last_call_time REAL,
        updated_at     REAL NOT NULL
    )""",

    # semantic_cache
    """CREATE TABLE IF NOT EXISTS semantic_cache (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        prompt_hash   TEXT NOT NULL UNIQUE,
        prompt        TEXT NOT NULL DEFAULT '',
        response      TEXT NOT NULL,
        embedding     TEXT NOT NULL,
        ts            REAL NOT NULL,
        hit_count     INTEGER NOT NULL DEFAULT 0,
        last_hit_at   REAL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_semantic_cache_ts ON semantic_cache(ts)",

    # tool_embeddings
    """CREATE TABLE IF NOT EXISTS tool_embeddings (
        tool_name    TEXT PRIMARY KEY,
        tool_hash    TEXT NOT NULL,
        embedding    TEXT NOT NULL,
        description  TEXT NOT NULL DEFAULT '',
        updated_at   REAL NOT NULL
    )""",

    # schema_meta
    """CREATE TABLE IF NOT EXISTS schema_meta (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )""",
    # attack_chain_nodes — 攻击链节点（实时确定性构建）
    """CREATE TABLE IF NOT EXISTS attack_chain_nodes (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id  TEXT NOT NULL,
        node_id     TEXT NOT NULL,
        node_type   TEXT NOT NULL,
        label       TEXT NOT NULL,
        metadata    TEXT,
        risk_score  INTEGER NOT NULL DEFAULT 0,
        created_at  REAL,
        FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE,
        UNIQUE(session_id, node_id)
    )""",
    # attack_chain_edges — 攻击链边
    """CREATE TABLE IF NOT EXISTS attack_chain_edges (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id      TEXT NOT NULL,
        source_node_id  TEXT NOT NULL,
        target_node_id  TEXT NOT NULL,
        edge_type       TEXT NOT NULL,
        weight          INTEGER NOT NULL DEFAULT 1,
        created_at      REAL,
        FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE,
        UNIQUE(session_id, source_node_id, target_node_id, edge_type)
    )""",
    # fact_graph_nodes — 知识图谱节点（事实/假设）
    """CREATE TABLE IF NOT EXISTS fact_graph_nodes (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id  TEXT NOT NULL,
        node_id     TEXT NOT NULL,
        node_type   TEXT NOT NULL,
        category    TEXT NOT NULL DEFAULT '',
        label       TEXT NOT NULL,
        metadata    TEXT,
        created_at  REAL,
        FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE,
        UNIQUE(session_id, node_id)
    )""",
    # fact_graph_edges — 知识图谱边（事实-事实/事实-假设关系）
    """CREATE TABLE IF NOT EXISTS fact_graph_edges (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id      TEXT NOT NULL,
        source_node_id  TEXT NOT NULL,
        target_node_id  TEXT NOT NULL,
        edge_type       TEXT NOT NULL,
        weight          REAL NOT NULL DEFAULT 1.0,
        created_at      REAL,
        FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE,
        UNIQUE(session_id, source_node_id, target_node_id, edge_type)
    )""",
]


def get_db() -> Database:
    """获取 Database 单例。"""
    return Database()
