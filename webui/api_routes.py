"""Additional REST API routes for the Web UI.

Organized into APIRouters for:
  - /api/kb — Knowledge Base management
  - /api/checkpoints — Checkpoint management
  - /api/writeups — Writeup viewing
  - /api/attachments — Attachment file management
  - /api/stats — Token and environment statistics
"""

import json
import logging
import os
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, HTTPException, Query, UploadFile, File

from config import get_project_root

logger = logging.getLogger(__name__)

# ═════════════════════════════════════════════════════════════════════
# Knowledge Base router
# ═════════════════════════════════════════════════════════════════════

kb_router = APIRouter(prefix="/api/kb")

_kb_instance = None
_kb_last_access = 0


def _get_kb():
    global _kb_instance, _kb_last_access
    now = time.time()
    # Re-initialize every 60s to pick up new data
    if _kb_instance is None or (now - _kb_last_access > 60):
        try:
            from rag.knowledge_base import KnowledgeBase
            _kb_instance = KnowledgeBase()
        except Exception as e:
            logger.warning("KB init failed: %s", e)
            return None
    _kb_last_access = now
    return _kb_instance


@kb_router.get("/stats")
async def kb_stats():
    """Get knowledge base collection statistics."""
    try:
        from rag.knowledge_base import KnowledgeBase
        kb = KnowledgeBase()
        count = kb._collection.count() if hasattr(kb, '_collection') and kb._collection else 0
        return {"total_entries": count, "status": "ok"}
    except Exception as e:
        return {"total_entries": 0, "status": "error", "message": str(e)}


@kb_router.get("/search")
async def kb_search(
    q: str = Query(..., min_length=1),
    n: int = Query(10, ge=1, le=50),
    hybrid: bool = Query(True),
):
    """Search the knowledge base."""
    kb = _get_kb()
    if not kb:
        raise HTTPException(status_code=503, detail="Knowledge base not available")
    try:
        results = kb.search_knowledge(q, n_results=n, hybrid=hybrid)
        return {"results": results, "count": len(results)}
    except Exception as e:
        logger.exception("KB search failed")
        raise HTTPException(status_code=500, detail=str(e))


@kb_router.post("/entries")
async def kb_add(body: dict):
    """Add an entry to the knowledge base."""
    content = body.get("content", "").strip()
    tags = body.get("tags", [])
    if not content:
        raise HTTPException(status_code=400, detail="Content is required")

    kb = _get_kb()
    if not kb:
        raise HTTPException(status_code=503, detail="Knowledge base not available")
    try:
        doc_id = kb.add_general_knowledge(content, tags=tags)
        return {"id": doc_id, "status": "added"}
    except Exception as e:
        logger.exception("KB add failed")
        raise HTTPException(status_code=500, detail=str(e))


@kb_router.get("/entries")
async def kb_list(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    type_filter: Optional[str] = Query(None, description="按 type 元数据过滤 (general/tool/...)"),
    search: Optional[str] = Query(None, description="按 content 子串过滤（不区分大小写）"),
):
    """分页浏览知识库所有条目。"""
    kb = _get_kb()
    if not kb:
        raise HTTPException(status_code=503, detail="Knowledge base not available")
    collection = getattr(kb, "_collection", None) or getattr(kb, "collection", None)
    if collection is None:
        raise HTTPException(status_code=503, detail="KB collection not initialized")

    try:
        total = collection.count()
        where = {"type": type_filter} if type_filter else None

        # 拉取所有满足过滤的 id（ChromaDB 的 get() 不直接支持 limit+offset，
        # 所以先按 type_filter 拉所有 id，再在 Python 端做分页与子串过滤）
        kwargs = {"include": ["documents", "metadatas"]}
        if where:
            kwargs["where"] = where
        raw = collection.get(**kwargs)

        ids = raw.get("ids", [])
        docs = raw.get("documents", [])
        metas = raw.get("metadatas", [])

        # 子串过滤（content）
        if search:
            needle = search.lower()
            keep = [i for i, d in enumerate(docs) if needle in (d or "").lower()]
        else:
            keep = list(range(len(docs)))

        total_filtered = len(keep)
        start = (page - 1) * page_size
        end = start + page_size
        page_idx = keep[start:end]

        items = []
        for i in page_idx:
            items.append({
                "id": ids[i],
                "content": docs[i] or "",
                "metadata": metas[i] or {},
                "content_preview": (docs[i] or "")[:160],
            })

        return {
            "items": items,
            "total": total,
            "total_filtered": total_filtered,
            "page": page,
            "page_size": page_size,
            "total_pages": (total_filtered + page_size - 1) // page_size if total_filtered else 0,
        }
    except Exception as e:
        logger.exception("KB list failed")
        raise HTTPException(status_code=500, detail=str(e))


@kb_router.get("/entries/{doc_id}")
async def kb_get(doc_id: str):
    """按 id 获取单条知识详情。"""
    kb = _get_kb()
    if not kb:
        raise HTTPException(status_code=503, detail="Knowledge base not available")
    collection = getattr(kb, "_collection", None) or getattr(kb, "collection", None)
    if collection is None:
        raise HTTPException(status_code=503, detail="KB collection not initialized")

    try:
        result = collection.get(ids=[doc_id], include=["documents", "metadatas"])
        if not result or not result.get("ids"):
            raise HTTPException(status_code=404, detail="Entry not found")
        return {
            "id": result["ids"][0],
            "content": (result.get("documents") or [""])[0] or "",
            "metadata": (result.get("metadatas") or [{}])[0] or {},
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("KB get failed")
        raise HTTPException(status_code=500, detail=str(e))


@kb_router.delete("/entries/{doc_id}")
async def kb_delete(doc_id: str):
    """按 id 删除单条知识。"""
    kb = _get_kb()
    if not kb:
        raise HTTPException(status_code=503, detail="Knowledge base not available")
    collection = getattr(kb, "_collection", None) or getattr(kb, "collection", None)
    if collection is None:
        raise HTTPException(status_code=503, detail="KB collection not initialized")

    try:
        # 先确认存在
        existing = collection.get(ids=[doc_id], include=[])
        if not existing or not existing.get("ids"):
            raise HTTPException(status_code=404, detail="Entry not found")
        collection.delete(ids=[doc_id])
        logger.info("KB entry deleted: %s", doc_id)
        return {"status": "deleted", "id": doc_id}
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("KB delete failed")
        raise HTTPException(status_code=500, detail=str(e))


@kb_router.put("/entries/{doc_id}")
async def kb_update(doc_id: str, body: dict):
    """更新单条知识（content/tags）。注意：会重新生成 embedding。"""
    kb = _get_kb()
    if not kb:
        raise HTTPException(status_code=503, detail="Knowledge base not available")
    collection = getattr(kb, "_collection", None) or getattr(kb, "collection", None)
    if collection is None:
        raise HTTPException(status_code=503, detail="KB collection not initialized")

    new_content = body.get("content", "").strip()
    new_tags = body.get("tags", None)
    if not new_content:
        raise HTTPException(status_code=400, detail="Content is required")

    try:
        # 拉取旧元数据，保留原 type/timestamp 等字段
        existing = collection.get(ids=[doc_id], include=["metadatas"])
        if not existing or not existing.get("ids"):
            raise HTTPException(status_code=404, detail="Entry not found")
        old_meta = (existing.get("metadatas") or [{}])[0] or {}

        # 重新生成 embedding
        new_emb = kb.get_embeddings([new_content])
        if not new_emb or len(new_emb) != 1:
            raise HTTPException(status_code=500, detail="Embedding generation failed")

        merged_meta = dict(old_meta)
        if new_tags is not None:
            merged_meta["tags"] = ",".join(new_tags) if isinstance(new_tags, list) else str(new_tags)
        merged_meta["updated_at"] = datetime.now().isoformat()

        collection.update(
            ids=[doc_id],
            documents=[new_content],
            embeddings=new_emb,
            metadatas=[merged_meta],
        )
        logger.info("KB entry updated: %s", doc_id)
        return {"status": "updated", "id": doc_id}
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("KB update failed")
        raise HTTPException(status_code=500, detail=str(e))


# ═════════════════════════════════════════════════════════════════════
# Checkpoint router
# ═════════════════════════════════════════════════════════════════════

checkpoint_router = APIRouter(prefix="/api/checkpoints")


def _parse_checkpoint_ref(ref: str) -> Optional[int]:
    """解析 checkpoint 标识符 `cp_{id}` 或纯数字 id，返回 int 或 None。

    替代旧的 _is_safe_checkpoint_filename —— DB 方案下不再需要路径穿越防护，
    只需校验 `cp_` 前缀 + 数字 id 格式。
    """
    if not ref:
        return None
    ref = ref.strip()
    if ref.startswith("cp_"):
        ref = ref[3:]
    try:
        return int(ref)
    except (ValueError, TypeError):
        return None


@checkpoint_router.get("")
async def list_checkpoints():
    """List all available checkpoints."""
    try:
        from agent.checkpoint import CheckpointManager
        checkpoints = CheckpointManager.list_checkpoints()
        return {"checkpoints": checkpoints}
    except Exception as e:
        logger.exception("Failed to list checkpoints")
        return {"checkpoints": [], "error": str(e)}


@checkpoint_router.get("/{filename}")
async def get_checkpoint(filename: str):
    """获取 checkpoint 详情（meta + 攻击面摘要 + 步骤摘要）。

    filename 参数为 `cp_{id}` 格式，由前端透明传递。
    """
    cp_id = _parse_checkpoint_ref(filename)
    if cp_id is None:
        raise HTTPException(status_code=400, detail="Invalid checkpoint ref")

    try:
        from agent.checkpoint import CheckpointManager
        data = CheckpointManager.load_by_id(cp_id)
        if not data:
            raise HTTPException(status_code=404, detail="Checkpoint not found")

        meta = data.get("meta", {})
        agent_state = data.get("agent_state", {})
        memory = data.get("memory", {})
        # size 字段用序列化字节数估算（前端仅用于显示）
        size = len(json.dumps(data, ensure_ascii=False).encode("utf-8"))
        return {
            "filename": f"cp_{cp_id}",
            "meta": meta,
            "size": size,
            "agent_state": {
                "step_count": agent_state.get("step_count", 0),
                "current_phase": agent_state.get("current_phase", ""),
                "findings_count": agent_state.get("findings_count", 0),
                "targets_count": agent_state.get("targets_count", 0),
                "credentials_count": len(agent_state.get("credentials_found", [])),
            },
            "memory": {
                "history_count": len(memory.get("history", [])),
                "journal_count": len(memory.get("journal_entries", [])),
            },
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Failed to read checkpoint")
        raise HTTPException(status_code=500, detail=str(e))


@checkpoint_router.delete("/{filename}")
async def delete_checkpoint(filename: str):
    """删除单个 checkpoint（DB 删除自然幂等）。"""
    cp_id = _parse_checkpoint_ref(filename)
    if cp_id is None:
        raise HTTPException(status_code=400, detail="Invalid checkpoint ref")

    try:
        from agent.checkpoint import CheckpointManager
        CheckpointManager.remove(f"cp_{cp_id}")
        logger.info("Checkpoint deleted via Web UI: cp_%d", cp_id)
        return {"status": "deleted", "filename": f"cp_{cp_id}"}
    except Exception as e:
        logger.exception("Failed to delete checkpoint")
        raise HTTPException(status_code=500, detail=str(e))


@checkpoint_router.post("/{filename}/restore")
async def restore_checkpoint(filename: str, body: dict = None):
    """标记指定 checkpoint 为下次启动恢复目标。

    实际恢复由 _handle_start 在创建会话时通过
    `db.consume_session_restore(session_id)` 读取 cp_id，再调
    `CheckpointManager.load_by_id(cp_id)` 注入 agent。

    行为：
      - 在 schema_meta 表写入 `restore:{session_id}` = cp_id 标记
      - 返回 session_id 与 checkpoint meta，前端可用此信息创建新会话
    """
    cp_id = _parse_checkpoint_ref(filename)
    if cp_id is None:
        raise HTTPException(status_code=400, detail="Invalid checkpoint ref")

    # 先校验 checkpoint 存在
    try:
        from agent.checkpoint import CheckpointManager
        data = CheckpointManager.load_by_id(cp_id)
        if not data:
            raise HTTPException(status_code=404, detail="Checkpoint not found")
        meta = data.get("meta", {})
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Failed to load checkpoint for restore")
        raise HTTPException(status_code=500, detail=str(e))

    session_id = (body or {}).get("session_id", "").strip()
    if not session_id:
        # 没传则生成一个，便于前端创建关联会话
        import uuid
        session_id = uuid.uuid4().hex[:12]

    try:
        from utils.database import get_db
        get_db().mark_session_restore(session_id, cp_id)
        logger.info("Checkpoint cp_%d 已为 session %s 标记为恢复目标",
                    cp_id, session_id)
        return {
            "status": "marked",
            "session_id": session_id,
            "checkpoint_file": f"cp_{cp_id}",
            "meta": meta,
        }
    except Exception as e:
        logger.exception("Failed to mark checkpoint for restore")
        raise HTTPException(status_code=500, detail=str(e))


# ═════════════════════════════════════════════════════════════════════
# Writeup router
# ═════════════════════════════════════════════════════════════════════

writeup_router = APIRouter(prefix="/api/writeups")

WRITEUP_DIR = Path(get_project_root()) / "writeups"
REPORT_DIR = Path(get_project_root()) / "reports"


def _scan_dir(directory: Path, file_type: str) -> list:
    """Scan a directory for .md and .json files with type label."""
    if not directory.exists():
        return []
    entries = []
    for f in sorted(directory.iterdir(), key=os.path.getmtime, reverse=True):
        if f.suffix in (".md", ".json"):
            stat = f.stat()
            entries.append({
                "filename": f.name,
                "size": stat.st_size,
                "modified": datetime.fromtimestamp(stat.st_mtime).isoformat(),
                "ext": f.suffix,
                "type": file_type,
            })
    return entries


@writeup_router.get("")
async def list_writeups():
    """List all generated writeups and pentest reports."""
    try:
        writeups = _scan_dir(WRITEUP_DIR, "writeup")
        reports = _scan_dir(REPORT_DIR, "report")
        entries = writeups + reports
        # Sort by modified time descending
        entries.sort(key=lambda e: e["modified"], reverse=True)
        return {"writeups": entries}
    except Exception as e:
        logger.exception("Failed to list writeups")
        return {"writeups": [], "error": str(e)}


@writeup_router.get("/{filename:path}")
async def get_writeup(filename: str):
    """Get a writeup or report file content.

    Searches writeups/ first, then reports/.
    """
    # Security: prevent path traversal in both dirs
    for base_dir in (WRITEUP_DIR, REPORT_DIR):
        safe_path = (base_dir / filename).resolve()
        if str(safe_path).startswith(str(base_dir.resolve())) and safe_path.exists() and safe_path.is_file():
            try:
                content = safe_path.read_text(encoding="utf-8")
                return {"filename": filename, "content": content}
            except Exception as e:
                raise HTTPException(status_code=500, detail=str(e))
    raise HTTPException(status_code=404, detail="File not found")


# ═════════════════════════════════════════════════════════════════════
# Attachments router
# ═════════════════════════════════════════════════════════════════════

attachments_router = APIRouter(prefix="/api/attachments")

ATTACHMENTS_DIR = Path(get_project_root()) / "attachments"
MAX_ATTACHMENT_SIZE = 50 * 1024 * 1024  # 50 MB


@attachments_router.get("")
async def list_attachments():
    """List all uploaded attachment files."""
    try:
        if not ATTACHMENTS_DIR.exists():
            return {"attachments": []}
        entries = []
        for f in sorted(ATTACHMENTS_DIR.iterdir(), key=os.path.getmtime, reverse=True):
            if f.is_file():
                stat = f.stat()
                entries.append({
                    "filename": f.name,
                    "size": stat.st_size,
                    "modified": datetime.fromtimestamp(stat.st_mtime).isoformat(),
                })
        return {"attachments": entries}
    except Exception as e:
        logger.exception("Failed to list attachments")
        return {"attachments": [], "error": str(e)}


@attachments_router.post("")
async def upload_attachment(file: UploadFile = File(...)):
    """Upload a file to attachments/ directory (multipart/form-data)."""
    if not file or not file.filename:
        raise HTTPException(status_code=400, detail="No file provided")

    filename = Path(file.filename).name  # sanitize
    if not filename:
        raise HTTPException(status_code=400, detail="Invalid filename")

    ATTACHMENTS_DIR.mkdir(parents=True, exist_ok=True)
    dest = ATTACHMENTS_DIR / filename

    # Avoid overwriting: append number if exists
    counter = 1
    while dest.exists():
        stem = Path(filename).stem
        suffix = Path(filename).suffix
        dest = ATTACHMENTS_DIR / f"{stem}_{counter}{suffix}"
        counter += 1

    try:
        content = await file.read()
        if len(content) > MAX_ATTACHMENT_SIZE:
            raise HTTPException(status_code=413,
                                detail=f"文件过大，最大 {MAX_ATTACHMENT_SIZE // (1024 * 1024)}MB")
        dest.write_bytes(content)
        logger.info("Attachment uploaded: %s (%d bytes)", dest.name, len(content))
        return {"filename": dest.name, "size": len(content), "status": "uploaded"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@attachments_router.get("/{filename:path}")
async def get_attachment(filename: str):
    """Download an attachment file."""
    safe_path = (ATTACHMENTS_DIR / filename).resolve()
    if not str(safe_path).startswith(str(ATTACHMENTS_DIR.resolve())):
        raise HTTPException(status_code=400, detail="Invalid path")
    if not safe_path.exists() or not safe_path.is_file():
        raise HTTPException(status_code=404, detail="File not found")

    from fastapi.responses import FileResponse
    return FileResponse(str(safe_path), filename=filename)


@attachments_router.delete("/{filename:path}")
async def delete_attachment(filename: str):
    """Delete an attachment file."""
    safe_path = (ATTACHMENTS_DIR / filename).resolve()
    if not str(safe_path).startswith(str(ATTACHMENTS_DIR.resolve())):
        raise HTTPException(status_code=400, detail="Invalid path")
    if not safe_path.exists() or not safe_path.is_file():
        raise HTTPException(status_code=404, detail="File not found")

    try:
        safe_path.unlink()
        logger.info("Attachment deleted: %s", filename)
        return {"status": "deleted", "filename": filename}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ═════════════════════════════════════════════════════════════════════
# Token statistics router
# ═════════════════════════════════════════════════════════════════════

stats_router = APIRouter(prefix="/api/stats")


@stats_router.get("/tokens")
async def token_stats():
    """Get current LLM token usage and cost statistics."""
    try:
        from utils.token_tracker import get_token_tracker
        tracker = get_token_tracker()
        snap = tracker.snapshot()
        return snap
    except Exception as e:
        logger.warning("Token stats unavailable: %s", e)
        return {
            "total_tokens": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "call_count": 0,
            "cost": 0.0,
            "elapsed_s": 0.0,
        }


@stats_router.post("/tokens/reset")
async def reset_token_stats():
    """Reset token tracker."""
    try:
        from utils.token_tracker import get_token_tracker
        get_token_tracker().reset()
        return {"status": "reset"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ═════════════════════════════════════════════════════════════════════
# Diagnostics router (LLM / MCP health check)
# ═════════════════════════════════════════════════════════════════════

diag_router = APIRouter(prefix="/api/diagnostics")


@diag_router.get("/llm")
async def diag_llm(timeout: int = Query(15, ge=1, le=60)):
    """测试 config.json 中所有 LLM 端点（completions + embedding）。"""
    try:
        from utils.diagnostics import test_llm_endpoints
        results = test_llm_endpoints(timeout=timeout)
        return {"results": results, "count": len(results)}
    except Exception as e:
        logger.exception("Diag LLM failed")
        raise HTTPException(status_code=500, detail=str(e))


@diag_router.get("/mcp")
async def diag_mcp(timeout: int = Query(15, ge=1, le=60)):
    """测试 config.json 中所有 MCP 服务。空列表表示未配置。"""
    try:
        from utils.diagnostics import test_mcp_servers
        results = test_mcp_servers(timeout=timeout)
        return {"results": results, "count": len(results)}
    except Exception as e:
        logger.exception("Diag MCP failed")
        raise HTTPException(status_code=500, detail=str(e))


@diag_router.get("/all")
async def diag_all(
    timeout: int = Query(15, ge=1, le=60),
    skip_mcp: bool = Query(False),
):
    """一次性返回所有诊断结果（LLM + MCP）。"""
    try:
        from utils.diagnostics import run_all_diagnostics
        return run_all_diagnostics(timeout=timeout, skip_mcp=skip_mcp)
    except Exception as e:
        logger.exception("Diag all failed")
        raise HTTPException(status_code=500, detail=str(e))


# ═════════════════════════════════════════════════════════════════════
# Attack Chain router — 攻击链图谱
# ═════════════════════════════════════════════════════════════════════

chain_router = APIRouter(prefix="/api/sessions")


@chain_router.get("/{session_id}/attack-chain")
async def get_attack_chain(session_id: str):
    """返回该 session 的完整攻击链 {nodes, edges}。

    前端切换到「攻击链」标签页时调用此端点全量加载历史节点/边，
    之后通过 WS 增量推送（attack_chain_node / attack_chain_edge）实时更新。
    """
    try:
        from utils.database import get_db
        return get_db().load_attack_chain(session_id)
    except Exception as e:
        logger.exception("Failed to load attack chain for %s", session_id)
        return {"nodes": [], "edges": []}


# ═════════════════════════════════════════════════════════════════════
# Fact Graph router — 知识图谱（事实-假设关系图）
# ═════════════════════════════════════════════════════════════════════

fact_graph_router = APIRouter(prefix="/api/sessions")


@fact_graph_router.get("/{session_id}/fact-graph")
async def get_fact_graph(session_id: str):
    """返回该 session 的完整知识图谱 {nodes, edges}。

    前端切换到「知识图谱」标签页时调用此端点全量加载历史节点/边，
    之后通过 WS 增量推送（fact_graph_node / fact_graph_edge）实时更新。
    """
    try:
        from utils.database import get_db
        return get_db().load_fact_graph(session_id)
    except Exception as e:
        logger.exception("Failed to load fact graph for %s", session_id)
        return {"nodes": [], "edges": []}
