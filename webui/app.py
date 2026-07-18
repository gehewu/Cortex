"""FastAPI Web UI for Cortex.

Provides:
  - REST API for session CRUD
  - WebSocket endpoint for real-time agent streaming
  - Static file serving for the Vue 3 frontend

Usage:
    python -m uvicorn webui.app:app --host 0.0.0.0 --port 8001
    # then open http://localhost:8001
    # or: python -m webui.app
    # or: WEBUI_PORT=8080 python -m webui.app
"""

import asyncio
import json
import logging
import os
import threading
import time
import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.status import HTTP_429_TOO_MANY_REQUESTS, HTTP_401_UNAUTHORIZED

from config import Config
from agent.multi_agent_workflow import MultiAgentWorkflow
from ctf_tool.flag_detector import detect_flag

from .log_handler import WebSocketLogHandler
from .schemas import SessionStatus
from .web_interface import WebSocketUserInterface
from .ws_manager import WebSocketManager
from .api_routes import kb_router, checkpoint_router, writeup_router, attachments_router, stats_router, diag_router, chain_router, fact_graph_router

logger = logging.getLogger(__name__)

# ── Module-level state ──────────────────────────────────────────────

_sessions: dict[str, dict] = {}
_sessions_lock = threading.Lock()
_ws_manager = WebSocketManager()
_log = logging.getLogger(__name__)

# ── Rate limiter ────────────────────────────────────────────────────

_rate_limit: dict[str, list[float]] = defaultdict(list)
_rate_limit_lock = threading.Lock()
_RATE_LIMIT_WINDOW = 60       # seconds
_RATE_LIMIT_MAX = 120         # max requests per window per IP
# 估算基准：前端 /api/stats/tokens 每 3s 轮询一次 (20/min)，
# 加上 session runtime、checkpoints 等正常操作，120/min 留有充足余量。

# Watchdog：会话无进度超时（秒）。可通过环境变量 WEBUI_WATCHDOG_TIMEOUT 覆盖。
# 默认 180s，兼顾 ToT/MCTS 等长 LLM 调用场景（单次推理可能 >60s 且无日志输出）。
_WATCHDOG_TIMEOUT = int(os.environ.get("WEBUI_WATCHDOG_TIMEOUT", "180"))


def _check_rate_limit(ip: str) -> bool:
    now = time.time()
    window_start = now - _RATE_LIMIT_WINDOW
    with _rate_limit_lock:
        timestamps = _rate_limit[ip]
        _rate_limit[ip] = [t for t in timestamps if t > window_start]
        if len(_rate_limit[ip]) >= _RATE_LIMIT_MAX:
            return False
        _rate_limit[ip].append(now)
    return True


# ── Authentication ──────────────────────────────────────────────────

_API_KEY = os.environ.get("WEBUI_API_KEY", "")
if not _API_KEY:
    _log.warning("[警告] WEBUI_API_KEY 未设置，Web UI 无认证保护。建议设置环境变量 WEBUI_API_KEY=<随机字符串>")


# ── Session persistence (SQLite) ────────────────────────────────────


def _persist_session(sid: str):
    """Persist a single session's metadata to SQLite.

    单 session 粒度持久化（替代旧的全量 _save_sessions），避免多 session
    并发时每次都重写整个 web_sessions.json。
    """
    try:
        with _sessions_lock:
            s = _sessions.get(sid)
            if not s:
                return
            fields = {
                "problem": s["problem"][:2000],
                "mode": s["mode"],
                "auto_mode": s.get("auto_mode", True),
                "hint": s.get("hint", ""),
                "category": s.get("category", ""),
                "status": s["status"].value,
                "created_at": s["created_at"],
                "flag": s["flag"],
                "summary": s["summary"],
                "log_file": s.get("log_file", ""),
            }
        from utils.database import get_db
        get_db().upsert_session(sid, fields)
    except Exception as e:
        _log.warning("Failed to persist session %s: %s", sid, e)


def _load_sessions():
    """Load all sessions from SQLite on startup, prefilling in-memory log_entries
    from session_logs table so history survives restarts.
    """
    try:
        from utils.database import get_db
        db = get_db()
        rows = db.load_all_sessions()
        with _sessions_lock:
            for row in rows:
                sid = row["id"]
                # 启动时从 DB 预填 log_entries，保证重启后历史日志可见
                try:
                    log_entries = db.load_session_logs(sid)
                except Exception:
                    log_entries = []
                _sessions[sid] = {
                    "id": sid,
                    "problem": row.get("problem", ""),
                    "mode": row.get("mode", "ctf"),
                    "auto_mode": bool(row.get("auto_mode", 1)),
                    "hint": row.get("hint", ""),
                    "category": row.get("category", ""),
                    "status": SessionStatus(row.get("status", "pending")),
                    "created_at": row.get("created_at", 0.0),
                    "flag": row.get("flag"),
                    "summary": row.get("summary", ""),
                    "log_file": row.get("log_file", ""),
                    "interface": None,
                    "thread": None,
                    "log_handler": None,
                    "stop_event": threading.Event(),
                    "log_entries": log_entries,
                    "log_lock": threading.Lock(),
                    "token_baseline": None,
                }
        _log.info("Loaded %d sessions from SQLite", len(rows))
    except Exception as e:
        _log.warning("Failed to load sessions from SQLite: %s", e)


# ── Auth middleware ─────────────────────────────────────────────────


class AuthMiddleware(BaseHTTPMiddleware):
    """Optional API key authentication via X-API-Key header."""

    async def dispatch(self, request: Request, call_next):
        if _API_KEY:
            # Skip auth for static files, WebSocket (auth via query param instead)
            path = request.url.path
            if not path.startswith("/api/"):
                return await call_next(request)

            api_key = request.headers.get("x-api-key", "")
            if api_key != _API_KEY:
                return JSONResponse(
                    status_code=HTTP_401_UNAUTHORIZED,
                    content={"detail": "Invalid or missing API key"},
                )
        return await call_next(request)


# ── Rate-limit middleware (REST only) ────────────────────────────────


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Simple in-memory rate limiter per IP for REST endpoints."""

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if path.startswith("/api/"):
            ip = request.client.host if request.client else "unknown"
            if not _check_rate_limit(ip):
                return JSONResponse(
                    status_code=HTTP_429_TOO_MANY_REQUESTS,
                    content={"detail": "Rate limit exceeded, try again later"},
                )
        return await call_next(request)


# ── FastAPI application ─────────────────────────────────────────────

app = FastAPI(title="Cortex Web UI")

# CORS — determine allowed origins from env or dev defaults
_cors_origins_env = os.environ.get("CORS_ORIGINS", "")
if _cors_origins_env:
    allow_origins = [o.strip() for o in _cors_origins_env.split(",")]
    if "*" in allow_origins:
        _log.warning("CORS_ORIGINS 包含通配符 *, 建议明确指定允许的来源以策安全")
else:
    allow_origins = ["http://localhost:5173", "http://localhost:8001"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allow_origins,
    allow_credentials=True,
    # 明确列出 API 使用的方法，防止 allow_methods=["*"] + credentials 的已知风险
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

# Custom middlewares (order: auth runs first, then rate-limit, then CORS)
app.add_middleware(AuthMiddleware)
app.add_middleware(RateLimitMiddleware)

# Load persisted sessions on startup
_load_sessions()

# Include additional API routers
app.include_router(kb_router)
app.include_router(checkpoint_router)
app.include_router(writeup_router)
app.include_router(attachments_router)
app.include_router(stats_router)
app.include_router(diag_router)
app.include_router(chain_router)
app.include_router(fact_graph_router)

# ═════════════════════════════════════════════════════════════════════
# REST API
# ═════════════════════════════════════════════════════════════════════


@app.post("/api/sessions")
async def create_session(body: dict):
    """Create a new solve session.

    Body:
      - problem: 题目描述
      - mode: ctf | pentest
      - auto_mode: True=自动 / False=手动（Agent 自主 vs 每步确认）
    """
    session_id = uuid.uuid4().hex[:12]
    now = time.time()
    auto_mode = bool(body.get("auto_mode", True))

    with _sessions_lock:
        _sessions[session_id] = {
            "id": session_id,
            "problem": body.get("problem", ""),
            "mode": body.get("mode", "ctf"),
            "auto_mode": auto_mode,
            "hint": body.get("hint", ""),
            "category": body.get("category", ""),
            "status": SessionStatus.PENDING,
            "created_at": now,
            "flag": None,
            "summary": "",
            "log_file": "",
            "interface": None,
            "thread": None,
            "log_handler": None,
            "stop_event": threading.Event(),
            "log_entries": [],
            "log_lock": threading.Lock(),
            "token_baseline": None,
        }
    _persist_session(session_id)
    return {"session_id": session_id}


@app.get("/api/sessions")
async def list_sessions():
    """List all sessions with status."""
    result = []
    with _sessions_lock:
        for s in _sessions.values():
            result.append({
                "id": s["id"],
                "status": s["status"].value,
                "created_at": s["created_at"],
                "has_flag": bool(s["flag"]),
                # 侧栏预览用：截断 80 字符，避免响应体过大
                "problem": (s.get("problem", "") or "")[:80],
                "mode": s.get("mode", "ctf"),
            })
    result.sort(key=lambda x: x["created_at"], reverse=True)
    return result


@app.get("/api/sessions/{session_id}")
async def get_session(session_id: str):
    """Get session details."""
    with _sessions_lock:
        s = _sessions.get(session_id)
        if not s:
            raise HTTPException(status_code=404, detail="Session not found")
        return {
            "id": s["id"],
            "problem": s["problem"][:500],
            "mode": s["mode"],
            "auto_mode": s.get("auto_mode", True),
            "hint": s.get("hint", ""),
            "category": s.get("category", ""),
            "status": s["status"].value,
            "created_at": s["created_at"],
            "flag": s["flag"] or "",
            "summary": s["summary"],
            "log_file": s.get("log_file", ""),
        }


@app.get("/api/sessions/{session_id}/logs")
async def get_session_logs(session_id: str):
    """Get captured log entries for a session.

    读内存优先（运行时实时数据），若内存为空则回退到 DB（重启后场景）。
    """
    with _sessions_lock:
        s = _sessions.get(session_id)
        if not s:
            raise HTTPException(status_code=404, detail="Session not found")
        with s.get("log_lock", threading.Lock()):
            entries = list(s.get("log_entries", []))
    if entries:
        return {"entries": entries}
    # 内存为空（如重启后未启动 session），从 DB 读取历史日志
    try:
        from utils.database import get_db
        return {"entries": get_db().load_session_logs(session_id)}
    except Exception as e:
        _log.warning("Failed to load session logs from DB: %s", e)
        return {"entries": []}


@app.get("/api/sessions/{session_id}/runtime")
async def get_session_runtime(session_id: str):
    """获取会话的运行时状态（熔断/验证/凭据/成本/僵局），

    与新升级功能衔接:
      - LLM 调用熔断 / 成本熔断
      - 漏洞验证闭环
      - 凭据自动跟踪
      - 6 维僵局检测
      - 多 Agent 编排状态

    此端点被 RuntimeStatus 前端组件每 5s 轮询一次，必须保证：
      1) 后台 agent 线程在并发修改状态时不能因此抛 5xx
      2) 即便读取失败，也要返回结构完整的"空状态"占位
    """
    empty = {
        "status": "unknown",
        "llm_breaker": {"count": 0, "max": 3, "triggered": False},
        "cost_breaker": {"current": 0.0, "budget": 0.0, "triggered": False, "ratio": 0.0},
        "verification": None,
        "credentials": [],
        "stuck": {"counter": 0, "max": 3, "triggered": False, "dimension": 0},
        "multi_agent": {"enabled": False, "rounds_completed": 0, "active": []},
    }

    try:
        with _sessions_lock:
            s = _sessions.get(session_id)
            if not s:
                raise HTTPException(status_code=404, detail="Session not found")
            session_status = s["status"].value
            interface = s.get("interface")
            agent = getattr(interface, "_agent_ref", None) if interface else None

        runtime = dict(empty)
        runtime["status"] = session_status

        if agent is None:
            return runtime

        # ── 后续每段独立 try，单点失败不影响整体 ──
        try:
            runtime["llm_breaker"] = {
                "count": int(getattr(agent, "_llm_failure_count", 0) or 0),
                "max": int(getattr(agent, "_max_llm_failures", 3) or 3),
                "triggered": bool(getattr(agent, "_cost_breaker_triggered", False))
                              and False,  # 占位，下面专门填 llm 触发标志
            }
        except Exception:
            pass
        try:
            runtime["llm_breaker"]["triggered"] = bool(
                runtime["llm_breaker"]["count"] >= runtime["llm_breaker"]["max"]
            )
        except Exception:
            pass

        try:
            budget_raw = (getattr(agent, "_max_solve_cost_usd", 0)
                          or getattr(agent, "_max_cost_usd", 0) or 0)
            budget = float(budget_raw)
            try:
                from utils.token_tracker import get_token_tracker
                global_cost = float(get_token_tracker().snapshot().get("cost", 0.0) or 0.0)
                # 减去会话启动时的基线，得到 per-session 增量成本
                baseline_cost = 0.0
                baseline = s.get("token_baseline")
                if isinstance(baseline, dict):
                    baseline_cost = float(baseline.get("cost", 0.0) or 0.0)
                current = max(0.0, global_cost - baseline_cost)
            except Exception:
                current = 0.0
            triggered = bool(getattr(agent, "_cost_breaker_triggered", False))
            runtime["cost_breaker"] = {
                "current": round(current, 4),
                "budget": round(budget, 2),
                "triggered": triggered,
                "ratio": round(current / budget, 2) if budget > 0 else 0.0,
            }
        except Exception:
            pass

        try:
            pending = getattr(agent, "_pending_verification", None)
            # 必须先确认是 dict，否则 .get 会 AttributeError
            if isinstance(pending, dict):
                runtime["verification"] = {
                    "vuln_type": str(pending.get("type", "") or ""),
                    "target": str(pending.get("target", "") or ""),
                    "attempts": int(pending.get("attempts", 0) or 0),
                    "description": str(pending.get("description", "") or ""),
                }
        except Exception:
            pass

        try:
            attack_surface = getattr(agent, "attack_surface", None)
            creds = getattr(attack_surface, "credentials_found", None) if attack_surface else None
            if isinstance(creds, list):
                # 拷贝 + 过滤不可序列化项，避免 JSON 编码失败
                safe_creds = []
                for c in creds:
                    if isinstance(c, dict):
                        safe_creds.append({
                            "source": str(c.get("source", "")),
                            "type": str(c.get("type", "")),
                            "value": str(c.get("value", "")),
                            "target": str(c.get("target", "")),
                        })
                runtime["credentials"] = safe_creds
        except Exception:
            pass

        try:
            counter = int(getattr(agent, "_stuck_counter", 0) or 0)
            mx = int(getattr(agent, "_max_stuck_steps", 3) or 3)
            dim = int(getattr(agent, "_stuck_dimension", 0) or 0)
            runtime["stuck"] = {
                "counter": counter,
                "max": mx,
                "triggered": counter >= mx,
                "dimension": dim,
            }
        except Exception:
            pass

        try:
            if hasattr(agent, "_round_count"):
                active = getattr(agent, "_active_agents", []) or []
                if not isinstance(active, list):
                    active = []
                runtime["multi_agent"] = {
                    "enabled": True,
                    "rounds_completed": int(getattr(agent, "_round_count", 0) or 0),
                    "active": [str(a) for a in active],
                }
        except Exception:
            pass

        return runtime
    except HTTPException:
        raise
    except Exception as e:
        # 任何未预期的错误，都退化为空状态，不打 500
        _log.warning("runtime endpoint degraded for session %s: %s", session_id, e)
        empty["status"] = "degraded"
        return empty


@app.delete("/api/sessions/{session_id}")
async def delete_session(session_id: str):
    """Delete a session. Stops any running background thread first."""
    with _sessions_lock:
        s = _sessions.get(session_id)
        if not s:
            raise HTTPException(status_code=404, detail="Session not found")
        # 先停止运行中的后台线程，避免删除后线程继续烧 token / 资源泄漏
        if s.get("thread") and s["thread"].is_alive():
            s["stop_event"].set()
            s["status"] = SessionStatus.CANCELLED
        _sessions.pop(session_id, None)
    # 从 DB 删除（CASCADE 自动清掉 session_logs）
    try:
        from utils.database import get_db
        get_db().delete_session(session_id)
    except Exception as e:
        _log.warning("Failed to delete session %s from DB: %s", session_id, e)
    return {"deleted": session_id}


# ═════════════════════════════════════════════════════════════════════
# WebSocket endpoint
# ═════════════════════════════════════════════════════════════════════


@app.websocket("/ws/session/{session_id}")
async def ws_endpoint(ws: WebSocket, session_id: str):
    """Real-time session communication channel.

    Server → Client messages:
      think / log / decision_request / flag / done / error / status

    Client → Server messages:
      start  — begin solving (problem, mode, hint, category)
      stop   — cancel solving
      decision — respond to a decision request

    Authentication: when WEBUI_API_KEY is set, the client must pass it
    via the `?token=<API_KEY>` query parameter. REST endpoints use the
    `X-API-Key` header, but the WebSocket protocol cannot send custom
    headers in the browser, so we use a query string instead.
    """
    # Auth check: enforce early (before any other state mutation)
    if _API_KEY:
        token = ws.query_params.get("token", "")
        if not token or token != _API_KEY:
            # accept() then close() — sending close on a non-accepted
            # socket is "invalid state" in newer FastAPI/starlette.
            await ws.accept()
            await ws.close(code=4401, reason="Invalid or missing token")
            return

    with _sessions_lock:
        session_exists = session_id in _sessions
    if not session_exists:
        await ws.accept()
        await ws.close(code=4004, reason="Session not found")
        return

    await _ws_manager.connect(session_id, ws)
    _log.info("WS connected for session %s", session_id)

    try:
        while True:
            raw = await ws.receive_json()
            msg_type = raw.get("type", "")

            if msg_type == "start":
                await _handle_start(session_id, raw)
            elif msg_type == "stop":
                await _handle_stop(session_id, raw)
            elif msg_type in ("decision", "text"):
                # `decision` carries a choice (from choose/confirm), `text`
                # carries free-form text (from prompt_text). Both share the
                # same resolve_decision path on the user-interface side.
                await _handle_decision(session_id, raw)
            else:
                _log.warning("Unknown WS message type: %s", msg_type)

    except WebSocketDisconnect:
        _log.info("WS disconnected for session %s", session_id)
    except Exception as e:
        _log.exception("WS error for session %s: %s", session_id, e)
    finally:
        _ws_manager.disconnect(session_id, ws)


# ── WS message handlers ─────────────────────────────────────────────


async def _handle_start(session_id: str, data: dict):
    """Start solving in a background thread."""
    # ── 原子化: 在锁内执行"防重复启动"检查和状态重置 ──
    with _sessions_lock:
        session = _sessions.get(session_id)
        if not session:
            await _ws_manager.broadcast(session_id, {
                "type": "error",
                "code": "not_found",
                "message": "Session not found",
            })
            return

        # Prevent double-start
        if session["thread"] and session["thread"].is_alive():
            await _ws_manager.broadcast(session_id, {
                "type": "error",
                "code": "already_running",
                "message": "Session is already running",
            })
            return

        # Reset state atomically before releasing lock — prevents REST
        # endpoints from reading a half-reset state mid-setup.
        session["stop_event"] = threading.Event()
        session["status"] = SessionStatus.RUNNING
        session["flag"] = None
        session["summary"] = ""
        with session.get("log_lock", threading.Lock()):
            session["log_entries"] = []

    # 记录 token 基线快照，用于 per-session 成本隔离（多会话并发时互不干扰）。
    # 不再 reset 全局 tracker，避免影响其他并发会话的累计统计。
    try:
        from utils.token_tracker import get_token_tracker
        session["token_baseline"] = get_token_tracker().snapshot()
    except Exception:
        session["token_baseline"] = None

    problem = data.get("problem", session.get("problem", ""))
    mode = data.get("mode", session.get("mode", "ctf"))
    hint = data.get("hint", "")
    category = data.get("category", "")

    # 从会话中读取用户选择（创建会话时已固化）
    auto_mode_flag = session.get("auto_mode", True)

    if not problem:
        await _ws_manager.broadcast(session_id, {
            "type": "error",
            "code": "no_problem",
            "message": "No problem text provided",
        })
        session["status"] = SessionStatus.ERROR
        return

    # 把用户选择广播给前端，方便在聊天面板显示
    await _ws_manager.broadcast(session_id, {
        "type": "config",
        "mode": mode,
        "auto_mode": auto_mode_flag,
    })

    await _ws_manager.broadcast(session_id, {
        "type": "status",
        "status": "running",
        "session_id": session_id,
    })

    loop = asyncio.get_running_loop()

    # Create WebSocketUserInterface for this session
    ui = WebSocketUserInterface(session_id, _ws_manager, loop,
                                 stop_event=session["stop_event"])
    session["interface"] = ui

    # 注册等待状态回调：手动模式下 Agent 阻塞于 choose/prompt_text 时
    # 将 session status 切换为 WAITING_HIL，供前端实时显示"等待用户决策"
    def _on_waiting_change(is_waiting: bool):
        with _sessions_lock:
            s_ref = _sessions.get(session_id)
            if not s_ref:
                return
            # 仅当线程仍在运行时更新；已停止/取消/完成的不覆盖
            if not (s_ref.get("thread") and s_ref["thread"].is_alive()):
                return
            if s_ref["stop_event"].is_set():
                return
            if is_waiting:
                s_ref["status"] = SessionStatus.WAITING_HIL
            elif s_ref["status"] == SessionStatus.WAITING_HIL:
                s_ref["status"] = SessionStatus.RUNNING
    ui._on_waiting_change = _on_waiting_change

    # Create log handler to capture CommanderAgent logs
    log_handler = WebSocketLogHandler(session_id, _ws_manager, loop)
    session["log_handler"] = log_handler

    # Wrap log handler to also keep in-memory log entries for the REST endpoint
    class _CapturingLogHandler(logging.Handler):
        def emit(self, record):
            entry = {
                "time": datetime.fromtimestamp(record.created).isoformat(),
                "level": record.levelname,
                "logger": record.name,
                "message": record.getMessage(),
            }
            with session["log_lock"]:
                session["log_entries"].append(entry)
                if len(session["log_entries"]) > 500:
                    session["log_entries"] = session["log_entries"][-500:]
            # 同步持久化到 SQLite（保证跨重启可见）
            try:
                from utils.database import get_db
                get_db().append_session_log(session_id, entry)
            except Exception:
                pass  # DB 失败不影响内存捕获

    capturing_handler = _CapturingLogHandler()
    capturing_handler.setLevel(logging.INFO)
    capturing_handler.setFormatter(logging.Formatter("%(message)s"))

    def run():
        """Background thread: run MultiAgentWorkflow.solve()."""
        commander_logger = logging.getLogger("agent.commander")
        file_handler = None
        try:
            commander_logger.addHandler(log_handler)
            commander_logger.addHandler(capturing_handler)

            # ── 文件日志持久化 ──
            # 每次 Web UI 任务启动时，在 logs/ 目录创建带时间戳的日志文件
            log_dir = Path("logs")
            log_dir.mkdir(parents=True, exist_ok=True)
            log_timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            log_file_path = log_dir / f"webui_{session_id}_{log_timestamp}.log"
            session["log_file"] = str(log_file_path)

            file_handler = logging.FileHandler(str(log_file_path), encoding="utf-8")
            file_handler.setLevel(logging.DEBUG)
            file_handler.setFormatter(logging.Formatter(
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
            ))
            logging.getLogger().addHandler(file_handler)
            _log.info("Session %s 日志文件: %s", session_id, log_file_path)

            # ── 设置 Python 工具沙箱模式（Web 模式固定 docker，不可用时 PythonTool 自动回退） ──
            os.environ.setdefault("AGENT_PYTHON_SANDBOX", "docker")
            _log.info("Session %s 启动: mode=%s auto_mode=%s",
                      session_id, mode, auto_mode_flag)

            # ── 创建攻击链构建器（实时确定性，零 LLM 成本） ──
            from agent.attack_chain import AttackChainBuilder

            def _safe_chain_broadcast(msg: dict):
                """将 builder 的同步广播调用桥接到 asyncio WS 广播。"""
                try:
                    asyncio.run_coroutine_threadsafe(
                        _ws_manager.broadcast(session_id, msg), loop
                    )
                except Exception:
                    pass  # 广播失败不影响攻击链构建

            chain_builder = AttackChainBuilder(
                session_id=session_id,
                ws_broadcast=_safe_chain_broadcast,
            )

            # ── 创建知识图谱构建器（实时确定性，零 LLM 成本） ──
            from agent.fact_graph import FactGraphBuilder

            def _safe_fact_broadcast(msg: dict):
                """将 fact graph builder 的同步广播调用桥接到 asyncio WS 广播。"""
                try:
                    asyncio.run_coroutine_threadsafe(
                        _ws_manager.broadcast(session_id, msg), loop
                    )
                except Exception:
                    pass  # 广播失败不影响知识图谱构建

            fact_graph_builder = FactGraphBuilder(
                session_id=session_id,
                ws_broadcast=_safe_fact_broadcast,
            )

            config = Config.load_config()

            # Check for pending checkpoint restore (marked via /api/checkpoints/{id}/restore)
            checkpoint_data = None
            try:
                from utils.database import get_db
                from agent.checkpoint import CheckpointManager
                cp_id = get_db().consume_session_restore(session_id)
                if cp_id is not None:
                    checkpoint_data = CheckpointManager.load_by_id(cp_id)
                    if checkpoint_data:
                        _log.info("Session %s 从 checkpoint id=%d 恢复", session_id, cp_id)
            except Exception as e:
                _log.warning("加载恢复 checkpoint 失败: %s", e)

            workflow = MultiAgentWorkflow(config=config, mode=mode, ui=ui)
            # 注册 Agent 引用，便于 /runtime 端点读取熔断/成本/验证/凭据状态
            if hasattr(workflow, "agent") and workflow.agent is not None:
                ui._set_agent_ref(workflow.agent)
            elif hasattr(workflow, "solve_agent") and workflow.solve_agent is not None:
                ui._set_agent_ref(workflow.solve_agent)

            # ── Watchdog: 无进度则自动终止 ──
            progress_event = threading.Event()
            stop_watchdog = threading.Event()

            def watchdog():
                """Watchdog 线程：每 15 秒检查一次进度，超时则终止 session。

                例外：当 Agent 正阻塞在 choose()/prompt_text() 等待用户决策时
                不视为卡死（手动模式必需），跳过终止逻辑继续等待。
                """
                while not stop_watchdog.is_set():
                    if progress_event.wait(timeout=15):
                        progress_event.clear()
                        continue
                    # 用户正在交互(choose/prompt_text 阻塞)→ 不视为卡死
                    if ui is not None and ui.is_waiting_for_user():
                        continue
                    # 超时 — 无进度
                    if not stop_watchdog.is_set():
                        _log.warning(
                            "Session %s watchdog: %ds 无进度，自动终止",
                            session_id, _WATCHDOG_TIMEOUT,
                        )
                        session["stop_event"].set()
                        asyncio.run_coroutine_threadsafe(
                            _ws_manager.broadcast(session_id, {
                                "type": "phase",
                                "phase": "info",
                                "title": "Watchdog 超时",
                                "detail": f"{_WATCHDOG_TIMEOUT}s 无新进度，自动终止",
                                "agent": "system",
                                "timestamp": time.time(),
                            }),
                            loop,
                        )
                        break

            wd_thread = threading.Thread(
                target=watchdog, daemon=True, name=f"watchdog-{session_id}",
            )
            wd_thread.start()

            # 钩子：每次记录日志时通知 watchdog
            _original_emit = capturing_handler.emit

            def _emit_with_progress(record):
                progress_event.set()
                _original_emit(record)

            capturing_handler.emit = _emit_with_progress
            result = workflow.solve(
                problem,
                auto_mode=auto_mode_flag,
                hint=hint,
                category=category,
                checkpoint_data=checkpoint_data,
                stop_event=session["stop_event"],
                attack_chain_builder=chain_builder,
                fact_graph_builder=fact_graph_builder,
            )

            if result == "已取消":
                session["status"] = SessionStatus.CANCELLED
                asyncio.run_coroutine_threadsafe(
                    _ws_manager.broadcast(session_id, {
                        "type": "done",
                        "result": "cancelled",
                        "flag": "",
                        "summary": "Cancelled by user",
                    }),
                    loop,
                )
                return

            # Use flag_detector to support flag{...}, CTF{...}, HTB{...}, and
            # the generic 3+ char prefix + _ delimited form. Falls back to
            # storing the raw result text so the user can still inspect it.
            matched_flag = detect_flag(result or "")
            is_flag = matched_flag is not None
            session["flag"] = matched_flag if is_flag else None
            session["summary"] = (result or "")[:300]
            session["status"] = SessionStatus.SUCCESS if is_flag else SessionStatus.FAILED

            asyncio.run_coroutine_threadsafe(
                _ws_manager.broadcast(session_id, {
                    "type": "done",
                    "result": "success" if is_flag else "failure",
                    "flag": session["flag"] or "",
                    "summary": session["summary"],
                }),
                loop,
            )

            if is_flag:
                asyncio.run_coroutine_threadsafe(
                    _ws_manager.broadcast(session_id, {
                        "type": "flag",
                        "flag": result,
                        "source": "multi_agent_workflow",
                    }),
                    loop,
                )

        except Exception as e:
            _log.exception("Solve failed for session %s", session_id)
            session["status"] = SessionStatus.ERROR
            asyncio.run_coroutine_threadsafe(
                _ws_manager.broadcast(session_id, {
                    "type": "error",
                    "code": "solve_error",
                    "message": str(e),
                }),
                loop,
            )
        except (KeyboardInterrupt, SystemExit):
            _log.warning("Session %s interrupted by user", session_id)
            session["status"] = SessionStatus.CANCELLED
            asyncio.run_coroutine_threadsafe(
                _ws_manager.broadcast(session_id, {
                    "type": "error",
                    "code": "interrupted",
                    "message": "任务被中断",
                }),
                loop,
            )
        finally:
            stop_watchdog.set()
            commander_logger.removeHandler(log_handler)
            commander_logger.removeHandler(capturing_handler)
            if file_handler is not None:
                logging.getLogger().removeHandler(file_handler)
                file_handler.close()
            _persist_session(session_id)

    thread = threading.Thread(target=run, daemon=True, name=f"solve-{session_id}")
    session["thread"] = thread
    thread.start()


async def _handle_stop(session_id: str, data: dict):
    """Cancel a running session by setting stop_event."""
    with _sessions_lock:
        session = _sessions.get(session_id)
    if session:
        session["status"] = SessionStatus.CANCELLED
        session["stop_event"].set()
        _log.info("Stop requested for session %s", session_id)


async def _handle_decision(session_id: str, data: dict):
    """Route user decision to the waiting WebSocketUserInterface.

    Accepts both `decision` (choice from choose/confirm) and `text`
    (free-form text from prompt_text) message types. Both put their
    payload into `_decision_results[id]` via `resolve_decision()`.
    """
    decision_id = data.get("decision_id", "")
    # For type=decision: payload is in `choice`. For type=text: in `text`.
    # Fall back to either, so message-type confusion is harmless.
    choice = data.get("choice", "") or data.get("text", "")
    with _sessions_lock:
        session = _sessions.get(session_id)
    if session and session.get("interface"):
        session["interface"].resolve_decision(decision_id, choice)


# ═════════════════════════════════════════════════════════════════════
# Static file serving (Vue 3 SPA)
# ═════════════════════════════════════════════════════════════════════

_frontend_dist = Path(__file__).resolve().parent / "frontend" / "dist"
_index_html = _frontend_dist / "index.html"

if _index_html.exists():
    _assets_dir = _frontend_dist / "assets"
    if _assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(_assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    async def serve_frontend(full_path: str):
        if full_path.startswith("api/") or full_path.startswith("ws/"):
            raise HTTPException(status_code=404)
        return FileResponse(str(_index_html))
else:
    _log.warning("Frontend dist not found at %s. Run: cd webui/frontend && npm install && npm run build",
                 _frontend_dist)


# ═════════════════════════════════════════════════════════════════════
# Entry point
# ═════════════════════════════════════════════════════════════════════

def main():
    """Run the Web UI server (for python -m webui.app).

    Port can be overridden via the WEBUI_PORT environment variable
    (default 8001 — chosen to avoid conflicting with common services
    like Trae IDE's integrations daemon on port 8000).
    Host can be overridden via WEBUI_HOST (default 127.0.0.1).
    Set WEBUI_DEBUG=1 to enable auto-reload.
    """
    import uvicorn
    port = int(os.environ.get("WEBUI_PORT", "8001"))
    host = os.environ.get("WEBUI_HOST", "127.0.0.1")
    reload = os.environ.get("WEBUI_DEBUG", "") == "1"
    uvicorn.run("webui.app:app", host=host, port=port, reload=reload)


if __name__ == "__main__":
    main()
