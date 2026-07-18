import logging
import threading
from collections import defaultdict
from typing import Optional

from fastapi import WebSocket

logger = logging.getLogger(__name__)


class WebSocketManager:
    """Manages WebSocket connections grouped by session_id.

    Thread-safe for use from both async endpoints and background threads.
    """

    def __init__(self):
        self._connections: dict[str, list[WebSocket]] = defaultdict(list)
        self._lock = threading.Lock()

    async def connect(self, session_id: str, ws: WebSocket):
        await ws.accept()
        with self._lock:
            self._connections[session_id].append(ws)
        logger.info("WebSocket connected: session=%s (total=%d)",
                    session_id, len(self._connections[session_id]))

    def disconnect(self, session_id: str, ws: WebSocket):
        with self._lock:
            conns = self._connections.get(session_id, [])
            if ws in conns:
                conns.remove(ws)
                if not conns:
                    del self._connections[session_id]
        logger.info("WebSocket disconnected: session=%s", session_id)

    def has_connections(self, session_id: str) -> bool:
        with self._lock:
            return session_id in self._connections and bool(self._connections[session_id])

    async def broadcast(self, session_id: str, message: dict):
        """Send JSON message to all WebSocket connections for a session."""
        with self._lock:
            conns = list(self._connections.get(session_id, []))
        if not conns:
            return
        for ws in conns:
            try:
                await ws.send_json(message)
            except Exception as e:
                logger.debug("WebSocket send failed: %s", e)
