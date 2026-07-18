import asyncio
import logging


class WebSocketLogHandler(logging.Handler):
    """Logging.Handler that forwards log records to WebSocket clients.

    Attach to specific loggers (e.g. agent.commander) to stream their
    output to the browser in real time.
    """

    def __init__(self, session_id: str, ws_manager,
                 loop: asyncio.AbstractEventLoop,
                 level: int = logging.INFO):
        super().__init__(level)
        self._session_id = session_id
        self._ws_manager = ws_manager
        self._loop = loop
        self.setFormatter(logging.Formatter("%(message)s"))

    def emit(self, record: logging.LogRecord):
        try:
            msg = self.format(record)
            asyncio.run_coroutine_threadsafe(
                self._ws_manager.broadcast(self._session_id, {
                    "type": "log",
                    "level": record.levelname.lower(),
                    "content": msg,
                    "logger": record.name,
                    "timestamp": record.created,
                }),
                self._loop,
            )
        except Exception:
            self.handleError(record)
