from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class SessionStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    WAITING_HIL = "waiting_hil"
    SUCCESS = "success"
    FAILED = "failed"
    CANCELLED = "cancelled"
    ERROR = "error"


@dataclass
class Session:
    id: str
    problem: str
    mode: str = "ctf"
    status: SessionStatus = SessionStatus.PENDING
    created_at: float = 0.0
    flag: Optional[str] = None
    summary: str = ""
