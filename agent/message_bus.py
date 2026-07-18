"""异步消息总线 (MessageBus) — Agent 之间的任务分发与结果收集。

设计原则:
  - 点对点任务分发: CommanderAgent → ReconAgent / ExploitAgent / AnalysisAgent
  - 异步非阻塞: 基于 asyncio.Queue
  - 优先级支持: 支持任务优先级排序
  - 结果收集: Future-based，支持超时
  - 与 Blackboard 互补: MessageBus 管任务协调，Blackboard 管共享数据

在四层架构中的角色:
  - CommanderAgent → publish_task() → TaskAgent queue
  - TaskAgent → get_task() → 执行 → complete_task() → result
  - CommanderAgent → await get_result(task_id) → 获取结果
"""

import asyncio
import logging
import time
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

# ── 任务状态 ────────────────────────────────────────────────────────

class TaskStatus:
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


# ── Task ────────────────────────────────────────────────────────────

@dataclass(order=True)
class Task:
    """一个待分发的任务。

    支持优先级排序（priority 越大越优先，相同优先级按创建时间）。
    """
    sort_index: int = field(init=False, repr=False)
    id: str = ""
    task_type: str = ""          # recon / exploit / analyze
    target_agent: str = ""       # 目标 Agent 类型
    instruction: str = ""        # 任务指令（注入 Agent prompt）
    hypothesis_id: Optional[str] = None  # 关联假设
    priority: int = 0
    status: str = ""             # TaskStatus 常量值
    created_at: float = field(default_factory=time.time)
    timeout: float = 120.0       # 任务超时（秒）

    def __post_init__(self):
        if not self.id:
            self.id = f"TASK-{uuid.uuid4().hex[:8]}"
        if not self.status:
            self.status = TaskStatus.PENDING
        # 优先级取反使 asyncio.PriorityQueue 的 min-heap 表现正确
        self.sort_index = (-self.priority, self.created_at)


@dataclass
class TaskResult:
    """任务执行结果。"""
    task_id: str
    success: bool
    result: object = None        # ToolResult 或任意 Agent 产出
    error: Optional[str] = None
    agent_name: str = ""         # 执行 Agent
    completed_at: float = field(default_factory=time.time)


# ── MessageBus ──────────────────────────────────────────────────────

class MessageBus:
    """异步消息总线。

    使用方式:
        bus = MessageBus()

        # Commander 发布任务
        task = bus.publish("recon", "扫描 10.0.0.1 的端口", hypothesis_id="HYP-001")

        # ReconAgent 获取任务
        task = await bus.get_task("recon")

        # ReconAgent 完成后提交结果
        bus.complete_task(task.id, result)

        # Commander 等待结果
        result = await bus.get_result(task.id, timeout=60)
    """

    def __init__(self):
        # 每类 Agent 一个优先级队列
        self._queues: Dict[str, asyncio.PriorityQueue] = {}
        # task_id → Future (结果等待)
        self._pending: Dict[str, asyncio.Future] = {}
        # task_id → Task (任务记录)
        self._tasks: Dict[str, Task] = {}
        # task_id → TaskResult (已完成任务)
        self._completed: Dict[str, TaskResult] = {}
        # 是否已关闭
        self._closed = False

    def _ensure_queue(self, agent_type: str) -> asyncio.PriorityQueue:
        """确保 Agent 类型有对应的任务队列。"""
        if agent_type not in self._queues:
            self._queues[agent_type] = asyncio.PriorityQueue()
        return self._queues[agent_type]

    # ── 任务发布 ────────────────────────────────────────────────────

    def publish(self, target_agent: str, instruction: str,
                task_type: str = "", hypothesis_id: Optional[str] = None,
                priority: int = 0, timeout: float = 120.0) -> Task:
        """发布一个任务到指定 Agent 类型的队列。

        Args:
            target_agent: 目标 Agent 类型 (recon/exploit/analyze/commander)
            instruction: 任务指令
            task_type: 任务类型 (默认同 target_agent)
            hypothesis_id: 关联假设 ID
            priority: 优先级 (越大越优先)
            timeout: 超时时间（秒）

        Returns:
            创建的 Task 对象
        """
        if self._closed:
            raise RuntimeError("MessageBus 已关闭，无法发布任务")

        task = Task(
            id=f"TASK-{uuid.uuid4().hex[:8]}",
            task_type=task_type or target_agent,
            target_agent=target_agent,
            instruction=instruction,
            hypothesis_id=hypothesis_id,
            priority=priority,
            timeout=timeout,
        )
        self._tasks[task.id] = task

        # 入队（Future 在 get_result() 中延迟创建）
        queue = self._ensure_queue(target_agent)
        queue.put_nowait(task)

        logger.debug("任务已发布 [%s] → %s (P=%d): %s",
                     task.id, target_agent, priority, instruction[:80])
        return task

    def publish_batch(self, tasks: List[tuple]) -> List[Task]:
        """批量发布任务。

        Args:
            tasks: [(target_agent, instruction, task_type, hypothesis_id, priority), ...]

        Returns:
            创建的 Task 列表
        """
        return [
            self.publish(
                target_agent=agent,
                instruction=instruction,
                task_type=ttype or agent,
                hypothesis_id=hid,
                priority=pri,
            )
            for agent, instruction, ttype, hid, pri in tasks
        ]

    # ── 任务消费 ────────────────────────────────────────────────────

    async def get_task(self, agent_type: str, timeout: float = None) -> Optional[Task]:
        """Agent 获取下一个待处理任务（阻塞等待）。

        Args:
            agent_type: 当前 Agent 类型
            timeout: 最大等待时间（秒），None = 无限等待

        Returns:
            下一个 Task，超时或无任务返回 None
        """
        if self._closed:
            return None

        queue = self._ensure_queue(agent_type)
        try:
            if timeout is not None:
                task = await asyncio.wait_for(queue.get(), timeout=timeout)
            else:
                task = await queue.get()
            task.status = TaskStatus.RUNNING
            return task
        except asyncio.TimeoutError:
            return None

    async def get_pending_count(self, agent_type: str) -> int:
        """获取指定 Agent 类型的待处理任务数。"""
        queue = self._queues.get(agent_type)
        return queue.qsize() if queue else 0

    # ── 结果提交 ────────────────────────────────────────────────────

    def complete_task(self, task_id: str, result: object = None,
                      success: bool = True, error: str = None,
                      agent_name: str = ""):
        """提交任务完成结果。

        Args:
            task_id: 任务 ID
            result: 任务产出 (ToolResult 或其他)
            success: 是否成功
            error: 失败原因
            agent_name: 执行 Agent 名称
        """
        future = self._pending.pop(task_id, None)
        task_result = TaskResult(
            task_id=task_id,
            success=success,
            result=result,
            error=error,
            agent_name=agent_name,
        )
        self._completed[task_id] = task_result

        if future and not future.done():
            future.set_result(task_result)
        logger.debug("任务完成 [%s] success=%s agent=%s",
                     task_id, success, agent_name)

    def fail_task(self, task_id: str, error: str,
                  agent_name: str = ""):
        """标记任务失败。"""
        self.complete_task(task_id, success=False, error=error,
                           agent_name=agent_name)

    # ── 结果获取 ────────────────────────────────────────────────────

    async def get_result(self, task_id: str,
                         timeout: float = 300.0) -> Optional[TaskResult]:
        """等待任务结果。

        Args:
            task_id: 任务 ID
            timeout: 最大等待时间（秒）

        Returns:
            TaskResult，超时返回 None
        """
        # 先检查是否已完成
        if task_id in self._completed:
            return self._completed[task_id]

        # 延迟创建 Future（仅在 async 上下文中需要等待时）
        future = self._pending.get(task_id)
        if future is None:
            if task_id not in self._tasks:
                logger.warning("任务不存在: %s", task_id)
                return None
            loop = asyncio.get_running_loop()
            future = loop.create_future()
            self._pending[task_id] = future

        try:
            result = await asyncio.wait_for(future, timeout=timeout)
            return result
        except asyncio.TimeoutError:
            logger.warning("任务结果等待超时 [%s] (%.1fs)", task_id, timeout)
            self._pending.pop(task_id, None)
            return None

    def try_get_result(self, task_id: str) -> Optional[TaskResult]:
        """非阻塞获取结果（已完成返回结果，未完成返回 None）。"""
        return self._completed.get(task_id)

    # ── 批量等待 ────────────────────────────────────────────────────

    async def gather_results(self, task_ids: List[str],
                             timeout: float = 300.0) -> Dict[str, Optional[TaskResult]]:
        """并行等待多个任务结果。

        Returns:
            {task_id: TaskResult or None}
        """
        coros = [self.get_result(tid, timeout) for tid in task_ids]
        results_list = await asyncio.gather(*coros, return_exceptions=True)
        return {
            tid: (None if isinstance(r, Exception) else r)
            for tid, r in zip(task_ids, results_list)
        }

    # ── 任务管理 ────────────────────────────────────────────────────

    def cancel_task(self, task_id: str):
        """取消一个待处理任务。"""
        task = self._tasks.get(task_id)
        if task:
            task.status = TaskStatus.CANCELLED
        future = self._pending.pop(task_id, None)
        if future and not future.done():
            future.cancel()

    def get_task_status(self, task_id: str) -> Optional[str]:
        """获取任务状态。"""
        task = self._tasks.get(task_id)
        return task.status if task else None

    def get_pending_tasks(self, agent_type: str = None) -> List[Task]:
        """获取所有待处理任务。"""
        if agent_type:
            return [t for t in self._tasks.values()
                    if t.target_agent == agent_type and t.status == TaskStatus.PENDING]
        return [t for t in self._tasks.values()
                if t.status == TaskStatus.PENDING]

    # ── 统计 ────────────────────────────────────────────────────────

    def get_stats(self) -> dict:
        return {
            "queues": {
                agent_type: q.qsize()
                for agent_type, q in self._queues.items()
            },
            "pending": len(self._pending),
            "completed": len(self._completed),
            "total_tasks": len(self._tasks),
        }

    # ── 生命周期 ────────────────────────────────────────────────────

    def close(self):
        """关闭 MessageBus，取消所有未完成的任务。"""
        self._closed = True
        for future in self._pending.values():
            if not future.done():
                future.cancel()
        self._pending.clear()
        logger.info("MessageBus 已关闭")

    async def drain(self, agent_type: str = None):
        """等待所有任务完成（或超时）。

        Args:
            agent_type: 仅等待该 Agent 类型的任务，None = 全部
        """
        task_ids = []
        for tid, future in self._pending.items():
            task = self._tasks.get(tid)
            if task:
                if agent_type is None or task.target_agent == agent_type:
                    task_ids.append(tid)

        if task_ids:
            await self.gather_results(task_ids)
