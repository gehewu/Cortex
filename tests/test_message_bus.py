"""MessageBus 测试 — 任务分发、结果收集、优先级、超时。"""

import asyncio
import pytest
from agent.message_bus import MessageBus, Task, TaskResult, TaskStatus


class TestTask:
    """Task 数据结构。"""

    def test_default_creation(self):
        t = Task(task_type="recon", target_agent="recon",
                 instruction="scan ports")
        assert t.id.startswith("TASK-")
        assert t.status == TaskStatus.PENDING
        assert t.priority == 0
        assert t.timeout == 120.0

    def test_priority_sorting(self):
        """高优先级任务应先被取出。"""
        low = Task(id="L", task_type="r", target_agent="r",
                   instruction="", priority=1)
        high = Task(id="H", task_type="r", target_agent="r",
                    instruction="", priority=10)
        # sort_index: (-priority, created_at)
        # 高优先级的 sort_index 更小
        assert high.sort_index < low.sort_index

    def test_with_hypothesis(self):
        t = Task(task_type="exploit", target_agent="exploit",
                 instruction="try SQLi", hypothesis_id="HYP-001")
        assert t.hypothesis_id == "HYP-001"


class TestTaskResult:
    """TaskResult 数据结构。"""

    def test_success_result(self):
        r = TaskResult(task_id="T-1", success=True, result="done")
        assert r.success is True
        assert r.result == "done"
        assert r.error is None

    def test_failed_result(self):
        r = TaskResult(task_id="T-1", success=False, error="timeout")
        assert r.success is False
        assert r.error == "timeout"


class TestMessageBusBasic:
    """MessageBus 基本操作。"""

    def setup_method(self):
        self.bus = MessageBus()

    def teardown_method(self):
        self.bus.close()

    @pytest.mark.asyncio
    async def test_publish_and_consume(self):
        task = self.bus.publish("recon", "scan 10.0.0.1",
                                task_type="recon", priority=5)
        assert task.id.startswith("TASK-")
        assert task.target_agent == "recon"

        # Consumer 获取
        consumed = await self.bus.get_task("recon", timeout=1.0)
        assert consumed is not None
        assert consumed.id == task.id
        assert consumed.instruction == "scan 10.0.0.1"

    @pytest.mark.asyncio
    async def test_complete_and_get_result(self):
        task = self.bus.publish("recon", "scan")

        # Agent 获取并完成
        consumed = await self.bus.get_task("recon", timeout=1.0)
        self.bus.complete_task(consumed.id, result="scan result",
                               agent_name="recon-1")

        # Commander 获取结果
        result = await self.bus.get_result(task.id, timeout=1.0)
        assert result is not None
        assert result.success is True
        assert result.result == "scan result"
        assert result.agent_name == "recon-1"

    @pytest.mark.asyncio
    async def test_try_get_result_non_blocking(self):
        task = self.bus.publish("recon", "scan")
        # 未完成时返回 None
        assert self.bus.try_get_result(task.id) is None

        consumed = await self.bus.get_task("recon", timeout=1.0)
        self.bus.complete_task(consumed.id, result="done")

        # 完成后非阻塞获取
        r = self.bus.try_get_result(task.id)
        assert r is not None
        assert r.result == "done"

    @pytest.mark.asyncio
    async def test_fail_task(self):
        task = self.bus.publish("recon", "scan")
        consumed = await self.bus.get_task("recon", timeout=1.0)
        self.bus.fail_task(consumed.id, "connection refused",
                           agent_name="recon-1")

        result = await self.bus.get_result(task.id, timeout=1.0)
        assert result.success is False
        assert result.error == "connection refused"


class TestMessageBusPriority:
    """MessageBus 优先级。"""

    def setup_method(self):
        self.bus = MessageBus()

    def teardown_method(self):
        self.bus.close()

    @pytest.mark.asyncio
    async def test_high_priority_first(self):
        """高优先级任务应优先被消费。"""
        self.bus.publish("recon", "low", priority=1)
        self.bus.publish("recon", "high", priority=10)
        self.bus.publish("recon", "mid", priority=5)

        t1 = await self.bus.get_task("recon", timeout=1.0)
        t2 = await self.bus.get_task("recon", timeout=1.0)
        t3 = await self.bus.get_task("recon", timeout=1.0)

        assert t1.instruction == "high"
        assert t2.instruction == "mid"
        assert t3.instruction == "low"


class TestMessageBusMultipleAgents:
    """MessageBus 多 Agent 类型路由。"""

    def setup_method(self):
        self.bus = MessageBus()

    def teardown_method(self):
        self.bus.close()

    @pytest.mark.asyncio
    async def test_separate_queues(self):
        self.bus.publish("recon", "port scan")
        self.bus.publish("exploit", "try SQLi")

        recon_task = await self.bus.get_task("recon", timeout=1.0)
        exploit_task = await self.bus.get_task("exploit", timeout=1.0)

        assert recon_task.target_agent == "recon"
        assert exploit_task.target_agent == "exploit"

    @pytest.mark.asyncio
    async def test_gather_multiple_results(self):
        t1 = self.bus.publish("recon", "scan1")
        t2 = self.bus.publish("recon", "scan2")

        # 消费并完成所有任务（顺序可能不确定，但每个 task 都应完成）
        task_ids_seen = []
        for _ in range(2):
            task = await self.bus.get_task("recon", timeout=1.0)
            task_ids_seen.append(task.id)
            self.bus.complete_task(task.id, result=f"r_{task.id}")

        results = await self.bus.gather_results([t1.id, t2.id], timeout=1.0)
        assert len(results) == 2
        assert results[t1.id] is not None
        assert results[t2.id] is not None
        assert results[t1.id].success is True
        assert results[t2.id].success is True


class TestMessageBusTimeout:
    """MessageBus 超时处理。"""

    def setup_method(self):
        self.bus = MessageBus()

    def teardown_method(self):
        self.bus.close()

    @pytest.mark.asyncio
    async def test_get_task_timeout(self):
        """无任务时 get_task 应在超时后返回 None。"""
        result = await self.bus.get_task("recon", timeout=0.05)
        assert result is None

    @pytest.mark.asyncio
    async def test_get_result_timeout(self):
        """任务未完成时 get_result 应超时。"""
        task = self.bus.publish("recon", "scan")
        result = await self.bus.get_result(task.id, timeout=0.05)
        assert result is None


class TestMessageBusStats:
    """MessageBus 统计。"""

    def setup_method(self):
        self.bus = MessageBus()

    def teardown_method(self):
        self.bus.close()

    @pytest.mark.asyncio
    async def test_stats_empty(self):
        stats = self.bus.get_stats()
        assert stats["pending"] == 0
        assert stats["completed"] == 0

    @pytest.mark.asyncio
    async def test_stats_with_tasks(self):
        self.bus.publish("recon", "s1")
        self.bus.publish("recon", "s2")
        consumed = await self.bus.get_task("recon", timeout=1.0)
        self.bus.complete_task(consumed.id, result="done")

        stats = self.bus.get_stats()
        assert stats["total_tasks"] == 2
        assert stats["completed"] == 1

    @pytest.mark.asyncio
    async def test_pending_count(self):
        self.bus.publish("recon", "s1")
        self.bus.publish("recon", "s2")
        self.bus.publish("exploit", "e1")

        assert await self.bus.get_pending_count("recon") == 2
        assert await self.bus.get_pending_count("exploit") == 1
        assert await self.bus.get_pending_count("unknown") == 0


class TestMessageBusCancel:
    """MessageBus 任务取消。"""

    def setup_method(self):
        self.bus = MessageBus()

    def teardown_method(self):
        self.bus.close()

    def test_cancel_pending_task(self):
        task = self.bus.publish("recon", "scan")
        self.bus.cancel_task(task.id)
        assert self.bus.get_task_status(task.id) == TaskStatus.CANCELLED

    def test_get_task_status(self):
        task = self.bus.publish("recon", "scan")
        assert self.bus.get_task_status(task.id) == TaskStatus.PENDING


class TestMessageBusClose:
    """MessageBus 关闭。"""

    @pytest.mark.asyncio
    async def test_publish_after_close_raises(self):
        bus = MessageBus()
        bus.close()
        with pytest.raises(RuntimeError, match="已关闭"):
            bus.publish("recon", "scan")

    @pytest.mark.asyncio
    async def test_get_task_after_close(self):
        bus = MessageBus()
        bus.close()
        result = await bus.get_task("recon", timeout=0.1)
        assert result is None
