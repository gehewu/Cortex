"""HypothesisTaskBridge — 监听 Blackboard 假设变更，自动向 MessageBus 发布验证任务。

这是优化方案 1.2 "共享黑板通信协议" 的核心组件：
  - 高置信度假设 (confidence > threshold) → 自动入队验证任务
  - 新确认事实 → 检查是否解锁了之前被 blocked 的假设

设计原则:
  - Bridge 是独立的订阅者，不修改 Blackboard 或 MessageBus 的内部逻辑
  - 可插拔：不创建 Bridge 时系统行为与 Phase 1-5 完全一致
  - 策略可配置：threshold、target_agent 映射、是否启用
"""

import logging
from typing import Dict, Optional

from agent.blackboard import Blackboard, BlackboardEvent, Fact, Hypothesis
from agent.message_bus import MessageBus

logger = logging.getLogger(__name__)


class HypothesisTaskBridge:
    """在 Blackboard 和 MessageBus 之间建立自动任务桥接。

    订阅规则:
      1. HYPOTHESIS_ADDED  + confidence > threshold → publish verify task
      2. FACT_ADDED (confirmed) → 检查是否解锁 blocked 假设

    使用方式:
        bb = Blackboard()
        bus = MessageBus()
        bridge = HypothesisTaskBridge(bb, bus, confidence_threshold=0.7)

        # 此后任何 post_hypothesis(..., confidence=0.85) 都会自动生成任务
        bb.post_hypothesis("可能存在 SQL 注入", "SQLi → DB dump", confidence=0.85)
        # → bus 中自动出现一个 target_agent="exploit" 的验证任务

        # 不再需要时断开
        bridge.disconnect()
    """

    # 假设计划置信度 → Agent 类型映射
    DEFAULT_AGENT_ROUTING = {
        "web": "exploit",
        "sqli": "exploit",
        "xss": "exploit",
        "ssti": "exploit",
        "ssrf": "exploit",
        "file_upload": "exploit",
        "deserialization": "exploit",
        "command_injection": "exploit",
        "crypto": "exploit",
        "rsa": "exploit",
        "aes": "exploit",
        "pwn": "exploit",
        "buffer_overflow": "exploit",
        "reverse": "analysis",
        "forensics": "analysis",
        "misc": "analysis",
        "network": "recon",
        "port_scan": "recon",
        "service_discovery": "recon",
        "dir_enum": "recon",
    }

    def __init__(self, blackboard: Blackboard, message_bus: MessageBus,
                 confidence_threshold: float = 0.7,
                 agent_routing: Optional[Dict[str, str]] = None,
                 enabled: bool = True):
        """
        Args:
            blackboard: 共享状态板
            message_bus: 消息总线
            confidence_threshold: 置信度阈值（>= 此值自动生成验证任务）
            agent_routing: attack_path 关键词 → Agent 类型的映射
            enabled: 是否立即启用
        """
        self._bb = blackboard
        self._bus = message_bus
        self._threshold = confidence_threshold
        self._routing = agent_routing or self.DEFAULT_AGENT_ROUTING
        self._enabled = enabled
        self._connected = False
        self._generated_task_count = 0

        if enabled:
            self._connect()

    def _connect(self):
        """订阅 Blackboard 事件。"""
        self._bb.subscribe(BlackboardEvent.HYPOTHESIS_ADDED,
                          self._on_hypothesis_added)
        self._bb.subscribe(BlackboardEvent.FACT_ADDED,
                          self._on_fact_added)
        self._connected = True
        logger.info("HypothesisTaskBridge 已连接 (threshold=%.2f)",
                   self._threshold)

    def disconnect(self):
        """取消所有订阅。"""
        self._bb.unsubscribe(BlackboardEvent.HYPOTHESIS_ADDED,
                            self._on_hypothesis_added)
        self._bb.unsubscribe(BlackboardEvent.FACT_ADDED,
                            self._on_fact_added)
        self._enabled = False
        self._connected = False
        logger.info("HypothesisTaskBridge 已断开")

    @property
    def generated_task_count(self) -> int:
        return self._generated_task_count

    # ── 事件处理 ────────────────────────────────────────────────────

    def _on_hypothesis_added(self, event_type: str, payload: Hypothesis):
        """新假设发布 → 若置信度 >= 阈值，自动生成验证任务。"""
        if not self._enabled:
            return

        hyp = payload
        if hyp.confidence < self._threshold:
            logger.debug("假设 [%s] 置信度 %.2f < 阈值 %.2f，跳过自动任务生成",
                        hyp.id, hyp.confidence, self._threshold)
            return

        target_agent = self._route_hypothesis(hyp)
        task_priority = int(hyp.confidence * 10)

        instruction = (
            f"[自动验证] 验证假设: {hyp.description}\n"
            f"攻击路径: {hyp.attack_path}\n"
            f"先验置信度: {hyp.confidence}\n"
            f"假设ID: {hyp.id}"
        )

        isinstance(self._bus, MessageBus)
        self._bus.publish(
            target_agent=target_agent,
            instruction=instruction,
            task_type="verify",
            hypothesis_id=hyp.id,
            priority=task_priority,
        )
        self._generated_task_count += 1
        logger.info("自动生成验证任务 [%s] → %s (P=%d): %s",
                   hyp.id, target_agent, task_priority, hyp.description[:80])

    def _on_fact_added(self, event_type: str, payload: Fact):
        """新确认事实 → 检查是否解锁了之前 blocked 的假设。"""
        if not self._enabled:
            return

        fact = payload
        if not fact.is_confirmed():
            return

        # 查找所有被阻塞的假设
        blocked = [h for h in self._bb._hypotheses.values()
                  if h.status == "blocked"]

        for hyp in blocked:
            # 简单策略：事实内容与假设描述有关键词重叠
            hyp_words = set(hyp.description.lower().split())
            fact_words = set(fact.content.lower().split())
            overlap = hyp_words & fact_words
            if len(overlap) >= 2:
                # 解锁并重新生成验证任务
                self._bb.update_hypothesis_status(
                    hyp.id, "active",
                    resolution_note=f"被新事实 '{fact.content[:60]}' 解锁",
                )
                logger.info("假设 [%s] 被事实 [%s] 解锁，重新激活",
                           hyp.id, fact.id)

    # ── 路由 ────────────────────────────────────────────────────────

    def _route_hypothesis(self, hyp: Hypothesis) -> str:
        """根据假设内容决定分配给哪个 Agent 类型。"""
        search_text = f"{hyp.description} {hyp.attack_path}".lower()

        for keyword, agent_type in self._routing.items():
            if keyword in search_text:
                return agent_type

        return "exploit"  # 默认：攻击类 Agent

    # ── 阈值管理 ────────────────────────────────────────────────────

    def set_threshold(self, new_threshold: float):
        """动态调整置信度阈值。"""
        old = self._threshold
        self._threshold = new_threshold
        logger.info("HypothesisTaskBridge 阈值变更: %.2f → %.2f", old, new_threshold)

    def enable(self):
        """启用桥接。"""
        self._enabled = True
        if not self._connected:
            self._connect()

    def disable(self):
        """禁用桥接（不取消订阅，仅停止任务生成）。"""
        self._enabled = False
        logger.info("HypothesisTaskBridge 已暂停")
