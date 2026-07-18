"""1.2 共享黑板通信协议 测试 — Fact key、冲突检测、自动关联、HypothesisTaskBridge。"""

import asyncio
import pytest
from unittest.mock import MagicMock, patch

from agent.blackboard import (
    Blackboard, BlackboardEvent, Fact, Hypothesis,
)
from agent.message_bus import MessageBus
from agent.hypothesis_task_bridge import HypothesisTaskBridge


# ═══════════════════════════════════════════════════════════════════════
# TestFact — key 字段
# ═══════════════════════════════════════════════════════════════════════

class TestFactKey:
    """Fact key 字段。"""

    def test_fact_default_key_empty(self):
        f = Fact(id="F-1", content="port 80 open", confidence=1.0, source="recon")
        assert f.key == ""

    def test_fact_with_key(self):
        f = Fact(id="F-1", content="nginx 1.18", confidence=1.0,
                 source="recon", key="service:10.0.0.1:80")
        assert f.key == "service:10.0.0.1:80"


# ═══════════════════════════════════════════════════════════════════════
# TestBlackboardKeyIndex — key 索引与查询
# ═══════════════════════════════════════════════════════════════════════

class TestBlackboardKeyIndex:
    """Blackboard key 索引功能。"""

    def test_post_fact_with_key(self):
        bb = Blackboard()
        f = bb.post_fact("nginx 1.18 on port 80", 1.0, "recon",
                        key="service:10.0.0.1:80")
        assert f.key == "service:10.0.0.1:80"
        assert bb._fact_keys["service:10.0.0.1:80"] == f.id

    def test_get_fact_by_key(self):
        bb = Blackboard()
        bb.post_fact("nginx 1.18", 1.0, "recon", key="service:10.0.0.1:80")
        f = bb.get_fact_by_key("service:10.0.0.1:80")
        assert f is not None
        assert "nginx" in f.content

    def test_get_fact_by_key_missing(self):
        bb = Blackboard()
        assert bb.get_fact_by_key("nonexistent") is None

    def test_multiple_keys(self):
        bb = Blackboard()
        f1 = bb.post_fact("nginx", 1.0, "recon", key="srv:80")
        f2 = bb.post_fact("mysql", 1.0, "recon", key="srv:3306")
        assert bb.get_fact_by_key("srv:80").id == f1.id
        assert bb.get_fact_by_key("srv:3306").id == f2.id

    def test_same_key_overwrites_index(self):
        """同一 key 的新 fact 会更新索引（但旧 fact 仍存在）。"""
        bb = Blackboard()
        f1 = bb.post_fact("nginx 1.18", 1.0, "recon", key="service:80")
        f2 = bb.post_fact("nginx 1.20", 0.9, "exploit", key="service:80")
        assert bb._fact_keys["service:80"] == f2.id
        assert bb.get_fact_by_key("service:80").id == f2.id
        # 旧 fact 仍可通过 id 访问
        assert bb.get_fact(f1.id) is not None


# ═══════════════════════════════════════════════════════════════════════
# TestBlackboardConflictDetection — 冲突检测
# ═══════════════════════════════════════════════════════════════════════

class TestBlackboardConflictDetection:
    """Blackboard 冲突检测。"""

    def test_no_conflict_same_service(self):
        """同 key、同服务名 → 无冲突。"""
        bb = Blackboard()
        bb.post_fact("nginx 1.18 on port 80", 1.0, "recon",
                    key="service:10.0.0.1:80")
        bb.post_fact("nginx 1.18.0 confirmed", 1.0, "exploit",
                    key="service:10.0.0.1:80")
        assert len(bb.get_conflicts()) == 0

    def test_conflict_different_services(self):
        """同 key、不同服务名 → 冲突。"""
        bb = Blackboard()
        bb.post_fact("nginx on port 80", 1.0, "recon",
                    key="service:10.0.0.1:80")
        bb.post_fact("Apache on port 80", 0.8, "exploit",
                    key="service:10.0.0.1:80")
        conflicts = bb.get_conflicts()
        assert len(conflicts) == 1
        assert conflicts[0]["key"] == "service:10.0.0.1:80"

    def test_conflict_different_databases(self):
        """同 key 但不同数据库 → 冲突。"""
        bb = Blackboard()
        bb.post_fact("MySQL 5.7", 1.0, "recon", key="db:3306")
        bb.post_fact("PostgreSQL 12", 0.7, "analysis", key="db:3306")
        assert len(bb.get_conflicts()) == 1

    def test_no_conflict_different_keys(self):
        """不同 key → 永不冲突。"""
        bb = Blackboard()
        bb.post_fact("nginx", 1.0, "recon", key="service:80")
        bb.post_fact("Apache", 1.0, "recon", key="service:8080")
        assert len(bb.get_conflicts()) == 0

    def test_no_conflict_without_key(self):
        """无 key 的 fact 不参与冲突检测。"""
        bb = Blackboard()
        bb.post_fact("nginx", 1.0, "recon")
        bb.post_fact("Apache", 1.0, "recon")
        assert len(bb.get_conflicts()) == 0

    def test_conflict_linux_vs_windows(self):
        bb = Blackboard()
        bb.post_fact("Linux server", 1.0, "recon", key="os:target")
        bb.post_fact("Windows Server 2019", 0.8, "exploit", key="os:target")
        assert len(bb.get_conflicts()) == 1

    def test_conflict_php_vs_python(self):
        bb = Blackboard()
        bb.post_fact("PHP 7.4", 1.0, "recon", key="tech:target")
        bb.post_fact("Python/Flask", 0.9, "analysis", key="tech:target")
        assert len(bb.get_conflicts()) == 1

    def test_resolve_conflict(self):
        bb = Blackboard()
        f1 = bb.post_fact("nginx", 1.0, "recon", key="srv:80")
        f2 = bb.post_fact("Apache", 0.8, "exploit", key="srv:80")
        assert len(bb.get_conflicts()) == 1

        bb.resolve_conflict("srv:80", f1.id)
        assert len(bb.get_conflicts()) == 0
        assert bb._fact_keys["srv:80"] == f1.id

    def test_is_contradictory_static(self):
        """_is_contradictory 静态方法。"""
        assert Blackboard._is_contradictory("nginx 1.18", "Apache 2.4") is True
        assert Blackboard._is_contradictory("nginx 1.18", "nginx 1.20") is False
        assert Blackboard._is_contradictory("port 80 open", "port 80 closed") is True
        assert Blackboard._is_contradictory("MySQL 5.7", "MariaDB 10.3") is True


# ═══════════════════════════════════════════════════════════════════════
# TestBlackboardAutoLink — Fact↔Hypothesis 自动关联
# ═══════════════════════════════════════════════════════════════════════

class TestBlackboardAutoLink:
    """Fact 发布时自动匹配关联假设。"""

    def test_fact_auto_links_matching_hypothesis(self):
        bb = Blackboard()
        hyp = bb.post_hypothesis(
            "可能存在 SQL 注入漏洞",
            "SQL injection in login page",
        )
        fact = bb.post_fact(
            "login page returns SQL error", 0.8, "recon",
            key="vuln:login:sqli",
        )
        assert hyp.id in fact.related_hypotheses
        assert fact.id in hyp.supporting_facts

    def test_fact_does_not_link_irrelevant_hypothesis(self):
        bb = Blackboard()
        hyp = bb.post_hypothesis("可能存在 XSS", "XSS in search")
        fact = bb.post_fact("MySQL error detected", 0.8, "recon")
        # "MySQL" 与 "XSS/search" 不应匹配
        assert hyp.id not in fact.related_hypotheses

    def test_fact_links_only_active_hypotheses(self):
        bb = Blackboard()
        hyp = bb.post_hypothesis("SQL injection", "SQLi")
        bb.falsify_hypothesis(hyp.id, "confirmed safe")
        fact = bb.post_fact("SQL error found", 0.8, "recon")
        assert hyp.id not in fact.related_hypotheses

    def test_multiple_keyword_match(self):
        """至少 2 个关键词重叠才算匹配。"""
        bb = Blackboard()
        hyp = bb.post_hypothesis("file upload bypass via PHP wrapper", "LFI")
        # "PHP" 单个词不满足 >=2 重叠阈值
        fact1 = bb.post_fact("PHP detected", 1.0, "recon")
        assert hyp.id not in fact1.related_hypotheses

        # "PHP wrapper file upload" 有足够重叠
        fact2 = bb.post_fact("PHP wrapper file upload endpoint", 1.0, "recon")
        assert hyp.id in fact2.related_hypotheses


# ═══════════════════════════════════════════════════════════════════════
# TestBlackboardKeyFilter — key-based 订阅过滤
# ═══════════════════════════════════════════════════════════════════════

class TestBlackboardKeyFilter:
    """基于 key 的订阅过滤。"""

    def test_subscribe_with_key_filter_matches(self):
        bb = Blackboard()
        received = []

        bb.subscribe(BlackboardEvent.FACT_ADDED,
                    lambda e, p: received.append(p),
                    key_filter="service:80")

        bb.post_fact("nginx", 1.0, "recon", key="service:80")
        assert len(received) == 1

    def test_subscribe_with_key_filter_skips_mismatch(self):
        bb = Blackboard()
        received = []

        bb.subscribe(BlackboardEvent.FACT_ADDED,
                    lambda e, p: received.append(p),
                    key_filter="service:80")

        bb.post_fact("mysql", 1.0, "recon", key="service:3306")
        assert len(received) == 0

    def test_subscribe_without_key_filter_receives_all(self):
        bb = Blackboard()
        received = []

        bb.subscribe(BlackboardEvent.FACT_ADDED,
                    lambda e, p: received.append(p))

        bb.post_fact("nginx", 1.0, "recon", key="service:80")
        bb.post_fact("mysql", 1.0, "recon", key="service:3306")
        assert len(received) == 2

    def test_unsubscribe_removes_key_filter(self):
        bb = Blackboard()
        received = []

        def cb(e, p):
            received.append(p)

        bb.subscribe(BlackboardEvent.FACT_ADDED, cb, key_filter="service:80")
        bb.unsubscribe(BlackboardEvent.FACT_ADDED, cb)

        bb.post_fact("nginx", 1.0, "recon", key="service:80")
        assert len(received) == 0

    def test_multiple_subscribers_different_filters(self):
        bb = Blackboard()
        r80 = []
        r3306 = []

        bb.subscribe(BlackboardEvent.FACT_ADDED,
                    lambda e, p: r80.append(p), key_filter="service:80")
        bb.subscribe(BlackboardEvent.FACT_ADDED,
                    lambda e, p: r3306.append(p), key_filter="service:3306")

        bb.post_fact("nginx", 1.0, "recon", key="service:80")
        bb.post_fact("mysql", 1.0, "recon", key="service:3306")

        assert len(r80) == 1
        assert len(r3306) == 1


# ═══════════════════════════════════════════════════════════════════════
# TestBlackboardSerialization — 新字段序列化/反序列化
# ═══════════════════════════════════════════════════════════════════════

class TestBlackboardSerializationV2:
    """to_dict/from_dict 保留 key 和 conflict_log。"""

    def test_fact_key_persisted(self):
        bb = Blackboard()
        bb.post_fact("nginx", 1.0, "recon", key="service:80")
        data = bb.to_dict()
        restored = Blackboard.from_dict(data)
        f = restored.get_fact_by_key("service:80")
        assert f is not None
        assert f.key == "service:80"

    def test_fact_keys_index_persisted(self):
        bb = Blackboard()
        bb.post_fact("nginx", 1.0, "recon", key="srv:80")
        bb.post_fact("mysql", 1.0, "recon", key="srv:3306")
        data = bb.to_dict()
        restored = Blackboard.from_dict(data)
        assert restored.get_fact_by_key("srv:80") is not None
        assert restored.get_fact_by_key("srv:3306") is not None

    def test_conflict_log_persisted(self):
        bb = Blackboard()
        bb.post_fact("nginx", 1.0, "recon", key="srv:80")
        bb.post_fact("Apache", 0.8, "exploit", key="srv:80")
        assert len(bb.get_conflicts()) == 1
        data = bb.to_dict()
        restored = Blackboard.from_dict(data)
        assert len(restored.get_conflicts()) == 1

    def test_backward_compat_old_fact_no_key(self):
        """无 key 的旧格式 fact 反序列化不崩溃。"""
        old_data = {
            "attack_surface": {"targets": {}, "findings": []},
            "facts": {
                "F-1": {
                    "id": "F-1", "content": "old fact",
                    "confidence": 1.0, "source": "recon",
                    "evidence": [], "related_hypotheses": [],
                    "timestamp": 0,
                }
            },
            "hypotheses": {},
            "event_log": [],
        }
        bb = Blackboard.from_dict(old_data)
        f = bb.get_fact("F-1")
        assert f is not None
        assert f.key == ""  # back-compat default


# ═══════════════════════════════════════════════════════════════════════
# TestHypothesisTaskBridge — 假设 → 任务自动桥接
# ═══════════════════════════════════════════════════════════════════════

class TestHypothesisTaskBridge:
    """HypothesisTaskBridge 自动生成验证任务。"""

    @pytest.fixture
    def bb_and_bus(self):
        bb = Blackboard()
        bus = MessageBus()
        return bb, bus

    def test_high_confidence_generates_task(self, bb_and_bus):
        bb, bus = bb_and_bus
        bridge = HypothesisTaskBridge(bb, bus, confidence_threshold=0.7)

        bb.post_hypothesis("SQL injection in login", "SQLi → DB dump",
                          confidence=0.85)

        # 任务应已入队到 exploit queue
        assert bridge.generated_task_count == 1

    def test_low_confidence_skips_task(self, bb_and_bus):
        bb, bus = bb_and_bus
        bridge = HypothesisTaskBridge(bb, bus, confidence_threshold=0.7)

        bb.post_hypothesis("maybe XSS", "XSS in search",
                          confidence=0.3)

        assert bridge.generated_task_count == 0

    def test_exact_threshold_match_generates(self, bb_and_bus):
        bb, bus = bb_and_bus
        bridge = HypothesisTaskBridge(bb, bus, confidence_threshold=0.7)

        bb.post_hypothesis("test", "test path", confidence=0.7)
        assert bridge.generated_task_count == 1

    def test_task_contains_hypothesis_info(self, bb_and_bus):
        bb, bus = bb_and_bus
        bridge = HypothesisTaskBridge(bb, bus, confidence_threshold=0.6)

        hyp = bb.post_hypothesis("SQL injection", "SQLi → DB dump",
                                confidence=0.9)
        # 验证任务入队
        tasks = bus.get_pending_tasks("exploit")
        assert len(tasks) >= 1
        task = tasks[0]
        assert task.hypothesis_id == hyp.id
        assert "SQL injection" in task.instruction

    def test_routing_to_recon(self, bb_and_bus):
        bb, bus = bb_and_bus
        bridge = HypothesisTaskBridge(bb, bus, confidence_threshold=0.6)

        bb.post_hypothesis("port scan needed", "network discovery",
                          confidence=0.8)
        tasks = bus.get_pending_tasks("recon")
        assert len(tasks) >= 1

    def test_routing_to_analysis(self, bb_and_bus):
        bb, bus = bb_and_bus
        bridge = HypothesisTaskBridge(bb, bus, confidence_threshold=0.6)

        bb.post_hypothesis("reverse engineering required", "binary analysis",
                          confidence=0.75)
        tasks = bus.get_pending_tasks("analysis")
        assert len(tasks) >= 1

    def test_routing_defaults_to_exploit(self, bb_and_bus):
        bb, bus = bb_and_bus
        bridge = HypothesisTaskBridge(bb, bus, confidence_threshold=0.6)

        bb.post_hypothesis("unknown attack vector", "mystery exploit",
                          confidence=0.8)
        tasks = bus.get_pending_tasks("exploit")
        assert len(tasks) >= 1

    def test_disconnect_stops_generation(self, bb_and_bus):
        bb, bus = bb_and_bus
        bridge = HypothesisTaskBridge(bb, bus, confidence_threshold=0.6)
        bridge.disconnect()

        bb.post_hypothesis("test", "path", confidence=0.9)
        assert bridge.generated_task_count == 0

    def test_disable_then_enable(self, bb_and_bus):
        bb, bus = bb_and_bus
        bridge = HypothesisTaskBridge(bb, bus, confidence_threshold=0.6)

        bridge.disable()
        bb.post_hypothesis("should not generate", "path", confidence=0.9)
        assert bridge.generated_task_count == 0

        bridge.enable()
        bb.post_hypothesis("should generate", "path", confidence=0.9)
        assert bridge.generated_task_count == 1

    def test_dynamic_threshold_change(self, bb_and_bus):
        bb, bus = bb_and_bus
        bridge = HypothesisTaskBridge(bb, bus, confidence_threshold=0.8)

        bb.post_hypothesis("test", "path", confidence=0.75)
        assert bridge.generated_task_count == 0

        bridge.set_threshold(0.7)
        bb.post_hypothesis("test 2", "path 2", confidence=0.75)
        assert bridge.generated_task_count == 1

    def test_fact_unblocks_hypothesis(self, bb_and_bus):
        bb, bus = bb_and_bus
        bridge = HypothesisTaskBridge(bb, bus, confidence_threshold=0.6)

        hyp = bb.post_hypothesis("SQL injection exploit", "SQLi → dump")
        bb.block_hypothesis(hyp.id, "missing tool")

        # 发布一个匹配的事实
        bb.post_fact("SQL injection exploit vulnerability confirmed",
                    1.0, "recon")

        # 假设应该被解除阻塞
        updated = bb.get_hypothesis(hyp.id)
        assert updated.status == "active"

    def test_custom_agent_routing(self, bb_and_bus):
        bb, bus = bb_and_bus
        custom_routing = {"custom_attack": "recon"}
        bridge = HypothesisTaskBridge(
            bb, bus, confidence_threshold=0.6,
            agent_routing=custom_routing,
        )

        bb.post_hypothesis("custom_attack vector here", "custom_attack path",
                          confidence=0.8)
        tasks = bus.get_pending_tasks("recon")
        assert len(tasks) >= 1

    def test_task_priority_from_confidence(self, bb_and_bus):
        bb, bus = bb_and_bus
        bridge = HypothesisTaskBridge(bb, bus, confidence_threshold=0.5)

        bb.post_hypothesis("critical vuln", "exploit path", confidence=1.0)
        tasks = bus.get_pending_tasks("exploit")
        task = [t for t in tasks if t.task_type == "verify"][0]
        assert task.priority == 10  # 1.0 * 10


# ═══════════════════════════════════════════════════════════════════════
# TestIntegration — 1.2 完整闭环
# ═══════════════════════════════════════════════════════════════════════

class TestProtocolIntegration:
    """1.2 协议的完整集成测试。"""

    def test_full_cycle(self):
        """完整闭环: post_hypothesis → auto-task → post_fact → auto-link → confirm"""
        bb = Blackboard()
        bus = MessageBus()
        bridge = HypothesisTaskBridge(bb, bus, confidence_threshold=0.6)

        # Step 1: ReconAgent 发布高置信度假设
        hyp = bb.post_hypothesis(
            "web server may have SQL injection",
            "SQLi → DB dump → flag",
            confidence=0.85,
        )

        # 验证任务已自动生成
        tasks = bus.get_pending_tasks("exploit")
        assert any(t.hypothesis_id == hyp.id for t in tasks)

        # Step 2: ExploitAgent 执行后发布事实
        fact = bb.post_fact(
            "blind SQL injection confirmed via time-based payload",
            confidence=1.0,
            source="exploit",
            key="vuln:web:sqli",
        )

        # 事实自动关联到假设
        assert hyp.id in fact.related_hypotheses
        assert fact.id in hyp.supporting_facts

        # Step 3: AnalysisAgent 确认假设
        bb.confirm_hypothesis(hyp.id, "confirmed via blind SQLi")
        assert bb.get_hypothesis(hyp.id).status == "confirmed"

    def test_conflict_detection_in_cycle(self):
        """闭环中冲突检测。"""
        bb = Blackboard()
        bus = MessageBus()

        # ReconAgent 说服务是 nginx
        bb.post_fact("nginx 1.18", 1.0, "recon", key="service:web:80")

        # AnalysisAgent 说是 Apache（矛盾！）
        bb.post_fact("Apache 2.4", 0.9, "analysis", key="service:web:80")

        conflicts = bb.get_conflicts()
        assert len(conflicts) == 1
        assert "nginx" in conflicts[0]["fact_a_content"]
        assert "Apache" in conflicts[0]["fact_b_content"]

    def test_key_based_subscription_in_cycle(self):
        """Agent 只订阅自己关心的 key。"""
        bb = Blackboard()
        exploit_events = []
        recon_events = []

        bb.subscribe(BlackboardEvent.FACT_ADDED,
                    lambda e, p: exploit_events.append(p),
                    key_filter="vuln:web:sqli")
        bb.subscribe(BlackboardEvent.FACT_ADDED,
                    lambda e, p: recon_events.append(p),
                    key_filter="service:web:80")

        bb.post_fact("nginx", 1.0, "recon", key="service:web:80")
        bb.post_fact("SQLi blind confirmed", 1.0, "exploit", key="vuln:web:sqli")

        assert len(exploit_events) == 1
        assert "SQLi" in exploit_events[0].content
        assert len(recon_events) == 1
        assert "nginx" in recon_events[0].content

    def test_checkpoint_preserves_protocol_state(self):
        """Checkpoint 保留 1.2 协议状态。"""
        bb = Blackboard()
        bb.post_hypothesis("SQLi may exist", "SQLi → exploit", confidence=0.9)
        bb.post_fact("nginx", 1.0, "recon", key="service:80")
        bb.post_fact("Apache", 0.8, "exploit", key="service:80")  # create conflict

        data = bb.to_dict()
        restored = Blackboard.from_dict(data)

        assert restored.get_fact_by_key("service:80") is not None
        assert len(restored.get_conflicts()) == 1
        assert restored.hypothesis_count == 1
        assert len(restored._fact_keys) == 1
