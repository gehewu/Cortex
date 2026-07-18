"""Blackboard 测试 — 事实管理、假设管理、订阅机制、序列化。"""

import pytest
from agent.blackboard import (
    Blackboard, BlackboardEvent, Fact, Hypothesis,
)
from agent.attack_surface import AttackSurface


class TestFact:
    """Fact 数据结构。"""

    def test_create_fact(self):
        f = Fact(id="F-1", content="port 80 open", confidence=1.0, source="recon")
        assert f.id == "F-1"
        assert f.is_confirmed() is True
        assert f.is_likely() is True
        assert f.is_uncertain() is False

    def test_uncertain_fact(self):
        f = Fact(id="F-2", content="maybe SQLi", confidence=0.3, source="exploit")
        assert f.is_confirmed() is False
        assert f.is_likely() is False
        assert f.is_uncertain() is True

    def test_likely_fact(self):
        f = Fact(id="F-3", content="likely XSS", confidence=0.7, source="recon")
        assert f.is_confirmed() is False
        assert f.is_likely() is True
        assert f.is_uncertain() is False


class TestHypothesis:
    """Hypothesis 数据结构。"""

    def test_default_status(self):
        h = Hypothesis(id="H-1", description="SQLi at /login",
                       attack_path="SQLi → bypass auth")
        assert h.status == "active"
        assert h.confidence == 0.5
        assert h.priority == 0

    def test_with_supporting_facts(self):
        h = Hypothesis(id="H-1", description="XSS", attack_path="XSS → cookie steal",
                       supporting_facts=["F-1", "F-2"])
        assert len(h.supporting_facts) == 2


class TestBlackboardFacts:
    """Blackboard 事实管理。"""

    def setup_method(self):
        self.bb = Blackboard()

    def test_post_fact(self):
        f = self.bb.post_fact("port 80 open", confidence=1.0, source="recon")
        assert f.id.startswith("FACT-")
        assert self.bb.fact_count == 1

    def test_post_fact_with_evidence(self):
        f = self.bb.post_fact("SQL error", confidence=0.8, source="exploit",
                              evidence=["syntax error near '"])
        assert len(f.evidence) == 1

    def test_update_fact_confidence(self):
        f = self.bb.post_fact("maybe SQLi", confidence=0.4, source="recon")
        self.bb.update_fact_confidence(f.id, 0.9, ["confirmed by time-based"])
        fact = self.bb.get_fact(f.id)
        assert fact.confidence == 0.9
        assert len(fact.evidence) == 1

    def test_get_confirmed_facts(self):
        self.bb.post_fact("f1", confidence=1.0, source="recon")
        self.bb.post_fact("f2", confidence=0.3, source="exploit")
        self.bb.post_fact("f3", confidence=0.95, source="recon")
        confirmed = self.bb.get_confirmed_facts()
        assert len(confirmed) == 2

    def test_get_uncertain_facts(self):
        self.bb.post_fact("f1", confidence=0.3, source="recon")
        self.bb.post_fact("f2", confidence=0.35, source="exploit")
        self.bb.post_fact("f3", confidence=1.0, source="recon")
        uncertain = self.bb.get_uncertain_facts()
        assert len(uncertain) == 2

    def test_get_facts_for_hypothesis(self):
        hyp = self.bb.post_hypothesis("test", "path")
        self.bb.post_fact("f1", 0.8, "recon", related_hypothesis_id=hyp.id)
        self.bb.post_fact("f2", 0.9, "exploit", related_hypothesis_id=hyp.id)
        self.bb.post_fact("f3", 0.5, "recon")  # 不关联
        facts = self.bb.get_facts_for_hypothesis(hyp.id)
        assert len(facts) == 2


class TestBlackboardHypotheses:
    """Blackboard 假设管理。"""

    def setup_method(self):
        self.bb = Blackboard()

    def test_post_hypothesis(self):
        h = self.bb.post_hypothesis("SQLi at /login", "SQLi → bypass auth",
                                    confidence=0.6, priority=5)
        assert h.id.startswith("HYP-")
        assert h.status == "active"
        assert self.bb.hypothesis_count == 1

    def test_confirm_hypothesis(self):
        h = self.bb.post_hypothesis("test", "path")
        self.bb.confirm_hypothesis(h.id, "confirmed via blind SQLi")
        hyp = self.bb.get_hypothesis(h.id)
        assert hyp.status == "confirmed"
        assert hyp.confidence == 1.0

    def test_falsify_hypothesis(self):
        h = self.bb.post_hypothesis("test", "path")
        self.bb.falsify_hypothesis(h.id, "no injection point", ["F-1"])
        hyp = self.bb.get_hypothesis(h.id)
        assert hyp.status == "falsified"
        assert hyp.confidence == 0.0
        assert "F-1" in hyp.contradicting_facts

    def test_block_hypothesis(self):
        h = self.bb.post_hypothesis("test", "path")
        self.bb.block_hypothesis(h.id, "need admin credentials")
        hyp = self.bb.get_hypothesis(h.id)
        assert hyp.status == "blocked"

    def test_assign_hypothesis(self):
        h = self.bb.post_hypothesis("test", "path")
        self.bb.assign_hypothesis(h.id, "exploit")
        hyp = self.bb.get_hypothesis(h.id)
        assert hyp.assigned_to == "exploit"

    def test_get_active_hypotheses_sorted_by_priority(self):
        self.bb.post_hypothesis("low", "path1", priority=1)
        self.bb.post_hypothesis("high", "path2", priority=10)
        self.bb.post_hypothesis("mid", "path3", priority=5)
        h_false = self.bb.post_hypothesis("falsified", "path4", priority=99)
        self.bb.falsify_hypothesis(h_false.id, "nope")
        active = self.bb.get_active_hypotheses()
        assert len(active) == 3
        assert active[0].priority >= active[1].priority >= active[2].priority
        # 已证伪的不在 active 中
        assert "falsified" not in [h.description for h in active]

    def test_get_hypotheses_assigned_to(self):
        h1 = self.bb.post_hypothesis("a", "p1")
        h2 = self.bb.post_hypothesis("b", "p2")
        self.bb.assign_hypothesis(h1.id, "recon")
        self.bb.assign_hypothesis(h2.id, "exploit")
        recon_h = self.bb.get_hypotheses_assigned_to("recon")
        assert len(recon_h) == 1
        assert recon_h[0].id == h1.id


class TestBlackboardSubscription:
    """Blackboard 订阅机制。"""

    def setup_method(self):
        self.bb = Blackboard()
        self.events = []

    def _callback(self, event_type, payload):
        self.events.append((event_type, type(payload).__name__))

    def test_fact_added_event(self):
        self.bb.subscribe(BlackboardEvent.FACT_ADDED, self._callback)
        self.bb.post_fact("test", 0.8, "recon")
        assert len(self.events) == 1
        assert self.events[0][0] == BlackboardEvent.FACT_ADDED
        assert self.events[0][1] == "Fact"

    def test_hypothesis_updated_event(self):
        self.bb.subscribe(BlackboardEvent.HYPOTHESIS_UPDATED, self._callback)
        h = self.bb.post_hypothesis("test", "path")
        self.bb.confirm_hypothesis(h.id, "confirmed")
        # 一次 post 事件 + 一次 confirm 事件
        assert len(self.events) >= 1
        # 最后一次是 HYPOTHESIS_UPDATED
        assert self.events[-1][0] == BlackboardEvent.HYPOTHESIS_UPDATED

    def test_unsubscribe(self):
        self.bb.subscribe(BlackboardEvent.FACT_ADDED, self._callback)
        self.bb.post_fact("f1", 0.5, "recon")
        assert len(self.events) == 1
        self.bb.unsubscribe(BlackboardEvent.FACT_ADDED, self._callback)
        self.bb.post_fact("f2", 0.5, "recon")
        assert len(self.events) == 1  # 不再增长

    def test_multiple_subscribers(self):
        events2 = []
        self.bb.subscribe(BlackboardEvent.FACT_ADDED, self._callback)
        self.bb.subscribe(BlackboardEvent.FACT_ADDED,
                          lambda et, pl: events2.append(pl))
        self.bb.post_fact("test", 0.5, "recon")
        assert len(self.events) == 1
        assert len(events2) == 1


class TestBlackboardStats:
    """Blackboard 统计。"""

    def test_empty_stats(self):
        bb = Blackboard()
        stats = bb.get_stats()
        assert stats["targets"] == 0
        assert stats["facts"] == 0
        assert stats["hypotheses_total"] == 0

    def test_populated_stats(self):
        bb = Blackboard()
        bb.get_or_create_target("10.0.0.1")
        bb.add_service("10.0.0.1", 80, service_name="http")
        bb.post_fact("f1", 1.0, "recon")
        bb.post_fact("f2", 0.3, "exploit")
        h1 = bb.post_hypothesis("h1", "p1")
        bb.confirm_hypothesis(h1.id)
        h2 = bb.post_hypothesis("h2", "p2")
        bb.falsify_hypothesis(h2.id, "nope")

        stats = bb.get_stats()
        assert stats["targets"] == 1
        assert stats["services"] == 1
        assert stats["facts"] == 2
        assert stats["confirmed_facts"] == 1
        assert stats["hypotheses_total"] == 2
        assert stats["hypotheses_active"] == 0
        assert stats["hypotheses_confirmed"] == 1
        assert stats["hypotheses_falsified"] == 1


class TestBlackboardSerialization:
    """Blackboard 序列化/反序列化。"""

    def test_roundtrip_empty(self):
        bb = Blackboard()
        data = bb.to_dict()
        restored = Blackboard.from_dict(data)
        assert restored.fact_count == 0
        assert restored.hypothesis_count == 0

    def test_roundtrip_with_data(self):
        bb = Blackboard()
        bb.get_or_create_target("10.0.0.1")
        bb.add_service("10.0.0.1", 80, service_name="http")
        bb.post_fact("port 80 open", 1.0, "recon")
        h = bb.post_hypothesis("SQLi", "SQLi → dump", priority=5)
        bb.add_finding("XSS", "high", "10.0.0.1", "<script>alert(1)</script>")

        data = bb.to_dict()
        restored = Blackboard.from_dict(data)

        assert "10.0.0.1" in restored.targets
        assert restored.fact_count == 1
        assert restored.hypothesis_count == 1
        assert restored.get_hypothesis(h.id).priority == 5
        assert len(restored.findings) == 1

    def test_roundtrip_preserves_hypothesis_status(self):
        bb = Blackboard()
        h1 = bb.post_hypothesis("confirmed", "p")
        h2 = bb.post_hypothesis("falsified", "p")
        bb.confirm_hypothesis(h1.id)
        bb.falsify_hypothesis(h2.id, "nope", ["F-1"])

        restored = Blackboard.from_dict(bb.to_dict())
        assert restored.get_hypothesis(h1.id).status == "confirmed"
        assert restored.get_hypothesis(h2.id).status == "falsified"
        assert "F-1" in restored.get_hypothesis(h2.id).contradicting_facts


class TestBlackboardAttackSurfaceCompatibility:
    """Blackboard 对 AttackSurface 的兼容性。"""

    def test_attack_surface_property(self):
        bb = Blackboard()
        assert isinstance(bb.attack_surface, AttackSurface)

    def test_delegated_methods(self):
        bb = Blackboard()
        bb.get_or_create_target("10.0.0.1")
        bb.add_service("10.0.0.1", 22, service_name="ssh")
        bb.add_finding("test", "info", "10.0.0.1")

        summary = bb.get_summary()
        assert "10.0.0.1" in summary
        assert "22" in summary
        assert len(bb.findings) == 1

    def test_existing_attack_surface_wrapped(self):
        existing = AttackSurface()
        existing.get_or_create_target("192.168.1.1")
        bb = Blackboard(attack_surface=existing)
        assert "192.168.1.1" in bb.targets
