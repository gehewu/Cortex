"""1.3 上下文窗口分层管理 测试 — ContextWindowManager, ImportanceScorer, StepRecord。"""

import pytest
from agent.context_window import (
    ContextWindowManager, ImportanceScorer, StepRecord,
)


# ═══════════════════════════════════════════════════════════════════════
# TestStepRecord
# ═══════════════════════════════════════════════════════════════════════

class TestStepRecord:
    """StepRecord 格式化和属性。"""

    def test_default_creation(self):
        raw = {"think": "test think", "tool_name": "http",
               "tool_args": {"url": "http://test"}, "output": "200 OK",
               "analysis": {"success": True}}
        r = StepRecord(step_id=1, raw=raw)
        assert r.step_id == 1
        assert r.importance == 0.0
        assert r.is_turning_point is False
        assert r.tier == "hot"

    def test_format_full_includes_all_fields(self):
        raw = {"think": "try login", "tool_name": "http",
               "tool_args": {"url": "http://target/login"},
               "output": "SQL error detected", "analysis": {"analysis": "likely SQLi"}}
        r = StepRecord(step_id=5, raw=raw)
        formatted = r.format_full()
        assert "步骤 5" in formatted
        assert "try login" in formatted
        assert "http" in formatted.lower()
        assert "SQL error" in formatted
        assert "likely SQLi" in formatted

    def test_format_summary_classifies_outcome(self):
        r = StepRecord(step_id=3, raw={
            "think": "", "tool_name": "port_scan",
            "tool_args": {}, "output": "port 3306 open mysql",
            "analysis": {},
        })
        summary = r.format_summary()
        assert "步骤3" in summary
        assert "发现服务" in summary

    def test_format_summary_detects_flag(self):
        r = StepRecord(step_id=10, raw={
            "think": "", "tool_name": "exploit",
            "tool_args": {}, "output": "got flag{test_flag}",
            "analysis": {},
        })
        summary = r.format_summary()
        assert "FLAG" in summary

    def test_format_keypoint_only_for_turning_point(self):
        r = StepRecord(step_id=2, raw={"think": "", "tool_name": "scan",
                       "tool_args": {}, "output": "open", "analysis": {}})
        assert r.format_keypoint() == ""

        r.is_turning_point = True
        r.turning_reason = "发现新服务"
        kp = r.format_keypoint()
        assert "关键#2" in kp
        assert "发现新服务" in kp

    def test_format_full_truncates_long_think(self):
        long_think = "A" * 500
        r = StepRecord(step_id=1, raw={
            "think": long_think, "tool_name": "test",
            "tool_args": {}, "output": "", "analysis": {},
        })
        formatted = r.format_full()
        assert len(r.think) == 500
        # truncated in output
        assert "A" * 300 in formatted
        assert len(formatted) < len(long_think) + 200


# ═══════════════════════════════════════════════════════════════════════
# TestImportanceScorer
# ═══════════════════════════════════════════════════════════════════════

class TestImportanceScorer:
    """重要性评分和转折点检测。"""

    def test_flag_max_score(self):
        r = StepRecord(step_id=1, raw={
            "think": "", "tool_name": "exploit",
            "tool_args": {}, "output": "flag{winner} found!",
            "analysis": {},
        })
        score = ImportanceScorer.score(r)
        assert score == 1.0

    def test_new_service_high_score(self):
        r = StepRecord(step_id=2, raw={
            "think": "checking ports", "tool_name": "port_scan",
            "tool_args": {}, "output": "port 443 open, server: nginx",
            "analysis": {},
        })
        score = ImportanceScorer.score(r)
        assert score >= 0.9

    def test_vulnerability_found(self):
        r = StepRecord(step_id=3, raw={
            "think": "", "tool_name": "sqli_test",
            "tool_args": {}, "output": "SQL injection vulnerability confirmed",
            "analysis": {},
        })
        score = ImportanceScorer.score(r)
        assert score >= 0.85

    def test_credential_found(self):
        r = StepRecord(step_id=4, raw={
            "think": "", "tool_name": "dump",
            "tool_args": {}, "output": "password: admin123",
            "analysis": {},
        })
        score = ImportanceScorer.score(r)
        assert score >= 0.8

    def test_error_revealing(self):
        r = StepRecord(step_id=5, raw={
            "think": "", "tool_name": "http",
            "tool_args": {}, "output": "SQL error: syntax error near... stack trace: ...",
            "analysis": {},
        })
        score = ImportanceScorer.score(r)
        assert score >= 0.7

    def test_routine_scan_low_score(self):
        r = StepRecord(step_id=6, raw={
            "think": "basic scan", "tool_name": "nmap",
            "tool_args": {}, "output": "scanning... done",
            "analysis": {},
        })
        score = ImportanceScorer.score(r)
        assert score <= 0.3

    def test_failed_attempt_min_score(self):
        r = StepRecord(step_id=7, raw={
            "think": "", "tool_name": "test",
            "tool_args": {}, "output": "error: connection refused",
            "analysis": {},
        })
        score = ImportanceScorer.score(r)
        assert score <= 0.2

    def test_turning_point_flag(self):
        r = StepRecord(step_id=1, raw={
            "think": "", "tool_name": "exploit",
            "tool_args": {}, "output": "flag{test}",
            "analysis": {},
        })
        is_tp, reason = ImportanceScorer.detect_turning_point(r)
        assert is_tp is True
        assert "flag" in reason.lower()

    def test_turning_point_vulnerability(self):
        r = StepRecord(step_id=2, raw={
            "think": "", "tool_name": "sqli_test",
            "tool_args": {}, "output": "SQL injection vulnerability found",
            "analysis": {},
        })
        is_tp, reason = ImportanceScorer.detect_turning_point(r)
        assert is_tp is True

    def test_turning_point_new_service(self):
        r = StepRecord(step_id=3, raw={
            "think": "", "tool_name": "nmap",
            "tool_args": {}, "output": "discovered new service on port 22",
            "analysis": {},
        })
        is_tp, reason = ImportanceScorer.detect_turning_point(r)
        assert is_tp is True

    def test_no_turning_point_routine(self):
        r = StepRecord(step_id=4, raw={
            "think": "", "tool_name": "scan",
            "tool_args": {}, "output": "routine check ok",
            "analysis": {},
        })
        is_tp, _ = ImportanceScorer.detect_turning_point(r)
        assert is_tp is False

    def test_analysis_success_boosts_score(self):
        r = StepRecord(step_id=1, raw={
            "think": "", "tool_name": "test",
            "tool_args": {}, "output": "did something",
            "analysis": {"success": True},
        })
        score = ImportanceScorer.score(r)
        assert score >= 0.3  # base boost from success


# ═══════════════════════════════════════════════════════════════════════
# TestContextWindowManager — 分层管理
# ═══════════════════════════════════════════════════════════════════════

class TestContextWindowManager:
    """ContextWindowManager 核心功能。"""

    def _make_step(self, think="", tool_name="test",
                   output="", analysis=None):
        return {
            "think": think, "tool_name": tool_name,
            "tool_args": {}, "output": output,
            "analysis": analysis or {},
        }

    def test_add_step_increments_counter(self):
        ctx = ContextWindowManager()
        ctx.add_step(self._make_step(output="step1"))
        ctx.add_step(self._make_step(output="step2"))
        assert ctx.step_count == 2

    def test_add_step_scores_importance(self):
        ctx = ContextWindowManager()
        ctx.add_step(self._make_step(output="flag{found}"))
        step = ctx.get_step(1)
        assert step.importance == 1.0
        assert step.is_turning_point

    def test_hot_warm_cold_tiers(self):
        """验证 hot/warm/cold 三层分配。"""
        ctx = ContextWindowManager(hot_size=3, warm_size=5)
        for i in range(12):
            ctx.add_step(self._make_step(output=f"step {i+1}"))

        assert ctx.get_step(12).tier == "hot"   # last 3
        assert ctx.get_step(11).tier == "hot"
        assert ctx.get_step(10).tier == "hot"
        assert ctx.get_step(9).tier == "warm"    # 4th-8th from end
        assert ctx.get_step(5).tier == "warm"
        assert ctx.get_step(4).tier == "cold"    # before warm
        assert ctx.get_step(1).tier == "cold"

    def test_default_hot_size(self):
        ctx = ContextWindowManager(hot_size=2)
        for i in range(5):
            ctx.add_step(self._make_step())
        hot_count = sum(1 for s in ctx._steps if s.tier == "hot")
        assert hot_count == 2

    def test_build_context_has_stats_line(self):
        ctx = ContextWindowManager()
        ctx.add_step(self._make_step(output="port 80 open nginx"))
        built = ctx.build_context(max_tokens=500)
        assert "上下文" in built
        assert "hot=" in built

    def test_build_context_has_hot_section(self):
        ctx = ContextWindowManager(hot_size=3)
        ctx.add_step(self._make_step(think="test think",
                     output="found something", tool_name="http"))
        built = ctx.build_context(max_tokens=1000)
        assert "最近步骤" in built
        assert "test think" in built

    def test_build_context_with_turning_point(self):
        ctx = ContextWindowManager(hot_size=1, warm_size=2)
        # Add many steps, including a turning point early
        for i in range(10):
            if i == 3:
                ctx.add_step(self._make_step(output="flag{early}", tool_name="test"))
            else:
                ctx.add_step(self._make_step(output=f"routine {i}"))
        built = ctx.build_context(max_tokens=1000)
        # The early flag should appear in cold tier as a turning point
        assert "关键" in built or "早期关键发现" in built

    def test_build_context_token_budget_respected(self):
        """Large budget context should contain more content than small budget."""
        ctx = ContextWindowManager()
        for i in range(15):
            ctx.add_step(self._make_step(
                think=f"step {i} thinking about the problem in detail",
                output=f"output for step {i} with lots of data " * 3,
                tool_name="http",
            ))
        small = ctx.build_context(max_tokens=500)
        large = ctx.build_context(max_tokens=5000)
        assert len(large) > len(small)

    def test_search_finds_matching_steps(self):
        ctx = ContextWindowManager()
        ctx.add_step(self._make_step(output="nginx on port 80", tool_name="port_scan"))
        ctx.add_step(self._make_step(output="mysql on port 3306", tool_name="port_scan"))
        ctx.add_step(self._make_step(output="apache on port 8080", tool_name="port_scan"))

        results = ctx.search("nginx")
        assert len(results) >= 1
        assert "nginx" in results[0]["output_snippet"]

    def test_search_no_match(self):
        ctx = ContextWindowManager()
        ctx.add_step(self._make_step(output="nginx on port 80"))
        results = ctx.search("postgresql")
        assert len(results) == 0

    def test_search_matches_think(self):
        ctx = ContextWindowManager()
        ctx.add_step(self._make_step(think="maybe SQL injection here",
                     output="no result"))
        results = ctx.search("SQL injection")
        assert len(results) >= 1

    def test_search_max_results(self):
        ctx = ContextWindowManager()
        for i in range(10):
            ctx.add_step(self._make_step(output=f"nginx port {i}"))
        results = ctx.search("nginx", max_results=3)
        assert len(results) == 3

    def test_clear_resets_all(self):
        ctx = ContextWindowManager()
        ctx.add_step(self._make_step(output="flag{test}"))
        assert ctx.step_count == 1
        assert len(ctx.get_turning_points()) == 1

        ctx.clear()
        assert ctx.step_count == 0
        assert len(ctx.get_turning_points()) == 0

    def test_get_step_returns_none_for_missing(self):
        ctx = ContextWindowManager()
        assert ctx.get_step(999) is None

    def test_turning_points_tracked(self):
        ctx = ContextWindowManager()
        ctx.add_step(self._make_step(output="routine"))
        ctx.add_step(self._make_step(output="flag{winner}"))
        ctx.add_step(self._make_step(output="routine2"))
        tps = ctx.get_turning_points()
        assert len(tps) == 1
        assert tps[0].step_id == 2


# ═══════════════════════════════════════════════════════════════════════
# TestTokenBudget — Token 预算行为
# ═══════════════════════════════════════════════════════════════════════

class TestTokenBudget:
    """验证 token 预算分配行为。"""

    def _make_rich_step(self, idx, output=""):
        return {
            "think": f"step {idx} detailed analysis of target behavior",
            "tool_name": "http",
            "tool_args": {"url": f"http://target/{idx}"},
            "output": output or f"response for step {idx}: HTTP 200 OK with data",
            "analysis": {"success": True, "analysis": f"findings for step {idx}"},
        }

    def test_tiny_budget_still_includes_hot(self):
        ctx = ContextWindowManager(hot_size=2)
        ctx.add_step(self._make_rich_step(1, output="flag{test}"))
        built = ctx.build_context(max_tokens=100)
        # Should still have hot section even with tiny budget
        assert len(built) > 0
        assert "最近步骤" in built or "上下文" in built

    def test_warm_omitted_when_token_tight(self):
        """When budget is very small, warm/cold should be omitted first."""
        ctx = ContextWindowManager(hot_size=2, warm_size=10)
        for i in range(20):
            ctx.add_step(self._make_rich_step(i))
        built = ctx.build_context(max_tokens=300)
        # Hot should always be present
        assert "最近步骤" in built

    def test_cold_includes_turning_points(self):
        ctx = ContextWindowManager(hot_size=1, warm_size=1)
        for i in range(20):
            if i == 5:
                ctx.add_step({
                    "think": "found vuln", "tool_name": "sqli",
                    "tool_args": {}, "output": "SQL injection vulnerability confirmed",
                    "analysis": {},
                })
            else:
                ctx.add_step({
                    "think": f"step{i}", "tool_name": "scan",
                    "tool_args": {}, "output": f"routine {i}",
                    "analysis": {},
                })
        built = ctx.build_context(max_tokens=2000)
        assert "关键" in built or "早期关键发现" in built


# ═══════════════════════════════════════════════════════════════════════
# TestTokenEstimation
# ═══════════════════════════════════════════════════════════════════════

class TestTokenEstimation:
    """Token 估算。"""

    def test_english_text(self):
        text = "This is a test of the token estimation system for English text only."
        est = ContextWindowManager._estimate_tokens(text)
        word_count = len(text.split())
        # Rough: 4 chars/token → ~13 tokens
        assert 8 <= est <= 25

    def test_chinese_text(self):
        text = "这是一个测试中文字符的令牌估算系统的测试"
        est = ContextWindowManager._estimate_tokens(text)
        # Chinese: ~1.5 chars/token → ~14 tokens
        assert 8 <= est <= 25

    def test_mixed_text(self):
        text = "nginx 1.18 on port 80 发现新服务"
        est = ContextWindowManager._estimate_tokens(text)
        assert est > 0

    def test_empty_string(self):
        assert ContextWindowManager._estimate_tokens("") == 0


# ═══════════════════════════════════════════════════════════════════════
# TestIntegration — ContextWindowManager 与 TaskAgent 风格的使用
# ═══════════════════════════════════════════════════════════════════════

class TestContextWindowIntegration:
    """模拟 TaskAgent 使用模式的集成测试。"""

    def test_simulated_agent_loop(self):
        """模拟 20 步 Agent 循环，验证分层上下文质量。"""
        ctx = ContextWindowManager(hot_size=4, warm_size=8, max_tokens=2500)

        operations = [
            ("nmap scan", "ports 80, 443 open"),
            ("dir_enum", "found /admin, /api"),
            ("tech_detect", "nginx 1.18, PHP 7.4"),
            ("http /api", "returns JSON, auth required"),
            ("sqli_test /api", "no SQLi detected"),
            ("xss_test", "no XSS"),
            ("http /admin", "login page, no captcha"),
            ("brute_force", "admin:admin works!"),      # ← turning point
            ("login", "success, JWT token received"),
            ("jwt_analyze", "weak secret found"),
            ("jwt_forge", "forged admin token"),
            ("access_admin", "admin panel access granted"),
            ("file_upload", "upload allowed, no filter"),
            ("upload_shell", "shell.php uploaded"),
            ("access_shell", "RCE obtained!"),
            ("find_flag", "flag{context_window_test}"), # ← turning point
            ("verify_flag", "flag confirmed"),
            ("cleanup", "traces removed"),
            ("report", "writeup generated"),
            ("final", "all done"),
        ]

        for tool, output in operations:
            ctx.add_step({
                "think": f"trying {tool}",
                "tool_name": tool,
                "tool_args": {},
                "output": output,
                "analysis": {"success": "error" not in output.lower()},
            })

        # Build context
        context = ctx.build_context(max_tokens=2000)

        # Verify structure
        assert "最近步骤" in context  # Hot section
        assert "上下文" in context   # Stats line

        # Verify turning points captured
        tps = ctx.get_turning_points()
        assert len(tps) >= 2  # brute_force + find_flag

        # Verify searchability
        results = ctx.search("flag")
        assert len(results) >= 1
        assert "context_window_test" in results[0]["output_snippet"]

    def test_context_does_not_grow_unbounded(self):
        """100 步后 context 大小仍应在预算内。"""
        ctx = ContextWindowManager(hot_size=5, warm_size=10)
        for i in range(100):
            ctx.add_step({
                "think": f"step {i} analysis with moderate detail about the target",
                "tool_name": "scan",
                "tool_args": {"target": f"host{i}"},
                "output": f"result for step {i}: moderate output with details",
                "analysis": {"success": True},
            })

        for budget in [1000, 2000, 3000]:
            context = ctx.build_context(max_tokens=budget)
            est = ContextWindowManager._estimate_tokens(context)
            # Allow some buffer over the budget (estimation is approximate)
            assert est <= budget * 1.5, f"Context grew to ~{est} tokens on {budget} budget"

    def test_importance_decay_over_distance(self):
        """后期高重要性步骤应在 hot 层中保留。"""
        ctx = ContextWindowManager(hot_size=3, warm_size=5)
        # 20 routine steps then a flag
        for i in range(20):
            ctx.add_step({
                "think": f"routine {i}", "tool_name": "scan",
                "tool_args": {}, "output": f"ok {i}",
                "analysis": {},
            })
        ctx.add_step({
            "think": "found flag", "tool_name": "exploit",
            "tool_args": {}, "output": "flag{late_find}",
            "analysis": {},
        })

        last = ctx.get_step(21)
        assert last is not None
        assert last.importance == 1.0
        assert last.tier == "hot"  # Should be in hot because it's recent
        assert last.is_turning_point
