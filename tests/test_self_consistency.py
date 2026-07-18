"""SelfConsistencyVoter 测试。

测试范围:
  - DecisionResult / DecisionType 数据结构
  - 四个静态解析器（flag/vuln/stuck/ranking）
  - decide() 核心逻辑（投票、置信度、深度分析升级）
  - decide_sync() 同步包装
  - 四个便捷工厂方法
  - flag_detector 集成
"""

import json
import pytest
from unittest.mock import MagicMock, patch, PropertyMock

from utils.self_consistency import (
    SelfConsistencyVoter,
    DecisionType,
    DecisionResult,
    create_voter_from_config,
)


# ═══════════════════════════════════════════════════════════════════════════
# 辅助
# ═══════════════════════════════════════════════════════════════════════════


def _mock_llm_response(content: str) -> MagicMock:
    mock_resp = MagicMock()
    mock_resp.choices = [MagicMock()]
    mock_resp.choices[0].message.content = content
    return mock_resp


# ═══════════════════════════════════════════════════════════════════════════
# TestDecisionResult
# ═══════════════════════════════════════════════════════════════════════════


class TestDecisionResult:
    def test_default_construction(self):
        dr = DecisionResult(decision="yes", confidence=0.8)
        assert dr.decision == "yes"
        assert dr.confidence == 0.8
        assert dr.all_votes == {}
        assert dr.escalated is False
        assert dr.deep_analysis is None

    def test_full_construction(self):
        dr = DecisionResult(
            decision="is_flag",
            confidence=0.857,
            all_votes={"is_flag": 6, "not_flag": 1},
            individual_responses=["r1", "r2"],
            escalated=False,
        )
        assert dr.confidence == 0.857
        assert dr.all_votes["is_flag"] == 6

    def test_escalated_with_deep(self):
        dr = DecisionResult(
            decision="is_flag",
            confidence=0.5,
            escalated=True,
            deep_analysis="经详细分析...",
        )
        assert dr.escalated is True
        assert "详细分析" in dr.deep_analysis


# ═══════════════════════════════════════════════════════════════════════════
# TestDecisionType
# ═══════════════════════════════════════════════════════════════════════════


class TestDecisionType:
    def test_all_types_defined(self):
        assert DecisionType.FLAG_VERIFICATION.value == "flag_verification"
        assert DecisionType.VULNERABILITY_CONFIRMATION.value == "vuln_confirm"
        assert DecisionType.ATTACK_SURFACE_RANKING.value == "attack_surface"
        assert DecisionType.STUCK_ASSESSMENT.value == "stuck_assessment"


# ═══════════════════════════════════════════════════════════════════════════
# TestParseBinaryFlag
# ═══════════════════════════════════════════════════════════════════════════


class TestParseBinaryFlag:
    def test_is_flag_english(self):
        assert SelfConsistencyVoter._parse_binary_flag("is_flag - valid CTF flag") == "is_flag"

    def test_is_flag_chinese(self):
        assert SelfConsistencyVoter._parse_binary_flag("这是有效的 flag") == "is_flag"

    def test_is_flag_true_flag(self):
        assert SelfConsistencyVoter._parse_binary_flag("true_flag pattern") == "is_flag"

    def test_not_flag_default(self):
        assert SelfConsistencyVoter._parse_binary_flag("not a flag, just example") == "not_flag"

    def test_not_flag_empty(self):
        assert SelfConsistencyVoter._parse_binary_flag("random text without keywords") == "not_flag"


# ═══════════════════════════════════════════════════════════════════════════
# TestParseTernaryVuln
# ═══════════════════════════════════════════════════════════════════════════


class TestParseTernaryVuln:
    def test_confirmed_english(self):
        assert SelfConsistencyVoter._parse_ternary_vuln("confirmed vulnerability detected") == "confirmed"

    def test_confirmed_chinese(self):
        assert SelfConsistencyVoter._parse_ternary_vuln("确认存在漏洞") == "confirmed"

    def test_false_positive(self):
        assert SelfConsistencyVoter._parse_ternary_vuln("this is a false_positive") == "false_positive"

    def test_uncertain_default(self):
        assert SelfConsistencyVoter._parse_ternary_vuln("maybe, need more info") == "uncertain"

    def test_false_positive_chinese(self):
        assert SelfConsistencyVoter._parse_ternary_vuln("这是误报") == "false_positive"


# ═══════════════════════════════════════════════════════════════════════════
# TestParseBinaryStuck
# ═══════════════════════════════════════════════════════════════════════════


class TestParseBinaryStuck:
    def test_stuck_english(self):
        assert SelfConsistencyVoter._parse_binary_stuck("stuck - no progress") == "stuck"

    def test_stuck_chinese(self):
        assert SelfConsistencyVoter._parse_binary_stuck("陷入僵局，需要切换") == "stuck"

    def test_continue_default(self):
        assert SelfConsistencyVoter._parse_binary_stuck("still making progress") == "continue"


# ═══════════════════════════════════════════════════════════════════════════
# TestParseRanking
# ═══════════════════════════════════════════════════════════════════════════


class TestParseRanking:
    def test_finds_first_matching_id(self):
        ids = ["STRATEGY-abc12345", "STRATEGY-def67890"]
        result = SelfConsistencyVoter._parse_ranking("选择 STRATEGY-def67890 是最优的", ids)
        assert result == "STRATEGY-def67890"

    def test_fallback_first_id(self):
        ids = ["STRATEGY-abc12345"]
        result = SelfConsistencyVoter._parse_ranking("no matching id here", ids)
        assert result == "STRATEGY-abc12345"

    def test_no_ids(self):
        result = SelfConsistencyVoter._parse_ranking("some text", None)
        assert result == "some text"


# ═══════════════════════════════════════════════════════════════════════════
# TestDecideWithMock
# ═══════════════════════════════════════════════════════════════════════════


class TestDecideWithMock:
    @staticmethod
    def _mock_voter_llm(voter, side_effect):
        """设置 voter._voter_llm 为 mock，绕过只读 property。"""
        mock_llm = MagicMock()
        mock_llm.text_completion.side_effect = side_effect
        voter._voter_llm = mock_llm
        return mock_llm

    @staticmethod
    def _mock_deep_llm(voter, side_effect):
        mock_llm = MagicMock()
        mock_llm.text_completion.side_effect = side_effect
        voter._deep_llm = mock_llm
        return mock_llm

    @pytest.mark.asyncio
    async def test_unanimous_vote(self):
        voter = SelfConsistencyVoter(confidence_threshold=0.6)
        self._mock_voter_llm(voter, [
            _mock_llm_response("is_flag - valid"),
            _mock_llm_response("is_flag - correct format"),
            _mock_llm_response("is_flag"),
        ])
        result = await voter.decide(
            "test prompt", DecisionType.FLAG_VERIFICATION, n=3,
            parser=SelfConsistencyVoter._parse_binary_flag,
        )
        assert result.decision == "is_flag"
        assert result.confidence == 1.0
        assert not result.escalated

    @pytest.mark.asyncio
    async def test_majority_vote(self):
        voter = SelfConsistencyVoter(confidence_threshold=0.6)
        self._mock_voter_llm(voter, [
            _mock_llm_response("is_flag"), _mock_llm_response("is_flag"),
            _mock_llm_response("is_flag"), _mock_llm_response("is_flag"),
            _mock_llm_response("is_flag"), _mock_llm_response("not_flag"),
            _mock_llm_response("not_flag"),
        ])
        result = await voter.decide(
            "test", DecisionType.FLAG_VERIFICATION, n=7,
            parser=SelfConsistencyVoter._parse_binary_flag,
        )
        assert result.decision == "is_flag"
        assert result.confidence == pytest.approx(5 / 7)
        assert not result.escalated

    @pytest.mark.asyncio
    async def test_low_confidence_escalates(self):
        voter = SelfConsistencyVoter(confidence_threshold=0.6)
        self._mock_voter_llm(voter, [
            _mock_llm_response("is_flag"), _mock_llm_response("is_flag"),
            _mock_llm_response("is_flag"), _mock_llm_response("is_flag"),
            _mock_llm_response("not_flag"), _mock_llm_response("not_flag"),
            _mock_llm_response("not_flag"),
        ])
        self._mock_deep_llm(voter, [
            _mock_llm_response("is_flag - deep analysis confirms this is a real flag"),
        ])
        result = await voter.decide(
            "test", DecisionType.FLAG_VERIFICATION, n=7,
            parser=SelfConsistencyVoter._parse_binary_flag,
        )
        assert result.escalated is True
        assert result.deep_analysis is not None
        assert result.decision == "is_flag"

    @pytest.mark.asyncio
    async def test_unanimous_against(self):
        voter = SelfConsistencyVoter(confidence_threshold=0.6)
        self._mock_voter_llm(voter, [
            _mock_llm_response("not_flag"),
            _mock_llm_response("not_flag"),
            _mock_llm_response("not_flag"),
        ])
        result = await voter.decide(
            "test", DecisionType.FLAG_VERIFICATION, n=3,
            parser=SelfConsistencyVoter._parse_binary_flag,
        )
        assert result.decision == "not_flag"
        assert result.confidence == 1.0

    @pytest.mark.asyncio
    async def test_partial_failures_still_vote(self):
        """个别 LLM 调用失败时仍用剩余响应投票。"""
        voter = SelfConsistencyVoter(confidence_threshold=0.6)
        self._mock_voter_llm(voter, [
            _mock_llm_response("is_flag"),
            RuntimeError("API timeout"),
            _mock_llm_response("is_flag"),
        ])
        result = await voter.decide(
            "test", DecisionType.FLAG_VERIFICATION, n=3,
            parser=SelfConsistencyVoter._parse_binary_flag,
        )
        assert result.decision == "is_flag"
        assert result.confidence == 1.0

    @pytest.mark.asyncio
    async def test_all_failures_returns_unknown(self):
        voter = SelfConsistencyVoter()
        self._mock_voter_llm(voter, RuntimeError("all failed"))
        result = await voter.decide("test", DecisionType.FLAG_VERIFICATION, n=3)
        assert result.decision == "unknown"
        assert result.confidence == 0.0


# ═══════════════════════════════════════════════════════════════════════════
# TestDecideSync
# ═══════════════════════════════════════════════════════════════════════════


class TestDecideSync:
    def test_decide_sync_calls_decide(self):
        voter = SelfConsistencyVoter()
        mock_llm = MagicMock()
        mock_llm.text_completion.side_effect = [
            _mock_llm_response("continue"),
            _mock_llm_response("continue"),
            _mock_llm_response("continue"),
        ]
        voter._voter_llm = mock_llm
        result = voter.decide_sync(
            "test", DecisionType.STUCK_ASSESSMENT, n=3,
            parser=SelfConsistencyVoter._parse_binary_stuck,
        )
        assert result.decision == "continue"
        assert result.confidence == 1.0

    def test_decide_sync_handles_event_loop_error(self):
        """已有 event loop 时 fallback 返回 unknown。"""
        voter = SelfConsistencyVoter()
        with patch('utils.self_consistency.asyncio.run', side_effect=RuntimeError("loop running")):
            result = voter.decide_sync("test", DecisionType.FLAG_VERIFICATION, n=3)
        assert result.decision == "unknown"
        assert result.confidence == 0.0


# ═══════════════════════════════════════════════════════════════════════════
# TestFactoryMethods
# ═══════════════════════════════════════════════════════════════════════════


class TestFactoryMethods:
    @pytest.mark.asyncio
    async def test_verify_flag(self):
        voter = SelfConsistencyVoter(confidence_threshold=0.7)
        mock_llm = MagicMock()
        mock_llm.text_completion.side_effect = [
            _mock_llm_response("is_flag") for _ in range(7)
        ]
        voter._voter_llm = mock_llm
        result = await voter.verify_flag("flag{test}", "output: flag{test}")
        assert result.decision == "is_flag"
        assert result.confidence == 1.0

    @pytest.mark.asyncio
    async def test_confirm_vulnerability(self):
        voter = SelfConsistencyVoter(confidence_threshold=0.6)
        mock_llm = MagicMock()
        mock_llm.text_completion.side_effect = [
            _mock_llm_response("confirmed"),
            _mock_llm_response("confirmed"),
            _mock_llm_response("confirmed"),
            _mock_llm_response("uncertain"),
            _mock_llm_response("confirmed"),
        ]
        voter._voter_llm = mock_llm
        result = await voter.confirm_vulnerability("SQLi in /api", "error: syntax error")
        assert result.decision == "confirmed"
        assert result.confidence == 0.8

    @pytest.mark.asyncio
    async def test_resolve_stuck(self):
        voter = SelfConsistencyVoter(confidence_threshold=0.6)
        mock_llm = MagicMock()
        mock_llm.text_completion.side_effect = [
            _mock_llm_response("continue"),
            _mock_llm_response("continue"),
            _mock_llm_response("continue"),
            _mock_llm_response("stuck"),
            _mock_llm_response("continue"),
        ]
        voter._voter_llm = mock_llm
        result = await voter.resolve_stuck("history...", "dim2: repeated tools")
        assert result.decision == "continue"
        assert result.confidence == 0.8

    @pytest.mark.asyncio
    async def test_validate_scores(self):
        voter = SelfConsistencyVoter(confidence_threshold=0.6)
        candidates = [
            {"strategy_id": "STRATEGY-a1b2c3d4", "description": "方案A"},
            {"strategy_id": "STRATEGY-e5f6g7h8", "description": "方案B"},
        ]
        mock_llm = MagicMock()
        mock_llm.text_completion.side_effect = [
            _mock_llm_response("STRATEGY-a1b2c3d4"),
            _mock_llm_response("STRATEGY-a1b2c3d4"),
            _mock_llm_response("STRATEGY-e5f6g7h8"),
            _mock_llm_response("STRATEGY-a1b2c3d4"),
            _mock_llm_response("STRATEGY-a1b2c3d4"),
        ]
        voter._voter_llm = mock_llm
        result = await voter.validate_scores(json.dumps(candidates))
        assert result.decision == "STRATEGY-a1b2c3d4"
        assert result.confidence == 0.8


# ═══════════════════════════════════════════════════════════════════════════
# TestFlagDetectorIntegration
# ═══════════════════════════════════════════════════════════════════════════


class TestFlagDetectorIntegration:
    @pytest.mark.asyncio
    async def test_verify_real_flag(self):
        from ctf_tool.flag_detector import verify_flag_semantic
        voter = SelfConsistencyVoter(confidence_threshold=0.6)
        mock_llm = MagicMock()
        mock_llm.text_completion.side_effect = [
            _mock_llm_response("is_flag") for _ in range(7)
        ]
        voter._voter_llm = mock_llm
        result = await verify_flag_semantic(
            "flag{th1s_1s_4_r34l_fl4g}", "output: flag{th1s_1s_4_r34l_fl4g}", voter
        )
        assert result is True

    @pytest.mark.asyncio
    async def test_reject_fake_flag(self):
        from ctf_tool.flag_detector import verify_flag_semantic
        voter = SelfConsistencyVoter(confidence_threshold=0.6)
        mock_llm = MagicMock()
        mock_llm.text_completion.side_effect = [
            _mock_llm_response("not_flag") for _ in range(7)
        ]
        voter._voter_llm = mock_llm
        result = await verify_flag_semantic(
            "flag{example}", "this is an example: flag{example}", voter
        )
        assert result is False

    @pytest.mark.asyncio
    async def test_voter_exception_fallback_true(self):
        """voter 异常时默认信任 regex（返回 True）。"""
        from ctf_tool.flag_detector import verify_flag_semantic
        voter = SelfConsistencyVoter()
        with patch.object(voter, 'verify_flag', side_effect=RuntimeError("boom")):
            result = await verify_flag_semantic(
                "flag{test}", "output: flag{test}", voter
            )
        assert result is True


# ═══════════════════════════════════════════════════════════════════════════
# TestVoterInitialization
# ═══════════════════════════════════════════════════════════════════════════


class TestVoterInitialization:
    def test_default_params(self):
        voter = SelfConsistencyVoter()
        assert voter._confidence_threshold == 0.6
        assert voter._voter_config_name == "voter"
        assert voter._deep_voter_config_name == "deep_voter"

    def test_custom_params(self):
        voter = SelfConsistencyVoter(
            voter_config_name="custom_voter",
            deep_voter_config_name="custom_deep",
            confidence_threshold=0.75,
        )
        assert voter._confidence_threshold == 0.75
        assert voter._voter_config_name == "custom_voter"

    def test_create_voter_from_config(self):
        """工厂函数应能从配置创建实例。"""
        voter = create_voter_from_config()
        assert isinstance(voter, SelfConsistencyVoter)
        # 默认配置值
        assert voter._confidence_threshold == 0.6
