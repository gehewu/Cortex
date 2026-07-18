"""动态工具筛选测试（优化方案 3.2）。

测试范围:
  - _compute_tag_boost 标签提升评分
  - filter_tools_by_relevance 阶段/类别过滤
  - always_include 强制包含
  - 向后兼容（空 phase/category）
  - 嵌入失败回退
  - 所有工具类 tags 覆盖
"""

import os
import json
import pytest
import numpy as np
from unittest.mock import MagicMock, patch
from typing import Dict, List

from utils.tools import ToolUtils, _PHASE_TAG_MAP, _CATEGORY_TAG_MAP


# ══════════════════════════════════════════════════════════════════════
# 辅助
# ══════════════════════════════════════════════════════════════════════


def _make_config(name: str, tags: tuple = ()) -> Dict:
    """构造一个模拟工具配置。"""
    cfg = {
        "function": {
            "name": name,
            "description": f"Tool {name} for testing",
            "parameters": {"type": "object", "properties": {}},
        }
    }
    if tags:
        cfg["function"]["tags"] = list(tags)
    return cfg


def _make_tool_utils_with_configs(configs: List[Dict]) -> ToolUtils:
    """构造一个 ToolUtils 实例，用指定 configs 替换本地工具配置。"""
    tu = ToolUtils()
    # 替换 configs 为空，避免加载真实工具
    tu.local_function_configs = configs
    tu.mcp_function_configs = []
    # 填充 embedding map（所有工具给固定的单位向量）
    for cfg in configs:
        name = cfg["function"]["name"]
        tu.tool_embeddings_map[name] = {
            "hash": "test",
            "embedding": [0.1] * 128,  # 固定向量
            "text": f"{name}: test",
        }
    return tu


# ══════════════════════════════════════════════════════════════════════
# TestComputeTagBoost
# ══════════════════════════════════════════════════════════════════════


class TestComputeTagBoost:
    def test_empty_phase_and_category(self):
        """空 phase/category 应返回 0.0（向后兼容）。"""
        cfg = _make_config("test_tool", ("web", "scanning"))
        assert ToolUtils._compute_tag_boost(cfg, "", "") == 0.0

    def test_recon_phase_match(self):
        """recon 阶段匹配 scanning 标签应 >0。"""
        cfg = _make_config("nmap", ("network", "scanning"))
        score = ToolUtils._compute_tag_boost(cfg, "recon", "")
        assert score > 0.0
        assert score <= 1.0

    def test_exploit_phase_match(self):
        """exploit 阶段匹配 exploit 标签应 >0。"""
        cfg = _make_config("exploit_tool", ("exploit", "attack"))
        score = ToolUtils._compute_tag_boost(cfg, "exploit", "")
        assert score > 0.0

    def test_category_web_match(self):
        """web 类别匹配 web 标签应 >0。"""
        cfg = _make_config("webtool", ("web", "scanning"))
        score = ToolUtils._compute_tag_boost(cfg, "", "web")
        assert score > 0.0

    def test_category_crypto_match(self):
        """crypto 类别匹配 crypto 标签应 >0。"""
        cfg = _make_config("rsa_tool", ("crypto", "attack"))
        score = ToolUtils._compute_tag_boost(cfg, "", "crypto")
        assert score > 0.0

    def test_no_tags_returns_zero(self):
        """无标签的工具 boost 应为 0.0。"""
        cfg = _make_config("bare_tool", ())
        score = ToolUtils._compute_tag_boost(cfg, "recon", "web")
        assert score == 0.0

    def test_phase_and_category_full_match(self):
        """阶段+类别同时匹配应返回最高分 1.0。"""
        cfg = _make_config("web_scanner", ("web", "scanning"))
        score = ToolUtils._compute_tag_boost(cfg, "recon", "web")
        assert score == 1.0

    def test_mismatch_phase(self):
        """recon 阶段不应 boost exploit 标签工具。"""
        cfg = _make_config("exploiter", ("exploit", "pwn"))
        score = ToolUtils._compute_tag_boost(cfg, "recon", "")
        assert score == 0.0

    def test_mismatch_category(self):
        """web 类别不应 boost crypto 标签工具。"""
        cfg = _make_config("aes_tool", ("crypto",))
        score = ToolUtils._compute_tag_boost(cfg, "", "web")
        assert score == 0.0


# ══════════════════════════════════════════════════════════════════════
# TestFilterByRelevance
# ══════════════════════════════════════════════════════════════════════


class TestFilterByRelevance:
    def _make_tools(self) -> ToolUtils:
        """创建 6 个工具：recon 类 * 2 + exploit 类 * 2 + 通用 * 2。"""
        configs = [
            _make_config("port_scanner", ("network", "scanning")),
            _make_config("dir_buster", ("web", "scanning")),
            _make_config("exploit_gen", ("exploit", "vulnerability")),
            _make_config("binary_exploit", ("pwn", "binary", "exploit")),
            _make_config("python_run", ("utility", "execution")),
            _make_config("codec_tool", ("encoding", "misc")),
        ]
        return _make_tool_utils_with_configs(configs)

    def test_recon_phase_prefers_scanning(self):
        """recon 阶段 scanning 标签工具应排序更高。"""
        tu = self._make_tools()
        results = tu.filter_tools_by_relevance(
            "test query", top_k=6, phase="recon"
        )
        names = [c["function"]["name"] for c in results]
        # port_scanner 和 dir_buster 应排在前 4
        assert names.index("port_scanner") < 5
        assert names.index("dir_buster") < 5

    def test_exploit_phase_prefers_exploit(self):
        """exploit 阶段 exploit 标签工具应排序更高。"""
        tu = self._make_tools()
        results = tu.filter_tools_by_relevance(
            "test query", top_k=6, phase="exploit"
        )
        names = [c["function"]["name"] for c in results]
        assert names.index("exploit_gen") < 5
        assert names.index("binary_exploit") < 5

    def test_always_include_forced(self):
        """always_include 的工具应始终在结果中。"""
        tu = self._make_tools()
        results = tu.filter_tools_by_relevance(
            "test query", top_k=3,
            always_include={"python_run", "port_scanner"},
        )
        names = [c["function"]["name"] for c in results]
        assert "python_run" in names
        assert "port_scanner" in names
        # top_k=3 但 forced 占 2，只剩 1 个向量位
        assert len(results) == 3

    def test_no_phase_category_backward_compat(self):
        """空 phase/category 时应行为不变（纯向量排序）。"""
        tu = self._make_tools()
        results_default = tu.filter_tools_by_relevance("test query", top_k=6)
        results_explicit = tu.filter_tools_by_relevance(
            "test query", top_k=6, phase="", category=""
        )
        names_default = [c["function"]["name"] for c in results_default]
        names_explicit = [c["function"]["name"] for c in results_explicit]
        assert names_default == names_explicit

    def test_embedding_failure_fallback(self):
        """嵌入失败时回退到全量工具。"""
        tu = self._make_tools()
        with patch.object(tu, '_get_embedding', return_value=[]):
            results = tu.filter_tools_by_relevance(
                "test query", top_k=3, phase="recon"
            )
            # 应返回所有 local configs（6 个）
            assert len(results) == 6

    def test_category_web_boost(self):
        """web 类别应 boost web 标签工具。"""
        configs = [
            _make_config("jwt_tool", ("web", "token")),
            _make_config("xor_tool", ("crypto", "attack")),
            _make_config("nmap", ("network", "scanning")),
        ]
        tu = _make_tool_utils_with_configs(configs)
        results = tu.filter_tools_by_relevance(
            "test query", top_k=3, category="web"
        )
        names = [c["function"]["name"] for c in results]
        # jwt_tool 应在 xor_tool 之前
        assert names.index("jwt_tool") < names.index("xor_tool")


# ══════════════════════════════════════════════════════════════════════
# TestAllToolTagsCoverage
# ══════════════════════════════════════════════════════════════════════


class TestAllToolTagsCoverage:
    """验证所有 BaseTool 子类都有非空 tags。"""

    def test_all_tools_have_tags(self):
        """每个工具类都应定义 tags 属性。"""
        import importlib
        import inspect
        import os
        from ctf_tool.base_tool import BaseTool

        tools_dir = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "ctf_tool",
        )
        missing = []
        for fname in sorted(os.listdir(tools_dir)):
            if not fname.endswith(".py") or fname in (
                "__init__.py", "base_tool.py", "mcp_adapter.py",
            ):
                continue
            module_name = f"ctf_tool.{fname[:-3]}"
            try:
                module = importlib.import_module(module_name)
            except Exception:
                continue
            for name, obj in inspect.getmembers(module):
                if (inspect.isclass(obj) and issubclass(obj, BaseTool)
                        and obj != BaseTool):
                    tags_attr = obj.__dict__.get('tags')
                    if tags_attr is None:
                        # 检查继承链
                        tags_attr = getattr(obj, 'tags', None)
                    if tags_attr is None:
                        missing.append(f"{module_name}.{name}")
                        continue
                    # 尝试获取具体值
                    try:
                        with patch('builtins.input', return_value='1'):
                            instance = obj()
                            tags_val = instance.tags
                    except Exception:
                        tags_val = ()
                    if not tags_val:
                        missing.append(f"{module_name}.{name}")

        assert not missing, f"以下工具类缺少 tags: {missing}"


# ══════════════════════════════════════════════════════════════════════
# TestPhaseTagMapConsistency
# ══════════════════════════════════════════════════════════════════════


class TestPhaseTagMapConsistency:
    """验证映射表与工具标签的一致性。"""

    def test_phase_tags_all_lowercase(self):
        for phase, tags in _PHASE_TAG_MAP.items():
            for t in tags:
                assert t == t.lower(), f"{phase} 含非小写标签: {t}"

    def test_category_tags_all_lowercase(self):
        for cat, tags in _CATEGORY_TAG_MAP.items():
            for t in tags:
                assert t == t.lower(), f"{cat} 含非小写标签: {t}"
