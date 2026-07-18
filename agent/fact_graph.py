"""实时知识图谱构建器 — 挂钩 Blackboard，事实/假设变更时即时生成节点-边。

零 LLM 成本：直接从 Blackboard 的结构化事实/假设生成节点-边。
通过 WS 增量推送，前端实时看到知识图谱生长。

设计参考 CyberStrikeAI 的 project/fact_edges.go，但改用实时监听方案
（CyberStrikeAI 用 LLM 后置生成边，Cortex 利用 Blackboard 已有的
隐式关系 related_hypotheses/supporting_facts/contradicting_facts 自动推断）。

节点类型: fact (category: service/vuln/cred/flag/classification/note)
         hypothesis (category: active/confirmed/falsified/blocked)
边类型:   supports / contradicts / depends_on / leads_to / enables / derives_from
"""

import logging
from typing import Optional, Callable

logger = logging.getLogger(__name__)


class FactGraphBuilder:
    """实时知识图谱构建器。

    使用方式:
        builder = FactGraphBuilder(session_id, ws_broadcast=callback)
        blackboard.set_fact_graph_builder(builder)
        # 之后 post_fact / post_hypothesis / post_fact_edge 会自动通知 builder
    """

    def __init__(self, session_id: str,
                 ws_broadcast: Optional[Callable[[dict], None]] = None):
        self.session_id = session_id
        self._ws_broadcast = ws_broadcast
        # 记录已知节点/边，避免重复广播（DB 层 INSERT OR IGNORE 已幂等，
        # 但 WS 广播去重可减少前端抖动）
        self._known_nodes: set = set()
        self._known_edges: set = set()

    # ── Blackboard 监听器回调 ──────────────────────────────────────

    def on_fact_added(self, fact):
        """Blackboard.post_fact 新建事实时调用。fact 是 Fact dataclass。"""
        category = _infer_category(fact.content, fact.source, fact.key)
        label = fact.content[:60]
        metadata = {
            "confidence": fact.confidence,
            "source": fact.source,
            "key": fact.key,
            "timestamp": fact.timestamp,
        }
        self._add_node(fact.id, "fact", category, label, metadata)

    def on_hypothesis_added(self, hyp):
        """Blackboard.post_hypothesis 新建假设时调用。"""
        label = hyp.description[:60]
        metadata = {
            "status": hyp.status,
            "confidence": hyp.confidence,
            "priority": hyp.priority,
            "attack_path": hyp.attack_path,
        }
        self._add_node(hyp.id, "hypothesis", hyp.status, label, metadata)

    def on_hypothesis_updated(self, hyp):
        """假设状态变更时调用 — 更新 category（status）+ metadata。

        节点已在 on_hypothesis_added 时创建，这里仍广播一次让前端实时
        看到 status/category 变化（如 active → confirmed 着色变化）。
        """
        label = hyp.description[:60]
        metadata = {
            "status": hyp.status,
            "confidence": hyp.confidence,
            "priority": hyp.priority,
            "attack_path": hyp.attack_path,
            "resolution_note": hyp.resolution_note,
        }
        self._add_node(hyp.id, "hypothesis", hyp.status, label, metadata)

    def on_fact_edge_added(self, edge):
        """Blackboard._post_fact_edge_internal 新建边时调用。"""
        self._add_edge(edge.source_id, edge.target_id,
                       edge.edge_type, edge.weight)

    # ── 内部方法 ──────────────────────────────────────────────────

    def _add_node(self, node_id: str, node_type: str, category: str,
                  label: str, metadata: dict):
        """持久化节点 + WS 推送（幂等）。

        首次创建时 is_new=True 且 WS 广播；
        状态更新时 is_new=False 但节点已在 _known_nodes 中，
        此时仍广播一次让前端更新着色。
        """
        is_first = node_id not in self._known_nodes
        try:
            from utils.database import get_db
            is_new = get_db().save_fact_graph_node(
                self.session_id, node_id, node_type, category, label, metadata,
            )
            # 广播条件：DB 新增（首次）或 状态更新（非首次但需推送新 category）
            should_broadcast = is_new or not is_first
            if should_broadcast and self._ws_broadcast:
                self._ws_broadcast({
                    "type": "fact_graph_node",
                    "node_id": node_id,
                    "node_type": node_type,
                    "category": category,
                    "label": label,
                    "metadata": metadata,
                })
            self._known_nodes.add(node_id)
        except Exception as e:
            logger.debug("FactGraph 保存节点失败 %s: %s", node_id, e)

    def _add_edge(self, source: str, target: str, edge_type: str,
                  weight: float = 1.0):
        """持久化边 + WS 推送（幂等）。"""
        if source == target:
            return  # 防自环
        edge_key = (source, target, edge_type)
        if edge_key in self._known_edges:
            return  # 已广播过，跳过
        try:
            from utils.database import get_db
            is_new = get_db().save_fact_graph_edge(
                self.session_id, source, target, edge_type, weight,
            )
            if is_new and self._ws_broadcast:
                self._ws_broadcast({
                    "type": "fact_graph_edge",
                    "source": source,
                    "target": target,
                    "edge_type": edge_type,
                    "weight": weight,
                })
            self._known_edges.add(edge_key)
        except Exception as e:
            logger.debug("FactGraph 保存边失败 %s→%s: %s", source, target, e)


def _infer_category(content: str, source: str = "", key: str = "") -> str:
    """模块级辅助函数，与 Blackboard._infer_category 保持一致。

    双写避免循环依赖：blackboard.py 不 import fact_graph.py，
    fact_graph.py 也不 import blackboard.py（仅用 dataclass 鸭子类型）。
    """
    text = f"{content} {key}".lower()
    if any(k in text for k in ("flag{", "flag", "ctf{")):
        return "flag"
    if any(k in text for k in ("vuln", "cve", "inject", "xss", "rce",
                                "sqli", "漏洞")):
        return "vuln"
    if any(k in text for k in ("password", "credential", "token",
                                "session", "key=", "凭据", "密码")):
        return "cred"
    if any(k in text for k in ("port", "service", "open", "tcp", "udp",
                                "banner", "服务", "端口")):
        return "service"
    if any(k in text for k in ("题目分类", "challenge", "category",
                                "web", "pwn", "crypto", "reverse", "misc")):
        return "classification"
    return "note"