"""实时攻击链构建器 — 挂钩 AttackSurface，工具执行时即时生成节点-边。

零 LLM 成本：直接从 AttackSurface 的结构化提取结果生成节点-边。
通过 WS 增量推送，前端实时看到图生长。

设计参考 CyberStrikeAI 的 attackchain/builder.go，但改用实时确定性方案
（CyberStrikeAI 用 LLM 后置生成，Cortex 利用 AttackSurface 已有的结构化提取）。

节点类型: target / service / action / finding / credential
边类型:   has_service / targets / leads_to / discovers / enables
"""

import hashlib
import logging
from typing import Optional, Callable, Dict
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


class AttackChainBuilder:
    """实时攻击链构建器。

    使用方式:
        builder = AttackChainBuilder(session_id, ws_broadcast=callback)
        attack_surface.set_chain_listener(builder)
        # 之后 AttackSurface.add_service/add_finding 等会自动通知 builder
        # TaskAgent._sync_to_blackboard 中手动调 builder.add_action_node()
    """

    def __init__(self, session_id: str,
                 ws_broadcast: Optional[Callable[[dict], None]] = None):
        self.session_id = session_id
        self._ws_broadcast = ws_broadcast  # Callable[[dict], None] or None
        self._last_action_node: Optional[str] = None  # for leads_to edges
        self._host_to_node: Dict[str, str] = {}   # host_lower -> target node_id
        self._svc_to_node: Dict[str, str] = {}    # "host:port" -> service node_id

    # ── AttackSurface 监听器回调（由 set_chain_listener 注入）──

    def on_target_added(self, host: str, host_type: str, status: str):
        """AttackSurface.get_or_create_target 新建目标时调用。"""
        node_id = f"target_{host.lower()}"
        self._host_to_node[host.lower()] = node_id
        self._add_node(node_id, "target", host, {
            "host": host, "host_type": host_type, "status": status,
        })
        # action → target 边（如果最近有 action 节点）
        if self._last_action_node:
            self._add_edge(self._last_action_node, node_id, "targets")

    def on_service_added(self, host: str, port: int, protocol: str,
                         service_name: str, banner: str, status: str):
        """AttackSurface.add_service 新增服务时调用。"""
        svc_node = f"svc_{host.lower()}_{port}"
        self._svc_to_node[f"{host.lower()}:{port}"] = svc_node
        label = f"{port}/{protocol}"
        if service_name:
            label += f" ({service_name})"
        self._add_node(svc_node, "service", label, {
            "host": host, "port": port, "protocol": protocol,
            "service_name": service_name, "banner": banner[:200],
            "status": status,
        })
        # target → service 边
        target_node = self._host_to_node.get(host.lower())
        if target_node:
            self._add_edge(target_node, svc_node, "has_service")
        # action → service 边 (discovers: 行动发现服务)
        if self._last_action_node:
            self._add_edge(self._last_action_node, svc_node, "discovers")

    def on_finding_added(self, finding):
        """AttackSurface.add_finding 新增漏洞时调用。finding 是 Finding dataclass。"""
        node_id = f"finding_{finding.id}"
        risk = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        risk_score = risk.get(finding.severity.lower(), 0)
        label = f"{finding.type}"
        if finding.affected_component:
            label += f" — {finding.affected_component}"
        self._add_node(node_id, "finding", label, {
            "type": finding.type, "severity": finding.severity,
            "target": finding.target, "evidence": finding.evidence[:300],
            "confidence": finding.confidence, "cvss_base": finding.cvss_base,
            "finding_id": finding.id,
        }, risk_score=risk_score)
        # action → finding 边
        if self._last_action_node:
            self._add_edge(self._last_action_node, node_id, "discovers")

    def on_credential_added(self, source: str, cred_type: str,
                            value: str, target: str):
        """AttackSurface.add_credential 新增凭据时调用。"""
        cred_hash = hashlib.md5(value.encode()).hexdigest()[:8]
        node_id = f"cred_{cred_hash}"
        self._add_node(node_id, "credential", f"[{cred_type}] {value[:40]}", {
            "cred_type": cred_type, "source": source,
            "value_preview": value[:80], "target": target,
        }, risk_score=3)
        # action → credential 边
        if self._last_action_node:
            self._add_edge(self._last_action_node, node_id, "discovers")

    # ── Action 节点（由 TaskAgentBase._sync_to_blackboard 手动调用）──

    def add_action_node(self, step: int, idx: int, agent_type: str,
                        tool_name: str, tool_args: dict,
                        status: str, summary: str):
        """记录一个工具执行动作节点。

        Args:
            step: TaskAgent._step_count
            idx: 该 step 内工具序号 (0, 1, 2...)
            agent_type: "recon" / "exploit" / "analysis"
            tool_name: 工具名
            tool_args: 工具参数
            status: "ok" / "error" / "timeout"
            summary: 结果摘要 (前 200 字符)
        """
        node_id = f"act_{step}_{idx}"
        label = f"[{agent_type}] {tool_name}"
        self._add_node(node_id, "action", label, {
            "tool_name": tool_name,
            "tool_args": {k: str(v)[:100] for k, v in (tool_args or {}).items()},
            "status": status,
            "step": step,
            "agent": agent_type,
            "summary": summary[:200],
        })
        # leads_to 边：上一个 action → 当前 action
        if self._last_action_node:
            self._add_edge(self._last_action_node, node_id, "leads_to")
        self._last_action_node = node_id

        # targets 边：action → target（从 tool_args 提取 host/url）
        host = self._extract_host_from_args(tool_args)
        if host:
            target_node = self._host_to_node.get(host.lower())
            if target_node:
                self._add_edge(node_id, target_node, "targets")
            # enables 边：service → action（如果该 host:port 已知）
            for port_key, svc_node in self._svc_to_node.items():
                if port_key.startswith(f"{host.lower()}:"):
                    self._add_edge(svc_node, node_id, "enables")
                    break  # 只连第一个匹配的服务

    # ── 内部方法 ──

    @staticmethod
    def _extract_host_from_args(tool_args: dict) -> Optional[str]:
        """从工具参数提取目标主机。"""
        if not tool_args:
            return None
        for key in ("host", "hostname", "url"):
            val = tool_args.get(key)
            if val:
                if key == "url":
                    parsed = urlparse(str(val))
                    return parsed.hostname or str(val)
                return str(val)
        return None

    def _add_node(self, node_id: str, node_type: str, label: str,
                  metadata: dict, risk_score: int = 0):
        """持久化节点 + WS 推送（幂等）。"""
        try:
            from utils.database import get_db
            is_new = get_db().save_attack_chain_node(
                self.session_id, node_id, node_type, label, metadata, risk_score,
            )
            if is_new and self._ws_broadcast:
                self._ws_broadcast({
                    "type": "attack_chain_node",
                    "node_id": node_id,
                    "node_type": node_type,
                    "label": label,
                    "metadata": metadata,
                    "risk_score": risk_score,
                })
        except Exception as e:
            logger.debug("AttackChain 保存节点失败 %s: %s", node_id, e)

    def _add_edge(self, source: str, target: str, edge_type: str,
                  weight: int = 1):
        """持久化边 + WS 推送（幂等）。"""
        if source == target:
            return  # 防自环
        try:
            from utils.database import get_db
            is_new = get_db().save_attack_chain_edge(
                self.session_id, source, target, edge_type, weight,
            )
            if is_new and self._ws_broadcast:
                self._ws_broadcast({
                    "type": "attack_chain_edge",
                    "source": source,
                    "target": target,
                    "edge_type": edge_type,
                    "weight": weight,
                })
        except Exception as e:
            logger.debug("AttackChain 保存边失败 %s→%s: %s", source, target, e)
