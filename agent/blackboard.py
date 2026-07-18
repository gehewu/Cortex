"""共享状态板 (Blackboard) — 多 Agent 之间的事实、假设、发现的统一存储。

设计原则:
  - 包装现有 AttackSurface，不破坏已有代码
  - 事实带置信度标记（错误传播第一层）
  - 假设状态机: active → confirmed / falsified
  - 订阅机制: Agent 可订阅特定事件类型的变更通知
  - 可序列化: 支持 checkpoint 快照

在四层架构中的角色:
  - Layer 1 CommanderAgent: 读取假设树，写入新假设，更新优先级
  - Layer 2 ReconAgent/ExploitAgent: 写入事实/发现，读取相关假设
  - Layer 2 AnalysisAgent: 跨 Agent 一致性检查
  - Layer 4 ToolAgent: 写入 ToolResult.evidence 为事实
"""

import logging
import threading
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set

from agent.attack_surface import AttackSurface, Finding, Service, Target

logger = logging.getLogger(__name__)

# ── 事件类型 ───────────────────────────────────────────────────────

class BlackboardEvent:
    """Blackboard 事件。"""
    FACT_ADDED = "fact_added"
    FACT_UPDATED = "fact_updated"
    HYPOTHESIS_ADDED = "hypothesis_added"
    HYPOTHESIS_UPDATED = "hypothesis_updated"
    FINDING_ADDED = "finding_added"
    TARGET_ADDED = "target_added"
    SERVICE_ADDED = "service_added"


# ── 结构化数据类 ───────────────────────────────────────────────────

@dataclass
class Fact:
    """一个被观察到的事实或信息片段，带有置信度标记。

    置信度语义:
      1.0  = confirmed (多次验证，如工具输出中的确切值)
      0.7  = likely    (单次观察，较高可信度)
      0.4  = possible  (推断或 LLM 分析得出)
      <0.4 = uncertain (需要二次确认)

    key 命名规范 (用于跨 Agent 引用与冲突检测):
      service:<host>:<port>     — 服务信息 (如 service:10.0.0.1:80)
      port:<host>:<port>        — 端口状态
      tech:<host>               — 技术栈
      cred:<host>               — 凭据
      vuln:<host>:<type>        — 漏洞发现
      flag                      — flag 相关
    """
    id: str
    content: str
    confidence: float           # 0.0 ~ 1.0
    source: str                 # 来源 Agent 名称 (recon/exploit/analysis/commander)
    key: str = ""               # 语义 key（同一 key 的 fact 视为对同一事物的描述）
    evidence: List[str] = field(default_factory=list)
    related_hypotheses: List[str] = field(default_factory=list)
    timestamp: float = field(default_factory=time.time)

    def is_confirmed(self) -> bool:
        return self.confidence >= 0.9

    def is_likely(self) -> bool:
        return self.confidence >= 0.7

    def is_uncertain(self) -> bool:
        return self.confidence < 0.4


@dataclass
class Hypothesis:
    """一个攻击假设。

    状态机:
      active    → 正在验证中
      confirmed → 已验证成功
      falsified → 已被证伪
      blocked   → 暂时无法验证（如缺少工具/权限）
    """
    id: str
    description: str            # 人类可读的描述
    attack_path: str            # 攻击路径简述 (如 "SQLi → DB dump → credential")
    status: str = "active"      # active / confirmed / falsified / blocked
    confidence: float = 0.5     # 先验置信度
    priority: int = 0           # 优先级 (越大越高)
    supporting_facts: List[str] = field(default_factory=list)  # 支撑事实 ID 列表
    contradicting_facts: List[str] = field(default_factory=list)  # 矛盾事实 ID 列表
    assigned_to: Optional[str] = None  # 被委派到的 Agent 类型
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    resolution_note: str = ""   # 确认/证伪时的说明


@dataclass
class FactEdge:
    """事实图谱的显式边（fact→fact 或 fact→hypothesis）。

    边类型:
      supports      — fact → hypothesis（事实支撑假设）
      contradicts   — fact → hypothesis（事实与假设矛盾）
      depends_on    — fact → fact（事实依赖于另一事实）
      leads_to      — fact → fact（事实推导出另一事实）
      enables       — fact → fact（事实使另一事实成为可能）
      derives_from  — fact → fact（事实由另一事实推导而来）
    """
    source_id: str              # FACT-xxx 或 HYP-xxx
    target_id: str              # FACT-xxx 或 HYP-xxx
    edge_type: str              # supports/contradicts/depends_on/leads_to/enables/derives_from
    weight: float = 1.0
    created_at: float = field(default_factory=time.time)


# ── 回调类型 ───────────────────────────────────────────────────────

Subscriber = Callable[[str, object], None]
"""订阅回调: (event_type: str, payload: object) -> None"""


# ── Blackboard ─────────────────────────────────────────────────────

class Blackboard:
    """共享状态板 — 包装 AttackSurface，增加事实/假设管理 + 订阅机制。

    使用方式:
        bb = Blackboard()
        bb.subscribe(BlackboardEvent.FACT_ADDED, my_callback)
        bb.post_fact("端口 80 开放 Apache", confidence=1.0, source="recon")
        hyp = bb.post_hypothesis("可能存在 SQL 注入", "SQLi → auth bypass")
        bb.confirm_hypothesis(hyp.id, "通过时间盲注确认注入点存在")
    """

    def __init__(self, attack_surface: Optional[AttackSurface] = None):
        self._as = attack_surface or AttackSurface()
        self._lock = threading.RLock()  # 保护多 Agent 并发写入
        self._facts: Dict[str, Fact] = {}
        self._fact_keys: Dict[str, str] = {}  # key → fact_id (用于冲突检测与 key 查询)
        self._hypotheses: Dict[str, Hypothesis] = {}
        self._subscribers: Dict[str, List[Subscriber]] = defaultdict(list)
        self._subscriber_key_filters: Dict[str, Dict[int, str]] = defaultdict(dict)
        # ↑ event_type → {id(callback): key_filter}
        self._conflict_log: List[dict] = []  # [{key, fact_a, fact_b, detected_at}]
        self._event_log: List[tuple] = []  # [(timestamp, event_type, payload_id)]
        # ── 知识图谱：显式边存储 + 邻接索引 ──
        self._fact_edges: List[FactEdge] = []
        self._edge_index_out: Dict[str, List[FactEdge]] = defaultdict(list)
        self._edge_index_in: Dict[str, List[FactEdge]] = defaultdict(list)
        self._fact_graph_builder = None  # FactGraphBuilder 监听器（CLI 模式为 None）

    # ── AttackSurface 属性代理 ─────────────────────────────────────

    @property
    def targets(self) -> Dict[str, Target]:
        return self._as.targets

    @property
    def findings(self) -> List[Finding]:
        return self._as.findings

    def get_or_create_target(self, host: str, host_type: str = "ip") -> Target:
        is_new = host.lower() not in self._as.targets
        target = self._as.get_or_create_target(host, host_type)
        if is_new:
            self._notify(BlackboardEvent.TARGET_ADDED, target)
        return target

    def add_service(self, host: str, port: int, protocol: str = "tcp",
                    service_name: str = "", banner: str = "",
                    status: str = "open") -> Service:
        is_new_host = host.lower() not in self._as.targets
        svc = self._as.add_service(host, port, protocol, service_name,
                                   banner, status)
        if is_new_host:
            self._notify(BlackboardEvent.TARGET_ADDED,
                         self._as.targets[host.lower()])
        self._notify(BlackboardEvent.SERVICE_ADDED, svc)
        return svc

    def add_finding(self, finding_type: str, severity: str, target: str,
                    evidence: str = "", confidence: str = "possible",
                    **kwargs) -> Optional[Finding]:
        finding = self._as.add_finding(
            finding_type, severity, target, evidence, confidence, **kwargs
        )
        if finding:
            self._notify(BlackboardEvent.FINDING_ADDED, finding)
        return finding

    def add_technology(self, host: str, tech: str):
        self._as.add_technology(host, tech)

    def add_covered_label(self, label: str):
        self._as.add_covered_label(label)

    def analyze_step(self, tool_name: str, tool_args: dict,
                     output: str, analysis: dict):
        self._as.analyze_step(tool_name, tool_args, output, analysis)

    def get_summary(self, max_targets: int = 10, max_findings: int = 10) -> str:
        return self._as.get_summary(max_targets, max_findings)

    @property
    def attack_surface(self) -> AttackSurface:
        """获取底层 AttackSurface（用于兼容旧代码）。"""
        return self._as

    def set_chain_builder(self, builder):
        """设置攻击链构建器，委托给底层 AttackSurface 的监听器。

        Web UI 模式下由 MultiAgentWorkflow.solve() 调用，将 AttackChainBuilder
        注入到 AttackSurface，使所有 add_service/add_finding 等操作自动
        生成攻击链节点。CLI 模式不调用此方法。
        """
        self._as.set_chain_listener(builder)

    @property
    def chain_builder(self):
        """获取当前攻击链构建器（供 TaskAgent 调用 add_action_node）。"""
        return self._as._chain_listener

    def set_fact_graph_builder(self, builder):
        """设置知识图谱构建器监听器（可选，CLI 模式不设）。

        设置后，post_fact / post_hypothesis / post_fact_edge 时会通知监听器，
        实时生成知识图谱节点和边，持久化到 DB 并通过 WS 推送。
        """
        self._fact_graph_builder = builder

    @property
    def fact_graph_builder(self):
        """获取当前知识图谱构建器。"""
        return self._fact_graph_builder

    # ── 事实管理 ────────────────────────────────────────────────────

    def post_fact(self, content: str, confidence: float, source: str,
                  key: str = "",
                  evidence: Optional[List[str]] = None,
                  related_hypothesis_id: Optional[str] = None) -> Fact:
        """发布一个事实到 Blackboard。

        Args:
            content: 事实描述
            confidence: 置信度 0.0~1.0
            source: 来源 (recon/exploit/analysis/commander/tool)
            key: 语义 key（同一 key 的事实视为对同一事物的描述，触发冲突检测）
            evidence: 支撑证据列表
            related_hypothesis_id: 关联的假设 ID

        Returns:
            创建的 Fact 对象

        自动行为:
          1. 若提供 key 且已存在同 key 事实 → 冲突检测
          2. 自动匹配相关假设 → 填充 related_hypotheses + 更新假设支持度
        """
        fact_id = f"FACT-{uuid.uuid4().hex[:8]}"
        related = [related_hypothesis_id] if related_hypothesis_id else []

        with self._lock:
            # 自动匹配假设
            auto_matched_hyps = self._match_hypotheses(content)
            for hyp_id in auto_matched_hyps:
                if hyp_id not in related:
                    related.append(hyp_id)
                hyp = self._hypotheses.get(hyp_id)
                if hyp and fact_id not in hyp.supporting_facts:
                    hyp.supporting_facts.append(fact_id)
                    hyp.updated_at = time.time()

            fact = Fact(
                id=fact_id,
                content=content,
                confidence=confidence,
                source=source,
                key=key,
                evidence=evidence or [],
                related_hypotheses=related,
            )
            self._facts[fact_id] = fact

            # key 索引 + 冲突检测
            if key:
                if key in self._fact_keys:
                    existing_id = self._fact_keys[key]
                    existing = self._facts.get(existing_id)
                    if existing and self._is_contradictory(existing.content, content):
                        self._conflict_log.append({
                            "key": key,
                            "fact_a_id": existing_id,
                            "fact_a_content": existing.content[:120],
                            "fact_b_id": fact_id,
                            "fact_b_content": content[:120],
                            "detected_at": time.time(),
                        })
                        logger.warning(
                            "冲突检测 [%s]: '%s' vs '%s'",
                            key, existing.content[:60], content[:60],
                        )
                self._fact_keys[key] = fact_id

            self._event_log.append((time.time(), BlackboardEvent.FACT_ADDED, fact_id))
            self._notify(BlackboardEvent.FACT_ADDED, fact)

            # ── 知识图谱：通知监听器 + 自动创建 supports 边 ──
            if self._fact_graph_builder is not None:
                try:
                    self._fact_graph_builder.on_fact_added(fact)
                except Exception as e:
                    logger.debug("fact_graph_builder on_fact_added 失败: %s", e)
            for hyp_id in related:
                self._post_fact_edge_internal(fact_id, hyp_id, "supports")
        logger.debug("事实已发布 [%s] key=%s %.2f: %s",
                     fact_id, key, confidence, content[:80])
        return fact

    # ── 知识图谱：边管理与图查询 ───────────────────────────────────

    def _post_fact_edge_internal(self, source_id: str, target_id: str,
                                 edge_type: str,
                                 weight: float = 1.0) -> Optional[FactEdge]:
        """内部：创建边并通知监听器（不暴露为公共 API）。

        供 post_fact / post_hypothesis / update_hypothesis_status 自动推断边时调用。
        去重：同 source+target+edge_type 已存在则跳过。
        """
        if source_id == target_id:
            return None
        with self._lock:
            for e in self._edge_index_out.get(source_id, []):
                if e.target_id == target_id and e.edge_type == edge_type:
                    return None  # 已存在，幂等
            edge = FactEdge(source_id=source_id, target_id=target_id,
                            edge_type=edge_type, weight=weight)
            self._fact_edges.append(edge)
            self._edge_index_out[source_id].append(edge)
            self._edge_index_in[target_id].append(edge)
        # 锁外通知监听器（避免回调中再次取锁导致死锁）
        if self._fact_graph_builder is not None:
            try:
                self._fact_graph_builder.on_fact_edge_added(edge)
            except Exception as e:
                logger.debug("fact_graph_builder on_fact_edge_added 失败: %s", e)
        return edge

    def post_fact_edge(self, source_id: str, target_id: str,
                       edge_type: str,
                       weight: float = 1.0) -> Optional[FactEdge]:
        """显式添加一条事实图谱边（公共 API）。

        edge_type ∈ {supports, contradicts, depends_on, leads_to, enables, derives_from}
        """
        return self._post_fact_edge_internal(source_id, target_id,
                                             edge_type, weight)

    def get_fact_edges(self) -> List[FactEdge]:
        """返回全部事实图谱边。"""
        with self._lock:
            return list(self._fact_edges)

    def get_neighbors(self, node_id: str, direction: str = "both") -> List[str]:
        """查询邻居节点 ID。direction: 'out' / 'in' / 'both'。"""
        with self._lock:
            result: Set[str] = set()
            if direction in ("out", "both"):
                for e in self._edge_index_out.get(node_id, []):
                    result.add(e.target_id)
            if direction in ("in", "both"):
                for e in self._edge_index_in.get(node_id, []):
                    result.add(e.source_id)
            return list(result)

    def get_fact_graph(self) -> dict:
        """构建完整知识图谱 {nodes, edges}（供 API 端点或快照使用）。"""
        with self._lock:
            nodes = []
            for f in self._facts.values():
                nodes.append({
                    "node_id": f.id, "node_type": "fact",
                    "category": self._infer_category(f.content, f.source, f.key),
                    "label": f.content[:60],
                    "metadata": {"confidence": f.confidence, "source": f.source,
                                 "key": f.key, "timestamp": f.timestamp},
                })
            for h in self._hypotheses.values():
                nodes.append({
                    "node_id": h.id, "node_type": "hypothesis",
                    "category": h.status,
                    "label": h.description[:60],
                    "metadata": {"status": h.status, "confidence": h.confidence,
                                 "priority": h.priority,
                                 "attack_path": h.attack_path},
                })
            edges = [{
                "source": e.source_id, "target": e.target_id,
                "edge_type": e.edge_type, "weight": e.weight,
            } for e in self._fact_edges]
        return {"nodes": nodes, "edges": edges}

    @staticmethod
    def _infer_category(content: str, source: str = "", key: str = "") -> str:
        """从内容/来源/key 推断事实分类（关键词匹配，零 LLM 成本）。"""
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

    def update_fact_confidence(self, fact_id: str, new_confidence: float,
                               additional_evidence: Optional[List[str]] = None):
        """更新事实置信度（如二次确认后提升）。"""
        with self._lock:
            fact = self._facts.get(fact_id)
            if not fact:
                logger.warning("事实不存在: %s", fact_id)
                return
            fact.confidence = new_confidence
            if additional_evidence:
                fact.evidence.extend(additional_evidence)
            fact.timestamp = time.time()
            self._notify(BlackboardEvent.FACT_UPDATED, fact)

    def get_fact(self, fact_id: str) -> Optional[Fact]:
        return self._facts.get(fact_id)

    def get_fact_by_key(self, key: str) -> Optional[Fact]:
        """通过语义 key 获取事实（用于跨 Agent 引用）。"""
        fact_id = self._fact_keys.get(key)
        if fact_id:
            return self._facts.get(fact_id)
        return None

    def get_facts_for_hypothesis(self, hypothesis_id: str) -> List[Fact]:
        """获取与指定假设相关的所有事实。"""
        with self._lock:
            return [f for f in self._facts.values()
                    if hypothesis_id in f.related_hypotheses]

    def get_confirmed_facts(self) -> List[Fact]:
        """获取所有已确认的事实 (confidence >= 0.9)。"""
        with self._lock:
            return [f for f in self._facts.values() if f.is_confirmed()]

    def get_uncertain_facts(self) -> List[Fact]:
        """获取所有不确定的事实 (confidence < 0.4)，供 ExploitAgent 二次确认。"""
        with self._lock:
            return [f for f in self._facts.values() if f.is_uncertain()]

    def get_conflicts(self) -> List[dict]:
        """获取所有已检测到的事实冲突。"""
        return list(self._conflict_log)

    def resolve_conflict(self, key: str, winner_fact_id: str):
        """手动解决冲突：将指定 key 指向 winner_fact_id，清理冲突日志。"""
        with self._lock:
            self._fact_keys[key] = winner_fact_id
            self._conflict_log = [
                c for c in self._conflict_log if c["key"] != key
            ]

    # ── 内部：假设自动匹配 ───────────────────────────────────────────

    def _match_hypotheses(self, content: str) -> List[str]:
        """基于内容关键词自动匹配相关假设。

        策略：从假设的 description 和 attack_path 中提取关键词，
        与 fact content 进行重叠匹配。低成本、无 LLM 依赖。
        """
        content_lower = content.lower()
        matched = []
        for hyp in self._hypotheses.values():
            if hyp.status not in ("active", "blocked"):
                continue
            search_text = f"{hyp.description} {hyp.attack_path}".lower()
            # 提取假设中的关键词（长度 >= 3 的词）
            hyp_words = {w for w in search_text.split() if len(w) >= 3}
            content_words = set(content_lower.split())
            overlap = hyp_words & content_words
            if len(overlap) >= 2:
                matched.append(hyp.id)
        return matched

    @staticmethod
    def _is_contradictory(content_a: str, content_b: str) -> bool:
        """判断两个事实内容是否矛盾。

        策略：检测同一主题上的对立描述（如不同服务名、不同端口状态）。
        使用信号词而非 LLM，保持低成本。
        """
        a_lower = content_a.lower()
        b_lower = content_b.lower()
        # 关键词对立对：(a中有X且b中有Y) → 矛盾
        opposition_pairs = [
            ({"open", "开放的", "accessible"}, {"closed", "filtered", "关闭的"}),
            ({"nginx"}, {"apache", "iis", "tomcat", "caddy"}),
            ({"mysql"}, {"postgresql", "mariadb", "mssql", "mongodb", "redis"}),
            ({"linux"}, {"windows", "windows server"}),
            ({"php"}, {"python", "node.js", "ruby", "java", "go", "asp.net"}),
        ]
        for set_a, set_b in opposition_pairs:
            has_a = any(w in a_lower for w in set_a)
            has_b = any(w in b_lower for w in set_b)
            if has_a and has_b:
                return True
            # 反向检查
            has_a_in_b = any(w in b_lower for w in set_a)
            has_b_in_a = any(w in a_lower for w in set_b)
            if has_a_in_b and has_b_in_a:
                return True
        return False

    # ── 假设管理 ────────────────────────────────────────────────────

    def post_hypothesis(self, description: str, attack_path: str,
                        confidence: float = 0.5, priority: int = 0,
                        supporting_fact_ids: Optional[List[str]] = None) -> Hypothesis:
        """发布一个新的攻击假设。

        Returns:
            创建的 Hypothesis 对象
        """
        hyp_id = f"HYP-{uuid.uuid4().hex[:8]}"
        hyp = Hypothesis(
            id=hyp_id,
            description=description,
            attack_path=attack_path,
            status="active",
            confidence=confidence,
            priority=priority,
            supporting_facts=supporting_fact_ids or [],
        )
        with self._lock:
            self._hypotheses[hyp_id] = hyp
            self._event_log.append(
                (time.time(), BlackboardEvent.HYPOTHESIS_ADDED, hyp_id)
            )
            self._notify(BlackboardEvent.HYPOTHESIS_ADDED, hyp)
            # ── 知识图谱：通知监听器 + 自动创建 supports 边 ──
            if self._fact_graph_builder is not None:
                try:
                    self._fact_graph_builder.on_hypothesis_added(hyp)
                except Exception as e:
                    logger.debug("fact_graph_builder on_hypothesis_added 失败: %s", e)
            for fact_id in (supporting_fact_ids or []):
                self._post_fact_edge_internal(fact_id, hyp_id, "supports")
        logger.info("假设已发布 [%s] P=%d: %s", hyp_id, priority, description[:80])
        return hyp

    def update_hypothesis_status(self, hypothesis_id: str, status: str,
                                 resolution_note: str = "",
                                 new_confidence: Optional[float] = None,
                                 contradicting_fact_ids: Optional[List[str]] = None):
        """更新假设状态。

        Args:
            status: active / confirmed / falsified / blocked
            resolution_note: 状态变更说明
            new_confidence: 新的置信度
            contradicting_fact_ids: 矛盾事实 ID 列表（证伪时提供）
        """
        with self._lock:
            hyp = self._hypotheses.get(hypothesis_id)
            if not hyp:
                logger.warning("假设不存在: %s", hypothesis_id)
                return
            hyp.status = status
            hyp.updated_at = time.time()
            hyp.resolution_note = resolution_note
            if new_confidence is not None:
                hyp.confidence = new_confidence
            if contradicting_fact_ids:
                hyp.contradicting_facts.extend(contradicting_fact_ids)
            self._notify(BlackboardEvent.HYPOTHESIS_UPDATED, hyp)
            # ── 知识图谱：通知监听器 + 自动创建 contradicts 边 ──
            if self._fact_graph_builder is not None:
                try:
                    self._fact_graph_builder.on_hypothesis_updated(hyp)
                except Exception as e:
                    logger.debug("fact_graph_builder on_hypothesis_updated 失败: %s", e)
            for fact_id in (contradicting_fact_ids or []):
                self._post_fact_edge_internal(fact_id, hypothesis_id, "contradicts")
        logger.info("假设状态变更 [%s] → %s: %s",
                    hypothesis_id, status, resolution_note[:80])

    def confirm_hypothesis(self, hypothesis_id: str,
                           resolution_note: str = ""):
        """将假设标记为已确认。"""
        self.update_hypothesis_status(
            hypothesis_id, "confirmed", resolution_note, new_confidence=1.0
        )

    def falsify_hypothesis(self, hypothesis_id: str,
                           resolution_note: str = "",
                           contradicting_fact_ids: Optional[List[str]] = None):
        """将假设标记为已证伪。"""
        self.update_hypothesis_status(
            hypothesis_id, "falsified", resolution_note,
            new_confidence=0.0,
            contradicting_fact_ids=contradicting_fact_ids,
        )

    def block_hypothesis(self, hypothesis_id: str, reason: str = ""):
        """将假设标记为暂时阻塞。"""
        self.update_hypothesis_status(hypothesis_id, "blocked", reason)

    def assign_hypothesis(self, hypothesis_id: str, agent_type: str):
        """将假设委派给指定 Agent 类型。"""
        with self._lock:
            hyp = self._hypotheses.get(hypothesis_id)
            if hyp:
                hyp.assigned_to = agent_type
                hyp.updated_at = time.time()

    def get_hypothesis(self, hypothesis_id: str) -> Optional[Hypothesis]:
        return self._hypotheses.get(hypothesis_id)

    def get_active_hypotheses(self) -> List[Hypothesis]:
        """获取所有活跃假设，按优先级降序。"""
        with self._lock:
            active = [h for h in self._hypotheses.values() if h.status == "active"]
            active.sort(key=lambda h: (-h.priority, h.created_at))
            return active

    def get_confirmed_hypotheses(self) -> List[Hypothesis]:
        with self._lock:
            return [h for h in self._hypotheses.values() if h.status == "confirmed"]

    def get_falsified_hypotheses(self) -> List[Hypothesis]:
        with self._lock:
            return [h for h in self._hypotheses.values() if h.status == "falsified"]

    def get_hypotheses_assigned_to(self, agent_type: str) -> List[Hypothesis]:
        """获取委派给指定 Agent 类型的活跃假设。"""
        with self._lock:
            return [h for h in self._hypotheses.values()
                    if h.assigned_to == agent_type and h.status == "active"]

    # ── 统计 ────────────────────────────────────────────────────────

    @property
    def fact_count(self) -> int:
        return len(self._facts)

    @property
    def hypothesis_count(self) -> int:
        return len(self._hypotheses)

    def get_stats(self) -> dict:
        """返回当前状态统计（供 CommanderAgent 决策）。"""
        with self._lock:
            hyps = list(self._hypotheses.values())
            return {
                "targets": len(self._as.targets),
                "services": sum(len(t.services) for t in self._as.targets.values()),
                "findings": len(self._as.findings),
                "facts": len(self._facts),
                "confirmed_facts": sum(1 for f in self._facts.values() if f.is_confirmed()),
                "hypotheses_total": len(hyps),
                "hypotheses_active": sum(1 for h in hyps if h.status == "active"),
                "hypotheses_confirmed": sum(1 for h in hyps if h.status == "confirmed"),
                "hypotheses_falsified": sum(1 for h in hyps if h.status == "falsified"),
                "hypotheses_blocked": sum(1 for h in hyps if h.status == "blocked"),
            }

    # ── 订阅机制 ────────────────────────────────────────────────────

    def subscribe(self, event_type: str, callback: Subscriber,
                  key_filter: str = ""):
        """订阅特定事件类型，可选按 key 过滤。

        Args:
            event_type: BlackboardEvent 常量
            callback: (event_type, payload) -> None
            key_filter: 仅当 payload 的 key 匹配时才触发（空字符串 = 全部）
                       对 FACT_ADDED/FACT_UPDATED：匹配 Fact.key
                       对 HYPOTHESIS_ADDED/HYPOTHESIS_UPDATED：忽略
        """
        self._subscribers[event_type].append(callback)
        if key_filter:
            self._subscriber_key_filters[event_type][id(callback)] = key_filter

    def unsubscribe(self, event_type: str, callback: Subscriber):
        """取消订阅。"""
        subs = self._subscribers.get(event_type, [])
        if callback in subs:
            subs.remove(callback)
        filters = self._subscriber_key_filters.get(event_type, {})
        filters.pop(id(callback), None)

    def _notify(self, event_type: str, payload: object):
        """通知所有订阅者（同步调用，回调中不应有阻塞操作）。

        支持 key 过滤：若订阅者指定了 key_filter，仅当 payload.key 匹配时触发。
        """
        # 防止事件日志无限增长：保留最近 1000 条
        if len(self._event_log) > 1000:
            self._event_log = self._event_log[-500:]

        filters = self._subscriber_key_filters.get(event_type, {})
        for cb in self._subscribers.get(event_type, []):
            try:
                key_filter = filters.get(id(cb), "")
                if key_filter:
                    payload_key = getattr(payload, 'key', '')
                    if payload_key != key_filter:
                        continue
                cb(event_type, payload)
            except Exception:
                logger.exception("Blackboard 订阅回调异常 [%s]", event_type)

    # ── 序列化 ──────────────────────────────────────────────────────

    def to_dict(self) -> dict:
        """序列化为可 JSON 的 dict（用于 checkpoint）。"""
        with self._lock:
            return {
                "attack_surface": self._as.to_dict(),
                "fact_keys": dict(self._fact_keys),
                "conflict_log": self._conflict_log[-50:],
                "facts": {
                    fid: {
                        "id": f.id,
                        "content": f.content,
                        "confidence": f.confidence,
                        "source": f.source,
                        "key": f.key,
                        "evidence": f.evidence,
                        "related_hypotheses": f.related_hypotheses,
                        "timestamp": f.timestamp,
                    }
                    for fid, f in self._facts.items()
                },
                "hypotheses": {
                    hid: {
                        "id": h.id,
                        "description": h.description,
                        "attack_path": h.attack_path,
                        "status": h.status,
                        "confidence": h.confidence,
                        "priority": h.priority,
                        "supporting_facts": h.supporting_facts,
                        "contradicting_facts": h.contradicting_facts,
                        "assigned_to": h.assigned_to,
                        "created_at": h.created_at,
                        "updated_at": h.updated_at,
                        "resolution_note": h.resolution_note,
                    }
                    for hid, h in self._hypotheses.items()
                },
                "event_log": [
                    {"ts": ts, "event": evt, "payload_id": pid}
                    for ts, evt, pid in self._event_log[-500:]
                ],
                "fact_edges": [
                    {"source_id": e.source_id, "target_id": e.target_id,
                     "edge_type": e.edge_type, "weight": e.weight,
                     "created_at": e.created_at}
                    for e in self._fact_edges
                ],
            }

    @classmethod
    def from_dict(cls, data: dict) -> "Blackboard":
        """从 dict 恢复 Blackboard 实例。"""
        as_data = data.get("attack_surface", {})
        bb = cls(attack_surface=AttackSurface.from_dict(as_data))

        bb._fact_keys = data.get("fact_keys", {})
        bb._conflict_log = data.get("conflict_log", [])

        for fid, fd in data.get("facts", {}).items():
            bb._facts[fid] = Fact(
                id=fd["id"],
                content=fd["content"],
                confidence=fd["confidence"],
                source=fd["source"],
                key=fd.get("key", ""),
                evidence=fd.get("evidence", []),
                related_hypotheses=fd.get("related_hypotheses", []),
                timestamp=fd.get("timestamp", 0),
            )

        for hid, hd in data.get("hypotheses", {}).items():
            bb._hypotheses[hid] = Hypothesis(
                id=hd["id"],
                description=hd["description"],
                attack_path=hd["attack_path"],
                status=hd.get("status", "active"),
                confidence=hd.get("confidence", 0.5),
                priority=hd.get("priority", 0),
                supporting_facts=hd.get("supporting_facts", []),
                contradicting_facts=hd.get("contradicting_facts", []),
                assigned_to=hd.get("assigned_to"),
                created_at=hd.get("created_at", 0),
                updated_at=hd.get("updated_at", 0),
                resolution_note=hd.get("resolution_note", ""),
            )

        # 恢复知识图谱边
        for ed in data.get("fact_edges", []):
            edge = FactEdge(
                source_id=ed["source_id"], target_id=ed["target_id"],
                edge_type=ed["edge_type"], weight=ed.get("weight", 1.0),
                created_at=ed.get("created_at", 0),
            )
            bb._fact_edges.append(edge)
            bb._edge_index_out[edge.source_id].append(edge)
            bb._edge_index_in[edge.target_id].append(edge)

        return bb

    # ── 事件日志查询 ────────────────────────────────────────────────

    def get_recent_events(self, n: int = 50) -> List[dict]:
        """获取最近 N 条事件（供 Agent 了解 Blackboard 近期变化）。"""
        return [
            {"ts": ts, "event": evt, "payload_id": pid}
            for ts, evt, pid in self._event_log[-n:]
        ]

    def get_events_since(self, timestamp: float) -> List[dict]:
        """获取指定时间戳之后的所有事件。"""
        return [
            {"ts": ts, "event": evt, "payload_id": pid}
            for ts, evt, pid in self._event_log
            if ts > timestamp
        ]

    def clear_event_log(self):
        """清空事件日志（不影响事实和假设数据）。"""
        self._event_log.clear()
