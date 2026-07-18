import hashlib
import os
import time
import yaml
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from config import Config, get_project_root
from rag.knowledge_base import KnowledgeBase
from agent.analyzer import Analyzer
from typing import Dict, Tuple, List, Optional
from agent.memory import Memory
from agent.checkpoint import CheckpointManager
from agent.attack_surface import AttackSurface
from agent.user_interface import UserInterface, CLIUserInterface
from utils.llm_request import LLMRequest
from jinja2 import Environment, FileSystemLoader
from utils.tools import ToolUtils
from utils.tool_cache import ToolCache
from utils.output_parser import parse as parse_tool_output
from utils.tool_result_builder import ToolResultBuilder, ToolResultFormatter
from agent.tool_chain_matcher import ToolChainMatcher, format_chain_suggestions
from agent.dynamic_tool_generator import DynamicToolGenerator
from ctf_tool.base_tool import BaseTool
from ctf_tool.flag_detector import detect_flag
from utils.skill_loader import load_skill_context
from utils.tools import extract_tool_mentions

logger = logging.getLogger(__name__)


class SolveAgent:
    def __init__(self, problem: str, agent_options: dict = None, knowledge_base=None, mode: str = "ctf",
                 checkpoint_data: Optional[dict] = None,
                 attack_surface: Optional[AttackSurface] = None,
                 ui: Optional[UserInterface] = None,
                 hint: str = "", category: str = "", challenge_url: str = ""):
        self.config = Config.load_config()
        self.solve_llm = LLMRequest("solve_agent")
        self._sc_voter = None  # SelfConsistencyVoter, 懒加载
        self._tool_chain_matcher = None  # ToolChainMatcher, 懒加载
        self._few_shot = None  # FewShotRetriever, 懒加载
        self._skill_retriever = None  # SkillRetriever, 懒加载 (仅 pentest)
        self._tool_generator = None  # DynamicToolGenerator, 懒加载 (5.4)
        self._generated_tool_cache: Dict[str, dict] = {}  # 已生成工具缓存 {tool_name: {code, ...}}
        self._prompt_weakness_collector = None  # PromptWeaknessCollector, 懒加载
        self._tool_feedback_learner = None  # ToolFeedbackLearner, 懒加载 (5.5)
        self._cached_skills_text = ""  # 当前步技能注入文本缓存
        self._current_tool_configs = None  # 当前步筛选后的工具配置
        self._step_history_for_meta = []  # 用于 Meta-Prompt 分析的步级统计
        self._step_tool_results = []  # 当前步的 ToolResult 列表 (5.1 DSL)
        self._bg_pool = ThreadPoolExecutor(max_workers=2)  # fire-and-forget 后台任务复用
        self.problem = problem
        self.mode = mode
        # ── question.txt 结构化字段 ──
        self._hint = hint
        self._challenge_url = challenge_url
        if category:
            self._ctf_category = category
        # 阶段跟踪（recon → exploit，渗透测试多一个 report）
        self.current_phase = "recon"
        # 根据模式加载不同的 Prompt 文件
        prompt_file = "pentest_prompt.yaml" if mode == "pentest" else "prompt.yaml"
        prompt_path = os.path.join(get_project_root(), "prompts", self.config.get('prompt_version', 'v1'), prompt_file)
        with open(prompt_path, "r", encoding="utf-8") as f:
            self.prompt: dict = yaml.safe_load(f)
        self.env = Environment(loader=FileSystemLoader(
            os.path.join(get_project_root(), "prompts", self.config.get("prompt_version", "v1"))
        ))

        # 初始化记忆系统
        self.memory = Memory(
            max_steps=self.config.get("max_history_steps", 10),
            compression_threshold=self.config.get("compression_threshold", 5),
        )
        # 动态加载工具和分类信息
        self.tools: Dict[str, BaseTool] = {}  # 工具名称 -> 工具实例
        self.function_configs: List[Dict] = []  # 函数调用配置列表
        self.tool_classification: Dict = {}  # 工具分类信息

        # 动态加载工具 (传递模式信息)
        self.analyzer = Analyzer(config=self.config, problem=self.problem, mode=mode)

        # 加载ctf_tools文件夹中的所有工具
        self.tool = ToolUtils()
        self.tools, self.function_configs = self.tool.load_tools()
        # 工具结果缓存（相同参数 TTL 内复用）
        self.tool_cache = ToolCache(
            ttl_seconds=self.config.get("tool_cache_ttl", 300)
        )

        # 预加载安全技能库上下文（仅在渗透模式下加载索引 + 路由表）
        self.skill_context = ""
        if self.mode == "pentest":
            try:
                self.skill_context = load_skill_context()
                if self.skill_context:
                    logger.info(f"已加载安全技能库上下文 ({len(self.skill_context)} 字符)")
            except Exception as e:
                logger.warning(f"加载技能库失败: {e}")

        # ---- 选项 ----
        options = agent_options or {}
        # auto_mode: True=自动, False=手动, None=未指定（稍后交互选择）
        self.auto_mode: Optional[bool] = options.get("auto_mode", None)
        self._stop_event = options.get("stop_event")
        self._interactive = options.get("interactive", False)
        self._max_steps = self.config.get("max_solve_steps", 100)

        # ---- Checkpoint 恢复 ----
        if checkpoint_data:
            self._restore_from_checkpoint(checkpoint_data)
            # 恢复后跳过模式选择（已决定）
        else:
            # 弹出模式选择（auto_mode 未指定时交互询问）
            self._select_mode()

        # 攻击面管理（仅渗透模式使用）
        if attack_surface is not None:
            self.attack_surface = attack_surface
        elif self.mode == "pentest":
            as_data = checkpoint_data.get("agent_state", {}).get("attack_surface") if checkpoint_data else None
            if as_data:
                self.attack_surface = AttackSurface.from_dict(as_data)
            else:
                self.attack_surface = AttackSurface()
        else:
            self.attack_surface = None

        # 知识库（可空，由 Workflow 传入；所有调用点均需做 None 防护）
        self.knowledge_base = knowledge_base

        # RAG 查询缓存（相同/相似 query 在 TTL 内复用）
        self._rag_cache: Dict[str, tuple] = {}
        self._rag_cache_ttl = 300

        # 步骤零上下文 — 解题开始前从知识库匹配的同类经验
        self._step_zero_context = ""

        # 用户界面
        self.ui = ui or CLIUserInterface()

        # 添加flag确认回调函数
        self.confirm_flag_callback = None  # 将由Workflow设置

        # ---- 僵局检测与策略切换 ----
        if not checkpoint_data:
            self._init_stuck_detection()

    # ── Async 安全调用 ────────────────────────────────────────────

    @staticmethod
    def _run_async(coro):
        """安全执行 async 协程，兼容已有事件循环和无事件循环场景。"""
        import asyncio as _asyncio
        try:
            _asyncio.get_running_loop()
        except RuntimeError:
            return _asyncio.run(coro)
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(_asyncio.run, coro)
            return future.result(timeout=60)

    def _init_stuck_detection(self):
        """初始化僵局检测状态。"""
        self._step_count = 0
        self._stuck_counter = 0
        self._stuck_dimension = 0  # 最近触发的僵局维度 (1-6, 0=未触发)
        self._max_stuck_steps = self.config.get("max_stuck_steps", 5)
        self._recent_output_samples: List[str] = []  # 最近输出样本（用于语义相似度比较）
        self._recent_tools: List[str] = []
        self._tried_strategies: List[str] = []
        self._strategy_switch_count = 0
        self._recent_raw_bodies: List[int] = []
        self._checkpoint_interval = self.config.get("checkpoint_interval", 5)
        # v3: 思考内容循环检测 + 连续无进展终止
        self._recent_thoughts: List[str] = []  # 最近思考内容（检测 LLM 思维循环）
        self._consecutive_none_progress = 0  # 连续无进展计数
        self._max_consecutive_none = 5  # 连续无进展上限，超过强制终止
        self._last_step_time: float = 0.0  # 上一步完成时间
        self._min_step_interval = 3.0  # 最小步间隔 (秒)，防止过速
        # P0: LLM 连续失败熔断
        self._llm_failure_count = 0  # LLM 调用连续失败计数
        self._max_llm_failures = 3  # 连续失败上限，超过强制终止
        # P0: 工具错误率追踪
        self._recent_tool_errors: List[bool] = []  # 最近工具执行是否出错
        # P1: 上一步是否卡住（供策略搜索触发判断）
        self._was_stuck_on_last_step: bool = False
        # P1: 费用断路器
        self._max_solve_cost_usd = self.config.get("max_solve_cost_usd", 0)
        self._cost_breaker_triggered = False

        # 渗透模式: 漏洞验证闭环调度 (likely → 自动验证 → confirmed)
        self._pending_verification: Optional[Dict] = None  # {type, target, attempts, description}
        self._step_chain_suggestions = ""  # 工具链推荐每步缓存 (5.2)

    # ── 阶段感知 ──────────────────────────────────────────────────

    @property
    def _min_recon_steps(self) -> int:
        """信息收集阶段最少步数（之后才允许切阶段）。"""
        return 4 if self.mode == "pentest" else 3

    @property
    def _think_template_key(self) -> str:
        """根据当前阶段返回对应的 think 模板键名，不存在时回退 think_next。"""
        phase_map = {
            "recon": "think_recon",
            "exploit": "think_exploit",
            "report": "think_report",
        }
        key = phase_map.get(self.current_phase, "think_next")
        if key not in self.prompt:
            key = "think_next"
        return key

    @property
    def sc_voter(self):
        """SelfConsistencyVoter 懒加载。"""
        if self._sc_voter is None:
            from utils.self_consistency import create_voter_from_config
            self._sc_voter = create_voter_from_config()
        return self._sc_voter

    @property
    def tool_chain_matcher(self):
        """ToolChainMatcher 懒加载（5.2 工具自动组合）。"""
        if self._tool_chain_matcher is None:
            self._tool_chain_matcher = ToolChainMatcher(self.tools)
        return self._tool_chain_matcher

    @property
    def tool_generator(self):
        """DynamicToolGenerator 懒加载（5.4 LLM 自主生成工具）。"""
        if self._tool_generator is None:
            self._tool_generator = DynamicToolGenerator()
        return self._tool_generator

    @property
    def few_shot(self):
        """FewShotRetriever 懒加载。"""
        if self._few_shot is None:
            from rag.memory_base import MemorySystem
            from agent.few_shot import FewShotRetriever
            ms = MemorySystem()
            self._few_shot = FewShotRetriever(ms, llm_config_name="solve_agent")
        return self._few_shot

    @property
    def skill_retriever(self):
        """SkillRetriever 懒加载（仅 pentest 模式）。"""
        if self._skill_retriever is None:
            from agent.skill_retriever import SkillRetriever
            self._skill_retriever = SkillRetriever(self.knowledge_base)
        return self._skill_retriever

    @property
    def prompt_weakness_collector(self):
        """PromptWeaknessCollector 懒加载。"""
        if self._prompt_weakness_collector is None:
            from rag.memory_base import MemorySystem
            from agent.prompt_optimizer import PromptWeaknessCollector
            ms = MemorySystem()
            self._prompt_weakness_collector = PromptWeaknessCollector(
                ms, llm_config_name="solve_agent",
            )
        return self._prompt_weakness_collector

    @property
    def tool_feedback_learner(self):
        """ToolFeedbackLearner 懒加载 (5.5 工具反馈学习)。"""
        if self._tool_feedback_learner is None:
            from rag.memory_base import MemorySystem
            from utils.tool_feedback import ToolFeedbackLearner
            ms = MemorySystem()
            self._tool_feedback_learner = ToolFeedbackLearner(ms)
        return self._tool_feedback_learner

    def get_step_tool_results(self):
        """获取当前步的 ToolResult 列表 (5.1 DSL 结构化输出)。"""
        return self._step_tool_results

    # ── Few-Shot 检索 ──

    def _get_few_shot_examples(self) -> str:
        """检索并格式化 Few-Shot 示例（缓存 — 解题开始时调用一次）。"""
        if hasattr(self, '_cached_few_shot') and self._cached_few_shot is not None:
            return self._cached_few_shot

        try:
            problem_type = getattr(self, '_ctf_category', '') or ''
            examples = self.few_shot.retrieve(self.problem, problem_type)
            self._cached_few_shot = self.few_shot.format_for_prompt(examples)
            return self._cached_few_shot
        except Exception as e:
            logger.warning("Few-Shot 检索失败 (不影响核心流程): %s", e)
            self._cached_few_shot = ""
            return ""

    # ── 动态技能检索 (3.5) ──

    def _get_relevant_skills(self) -> str:
        """检索并格式化与当前上下文最相关的安全技能方法论（每步检索，缓存同一步）。"""
        if self.mode != "pentest":
            return ""
        if self._cached_skills_text:
            return self._cached_skills_text
        try:
            history = self.memory.get_summary(self.problem)[:2000]
            problem_type = getattr(self, '_ctf_category', '') or ''
            skills = self.skill_retriever.retrieve(history, problem_type, k=3)
            self._cached_skills_text = self.skill_retriever.format_for_prompt(skills)
            if self._cached_skills_text:
                logger.info("已检索 %d 个相关技能注入 Prompt", len(skills))
            return self._cached_skills_text
        except Exception as e:
            logger.warning("技能检索失败 (不影响核心流程): %s", e)
            return ""

    def _record_step_for_meta(self, step_num: int, tools_used: list,
                               combined_output: str, invalid_tool_calls: list = None,
                               json_parse_failed: bool = False):
        """记录每步的关键指标，供 solve() 结束时 Meta-Prompt 分析使用。"""
        self._step_history_for_meta.append({
            "step_num": step_num,
            "tools_used": [(t, "") for t in tools_used],
            "combined_output": combined_output[:1500],
            "invalid_tool_calls": invalid_tool_calls or [],
            "json_parse_failed": json_parse_failed,
        })
        if len(self._step_history_for_meta) > 50:
            self._step_history_for_meta.pop(0)

    def _analyze_prompt_weaknesses(self):
        """Fire-and-forget: 解题结束后分析 Prompt 弱点。"""
        if len(self._step_history_for_meta) < 5:
            return
        try:
            history = list(self._step_history_for_meta)
            self._bg_pool.submit(
                self.prompt_weakness_collector.collect, history,
            )
            logger.debug("Prompt 弱点分析已提交 (%d 步历史)", len(history))
        except Exception as e:
            logger.debug("Prompt 弱点分析提交失败 (不影响核心流程): %s", e)

    def _finish_solve(self, result: str) -> str:
        """Solve 终止统一出口：触发 Prompt 弱点分析后返回结果。"""
        self._analyze_prompt_weaknesses()
        return result

    def _collect_success_trajectory(self, flag: str):
        """Fire-and-forget: 将成功解题轨迹存入 Few-Shot 示例库。"""
        try:
            history = self.memory.get_summary(self.problem)
            problem_type = getattr(self, '_ctf_category', '') or ''
            self._bg_pool.submit(
                self.few_shot.add_trajectory,
                self.problem, problem_type, history, flag,
            )
            logger.info("成功轨迹自动采集已提交 (flag=%s)", flag[:20])
        except Exception as e:
            logger.debug("轨迹采集提交失败 (不影响核心流程): %s", e)

    def _check_phase_transition(self, analysis: dict):
        """根据分析结果判断是否切换阶段。

        Recon → Exploit 条件（需同时满足最小步数）:
          - 僵局累计 ≥3 步，或
          - 僵局 ≥2 步且近期无新发现、无关键事实积累
        避免因单步无进展就过早切换。
        """
        if self.current_phase == "recon" and self._step_count >= self._min_recon_steps:
            # 评估侦察覆盖率（v2: 用 progress_level 替代 new_info）
            unique_tools = len(set(self._recent_tools[-6:])) if self._recent_tools else 0
            fact_count = len(self.memory.key_facts)
            progress = analysis.get("progress_level", "")
            has_recent_progress = progress in ("significant", "moderate")

            # 有足够覆盖率时不应切换（至少积累了关键事实或用过多种工具）
            has_coverage = has_recent_progress or fact_count >= 3 or unique_tools >= 3

            should_transition = False
            if self._stuck_counter >= 3:
                should_transition = True
            elif self._stuck_counter >= 2 and not has_coverage:
                should_transition = True

            if should_transition:
                self.current_phase = "exploit"
                logger.info("阶段切换: recon → exploit (步数=%d, stuck=%d, facts=%d, tools=%d)",
                            self._step_count, self._stuck_counter, fact_count, unique_tools)
                self.ui.display("\n[阶段切换] 进入漏洞利用阶段")
        elif self.current_phase == "exploit" and self.mode == "pentest":
            if analysis.get("terminate_all", False):
                self.current_phase = "report"
                logger.info("阶段切换: exploit → report")
                self.ui.display("\n[阶段切换] 进入报告收尾阶段")

    def _restore_from_checkpoint(self, data: dict):
        """从 checkpoint 恢复 agent 运行时状态。"""
        self._step_count = data["meta"]["step_count"]
        as_ = data["agent_state"]
        self.auto_mode = as_.get("auto_mode", self.auto_mode)
        self.current_phase = as_.get("current_phase", self.current_phase)
        self._stuck_counter = as_.get("stuck_counter", 0)
        self._max_stuck_steps = self.config.get("max_stuck_steps", 5)
        self._recent_tools = as_.get("recent_tools", [])
        self._recent_output_samples = as_.get("recent_output_samples", [])
        self._recent_raw_bodies = as_.get("recent_raw_bodies", [])
        self._tried_strategies = as_.get("tried_strategies", [])
        self._strategy_switch_count = as_.get("strategy_switch_count", 0)
        self._checkpoint_interval = self.config.get("checkpoint_interval", 5)
        self._recent_thoughts = as_.get("recent_thoughts", [])
        self._consecutive_none_progress = as_.get("consecutive_none_progress", 0)
        self._max_consecutive_none = 5
        self._last_step_time = 0.0
        self._min_step_interval = 3.0
        self._llm_failure_count = as_.get("llm_failure_count", 0)
        self._cost_breaker_triggered = as_.get("cost_breaker_triggered", False)
        self._max_solve_cost_usd = as_.get("max_solve_cost_usd", self._max_solve_cost_usd)
        self._pending_verification = as_.get("pending_verification", None)
        self._max_llm_failures = 3
        self._recent_tool_errors = as_.get("recent_tool_errors", [])
        mem = data.get("memory", {})
        self.memory.history = mem.get("history", [])
        self.memory.compressed_memory = mem.get("compressed_memory", [])
        self.memory.key_facts = mem.get("key_facts", {})
        self.memory.failed_attempts = mem.get("failed_attempts", {})
        self.memory.journal_entries = mem.get("journal_entries", [])
        self.memory.consolidated_narrative = mem.get("consolidated_narrative", "")
        logger.info("已从 checkpoint 恢复 (步数 %d, 记忆 %d 条, 阶段=%s)",
                     self._step_count, len(self.memory.history), self.current_phase)

    def _save_checkpoint(self):
        """保存当前运行时 checkpoint（含攻击面和阶段状态）。"""
        extra = {
            "current_phase": self.current_phase,
            "llm_failure_count": self._llm_failure_count,
            "recent_tool_errors": self._recent_tool_errors,
            "cost_breaker_triggered": self._cost_breaker_triggered,
            "max_solve_cost_usd": self._max_solve_cost_usd,
            "pending_verification": self._pending_verification,
        }
        if self.attack_surface:
            extra["attack_surface"] = self.attack_surface.to_dict()
        result = CheckpointManager.save(self, self._step_count, self.problem, self.mode, extra=extra)
        if result is None:
            logger.warning("Checkpoint 保存失败（步数=%d），继续运行但注意进度未被持久化", self._step_count)

    def _clear_checkpoint(self):
        """成功解题后清除 checkpoint。"""
        CheckpointManager.clear_key(self.problem, self.mode)

    def _select_mode(self):
        """让用户选择交互模式（EOF/OSError 时自动退避为自动模式，真实错误向上传播）。"""
        import sys
        # 如果调用方已通过 agent_options 明确设置 auto_mode，跳过交互选择
        if self.auto_mode is not None:
            logger.info("auto_mode 已由外部指定 (%s)，跳过交互选择",
                        "自动" if self.auto_mode else "手动")
            return
        # 如果 stdin 不是 TTY 且未强制交互模式，直接使用自动模式
        is_tty = hasattr(sys.stdin, 'isatty') and sys.stdin.isatty()
        if not is_tty:
            logger.info("stdin 非 TTY，默认使用自动模式")
            self.auto_mode = True
            return
        try:
            choice = self.ui.choose(
                "请选择交互模式:",
                ["自动模式（Agent自动生成和执行所有操作）",
                 "手动模式（每一步需要操作者批准，可提供反馈引导方向）"],
            )
            self.auto_mode = "自动模式" in choice
            logger.info("已选择%s模式", "自动" if self.auto_mode else "手动")
        except (EOFError, OSError):
            logger.warning("非交互环境（stdin 不可读），默认使用自动模式")
            self.auto_mode = True

    def solve(self) -> str:
        """
        主解题函数 - 采用逐步执行方式
        :return: 获取的flag
        """
        if self._step_count == 0:
            logger.info("开始新解题流程")
            # P1: 新解题 → 清空语义缓存，防止跨题污染
            try:
                from utils.semantic_cache import SemanticCache
                SemanticCache.reset_session_cache()
            except Exception:
                pass
            # 步骤零：解题前从知识库匹配同类经验，作为初始上下文
            self._load_step_zero_context()
        else:
            self.ui.display(f"\n从第 {self._step_count + 1} 步继续执行...")

        while True:
            # 检查外部终止信号
            if self._stop_event and self._stop_event.is_set():
                logger.info("收到外部终止信号")
                self._save_checkpoint()
                return self._finish_solve("解题终止")

            self._step_count += 1
            if self._step_count > self._max_steps:
                logger.warning("达到最大步数 %d，强制终止", self._max_steps)
                self._save_checkpoint()
                return self._finish_solve("解题终止：达到最大步数限制")
            self.ui.display(f"\n正在思考第 {self._step_count} 步...")

            # ── 成本熔断 — 每步开始时检查累计 API 费用 ──
            if self._check_cost_exceeded():
                logger.warning("API 调用费用超过上限 ($%.2f)，强制终止",
                               self._max_solve_cost_usd)
                self._save_checkpoint()
                return self._finish_solve(f"解题终止：达到成本上限 ${self._max_solve_cost_usd}")

            # 生成下一步执行命令
            if self._stop_event and self._stop_event.is_set():
                self._save_checkpoint()
                return self._finish_solve("解题终止")
            try:
                next_step = self.next_instruction()
            except Exception as _llm_e:
                logger.error("next_instruction 抛出异常: %s", _llm_e)
                next_step = None
            if not next_step:
                self._llm_failure_count += 1
                logger.warning(
                    "LLM 调用失败或未返回有效工具调用 (连续 %d/%d)",
                    self._llm_failure_count, self._max_llm_failures,
                )
                if self._llm_failure_count >= self._max_llm_failures:
                    logger.warning("LLM 连续 %d 次失败，强制终止", self._max_llm_failures)
                    self._save_checkpoint()
                    return self._finish_solve("解题终止：LLM 连续调用失败")
                self.ui.display("生成执行内容失败")
                continue
            self._llm_failure_count = 0  # 成功则重置计数

            # P1: 费用断路器 — 每步检查累计 API 调用费用
            if self._check_cost_exceeded():
                logger.warning("API 调用费用超过上限 ($%.2f)，强制终止",
                               self._max_solve_cost_usd)
                self._save_checkpoint()
                return self._finish_solve("解题终止：API 费用超限")

            think, tool_calls = next_step

            # 手动模式：需要用户批准命令
            if not self.auto_mode:
                approved, next_step = self.manual_approval_step(next_step)
                if not approved:
                    self.ui.display("用户终止解题")
                    self._save_checkpoint()
                    return self._finish_solve("解题终止")
                think, tool_calls = next_step

            # ── 执行所有工具（并行 + 缓存） ──
            tool_outputs: List[str] = []
            tools_used: List[str] = []
            if len(tool_calls) > 1:
                ordered_outputs: Dict[int, tuple] = {}
                executor = ThreadPoolExecutor(max_workers=min(len(tool_calls), 5))
                try:
                    fut_map = {
                        executor.submit(self._execute_single_tool, tc, think): i
                        for i, tc in enumerate(tool_calls)
                    }
                    for future in as_completed(fut_map):
                        idx = fut_map[future]
                        try:
                            ordered_outputs[idx] = future.result()
                        except Exception as e:
                            tc = tool_calls[idx]
                            ordered_outputs[idx] = (tc.get("tool_name", "?"), f"工具执行出错: {str(e)}")
                finally:
                    executor.shutdown(wait=True)

                for idx in range(len(tool_calls)):
                    tname, output = ordered_outputs[idx]
                    tool_outputs.append(f"--- [{tname}] ---\n{output}")
                    tools_used.append(tname)
            else:
                # 单工具直接执行，避免线程开销
                tc = tool_calls[0]
                tname, output = self._execute_single_tool(tc, think)
                tool_outputs.append(f"--- [{tname}] ---\n{output}")
                tools_used.append(tname)

            combined_output = "\n".join(tool_outputs)
            logger.info(f"工具输出:\n{combined_output}")

            # ── P0: 工具错误率追踪 ──
            has_error = any(
                "工具执行出错" in to or "错误:" in to or "Error:" in to
                for to in tool_outputs
            )
            self._recent_tool_errors.append(has_error)
            if len(self._recent_tool_errors) > 10:
                self._recent_tool_errors.pop(0)

            # ── 5 层 Flag 检测防误报 ──
            # Layer 1+2: 正则模式匹配 + 误报过滤 (detect_flag)
            pre_flag = detect_flag(combined_output) if self.mode == "ctf" else None
            if pre_flag:
                logger.info("正则预检测到 flag: %s", pre_flag)
                # Layer 3: SC flag 语义验证
                try:
                    from ctf_tool.flag_detector import verify_flag_semantic
                    is_real = self._run_async(
                        verify_flag_semantic(pre_flag, combined_output[:5000], self.sc_voter)
                    )
                    if not is_real:
                        logger.info("[SC-Flag] 投票否认 regex 候选，继续解题")
                        pre_flag = None
                except Exception as _sc_e:
                    logger.warning("[SC-Flag] 投票失败，信任 regex: %s", _sc_e)

            # Layer 4: LLM 分析确认 — 快速分析 (零 LLM) 或完整 LLM 分析
            analysis_result = self._quick_analysis(combined_output, pre_flag)
            if analysis_result is None:
                # LLM 分析（仅当快速分析无法处理时）
                analysis_result = self.analyzer.analyze_step_output(
                    self.memory, think, combined_output, self._step_count,
                    hint=getattr(self, '_hint', ''),
                )
            else:
                logger.info("跳过 LLM 分析 (快速分析命中, 模式=%s)",
                            "flag" if pre_flag else ("短输出" if len(combined_output) < 200 else "枚举"))

            # Layer 5: 综合判定 — 跨源交叉验证 (regex vs LLM) + 用户确认
            if self.mode == "ctf":
                llm_flag = analysis_result.get("flag", "")
                llm_found = analysis_result.get("flag_found", False)
                flag_candidate = pre_flag or llm_flag
                if pre_flag or llm_found:
                    logger.info("发现flag: %s (regex=%s, llm=%s)", flag_candidate, bool(pre_flag), llm_found)
                    if self.confirm_flag_callback and self.confirm_flag_callback(
                        flag_candidate
                    ):
                        self._clear_checkpoint()
                        # 自动采集成功轨迹 (fire-and-forget)
                        self._collect_success_trajectory(flag_candidate)
                        return self._finish_solve(flag_candidate)
                    else:
                        logger.info("用户确认flag不正确，继续解题")

            # ── 渗透模式: 漏洞发现 + 验证闭环调度 ──
            if self.mode == "pentest" and analysis_result.get("vulnerability_found", False):
                vuln = analysis_result.get("vulnerability", {})
                if vuln and isinstance(vuln, dict):
                    conf = vuln.get("confidence", "")
                    logger.info("发现漏洞: %s (%s) [%s]",
                                vuln.get('type', '未知'),
                                vuln.get('severity', 'unknown'), conf)
                    self.ui.display(f"\n⚠ 发现漏洞: {vuln.get('type', '未知')} — "
                                    f"{vuln.get('severity', 'unknown')}")
                    self.ui.display(f"   置信度: {conf}")
                    self.ui.display(f"   受影响: {vuln.get('affected_component', 'N/A')}")

                    # Gate: SC 漏洞确认
                    try:
                        sc_result = self._confirm_vuln_sc_sync(
                            vuln.get('description', vuln.get('type', '未知')),
                            combined_output[:5000],
                        )
                        if sc_result:
                            vuln["sc_confidence"] = sc_result
                            self.ui.display(f"   SC 投票: {sc_result}")
                    except Exception as _sc_e:
                        logger.warning("[SC-Vuln] 确认失败: %s", _sc_e)

                    # ── 验证闭环: likely → 自动触发验证 ──
                    if self._pending_verification:
                        self._pending_verification["attempts"] += 1
                        pv = self._pending_verification
                        if conf in ("confirmed", "possible"):
                            logger.info("漏洞验证完成: %s → %s",
                                        pv["type"], conf)
                            self._pending_verification = None
                            if self.ui is not None:
                                try:
                                    self.ui.emit_verification(
                                        vuln_type=pv["type"], target=pv["target"],
                                        attempts=pv["attempts"], status="confirmed",
                                        description=pv.get("description", ""),
                                    )
                                except Exception:
                                    pass
                        elif conf == "likely" and pv["attempts"] >= 2:
                            logger.info("漏洞验证未确认 (%d 次尝试)，放弃",
                                        pv["attempts"])
                            self._pending_verification = None
                            if self.ui is not None:
                                try:
                                    self.ui.emit_verification(
                                        vuln_type=pv["type"], target=pv["target"],
                                        attempts=pv["attempts"], status="abandoned",
                                        description=pv.get("description", ""),
                                    )
                                except Exception:
                                    pass
                    elif conf == "likely":
                        self._pending_verification = {
                            "type": vuln.get("type", "unknown"),
                            "target": vuln.get("affected_component", "unknown"),
                            "description": vuln.get("description",
                                                     vuln.get("type", "unknown")),
                            "attempts": 0,
                        }
                        self.ui.display("   [验证调度] 下一步将自动生成验证 payload")
                        if self.ui is not None:
                            try:
                                self.ui.emit_verification(
                                    vuln_type=self._pending_verification["type"],
                                    target=self._pending_verification["target"],
                                    attempts=0, status="started",
                                    description=self._pending_verification["description"],
                                )
                            except Exception:
                                pass

            # ── 更新攻击面（渗透模式） ──
            if self.mode == "pentest" and self.attack_surface:
                for tool_call in tool_calls:
                    self.attack_surface.analyze_step(
                        tool_name=tool_call.get("tool_name"),
                        tool_args=tool_call.get("arguments", {}),
                        output=combined_output,
                        analysis=analysis_result,
                    )

            # ── P1: 凭据检测 — 自动提取密码/Token/哈希/密钥 ──
            if self.mode == "pentest" and self.attack_surface:
                self._detect_credentials(combined_output, analysis_result)

            # ── 阶段切换检查 ──
            self._check_phase_transition(analysis_result)

            # ── 工具链推荐 (5.2 L0+L1) ──
            try:
                step_trs = self._step_tool_results
                if step_trs:
                    last_tr = step_trs[-1]
                    suggestions = self.tool_chain_matcher.suggest(
                        last_tr,
                        tool_name=getattr(last_tr, 'tool_name', tools_used[-1] if tools_used else ''),
                    )
                    self._step_chain_suggestions = format_chain_suggestions(suggestions)
                    if suggestions:
                        logger.info("工具链推荐: %s", [s.tool for s in suggestions])
            except Exception as _chain_e:
                logger.debug("工具链推荐生成失败: %s", _chain_e)
                self._step_chain_suggestions = ""

            # ── 工具反馈学习 (5.5): 记录本次工具调用的成功/有用性 ──
            try:
                progress = analysis_result.get("progress_level", "none")
                useful = progress in ("significant", "moderate")
                problem_type = getattr(self, '_ctf_category', '') or self.mode
                for tr in self._step_tool_results:
                    self._bg_pool.submit(
                        self.tool_feedback_learner.record,
                        tr.tool_name if hasattr(tr, 'tool_name') else tools_used[0] if tools_used else "?",
                        tr.arguments if hasattr(tr, 'arguments') else {},
                        tr.success if hasattr(tr, 'success') else True,
                        useful,
                        getattr(tr, 'raw_output', combined_output)[:5000],
                        self._step_count,
                        problem_type,
                    )
            except Exception as _fb_e:
                logger.debug("工具反馈记录失败 (不影响核心流程): %s", _fb_e)

            # 添加执行历史到记忆系统（多工具合并为一步）
            # 确定来源引用类型
            source_citation = "[AI推理]"
            if tools_used:
                source_citation = "[工具发现]"
            if self._step_zero_context and self._step_count <= 2:
                source_citation = "[经验库匹配]"  # 前几步受步骤零影响

            self.memory.add_step(
                {
                    "step": self._step_count,
                    "think": think,
                    "tool_name": ", ".join(tools_used) if len(tools_used) > 1 else (tools_used[0] if tools_used else "none"),
                    "tool_args": tool_calls,
                    "output": combined_output,
                    "analysis": analysis_result,
                    "source_citation": source_citation,
                }
            )

            # ── 解题日志 — LLM 叙事追加（日志驱动记忆，永不硬截断） ──
            try:
                primary_tool = tools_used[0] if tools_used else "none"
                self._write_journal_entry(
                    self._step_count, think, primary_tool,
                    tool_calls, combined_output, analysis_result,
                )
            except Exception as _je:
                logger.warning("解题日志写入失败 (不影响流程): %s", _je)

            # ── Meta-Prompt: 记录步级指标 (3.7) ──
            self._record_step_for_meta(
                self._step_count, tools_used, combined_output,
                json_parse_failed=analysis_result.get("json_parse_failed", False),
            )

            # ── 步速控制：最小步间隔，防止 LLM 过快循环 ──
            now = time.time()
            if self._last_step_time > 0:
                elapsed = now - self._last_step_time
                if elapsed < self._min_step_interval:
                    time.sleep(self._min_step_interval - elapsed)
            self._last_step_time = time.time()

            # ── 思考内容循环检测 ──
            thought_intent = self._extract_thought_intent(think)
            self._recent_thoughts.append(thought_intent)
            if len(self._recent_thoughts) > 8:
                self._recent_thoughts.pop(0)

            # 僵局检测：检查是否在重复无进展的操作
            primary_tool = tools_used[0] if tools_used else "none"
            stuck_detected = self._detect_stuck_step(
                self._step_count, think, primary_tool, combined_output, analysis_result
            )
            if stuck_detected:
                self._stuck_counter += 1
                logger.warning("检测到可能的僵局 (第 %d/%d 次)",
                               self._stuck_counter, self._max_stuck_steps)
                if self.ui is not None:
                    try:
                        self.ui.emit_stuck(
                            dimension=self._stuck_dimension,
                            counter=self._stuck_counter,
                            max_counter=self._max_stuck_steps,
                        )
                    except Exception:
                        pass

                if self._stuck_counter >= self._max_stuck_steps:
                    logger.info("达到最大僵局次数，触发策略切换")
                    self._strategy_switch_count += 1
                    self._tried_strategies.append(think)
                    self._stuck_counter = 0
                    switch_instruction = self._build_switch_prompt()
                    self.memory.add_fact(f"[策略切换 #{self._strategy_switch_count}] {switch_instruction[:200]}")
            elif self._has_progress(analysis_result):
                self._stuck_counter = 0
                self._consecutive_none_progress = 0
            # P1: 记录上一步是否卡住，供策略搜索判断
            self._was_stuck_on_last_step = bool(stuck_detected)

            # ── 连续无进展检测：progress_level=none 连续 N 次 → 强制终止 ──
            if analysis_result.get("progress_level", "") == "none":
                self._consecutive_none_progress += 1
                logger.warning("连续无进展: %d/%d", self._consecutive_none_progress, self._max_consecutive_none)
                if self._consecutive_none_progress >= self._max_consecutive_none:
                    logger.warning("连续 %d 步无进展，强制终止 (exhausted)", self._max_consecutive_none)
                    self._save_checkpoint()
                    return self._finish_solve("解题终止：连续多步无有效进展 (exhausted_methods)")
            else:
                self._consecutive_none_progress = 0

            # ── 终止条件 (模式感知) ──
            if self.mode == "pentest":
                if analysis_result.get("terminate_all", False):
                    self.ui.display("LLM 判断渗透测试覆盖率已足够，建议终止")
                    self._save_checkpoint()
                    return self._finish_solve("渗透测试完成")
            else:
                if analysis_result.get("terminate", False):
                    self.ui.display("LLM建议提前终止解题")
                    self._save_checkpoint()
                    return self._finish_solve("未找到flag：提前终止")

            # ── 自动存档 ──
            if self._step_count % self._checkpoint_interval == 0:
                self._save_checkpoint()

    def manual_approval_step(
        self, next_step: Tuple[str, list]
    ) -> Tuple[bool, Tuple[str, list]]:
        """手动模式：让用户无限次反馈/重思，直到 ta 主动选 1 或 3"""
        while True:
            think, tool_calls = next_step

            self.ui.display(f"\n思考: {think}")
            for tc in tool_calls:
                tc_name = tc.get("tool_name", "?")
                tc_args = tc.get("arguments", {})
                self.ui.display(f"  工具: {tc_name} | 参数: {tc_args}")

            choice = self.ui.choose(
                "选择操作:",
                ["批准并执行", "提供反馈并重新思考", "终止解题"],
            )
            if "批准" in choice:
                return True, next_step
            elif "反馈" in choice:
                feedback = self.ui.prompt_text("请提供改进建议: ")
                next_step = self.reflection(think, feedback)
                if not next_step:
                    self.ui.display("（思考失败，可继续反馈或选 3 终止）")
            elif "终止" in choice:
                return False, None

    def reflection(self, think: str, feedback: str) -> Optional[Tuple[str, list]]:
        """根据用户反馈重新生成思考内容（v2: 单次调用直接产出工具调用）。"""
        history_summary = self.memory.get_summary(self.problem)
        template_key = "reflection"
        template = self.env.from_string(self.prompt.get(template_key, self.prompt.get("think_next", "")))
        think_prompt = template.render(
            question=self.problem,
            scope=self.problem,
            history_summary=history_summary,
            original_purpose=think,
            feedback=feedback,
            phase=self.current_phase,
            hint=getattr(self, '_hint', ''),
            challenge_url=getattr(self, '_challenge_url', ''),
            ctf_category=getattr(self, '_ctf_category', ''),
            findings="" if self.mode != "pentest" else self.memory.get_summary(include_key_facts=True)[:500],
            tools_text=self._build_tools_text(),
            skills_text=self._build_skills_text(),
        )

        response = self.solve_llm.text_completion(prompt=think_prompt, json_check=False)
        think_content = response.choices[0].message.content
        logger.info(f"反思内容: {think_content[:200]}...")

        # 从反思内容中提取工具调用
        tool_calls = self._extract_tool_calls_from_content(think_content)
        if tool_calls:
            valid_calls = [tc for tc in tool_calls
                          if tc.get("tool_name", "") in self.tools or tc.get("tool_name", "") in self.tool._dynamic_tool_map]
            if valid_calls:
                return think_content, valid_calls

        # 回退：general_next
        mentioned = extract_tool_mentions(feedback)
        mentioned |= extract_tool_mentions(think_content)
        category_tools = self.tool.recommend_tools(think_content, 3, force_tools=mentioned)
        tool_calls = self.tool_general(history_summary, think_content, category_tools)
        if not tool_calls:
            return None
        return think_content, tool_calls

    def _build_tools_text(self, tool_configs: List[Dict] = None,
                          context: str = "", top_k: int = 12) -> str:
        """将工具配置序列化为可读文本，注入 prompt。

        Args:
            tool_configs: 显式指定的工具配置列表（None 时自动筛选）
            context: 当前上下文文本，用于向量相似度筛选（空字符串时使用全量工具）
            top_k: 上下文筛选时保留的工具数上限

        副作用: 将选中的 configs 存入 self._current_tool_configs，
                供 _call_think_with_tools() 构建 tools schema。
        """
        if tool_configs is not None:
            configs = tool_configs
        elif context:
            configs = self.tool.filter_tools_by_relevance(
                context, top_k=top_k,
                phase=self.current_phase,
                category=getattr(self, '_ctf_category', ''),
                always_include={"execute_python_code", "file_analyzer", "codec_tool"},
            )
        else:
            configs = self.function_configs

        self._current_tool_configs = configs

        lines = []
        try:
            fb_annotations = self.tool_feedback_learner.get_tool_stats_for_prompt(
                [cfg.get("function", cfg).get("name", "?") for cfg in configs]
            )
        except Exception:
            fb_annotations = {}
        for cfg in configs:
            func = cfg.get("function", cfg)
            name = func.get("name", "?")
            desc = (func.get("description") or "")[:120]
            params = func.get("parameters", {}).get("properties", {})
            required = func.get("parameters", {}).get("required", [])
            line = f"- {name}: {desc}"
            if name in fb_annotations:
                line += f" [{fb_annotations[name]}]"
            lines.append(line)
            for pname, pinfo in params.items():
                req_mark = " (必填)" if pname in required else ""
                pdesc = (pinfo.get("description") or "")[:80]
                lines.append(f"    {pname}: {pinfo.get('type','string')}{req_mark} — {pdesc}")
        return "\n".join(lines)

    def _build_skills_text(self) -> str:
        """构建技能上下文文本（pentest: 动态检索 top-3；CTF: 静态索引）。"""
        if self.mode == "pentest":
            return self._get_relevant_skills()
        return self.skill_context or ""

    @staticmethod
    def _extract_json_blocks(text: str) -> List[str]:
        """堆栈法提取所有平衡括号的 JSON 对象块，按长度降序。

        相比 regex，正确处理嵌套 JSON（如参数中包含 JSON 对象）。
        """
        blocks = []
        depth = 0
        start = -1
        for i, ch in enumerate(text):
            if ch == '{':
                if depth == 0:
                    start = i
                depth += 1
            elif ch == '}':
                if depth > 0:
                    depth -= 1
                    if depth == 0 and start >= 0:
                        blocks.append(text[start:i + 1])
        blocks.sort(key=len, reverse=True)
        return blocks

    def _extract_tool_calls_from_content(self, content: str) -> List[Dict]:
        """从思考内容中提取工具调用（堆栈法 JSON 解析 → XML 回退）。

        三层提取策略:
          1. 堆栈法 JSON: tool_calls 数组格式 + 单工具格式（向后兼容）
          2. XML 格式: <tool_call><name>...</name><arguments>...</arguments></tool_call>
        """
        import re, json
        # Layer 1: 堆栈法 JSON 提取（处理嵌套 JSON）
        for candidate in self._extract_json_blocks(content):
            try:
                data = json.loads(candidate)
            except json.JSONDecodeError:
                continue
            if isinstance(data, dict):
                # 1a. tool_calls 数组格式
                if "tool_calls" in data and isinstance(data["tool_calls"], list):
                    return [{"tool_name": tc.get("name") or tc.get("tool_name", ""),
                             "arguments": tc.get("arguments", {})}
                            for tc in data["tool_calls"]]
                # 1b. 单工具格式（向后兼容）
                if "name" in data or "tool_name" in data:
                    return [{"tool_name": data.get("name") or data.get("tool_name", ""),
                             "arguments": data.get("arguments", {})}]
        # Layer 2: XML 回退
        xml_calls = ToolUtils._parse_xml_tool_calls(content)
        if xml_calls:
            return xml_calls
        return []

    def _build_tools_schema(self, tool_configs: List[Dict] = None) -> List[Dict]:
        """将工具配置转换为 OpenAI Function Calling 格式。

        每个工具注册为一个独立 function，LLM 可并行调用多个。
        """
        configs = tool_configs or self.function_configs
        tools = []
        for cfg in configs:
            func = cfg.get("function", cfg)
            params = func.get("parameters", {})
            tools.append({
                "type": "function",
                "function": {
                    "name": func["name"],
                    "description": (func.get("description") or "")[:1024],
                    "parameters": {
                        "type": "object",
                        "properties": params.get("properties", {}),
                        "required": params.get("required", []),
                    } if params.get("properties") else {
                        "type": "object", "properties": {}, "required": [],
                    },
                },
            })
        return tools

    def _call_think_with_tools(self, prompt: str,
                               tool_configs: List[Dict] = None) -> Tuple[str, List[Dict]]:
        """调用 LLM 进行思考+工具选择，3 层回退机制。

        回退链: 原生 tool_calls → 堆栈法 JSON → XML → (调用方负责 general_next)

        单次 LLM text_completion 带 tools= 参数，同时在 content 和
        tool_calls 中提取有效调用，避免额外 API 开销。

        Returns:
            (think_content, tool_calls_list)
        """
        tools_schema = self._build_tools_schema(tool_configs)

        # ── 单次 LLM 调用（带 tools schema） ──
        try:
            response = self.solve_llm.text_completion(
                prompt=prompt, json_check=False,
                tools=tools_schema if tools_schema else None,
            )
        except Exception as e:
            logger.warning("LLM text_completion(含 tools) 失败: %s，回退到纯文本", e)
            try:
                response = self.solve_llm.text_completion(
                    prompt=prompt, json_check=False,
                )
            except Exception as e2:
                logger.error("LLM 纯文本也失败: %s", e2)
                return "", []

        content = response.choices[0].message.content or ""
        msg = response.choices[0].message

        # Layer 1: 原生 tool_calls（模型直接返回的 function call）
        if hasattr(msg, "tool_calls") and msg.tool_calls:
            tool_calls = ToolUtils.parse_tool_calls(response)
            if tool_calls:
                logger.info("Layer 1 命中: 原生 tool_calls 返回 %d 个工具调用", len(tool_calls))
                return content, tool_calls
            logger.info("原生 tool_calls 存在但解析为空，进入 Layer 2")

        # Layer 2: 堆栈法 JSON → XML 文本提取
        tool_calls = self._extract_tool_calls_from_content(content)
        if tool_calls:
            logger.info("Layer 2 命中: 堆栈法提取到 %d 个工具调用", len(tool_calls))
            return content, tool_calls

        logger.info("Layer 1+2 均未命中，调用方将执行 Layer 3 (general_next)")
        return content, []

    def _build_prompt(self, template_key: str, template_vars: Dict[str, str]) -> str:
        """动态组装 prompt — 模板渲染 + 阶段专属注入 + RAG + 兜底。

        将所有 prompt 组装逻辑集中在一个方法中，便于控制各 section 的
        优先级和 token 预算。
        """
        template = self.env.from_string(
            self.prompt.get(template_key, self.prompt.get("think_next", ""))
        )
        prompt = template.render(**template_vars)

        # 渗透模式：注入攻击面状态
        if self.mode == "pentest" and self.attack_surface:
            prompt += f"\n当前攻击面状态:\n{self.attack_surface.get_summary()}\n"
            creds = self.attack_surface.get_credentials_summary()
            if creds:
                prompt += f"\n{creds}\n"

        # RAG 知识注入
        if self.knowledge_base:
            rag_query = self._build_rag_query()
            relevant_knowledge = self._get_rag_knowledge(rag_query)
            if relevant_knowledge:
                prompt += f"\n相关知识库内容:\n{relevant_knowledge}\n"

        # 步骤零上下文（仅初期注入）
        if self._step_zero_context and self._step_count <= 3:
            prompt += self._step_zero_context

        # 工具反馈统计注入 (5.5): 仅在至少有 3 条记录时
        if self._step_count > 2:
            try:
                current_tool_names = [
                    cfg.get("function", cfg).get("name", "")
                    for cfg in (self._current_tool_configs or [])
                ]
                fb_text = self.tool_feedback_learner.format_for_prompt(
                    current_tool_names, max_entries=5,
                )
                if fb_text and "工具历史表现" not in prompt:
                    prompt += "\n" + fb_text
            except Exception as _fb_e:
                logger.debug("工具反馈注入失败 (不影响核心流程): %s", _fb_e)

        # ── 渗透模式: 漏洞验证闭环调度 ──
        if self.mode == "pentest" and self._pending_verification:
            v = self._pending_verification
            prompt += (
                f"\n## 漏洞验证任务 (第 {v['attempts'] + 1}/2 次)\n"
                f"上一步发现疑似 **{v['type']}** 漏洞（目标: {v['target']}），"
                f"置信度为 'likely'。\n"
                f"请生成具体验证 payload 确认该漏洞是否真实存在，"
                f"执行后根据实际响应判定。不要只靠工具——需要拿到证据。\n"
            )

        return prompt

    def _build_tool_context(self) -> str:
        """构建工具筛选用的上下文文本（≤1200 字符）。"""
        parts = [self.problem[:300]]
        if self.current_phase:
            parts.append(f"Phase: {self.current_phase}")
        if getattr(self, '_ctf_category', ''):
            parts.append(f"Category: {self._ctf_category}")
        history = self.memory.get_summary(self.problem)
        if history:
            parts.append(history[:500])
        if self.memory.key_facts:
            facts_text = "; ".join(list(self.memory.key_facts.values())[-3:])
            parts.append(f"Facts: {facts_text[:200]}")
        return "\n".join(parts)

    def next_instruction(self) -> Optional[Tuple[str, list]]:
        """生成下一步执行命令（v2: think + tool selection 合并为单次调用）。

        :return: (思考内容, 工具调用列表) 或 None
        """
        # 每步重置缓存
        self._cached_skills_text = ""
        self._step_tool_results = []

        history_summary = self.memory.get_summary(self.problem)

        # 工具筛选上下文（题目 + 历史 → 向量检索 top-12 工具）
        tool_context = self._build_tool_context()

        # 工具链推荐 (5.2): 消费上一步生成的建议
        chain_suggestions = self._step_chain_suggestions
        self._step_chain_suggestions = ""

        # 构建模板变量
        template_vars = {
            "question": self.problem,
            "scope": self.problem,
            "history_summary": history_summary,
            "phase": self.current_phase,
            "ctf_category": getattr(self, '_ctf_category', ''),
            "hint": getattr(self, '_hint', ''),
            "challenge_url": getattr(self, '_challenge_url', ''),
            "tools_text": self._build_tools_text(context=tool_context),
            "skills_text": self._build_skills_text(),
            "findings": self.memory.get_summary(include_key_facts=True)[:500] if self.mode == "pentest" else "",
            "chain_suggestions": chain_suggestions,
            "few_shot_examples": self._get_few_shot_examples() if self._step_count <= 1 else "",
        }

        # 动态组装 prompt
        template_key = self._think_template_key
        think_prompt = self._build_prompt(template_key, template_vars)

        # P1: 策略搜索 — 卡顿或定期触发时替代单次贪心决策
        if self._should_use_strategy_search():
            strategy_result = self._strategy_search_decision(think_prompt)
            if strategy_result:
                think_content, tool_calls = strategy_result
                # 直接返回，跳过下方的单次 LLM 调用
                logger.info(f"[策略搜索] 思考: {think_content[:200]}...")
                # 验证工具名有效性（含 fallback 路径匹配）
                if tool_calls:
                    valid_calls = []
                    for tc in tool_calls:
                        tname = tc.get("tool_name", "")
                        if tname in self.tools or tname in self.tool._dynamic_tool_map:
                            valid_calls.append(tc)
                        else:
                            logger.warning("策略搜索中的工具 '%s' 不在可用列表中", tname)
                            mentioned = {tname}
                            self.tool.inject_dynamic_tools(mentioned, think_content)
                            if tname in self.tool._dynamic_tool_map:
                                valid_calls.append(tc)
                    if valid_calls:
                        return think_content, valid_calls
                # 候选都无效 → fallthrough 到常规决策
                logger.info("策略搜索候选无效，回退到常规决策")

        # 常规决策：单次 LLM 调用（original path）
        think_content, tool_calls = self._call_think_with_tools(
            think_prompt, self._current_tool_configs,
        )
        logger.info(f"思考内容: {think_content[:200]}...")

        # 验证工具名有效性
        if tool_calls:
            # 验证工具名有效性
            valid_calls = []
            for tc in tool_calls:
                tname = tc.get("tool_name", "")
                if tname in self.tools or tname in self.tool._dynamic_tool_map:
                    valid_calls.append(tc)
                else:
                    logger.warning("think 中的工具 '%s' 不在可用列表中，尝试动态发现", tname)
                    # 尝试动态注入
                    mentioned = {tname}
                    self.tool.inject_dynamic_tools(mentioned, think_content)
                    if tname in self.tool._dynamic_tool_map:
                        valid_calls.append(tc)
            if valid_calls:
                return think_content, valid_calls

        # Layer 3 (general_next 回退): think 中无有效工具调用 → 用专用模板再次生成
        logger.info("Layer 3: think 中未提取到有效工具调用，回退到 general_next")
        mentioned = extract_tool_mentions(think_content)
        tools = self.tool.recommend_tools(think_content, 3, force_tools=mentioned)
        tool_calls = self.tool_general(history_summary, think_content, tools)
        if not tool_calls:
            return None
        return think_content, tool_calls

    def _get_rag_knowledge(self, query: str) -> str:
        """带缓存的 RAG 查询 — 相同 query 在 TTL (300s) 内复用。"""
        cache_key = hashlib.md5(query.encode()).hexdigest()[:16]
        now = time.time()
        if cache_key in self._rag_cache:
            ts, result = self._rag_cache[cache_key]
            if now - ts < self._rag_cache_ttl:
                logger.debug("RAG 缓存命中: %s", query[:60])
                return result
        result = self.knowledge_base.get_relevant_knowledge(query)
        self._rag_cache[cache_key] = (now, result)
        return result

    def _load_step_zero_context(self):
        """步骤零：解题前从知识库匹配同类经验，作为初始解题上下文。

        根据题目特征（CTF: 题型分类 | 渗透: 目标指纹）检索知识库，
        将历史解题记录作为初始上下文注入，帮助 Agent 更快定位方向。
        """
        if not self.knowledge_base or not self.problem:
            return
        try:
            if self.mode == "pentest":
                # 渗透模式: 检索目标指纹相关的渗透方法论
                query = f"渗透测试 {self.problem[:300]}"
            else:
                # CTF 模式: 使用题目分类
                from ctf_tool.challenge_classifier import classify as _classify
                import os as _os
                files = _os.listdir(os.path.join(get_project_root(), "attachments")) if _os.path.isdir(os.path.join(get_project_root(), "attachments")) else []
                classification = _classify(self.problem[:500], files, "")
                ctype = classification.get("primary_type", "")
                query = f"CTF 解题 {ctype} {self.problem[:200]}"

            results = self.knowledge_base.search_knowledge(query, n_results=3)
            if results:
                lines = ["\n【历史同类解题参考】"]
                for i, r in enumerate(results, 1):
                    content = str(r.get('content', ''))[:300]
                    lines.append(f"{i}. {content}")
                self._step_zero_context = "\n".join(lines) + "\n"
                logger.info("步骤零: 已加载同类经验 (%d 条)", len(results))
        except Exception as e:
            logger.debug("步骤零加载失败 (不影响解题): %s", e)

    def _build_rag_query(self) -> str:
        """构建 RAG 检索查询 — 拼接题目原文 + 最近步骤输出中的技术关键词。"""
        query = self.problem
        # 从最近历史步骤的原始输出中提取技术关键词（如 sha1, PHP, 参数名等）
        if self.memory.history:
            last_step = self.memory.history[-1]
            output_text = str(last_step.get("output", ""))
            # 截取输出前 200 字符（避开 HTML 标签，取文本内容）
            clean_output = " ".join(output_text[:300].split())[:200]
            if clean_output:
                query = self.problem + " " + clean_output
        return query[:800]

    def _try_generated_tool(self, tool_name: str, arguments: dict,
                            think: str) -> Optional[str]:
        """尝试通过 LLM 自主生成工具来执行缺失的工具调用（5.4 L0）。

        流程:
          1. 检查缓存（同一工具名在会话中不重复生成）
          2. LLM 生成代码 → AST 审计 → 注册到 _generated_tool_cache
          3. 沙箱执行 → 返回结果

        Returns:
            执行结果字符串，或 None（生成/执行失败）。
        """
        # 缓存命中
        if tool_name in self._generated_tool_cache:
            cached = self._generated_tool_cache[tool_name]
            logger.info("使用已生成的工具: %s", tool_name)
            try:
                return self.tool_generator.execute(cached["code"], arguments)
            except Exception as e:
                logger.warning("已生成工具执行失败 [%s]: %s", tool_name, e)
                return f"[生成工具] 执行失败: {e}"

        # 尝试生成
        try:
            gen_tool = self.tool_generator.generate(
                requirement=f"实现工具 '{tool_name}' 的功能",
                context=think[:5000] if think else "",
            )
        except Exception as e:
            logger.warning("工具生成异常 [%s]: %s", tool_name, e)
            return None

        if gen_tool is None:
            return None

        # 写入缓存
        code = gen_tool["code"]
        self._generated_tool_cache[tool_name] = {"code": code}
        # 也注册到 ToolUtils 的动态工具映射中，使后续步骤的 think 工具验证能找到
        self.tool._dynamic_tool_map[tool_name] = {
            "cfg": {
                "function": {
                    "name": tool_name,
                    "description": f"[LLM生成] {gen_tool.get('description', '')}"[:200],
                    "parameters": {"type": "object", "properties": arguments},
                }
            },
            "code": code,
        }
        logger.info("LLM 生成工具已注册: %s (%d 行)", tool_name, len(code.split("\n")))

        # 执行
        try:
            return self.tool_generator.execute(code, arguments)
        except Exception as e:
            logger.warning("生成工具执行失败 [%s]: %s", tool_name, e)
            return f"[生成工具] 执行失败: {e}"

    def _execute_single_tool(self, tool_call: dict, think: str) -> tuple:
        """执行单个工具调用（带缓存），返回 (tool_name, output_text)。"""
        tool_name = tool_call.get("tool_name")
        arguments: dict = tool_call.get("arguments", {})

        # 检查缓存
        cached = self.tool_cache.get(tool_name, arguments)
        if cached is not None:
            logger.info("工具缓存命中: %s", tool_name)
            return tool_name, cached

        if tool_name in self.tools:
            try:
                tool = self.tools[tool_name]
                raw_result = tool.execute(tool_name, arguments)
                try:
                    tool_cfg = tool.function_config
                except Exception:
                    tool_cfg = {}
                if raw_result:
                    # 规则解析（零 LLM 开销，确定性压缩）
                    output = parse_tool_output(tool_name, str(raw_result))
                    # LLM 摘要压缩（仅在输出极长时触发，避免截断丢失关键信息）
                    if len(output) > 16384:
                        output = self.tool.output_summary(
                            tool_name, tool_call, think, output
                        )
                    # L0+L1: 构建 ToolResult（结构化数据供 Blackboard 消费）
                    tr = ToolResultBuilder.build(
                        tool_name, arguments, str(raw_result),
                        tool_config=tool_cfg,
                    )
                    self._step_tool_results.append(tr)
                    # 5.3: 注入结构化提取到输出（供 LLM prompt 消费）
                    structured_block = ToolResultFormatter.format_for_llm(tr)
                    if structured_block:
                        output = output + "\n\n" + structured_block
                else:
                    output = "注意！无输出内容！"
                    self._step_tool_results.append(
                        ToolResultBuilder.build(
                            tool_name, arguments, "",
                            tool_config=tool_cfg,
                            success=False, error="工具无输出",
                        )
                    )
            except Exception as e:
                output = f"工具执行出错: {str(e)}"
                self._step_tool_results.append(
                    ToolResultBuilder.build(
                        tool_name, arguments, "",
                        success=False, error=str(e),
                    )
                )
        else:
            # 5.4: 尝试 LLM 自主生成工具（SSH 动态工具已移除，直接走生成路径）
            gen_output = self._try_generated_tool(tool_name, arguments, think)
            if gen_output is not None:
                output = gen_output
            else:
                output = f"错误: 未找到工具 '{tool_name}'"

        self.tool_cache.set(tool_name, arguments, output)
        return tool_name, output

    def _quick_analysis(self, combined_output: str, pre_flag: Optional[str] = None) -> Optional[Dict]:
        """快速分析 — 无需 LLM 调用，直接构造分析结果。

        适用于三类场景:
          1. Flag 已被正则预检测命中
          2. 输出极短 (< 200 字符)
          3. 纯枚举输出（多行短内容）
        返回 None 表示需要 LLM 分析。

        返回结果会自动包含模式对应字段（CTF: flag/terminate；渗透: vulnerability/should_continue）。
        """
        def _base(flag_found=False, analysis="", pre_flag_val=None):
            """构造模式感知的基础分析结果（v2: progress_level 替代 new_info/no_progress）。"""
            base = {
                "progress_level": "significant" if (flag_found or pre_flag_val) else "moderate",
                "analysis": analysis,
            }
            if self.mode == "pentest":
                base.update({
                    "vulnerability_found": False,
                    "vulnerability": None,
                    "attack_surface_covered": [],
                    "should_continue": True,
                    "terminate_all": False,
                })
            else:
                base.update({
                    "flag_found": flag_found or bool(pre_flag_val),
                    "flag": pre_flag_val or "",
                    "flag_confidence": "exact_match" if pre_flag_val else "",
                    "terminate": False,
                })
            return base

        # 1. Flag 已确认 → 直接返回
        if pre_flag:
            return _base(analysis=f"正则检测到 flag: {pre_flag}", pre_flag_val=pre_flag)

        # 2. 极短输出直接透传
        if len(combined_output) < 200:
            return _base(analysis=combined_output)

        # 3. 纯枚举输出（>20 行且总长度 <3000）
        if combined_output.count('\n') > 20 and len(combined_output) < 3000:
            line_count = combined_output.count('\n') + 1
            return _base(analysis=f"枚举结果 ({line_count} 项)")

        return None

    def tool_general(
        self, history_summary: str, think: str, tool_configs: List[Dict] = None
    ) -> List[Dict]:
        """生成工具调用（Layer 3 general_next 回退）。

        3 层提取: 原生 tool_calls → 堆栈法 JSON → XML
        """
        if tool_configs is None:
            tool_configs = self.function_configs
        template = self.env.from_string(self.prompt.get("general_next", ""))
        step_prompt = template.render(
            question=self.problem,
            scope=self.problem,
            solution_plan=think,
            history_summary=history_summary,
            tools_text=self._build_tools_text(tool_configs=tool_configs),
            attack_surface=self.attack_surface.get_summary() if self.mode == "pentest" and self.attack_surface else history_summary[:500],
            mode=self.mode,
            phase=self.current_phase,
            hint=getattr(self, '_hint', ''),
            ctf_category=getattr(self, '_ctf_category', ''),
        )
        tools_schema = self._build_tools_schema(tool_configs)

        # 单次 LLM 调用（带 tools schema）
        try:
            response = self.solve_llm.text_completion(
                prompt=step_prompt, json_check=False,
                tools=tools_schema if tools_schema else None,
            )
        except Exception as e:
            logger.warning("general_next LLM 失败: %s，回退纯文本", e)
            try:
                response = self.solve_llm.text_completion(
                    prompt=step_prompt, json_check=False,
                )
            except Exception as e2:
                logger.error("general_next 纯文本也失败: %s", e2)
                return []

        # Layer 1: 原生 tool_calls
        msg = response.choices[0].message
        if hasattr(msg, "tool_calls") and msg.tool_calls:
            tool_calls = ToolUtils.parse_tool_calls(response)
            if tool_calls:
                logger.info("general_next Layer 1 命中: %d 个工具调用", len(tool_calls))
                return tool_calls

        # Layer 2: 堆栈法 JSON → XML
        content = msg.content or ""
        tool_calls = self._extract_tool_calls_from_content(content)
        if tool_calls:
            logger.info("general_next Layer 2 命中: %d 个工具调用", len(tool_calls))
        return tool_calls or []

    # ── 僵局检测与策略切换 ──────────────────────────────────────────

    @staticmethod
    def _extract_thought_intent(think: str) -> str:
        """从思考内容中提取意图指纹（仅提取关键操作/工具/URL/动作词，忽略连接词）。"""
        import re
        keywords = re.findall(
            r'(curl|http|https|jwt|token|flag|admin|login|decode|forge|爆破|扫描|枚举|访问|获取|伪造|解码|修改|绕过)',
            think.lower()
        )
        return " ".join(keywords)[:200] if keywords else think[:100]

    def _detect_stuck_step(self, step_count: int, think: str, tool_name: str,
                           output: str, analysis: dict) -> bool:
        """检测当前步骤是否表明解题陷入僵局（6维检测）。

        检测维度:
        1. LLM 标记无进展 (progress_level=none) — 需规则维度配合，防止同源误判
        2. 连续相同工具调用
        3. 输出内容语义相似度
        4. 思考内容意图循环 — 同一种思路≥3次出现
        5. 步骤数多但无进展
        6. 工具执行错误率 — ≥60% 最近步骤出错（纯规则，不依赖 LLM）
        """
        progress = analysis.get("progress_level", "")

        # 维度 2: 连续相同工具名出现多次
        self._recent_tools.append(tool_name or "none")
        if len(self._recent_tools) > 8:
            self._recent_tools.pop(0)

        _dim2_triggered = False
        if len(self._recent_tools) >= 4:
            from collections import Counter
            recent = self._recent_tools[-4:]
            most_common = Counter(recent).most_common(1)
            if most_common and most_common[0][1] >= 3:
                _dim2_triggered = True

        # 维度 3: 输出内容语义相似度 — 使用 SequenceMatcher 替代字节 hash
        sample = (output or "")[:300]
        self._recent_output_samples.append(sample)
        if len(self._recent_output_samples) > 5:
            self._recent_output_samples.pop(0)

        _dim3_triggered = False
        if len(self._recent_output_samples) >= 3:
            last3 = self._recent_output_samples[-3:]
            if last3[0] == last3[1] == last3[2] and last3[0]:
                _dim3_triggered = True
            from difflib import SequenceMatcher
            latest = self._recent_output_samples[-1]
            for prev in self._recent_output_samples[-4:-1]:
                if prev and latest and SequenceMatcher(None, prev, latest).ratio() > 0.85:
                    _dim3_triggered = True
                    break

        # 维度 4: 思考内容意图循环 — 相同意图重复 ≥3 次
        _dim4_triggered = False
        if len(self._recent_thoughts) >= 5:
            from collections import Counter
            thought_counts = Counter(self._recent_thoughts)
            if thought_counts.most_common(1)[0][1] >= 3:
                logger.warning("检测到 LLM 思维循环: '%s' 重复 %d 次",
                             thought_counts.most_common(1)[0][0][:80],
                             thought_counts.most_common(1)[0][1])
                _dim4_triggered = True

        # 维度 6: 工具执行错误率 ≥60%（纯规则，不依赖 LLM）
        _dim6_triggered = False
        if len(self._recent_tool_errors) >= 5:
            error_rate = sum(self._recent_tool_errors) / len(self._recent_tool_errors)
            if error_rate >= 0.6:
                _dim6_triggered = True
                logger.warning("工具错误率异常: %.0f%% (%d/%d)",
                             error_rate * 100, sum(self._recent_tool_errors),
                             len(self._recent_tool_errors))

        # 任何规则维度独立触发 → 直接判定僵局
        if _dim2_triggered or _dim3_triggered or _dim4_triggered or _dim6_triggered:
            self._stuck_dimension = (2 if _dim2_triggered
                                     else 3 if _dim3_triggered
                                     else 4 if _dim4_triggered else 6)
            return True

        # 维度 1: LLM 分析器标记无进展 — 需要规则维度配合（防止同源误判）
        # 前 5 步不依赖维度 1（探索期，单步失败正常）
        if progress == "none" and step_count >= 5:
            # 需要至少 1 个规则维度有微弱信号
            _any_rule_signal = (
                len(self._recent_tools) >= 4 and
                self._recent_tools[-4:].count(tool_name or "none") >= 2
            )
            if _any_rule_signal:
                logger.info("维度1+规则信号确认僵局 (step=%d)", step_count)
                self._stuck_dimension = 1
                return True

        # 维度 5: 步骤数多但无进展 (step≥15)
        if step_count >= 15 and not self._has_progress(analysis):
            self._stuck_dimension = 5
            return True

        return False

    def _has_progress(self, analysis: dict) -> bool:
        """检查分析结果中是否有进展信号 (模式感知, v2 progress_level)。"""
        progress = analysis.get("progress_level", "")
        if progress in ("significant", "moderate"):
            return True
        if self.mode == "pentest":
            return any([
                analysis.get("vulnerability_found", False),
                bool(analysis.get("attack_surface_covered")),
            ])
        else:
            return any([
                analysis.get("flag_found", False),
                "flag{" in str(analysis.get("analysis", "")).lower(),
                "flag" in str(analysis.get("key_findings", "")).lower(),
            ])

    # ── P1: 策略搜索（Best-of-N，替代贪心决策） ──────────────────

    def _should_use_strategy_search(self) -> bool:
        """判断当前步骤是否应该使用多候选策略搜索。

        触发条件:
          - 上一步检测到卡住（stuck 状态延续）
          - 或达到定期触发间隔（trigger_every_n）
        """
        cfg = self.config.get("strategy_search", {})
        if not cfg.get("enabled", True):
            return False
        # 上一步卡住（_was_stuck_on_last_step 由 stuck 检测流程设置）
        if cfg.get("trigger_on_stuck", True) and self._was_stuck_on_last_step:
            logger.info("策略搜索触发: 上一步卡住")
            return True
        # 定期触发
        every_n = cfg.get("trigger_every_n", 0)
        if every_n > 0 and self._step_count > 0 and self._step_count % every_n == 0:
            logger.info("策略搜索触发: 定期 (每 %d 步)", every_n)
            return True
        return False

    def _strategy_search_decision(self, base_prompt: str) -> Optional[Tuple[str, list]]:
        """生成 N 个候选策略 → 评估 → 返回最优 (think, tool_calls)。

        模拟 ToT 的候选生成+评估，在 solve_agent 层实现，
        不依赖 Commander/Blackboard 基础设施。

        策略:
          1. 用不同的战略方向提示生成 N 个候选
          2. 单次 LLM 评估所有候选，选最优
          3. 低开销：N+1 次 LLM 调用，仅在卡顿或定期触发时
        """
        cfg = self.config.get("strategy_search", {})
        n = min(cfg.get("num_candidates", 3), 5)

        # 不同的战略方向（确保候选多样性）
        strategy_hints = [
            "首选方向: 基于已知线索深入挖掘，穷尽当前线索的所有可能性",
            "首选方向: 换个角度/换工具类别重新探测（如从 Web 转到网络/文件分析）",
            "首选方向: 返回信息收集阶段，重新审视题目细节和已收集数据",
            "首选方向: 尝试攻击性更高的方法（如直接漏洞利用/暴力破解）",
            "首选方向: 检查之前遗漏的细节（题目附件内容/响应头/状态码/错误消息）",
        ]

        candidates: List[Tuple[str, list]] = []
        for i in range(min(n, len(strategy_hints))):
            hint_prompt = (
                base_prompt
                + f"\n\n## 本轮策略方向\n{strategy_hints[i]}\n"
                + "请按此方向制定下一步计划，包括思考和工具调用。"
            )
            try:
                think, tool_calls = self._call_think_with_tools(
                    hint_prompt, self._current_tool_configs,
                )
            except Exception as e:
                logger.debug("策略候选 %d 生成失败: %s", i, e)
                continue

            if not think or not tool_calls:
                continue

            # 验证工具名有效性
            valid_calls = []
            for tc in tool_calls:
                tname = tc.get("tool_name", "")
                if tname in self.tools or tname in self.tool._dynamic_tool_map:
                    valid_calls.append(tc)
            if valid_calls:
                candidates.append((think, valid_calls))
                logger.info("策略候选 %d: %s → %s", i,
                            think[:80], [c["tool_name"] for c in valid_calls])

        if not candidates:
            logger.info("策略搜索: 无有效候选，回退常规")
            return None
        if len(candidates) == 1:
            logger.info("策略搜索: 仅 1 个候选，直接采用")
            return candidates[0]

        # 评估所有候选 → 选最优
        best = self._evaluate_strategy_candidates(candidates)
        logger.info("策略搜索: %d 候选 → 选中 %s",
                    len(candidates), best[0][:80] if best else "无")
        return best

    def _evaluate_strategy_candidates(
        self, candidates: List[Tuple[str, list]],
    ) -> Tuple[str, list]:
        """评估多个候选 (think, tool_calls) 并返回最优。"""
        import json, re

        items = []
        for i, (think, tool_calls) in enumerate(candidates):
            tool_desc = "; ".join(
                f"{t.get('tool_name', '?')}({json.dumps(t.get('arguments', {}), ensure_ascii=False)[:80]})"
                for t in tool_calls[:3]
            )
            items.append(
                f"### 候选 {i}\n"
                f"思考: {think[:300]}\n"
                f"工具: {tool_desc}\n"
            )

        prompt = (
            "你是一个 CTF 策略评估专家。以下有多个候选方案，请选择最佳的一个。\n\n"
            + "\n---\n".join(items)
            + "\n\n## 评分标准\n"
            + "- 方案是否基于已有线索（而非凭空猜测）\n"
            + "- 工具选择是否合理、是否在可用列表中\n"
            + "- 是否避免重复已失败的操作\n"
            + "- 是否可能产生新信息\n\n"
            + "输出 JSON: {\"best\": <候选编号>, \"reason\": \"选择理由\"}"
        )

        try:
            response = self.solve_llm.text_completion(
                prompt=prompt, json_check=False, temperature=0.1,
            )
            content = response.choices[0].message.content
            m = re.search(r'"best"\s*:\s*(\d+)', content)
            if m:
                idx = int(m.group(1))
                if 0 <= idx < len(candidates):
                    logger.info("策略评估选中候选 %d: %s", idx, m.group(0))
                    return candidates[idx]
        except Exception as e:
            logger.warning("策略评估失败，默认取第一个: %s", e)

        return candidates[0]

    # ── 费用断路器 ─────────────────────────────────────────────────

    def _check_cost_exceeded(self) -> bool:
        """检查累计 API 费用是否超过设定上限。

        Returns:
            True 表示费用已超过上限（且上限 > 0），应终止解题。
        """
        if self._max_solve_cost_usd <= 0 or self._cost_breaker_triggered:
            return self._cost_breaker_triggered
        try:
            from utils.token_tracker import get_token_tracker
            cost = get_token_tracker().snapshot().get("cost", 0.0)
            if cost >= self._max_solve_cost_usd:
                self._cost_breaker_triggered = True
                logger.warning(
                    "费用断路器触发: $%.4f >= $%.2f",
                    cost, self._max_solve_cost_usd,
                )
                return True
            if self._step_count % 10 == 1:
                logger.info("当前 API 费用: $%.4f (上限 $%.2f)",
                            cost, self._max_solve_cost_usd)
        except Exception as e:
            logger.debug("费用检查异常 (不阻断解题): %s", e)
        return False

    # ── 凭据自动跟踪 ──────────────────────────────────────────────────

    def _detect_credentials(self, output: str, analysis: dict):
        """从工具输出和分析结果中检测凭据，自动存入攻击面管理器。

        覆盖: 密码/Token/API密钥/SSH私钥/数据库连接串/JWT/Hash。
        捕获后经 _is_valid_credential() 过滤纯数字/符号分隔线/HTTP 响应字段等误匹配。
        """
        import re
        patterns = [
            (r'(?:password|passwd|pass|pwd)\s*[:=]\s*(\S{3,60})', 'password'),
            (r'(?:token|api[_-]?key|apikey)\s*[:=]\s*(\S{8,80})', 'token'),
            (r'(?:secret|secret[_-]?key)\s*[:=]\s*(\S{6,80})', 'secret'),
            (r'-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----', 'private_key'),
            (r'(?:jwt|bearer)\s+([A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+)', 'jwt'),
            (r'(?:mongodb|mysql|postgresql|postgres)://[^\s]+', 'db_connection'),
            (r'(?:hash|hash:)\s*([a-fA-F0-9]{32,})', 'hash'),
            (r'(?:admin|root|user):\s*([^\s]{3,40})', 'credential'),
        ]
        texts = [output[:3000]]
        vuln = analysis.get("vulnerability", {})
        if isinstance(vuln, dict) and vuln.get("evidence"):
            texts.append(str(vuln["evidence"]))

        for text in texts:
            for pat, ctype in patterns:
                for m in re.finditer(pat, text, re.IGNORECASE):
                    value = m.group(1) if m.lastindex else m.group(0)
                    value = value.strip()
                    if len(value) < 3 or not self._is_valid_credential(value):
                        continue
                    target = vuln.get("affected_component", "") if isinstance(vuln, dict) else ""
                    cred_source = "tool_output" if text == output[:3000] else "vuln_evidence"
                    added = self.attack_surface.add_credential(
                        source=cred_source,
                        cred_type=ctype, value=value, target=target,
                    )
                    if added and self.ui is not None:
                        try:
                            self.ui.emit_credential(
                                cred_type=ctype, value=value, source=cred_source,
                            )
                        except Exception:
                            pass

    @staticmethod
    def _is_valid_credential(value: str) -> bool:
        """过滤凭据误匹配: 纯数字/符号分隔线/HTTP响应字段/大小标记。"""
        import re
        if value.isdigit() and (len(value) < 6 or value in ("22", "80", "443", "3306", "6379", "8080", "8443")):
            return False
        if re.match(r'^[=\-*#~_]{3,}$', value):
            return False
        if re.search(r'(?:Content-Type|X-Powered|Server:|Set-Cookie|diff=|响应|状态码|Response|charset)', value, re.I):
            return False
        if re.match(r'^\d+[BKMG]?$', value):
            return False
        return True

    # ── 解题日志 — LLM 叙事（日志驱动记忆核心） ──────────────────────

    def _write_journal_entry(self, step_count: int, think: str,
                             tool_name: str, tool_calls: list,
                             output: str, analysis: dict):
        """每步追加解题日志 — LLM 叙事，保留全部技术细节，永不硬截断。

        使用 flash/pre_processor 模型快速生成 150-350 字的叙事段落，
        写入 memory.journal_entries，供后续每一步 LLM 决策使用。
        """
        tool_args_str = str(tool_calls)[:400]
        analysis_text = analysis.get("analysis", "")[:300] if isinstance(analysis, dict) else str(analysis)[:300]
        output_preview = output[:2500]

        prompt = (
            f"你是一个解题日志记录器。请将以下第{step_count}步的执行过程和结果"
            "写成一个简洁的技术叙事段落（150-350字）。\n\n"
            "规则:\n"
            "1. 保留所有技术细节: IP/端口/版本/路径/返回码/错误信息/payload/文件内容/凭据\n"
            "2. 去掉JSON格式噪音，转为人话描述（如 '使用 nmap -sV 扫描端口' 而非展示原始JSON）\n"
            "3. 如果步骤无进展或仅确认已有信息，一句话带过\n"
            "4. 用中文输出\n\n"
            f"## 第{step_count}步\n\n"
            f"意图: {think[:300]}\n\n"
            f"工具: {tool_name}\n"
            f"参数: {tool_args_str}\n\n"
            f"输出:\n{output_preview}\n\n"
            f"分析结论: {analysis_text}"
        )

        try:
            # 用 flash/pre_processor 模型做叙事压缩，快速低成本
            from utils.llm_request import LLMRequest
            journal_llm = LLMRequest("pre_processor")
            response = journal_llm.text_completion(
                prompt=prompt, json_check=False, use_cache=False,
            )
            journal_text = response.choices[0].message.content.strip()
            self.memory.add_journal_entry(step_count, journal_text)
        except Exception as e:
            # 降级：用分析结论作为最简单的日志条目
            fallback = analysis.get("analysis", f"执行 {tool_name}")[:200] if isinstance(analysis, dict) else f"执行 {tool_name}"
            self.memory.add_journal_entry(step_count, fallback)
            logger.debug("解题日志 LLM 调用失败，使用降级: %s", e)

    # ── SC 辅助方法 ──────────────────────────────────────────────────

    def _output_significantly_changed(self, current_output: str) -> bool:
        """检查当前输出与上一步输出是否有显著变化（≥30% 字符差异）。

        防止多步攻击链中准备步骤被误判为"无进展"。
        第一步或无历史时视为有变化。
        """
        if not self.memory.history:
            return True
        last_step = self.memory.history[-1]
        last_output = str(last_step.get("output", ""))
        if not last_output:
            return True

        min_len = min(len(current_output), len(last_output))
        if min_len < 100:
            return current_output != last_output

        diffs = sum(
            1 for a, b in zip(current_output, last_output) if a != b
        )
        ratio = diffs / max(len(current_output), len(last_output))
        return ratio >= 0.3

    def _confirm_vuln_sc_sync(self, vuln_description: str, evidence: str) -> Optional[str]:
        """Gate 2: SC 同步包装 — 投票确认漏洞是否存在。
        返回 'confirmed' / 'uncertain' / 'false_positive' 或 None（异常时）。
        """
        try:
            result = self._run_async(
                self.sc_voter.confirm_vulnerability(vuln_description, evidence)
            )
            logger.info(
                "[SC-Vuln] decision=%s confidence=%.2f votes=%s escalated=%s",
                result.decision, result.confidence, result.all_votes, result.escalated,
            )
            if result.decision == "confirmed" and result.confidence >= 0.6:
                return "confirmed"
            elif result.decision == "false_positive" and result.confidence >= 0.6:
                return "false_positive"
            return "uncertain"
        except Exception as e:
            logger.warning("[SC-Vuln] 确认失败: %s", e)
            return None

    def _assess_stuck_sc_sync(self) -> bool:
        """Gate 4: SC 同步包装 — 当规则僵局信号弱时，投票判断是否真僵局。
        返回 True 表示确认僵局。
        """
        try:
            # 构建信号摘要
            signals = []
            if self._recent_tools:
                from collections import Counter
                tc = Counter(self._recent_tools[-5:])
                signals.append(f"最近工具使用频率: {dict(tc)}")
            if self._recent_thoughts:
                signals.append(f"近期思路: {' → '.join(self._recent_thoughts[-3:])}")
            history = self.memory.get_summary()

            result = self._run_async(
                self.sc_voter.resolve_stuck(history, "\n".join(signals))
            )
            logger.info(
                "[SC-Stuck] decision=%s confidence=%.2f votes=%s escalated=%s",
                result.decision, result.confidence, result.all_votes, result.escalated,
            )
            return result.decision == "stuck" and result.confidence >= 0.5
        except Exception as e:
            logger.warning("[SC-Stuck] 投票失败，回退到规则检测: %s", e)
            return False

    def _build_switch_prompt(self) -> str:
        """构建策略切换提示 (模式感知)。"""
        switch_level = min(self._strategy_switch_count, 3)

        if self.mode == "pentest":
            level_prompts = [
                "以上方法没有取得进展。请切换到完全不同的攻击面或测试类型继续探索。",
                "当前攻击面测试无果。请完全放弃当前方法，转向其他未测试的服务/端口/参数。",
                "当前攻击路径可能完全错误。请重新评估目标，考虑不同的漏洞类型或攻击向量（如从 Web 应用切换到 API/认证/基础设施层面）。",
            ]
        else:
            level_prompts = [
                "以上方法没有取得进展。请换一个完全不同的思路重新分析这道题。",
                "多次尝试仍未成功。请完全放弃当前方法，用截然不同的角度来看待这个问题。建议更换工具类别（如从 network 切换为 file analysis 或 crypto）。",
                "当前攻击面可能完全错误。请重新评估题目类型，考虑是否分类有误，尝试其他类别（如从 web 切换到 stego/forensics/crypto）的攻击方法。",
            ]

        instruction = level_prompts[switch_level] if switch_level < len(level_prompts) else level_prompts[-1]
        context = (
            f"你已经尝试了以下策略: {'; '.join(self._tried_strategies[-5:])}\n"
            if self._tried_strategies else ""
        )
        return f"{context}{instruction}"
