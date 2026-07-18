"""MultiAgentWorkflow — 多 Agent 架构的顶层工作流。

替代原有 Workflow.solve()，使用 CommanderAgent + Blackboard + MessageBus 架构。

与 Workflow 的关系:
  - 相同接口: solve(problem, mode, ...)
  - 替换: SolveAgent → CommanderAgent + ReconAgent + ExploitAgent + AnalysisAgent
  - 新增: Blackboard（共享状态）、MessageBus（任务分发）、Specialist（知识注入）
  - 保留: flag 确认、writeup 导出、自动学习、checkpoint
"""

import logging
import os
import threading
import time
from datetime import datetime
from typing import Optional

from config import get_project_root
from agent.blackboard import Blackboard
from agent.message_bus import MessageBus
from agent.commander import CommanderAgent, OrchestrationResult
from agent.user_interface import UserInterface, CLIUserInterface

logger = logging.getLogger(__name__)


class MultiAgentWorkflow:
    """多 Agent 协作工作流。

    使用方式:
        wf = MultiAgentWorkflow(config, mode="ctf", ui=CLIUserInterface())
        result = wf.solve(task, export_writeup=True)
    """

    def __init__(self, config: dict, mode: str = "ctf",
                 ui: Optional[UserInterface] = None):
        self.config = config
        self.mode = mode
        self.ui = ui or CLIUserInterface()

        # 根据模式加载 Prompt（保留兼容性）
        import yaml
        prompt_file = "pentest_prompt.yaml" if mode == "pentest" else "prompt.yaml"
        prompt_path = f"./prompts/{config.get('prompt_version', 'v1')}/{prompt_file}"
        with open(prompt_path, "r", encoding="utf-8") as f:
            self.prompt: dict = yaml.safe_load(f)

        # 知识库（延迟初始化）
        self.knowledge_base = None
        try:
            from rag.knowledge_base import KnowledgeBase
            self.knowledge_base = KnowledgeBase()
        except Exception as e:
            logger.warning("知识库初始化失败: %s", e)

        # Commander 模型配置
        self._commander_llm = config.get("llm", {}).get(
            "solve_agent", config["llm"].get("analyzer", {})
        )

    # ── 主入口 ────────────────────────────────────────────────────────

    def solve(self, problem: str, auto_mode: bool = None,
              interactive: bool = False, export_writeup: bool = False,
              checkpoint_data: dict = None,
              stop_event: Optional[threading.Event] = None,
              attack_chain_builder=None,
              fact_graph_builder=None,
              **kwargs) -> str:
        """统一入口 — 使用多 Agent 架构解题/渗透测试。

        Args:
            problem: 题目描述 / 授权范围
            auto_mode: True=自动, False=手动 (多 Agent 模式下固定自动)
            interactive: 是否交互模式
            export_writeup: 是否导出报告
            checkpoint_data: 从 checkpoint 恢复的数据
            stop_event: threading.Event，设置后终止编排

        Returns:
            flag 或结果描述字符串
        """
        start_time = time.time()

        # 预处理输入
        processed = self._summary_input(problem)

        # 恢复 checkpoint
        if checkpoint_data:
            processed = checkpoint_data["meta"].get("problem_text", processed)

        self.ui.display(f"[多Agent模式] 启动 {self.mode.upper()} 任务...", agent="system")
        self.ui.display(f"CommanderAgent 正在分析任务...", agent="commander")

        # 创建核心组件
        blackboard = Blackboard()
        message_bus = MessageBus()

        # 从 checkpoint 恢复 Blackboard
        if checkpoint_data:
            bb_data = checkpoint_data.get("agent_state", {}).get("blackboard")
            if bb_data:
                blackboard = Blackboard.from_dict(bb_data)
                self.ui.display(f"  已恢复 Blackboard: {blackboard.fact_count} 事实, "
                              f"{blackboard.hypothesis_count} 假设", agent="commander")

        # 注入攻击链构建器（Web UI 模式下非空，CLI 模式为 None）
        # 必须在所有 blackboard 创建/恢复分支完成后调用
        if attack_chain_builder is not None:
            blackboard.set_chain_builder(attack_chain_builder)
        # 注入知识图谱构建器（Web UI 模式下非空，CLI 模式为 None）
        if fact_graph_builder is not None:
            blackboard.set_fact_graph_builder(fact_graph_builder)

        # 读取多 Agent / ToT / MCTS 配置
        ma_cfg = self.config.get("multi_agent", {})
        tot_cfg = self.config.get("tot", {})
        mcts_cfg = self.config.get("mcts", {})

        # 创建 Commander（传入 ToT/MCTS 配置 + ui）
        commander = CommanderAgent(
            blackboard=blackboard,
            message_bus=message_bus,
            llm_config_name=ma_cfg.get("commander_llm", "solve_agent"),
            # ToT
            use_tot=tot_cfg.get("enabled", True) and not mcts_cfg.get("enabled", False),
            tot_beam_width=tot_cfg.get("beam_width", 2),
            tot_candidate_count=tot_cfg.get("candidate_count", 5),
            # MCTS（与 ToT 互斥，MCTS 优先）
            use_mcts=mcts_cfg.get("enabled", False),
            mcts_iterations=mcts_cfg.get("iterations", 15),
            mcts_exploration_constant=mcts_cfg.get("exploration_constant", 1.0),
            # 用户界面（WebSocket / CLI）
            ui=self.ui,
        )

        # 执行编排
        max_rounds = ma_cfg.get("max_rounds", 8)

        if stop_event and stop_event.is_set():
            return "已取消"

        # Monitor stop_event in background thread
        if stop_event:
            def _monitor_stop():
                stop_event.wait()
                commander.cancel()
            threading.Thread(target=_monitor_stop, daemon=True).start()

        result: OrchestrationResult = commander.orchestrate(
            processed, mode=self.mode, max_rounds=max_rounds,
        )

        elapsed = time.time() - start_time
        self._display_result(result, elapsed)

        # Flag 确认
        final_flag = ""
        if result.success and result.flag:
            if self._confirm_flag(result.flag):
                final_flag = result.flag
            else:
                logger.info("用户确认 flag 不正确")
                final_flag = ""

        # 渗透模式特殊处理
        if self.mode == "pentest":
            self._generate_pentest_report_from_result(result, processed, elapsed)
            return self._format_pentest_result(result)

        # 导出 writeup
        if export_writeup and final_flag:
            self._generate_writeup_from_result(result, processed,
                                               final_flag, elapsed)

        # 自动学习
        if final_flag and self.knowledge_base:
            self._auto_learn_from_result(result, processed, final_flag)

        return final_flag or "未找到flag：方法穷尽"

    # ── 显示结果 ──────────────────────────────────────────────────────

    def _display_result(self, result: OrchestrationResult, elapsed: float):
        """在 UI 上显示编排结果摘要。"""
        stats = result.blackboard_summary
        lines = [
            f"\n{'='*50}",
            f"  编排完成 ({elapsed:.1f}s)",
            f"  轮次: {result.rounds}  总步骤: {result.total_steps}",
            f"{'='*50}",
            f"  Blackboard 状态:",
            f"    目标: {stats.get('targets', 0)}",
            f"    服务: {stats.get('services', 0)}",
            f"    发现: {stats.get('findings', 0)}",
            f"    事实: {stats.get('facts', 0)} (已确认: {stats.get('confirmed_facts', 0)})",
            f"    假设: {stats.get('hypotheses_total', 0)} "
            f"(活跃: {stats.get('hypotheses_active', 0)}, "
            f"已确认: {stats.get('hypotheses_confirmed', 0)}, "
            f"已证伪: {stats.get('hypotheses_falsified', 0)})",
        ]
        if result.flag:
            lines.append(f"  Flag: {result.flag}")
        if result.error:
            lines.append(f"  状态: {result.error}")
        self.ui.display("\n".join(lines), agent="commander")

    def _confirm_flag(self, flag: str) -> bool:
        """CTF 模式 — 让用户确认 flag。"""
        return self.ui.confirm(
            f"\n发现flag：{flag}\n请确认这个flag是否正确？",
            yes_label="y", no_label="n",
        )

    # ── 输入预处理 ────────────────────────────────────────────────────

    def _summary_input(self, text: str) -> str:
        """预处理输入（复用原有逻辑）。"""
        attachment_info = ""
        if os.path.isdir(os.path.join(get_project_root(), "attachments")) and os.listdir(os.path.join(get_project_root(), "attachments")):
            attachment_info = "\n附件如下："
            for filename in os.listdir(os.path.join(get_project_root(), "attachments")):
                attachment_info += f"\n- {filename}"

        if len(text) < 256:
            return text + attachment_info

        try:
            import litellm
            from utils.text import optimize_text

            template_key = "scope_summary" if self.mode == "pentest" else "problem_summary"
            template = str(self.prompt.get(template_key, ""))
            placeholder = "{scope}" if self.mode == "pentest" else "{question}"
            prompt = template.replace(placeholder, text)
            message = litellm.Message(role="user",
                                      content=optimize_text(prompt))
            processor = self.config["llm"]["pre_processor"]
            response = litellm.completion(
                model=processor["model"],
                api_key=processor["api_key"],
                api_base=processor["api_base"],
                messages=[message],
            )
            return response.choices[0].message.content + attachment_info
        except Exception as e:
            logger.warning("LLM 摘要生成失败，使用原始输入: %s", e)
            return text + attachment_info

    # ── 报告生成 ──────────────────────────────────────────────────────

    def _generate_writeup_from_result(self, result: OrchestrationResult,
                                       problem: str, flag: str,
                                       elapsed: float):
        """从编排结果生成 CTF Writeup。"""
        writeup_dir = "writeups"
        os.makedirs(writeup_dir, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        lines = [
            "# CTF Writeup (Multi-Agent)",
            "",
            f"**生成时间**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"**Flag**: `{flag}`",
            f"**用时**: {elapsed:.1f} 秒",
            f"**编排轮次**: {result.rounds}",
            f"**总步骤数**: {result.total_steps}",
            "",
            "---",
            "",
            "## 题目摘要",
            "",
            problem[:500],
            "",
            "---",
            "",
            "## Blackboard 状态",
            "",
        ]

        stats = result.blackboard_summary
        for key, val in stats.items():
            lines.append(f"- **{key}**: {val}")

        lines.extend([
            "",
            "---",
            "",
            "## 发现列表",
            "",
        ])

        for i, finding in enumerate(result.findings, 1):
            lines.append(
                f"### {i}. {getattr(finding, 'type', 'unknown')} "
                f"({getattr(finding, 'severity', '?')})"
            )
            lines.append(f"- 目标: {getattr(finding, 'target', 'N/A')}")
            lines.append(f"- 置信度: {getattr(finding, 'confidence', 'N/A')}")
            evidence = getattr(finding, 'evidence', '')
            if evidence:
                lines.append(f"- 证据: `{str(evidence)[:200]}`")
            lines.append("")

        lines.extend([
            "---",
            f"*由多 Agent 系统自动生成 — {datetime.now().strftime('%Y-%m-%d %H:%M')}*",
        ])

        md_path = os.path.join(writeup_dir, f"writeup_ma_{timestamp}.md")
        with open(md_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        logger.info("Writeup 已导出: %s", md_path)

    def _generate_pentest_report_from_result(self, result: OrchestrationResult,
                                              scope: str, elapsed: float):
        """从编排结果生成渗透测试报告。"""
        report_dir = "reports"
        os.makedirs(report_dir, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        findings = result.findings
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            sev = getattr(f, 'severity', 'info')
            if sev in severity_counts:
                severity_counts[sev] += 1

        lines = [
            "# 渗透测试报告 (Multi-Agent)",
            "",
            f"**生成时间**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"**测试用时**: {elapsed:.1f} 秒",
            f"**编排轮次**: {result.rounds}",
            f"**总步骤**: {result.total_steps}",
            "",
            "## 执行摘要",
            "",
            f"共发现 **{len(findings)}** 个安全漏洞：",
        ]
        for sev, count in severity_counts.items():
            if count > 0:
                lines.append(f"- {sev.upper()}: {count}")

        lines.extend([
            "",
            "## 漏洞清单",
            "",
        ])

        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sorted_findings = sorted(
            findings,
            key=lambda f: sev_order.get(getattr(f, 'severity', 'info'), 99),
        )

        for i, vuln in enumerate(sorted_findings, 1):
            lines.append(f"### {i}. {getattr(vuln, 'type', 'unknown')}")
            lines.append(f"- 严重度: {getattr(vuln, 'severity', '?').upper()}")
            lines.append(f"- 目标: {getattr(vuln, 'target', 'N/A')}")
            lines.append(f"- 置信度: {getattr(vuln, 'confidence', 'N/A')}")
            ev = getattr(vuln, 'evidence', '')
            if ev:
                lines.append(f"- 证据: `{str(ev)[:300]}`")
            lines.append("")

        lines.extend([
            "---",
            f"*由多 Agent 系统自动生成 — {datetime.now().strftime('%Y-%m-%d %H:%M')}*",
        ])

        md_path = os.path.join(report_dir, f"pentest_report_ma_{timestamp}.md")
        with open(md_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        logger.info("渗透测试报告已导出: %s", md_path)

    def _format_pentest_result(self, result: OrchestrationResult) -> str:
        """格式化渗透测试结果字符串。"""
        findings = result.findings
        if not findings:
            return "渗透测试完成。未发现漏洞。"
        critical = sum(1 for f in findings
                      if getattr(f, 'severity', '') == 'critical')
        high = sum(1 for f in findings
                  if getattr(f, 'severity', '') == 'high')
        return (
            f"渗透测试完成。"
            f"发现 {len(findings)} 个漏洞"
            f"（严重: {critical}, 高危: {high}），"
            f"报告已保存至 reports/ 目录。"
        )

    # ── 自动学习 ──────────────────────────────────────────────────────

    def _auto_learn_from_result(self, result: OrchestrationResult,
                                 problem: str, flag: str):
        """从编排结果自动学习，沉淀到知识库。"""
        if not self.knowledge_base or not flag:
            return

        try:
            stats = result.blackboard_summary

            knowledge_lines = [
                "[Multi-Agent CTF 解题记录]",
                f"题目: {problem[:200]}",
                f"Flag: {flag}",
                f"编排轮次: {result.rounds}",
                f"总步骤: {result.total_steps}",
                f"发现数: {len(result.findings)}",
                f"假设: {stats.get('hypotheses_confirmed', 0)} 确认 / "
                f"{stats.get('hypotheses_falsified', 0)} 证伪",
            ]

            tags = ["multi_agent", "auto_learned"]
            self.knowledge_base.add_general_knowledge(
                "\n".join(knowledge_lines),
                tags=tags,
            )
            logger.info("多 Agent 自动学习完成")
        except Exception as e:
            logger.warning("自动学习失败: %s", e)

    # ── Checkpoint 支持 ────────────────────────────────────────────────

    def get_checkpoint_data(self, blackboard: Blackboard,
                            problem: str) -> dict:
        """导出当前状态为 checkpoint 格式。"""
        return {
            "meta": {
                "problem_text": problem,
                "step_count": 0,
                "mode": self.mode,
            },
            "agent_state": {
                "blackboard": blackboard.to_dict(),
            },
        }
