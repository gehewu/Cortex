import json
import logging
import litellm
import time
import yaml
import os
from datetime import datetime
from agent.solve_agent import SolveAgent
from rag.knowledge_base import KnowledgeBase
from rag.seed_knowledge import seed_knowledge_base
from utils.skill_seeder import seed_skills
from utils.text import optimize_text

logger = logging.getLogger(__name__)


class Workflow:
    def __init__(self, config: dict, mode: str = "ctf"):
        if config is None:
            raise ValueError("配置文件不存在")
        self.config = config
        self.mode = mode
        self.processor_llm: dict = self.config["llm"]["pre_processor"]

        # 根据模式加载不同的 Prompt 文件
        prompt_file = "pentest_prompt.yaml" if mode == "pentest" else "prompt.yaml"
        prompt_path = f"./prompts/{config.get('prompt_version', 'v1')}/{prompt_file}"
        with open(prompt_path, "r", encoding="utf-8") as f:
            self.prompt: dict = yaml.safe_load(f)

        # 自动种子知识库（仅首次运行或知识库为空时）
        try:
            self.knowledge_base = KnowledgeBase()
            self._auto_seed_knowledge()
        except Exception as e:
            logger.warning(f"知识库初始化失败 (不影响核心流程): {e}")
            self.knowledge_base = None

        # 渗透模式：累积漏洞发现
        self.findings: list = []

    def _auto_seed_knowledge(self):
        """自动种子知识库（仅在知识库为空时）。"""
        try:
            existing = self.knowledge_base.search_knowledge("CTF", n_results=1)
            if not existing:
                stats = seed_knowledge_base(self.knowledge_base)
                if stats:
                    total = stats.pop("total", 0)
                    logger.info(f"知识库种子导入完成: 共 {total} 条")
                    for cat, count in stats.items():
                        logger.info(f"  {cat}: {count} 条")

            # 技能库种子（仅在未导入时）
            existing_skills = self.knowledge_base.search_knowledge("【安全技能】", n_results=1)
            if not existing_skills:
                skill_stats = seed_skills(self.knowledge_base)
                if skill_stats:
                    logger.info(f"技能库导入完成: {skill_stats.get('imported', 0)} 条")
        except Exception as e:
            logger.warning(f"自动种子知识库失败 (可手动导入): {e}")

    def solve(self, problem: str, **kwargs) -> str:
        """
        统一入口。根据 self.mode 分发到 CTF 或渗透测试流程。
        可选的 kwargs:
            auto_mode (bool)       : 跳过交互式提示
            stop_event (Event)     : threading.Event，设置后终止
            confirm_handler (callable): flag/发现确认回调
            export_writeup (bool)  : 导出报告
        """
        start_time = time.time()

        if self.mode == "pentest":
            return self._solve_pentest(problem, start_time, **kwargs)
        return self._solve_ctf(problem, start_time, **kwargs)

    # ── CTF 流程 ────────────────────────────────────────────────────

    def _solve_ctf(self, problem: str, start_time: float, **kwargs) -> str:
        problem = self._summary_input(problem)
        agent = SolveAgent(problem, agent_options=kwargs, knowledge_base=self.knowledge_base)
        agent.confirm_flag_callback = self.confirm_flag

        result = agent.solve()
        elapsed = time.time() - start_time

        if result and result not in ("解题终止", "未找到flag：提前终止"):
            self._auto_learn(agent, result)

        if kwargs.get("export_writeup", False) and result and result not in ("解题终止", "未找到flag：提前终止"):
            self._generate_writeup(agent, problem, result, elapsed)

        return result

    # ── 渗透测试流程 ────────────────────────────────────────────────

    def _solve_pentest(self, problem: str, start_time: float, **kwargs) -> str:
        """渗透测试流程: scope 解析 → 攻击面枚举 → 深度测试 → 报告生成。"""
        scope = self._summary_input(problem)
        print(f"\n授权范围:\n{scope}\n")

        agent = SolveAgent(problem, agent_options=kwargs, knowledge_base=self.knowledge_base, mode="pentest")
        agent.confirm_flag_callback = self._confirm_finding

        result = agent.solve()
        elapsed = time.time() - start_time

        # 收集所有漏洞发现
        self._collect_findings(agent)

        # 生成渗透测试报告
        export = kwargs.get("export_writeup", False)
        if export or self.mode == "pentest":
            self._generate_pentest_report(agent, problem, scope, elapsed)

        if self.findings:
            critical = sum(1 for f in self.findings if f.get("severity") == "critical")
            high = sum(1 for f in self.findings if f.get("severity") == "high")
            return (
                f"渗透测试完成。"
                f"发现 {len(self.findings)} 个漏洞"
                f"（严重: {critical}, 高危: {high}），"
                f"报告已保存至 reports/ 目录。"
            )
        return "渗透测试完成。未发现漏洞。报告已保存至 reports/ 目录。"

    def _collect_findings(self, agent: SolveAgent):
        """从 Agent 记忆和分析结果中提取漏洞发现。"""
        self.findings = []
        for step in agent.memory.history:
            analysis = step.get("analysis", {})
            if isinstance(analysis, dict) and analysis.get("vulnerability_found"):
                vuln = analysis.get("vulnerability", {})
                if vuln and isinstance(vuln, dict):
                    vuln["step"] = step.get("step", 0)
                    vuln["tool_args"] = step.get("tool_args", {})
                    self.findings.append(vuln)

    def _confirm_finding(self, finding_candidate: str) -> bool:
        """渗透模式 — 让操作者确认一个发现是否为真实漏洞。"""
        print(f"\n=== 潜在发现 ===\n{finding_candidate}")
        print("请确认这是否为真实漏洞？")

        while True:
            try:
                response = input(
                    "输入 'y' 确认为漏洞, 'n' 标记为误报, 's' 跳过: "
                ).strip().lower()
            except EOFError:
                return False
            if response == "y":
                return True
            elif response == "n":
                print("已标记为误报")
                return False
            elif response == "s":
                print("已跳过")
                return False
            else:
                print("无效输入，请输入 'y', 'n' 或 's'")

    def _generate_pentest_report(self, agent: SolveAgent, scope_doc: str,
                                  scope_summary: str, elapsed: float):
        """生成渗透测试报告 (Markdown + JSON)。"""
        report_dir = "reports"
        os.makedirs(report_dir, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        self._collect_findings(agent)
        findings = self.findings

        # 统计
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            sev = f.get("severity", "info")
            if sev in severity_counts:
                severity_counts[sev] += 1

        total_steps = len(agent.memory.history)

        # ── Markdown 报告 ──
        lines = [
            "# 渗透测试报告",
            "",
            f"**生成时间**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"**测试用时**: {elapsed:.1f} 秒",
            f"**总操作步骤**: {total_steps}",
            "",
            "---",
            "",
            "## 1. 执行摘要",
            "",
            f"本次渗透测试共发现 **{len(findings)}** 个安全漏洞：",
            f"- 严重 (Critical): {severity_counts['critical']}",
            f"- 高危 (High): {severity_counts['high']}",
            f"- 中危 (Medium): {severity_counts['medium']}",
            f"- 低危 (Low): {severity_counts['low']}",
            f"- 信息 (Info): {severity_counts['info']}",
            "",
            "---",
            "",
            "## 2. 测试范围",
            "",
            scope_summary[:2000],
            "",
            "---",
            "",
            "## 3. 漏洞清单",
            "",
        ]

        if findings:
            # 按严重度排序
            severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
            sorted_findings = sorted(findings, key=lambda f: severity_order.get(f.get("severity", "info"), 99))

            for i, vuln in enumerate(sorted_findings, 1):
                vuln_id = f"PT-{i:03d}"
                sev = vuln.get("severity", "info").upper()
                sev_emoji = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢", "INFO": "🔵"}

                lines.extend([
                    f"### {sev_emoji.get(sev, '')} {vuln_id}: {vuln.get('type', '未分类漏洞')}",
                    "",
                    f"| 属性 | 值 |",
                    f"|------|-----|",
                    f"| **严重等级** | {sev} |",
                    f"| **CVSS 基础分** | {vuln.get('cvss_base', 'N/A')} |",
                    f"| **OWASP 分类** | {vuln.get('owasp_category', 'N/A')} |",
                    f"| **置信度** | {vuln.get('confidence', 'N/A')} |",
                    f"| **受影响组件** | {vuln.get('affected_component', 'N/A')} |",
                    "",
                    "**证据 / 关键输出**:",
                    "```",
                    str(vuln.get("evidence", ""))[:1000],
                    "```",
                    "",
                    "**工具参数**:",
                    "```",
                    str(vuln.get("tool_args", ""))[:500],
                    "```",
                    "",
                    "---",
                    "",
                ])
        else:
            lines.append("本次测试未发现安全漏洞。")

        lines.extend([
            "## 4. 测试过程摘要",
            "",
            agent.memory.get_summary(include_key_facts=True)[:3000],
            "",
            "---",
            "",
            f"*由渗透测试 Agent 自动生成 — {datetime.now().strftime('%Y-%m-%d %H:%M')}*",
        ])

        md_content = "\n".join(lines)
        md_path = os.path.join(report_dir, f"pentest_report_{timestamp}.md")
        with open(md_path, "w", encoding="utf-8") as f:
            f.write(md_content)

        # ── JSON 报告 ──
        json_path = os.path.join(report_dir, f"pentest_report_{timestamp}.json")
        try:
            report_data = {
                "generated_at": datetime.now().isoformat(),
                "duration_seconds": round(elapsed, 1),
                "total_steps": total_steps,
                "scope": scope_summary[:1000],
                "severity_summary": severity_counts,
                "total_findings": len(findings),
                "findings": findings,
            }
            with open(json_path, "w", encoding="utf-8") as f:
                json.dump(report_data, f, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.warning(f"JSON 报告写入失败: {e}")

        logger.info(f"渗透测试报告已导出: {md_path}")

    # ── 共用方法 ────────────────────────────────────────────────────

    def _summary_input(self, text: str) -> str:
        """预处理输入（题目描述 / 授权范围文档）。"""
        if os.path.isdir("./attachments") and len(os.listdir("./attachments")) > 0:
            text += "\n附件如下："
            for filename in os.listdir("./attachments"):
                text += f"\n- {filename}"
        if len(text) < 256:
            return text

        template_key = "scope_summary" if self.mode == "pentest" else "problem_summary"
        template = str(self.prompt.get(template_key, ""))
        # scope_summary 用 {scope} 占位符, problem_summary 用 {question}
        placeholder = "{scope}" if self.mode == "pentest" else "{question}"
        prompt = template.replace(placeholder, text)
        message = litellm.Message(role="user", content=optimize_text(prompt))
        try:
            response = litellm.completion(
                model=self.processor_llm["model"],
                api_key=self.processor_llm["api_key"],
                api_base=self.processor_llm["api_base"],
                messages=[message],
            )
            return response.choices[0].message.content
        except Exception as e:
            logger.warning(f"LLM 摘要生成失败，使用原始输入: {e}")
            return text

    def _auto_learn(self, agent: SolveAgent, flag: str):
        """从成功解题中自动提取知识并存入知识库。"""
        if not self.knowledge_base:
            return
        try:
            history_summary = agent.memory.get_summary(include_key_facts=True)
            if not history_summary:
                return

            tools_used = set()
            for step_data in agent.memory.history:
                tool_args = step_data.get("tool_args", {})
                tool_name = tool_args.get("tool_name", "") if isinstance(tool_args, dict) else ""
                if tool_name:
                    tools_used.add(tool_name)

            problem_text = agent.problem[:500]
            from ctf_tool.challenge_classifier import classify as classify_challenge
            files = os.listdir("attachments") if os.path.isdir("attachments") else []
            classification = classify_challenge(problem_text, files, "")
            challenge_type = classification.get("primary_type", "unknown")

            knowledge_text = "\n".join([
                f"【CTF 解题记录】题型: {challenge_type}",
                f"题目: {problem_text[:200]}",
                f"Flag: {flag}",
                f"使用工具: {', '.join(sorted(tools_used))}",
                f"解题要点: {history_summary[:500]}",
            ])

            tags = [challenge_type] + list(tools_used) + ["auto_learned"]
            self.knowledge_base.add_general_knowledge(knowledge_text, tags=tags)
            self.knowledge_base.add_tool_knowledge(
                tool_name=",".join(sorted(tools_used))[:100],
                usage_examples=[knowledge_text[:500]],
                best_practices=[f"成功用于 {challenge_type} 题型: {flag}"],
            )
            logger.info(f"自动学习: 题型={challenge_type}, 工具={len(tools_used)}个")
            print(f"\n[自动学习] 已记录到知识库: 题型={challenge_type}, "
                  f"工具={', '.join(sorted(tools_used)) or '无'}, Flag={flag}")
        except Exception as e:
            logger.warning(f"自动学习失败: {e}")

    def _generate_writeup(self, agent: SolveAgent, problem: str, flag: str, elapsed: float):
        """CTF Writeup 生成。"""
        writeup_dir = "writeups"
        os.makedirs(writeup_dir, exist_ok=True)

        tools_used = set()
        for step_data in agent.memory.history:
            tool_args = step_data.get("tool_args", {})
            if isinstance(tool_args, dict):
                for k, v in tool_args.items():
                    if isinstance(v, str) and len(v) < 80:
                        tools_used.add(f"{k}: {v}")

        try:
            files = os.listdir("attachments") if os.path.isdir("attachments") else []
            from ctf_tool.challenge_classifier import classify as classify_challenge
            classification = classify_challenge(problem[:500], files, "")
            challenge_type = classification.get("primary_type", "未分类")
        except Exception:
            challenge_type = "未分类"

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        lines = [
            f"# CTF Writeup",
            "",
            f"**生成时间**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"**题型**: {challenge_type}",
            f"**Flag**: `{flag}`",
            f"**用时**: {elapsed:.1f} 秒",
            f"**总步骤数**: {len(agent.memory.history)}",
            f"**使用工具数**: {len(agent.tools)}",
            "",
            "---", "",
            "## 题目摘要", "",
            problem[:500] if len(problem) <= 500 else problem[:500] + "...",
            "",
            "---", "",
            "## 解题过程", "",
        ]

        for i, step in enumerate(agent.memory.history):
            step_num = i + 1
            lines.append(f"### Step {step_num}")
            think = step.get("think", "")
            if think:
                lines.append(f"**思考**: {str(think)[:200]}")
            tool_args = step.get("tool_args", "")
            if tool_args:
                lines.append(f"**参数**: `{str(tool_args)[:300]}`")
            output = step.get("output", "")
            if output:
                lines.append("**输出**:")
                lines.append("```")
                lines.append(str(output)[:800])
                lines.append("```")
            analysis = step.get("analysis", {})
            if isinstance(analysis, dict) and analysis.get("analysis"):
                lines.append(f"**分析**: {str(analysis['analysis'])[:300]}")
            lines.append("")

        lines.extend([
            "---", "",
            "## 解题摘要", "",
            agent.memory.get_summary(include_key_facts=True)[:2000],
            "", "---", "",
            f"*由 CTF Agent 自动生成 — {datetime.now().strftime('%Y-%m-%d %H:%M')}*",
        ])

        md_path = os.path.join(writeup_dir, f"writeup_{timestamp}.md")
        json_path = os.path.join(writeup_dir, f"writeup_{timestamp}.json")
        with open(md_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))

        try:
            writeup_data = {
                "challenge_type": challenge_type, "flag": flag,
                "elapsed_seconds": round(elapsed, 1),
                "total_steps": len(agent.memory.history),
                "tools_used": sorted(tools_used),
                "problem_summary": problem[:500],
                "generated_at": datetime.now().isoformat(),
            }
            with open(json_path, "w", encoding="utf-8") as f:
                json.dump(writeup_data, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

        logger.info(f"Writeup 已导出: {md_path}")

    def confirm_flag(self, flag_candidate: str) -> bool:
        """CTF 模式 — 让用户确认 flag 是否正确。"""
        print(f"\n发现flag：\n{flag_candidate}")
        print("请确认这个flag是否正确？")
        while True:
            try:
                response = input("输入 'y' 确认正确，输入 'n' 表示不正确: ").strip().lower()
            except EOFError:
                return False
            if response == "y":
                return True
            elif response == "n":
                return False
            else:
                print("无效输入，请输入 'y' 或 'n'")
