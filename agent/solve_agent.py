import time
import yaml
import logging
from config import Config
from rag.knowledge_base import KnowledgeBase
from agent.analyzer import Analyzer
from typing import Dict, Tuple, List
from agent.memory import Memory
from utils.llm_request import LLMRequest
from jinja2 import Environment, FileSystemLoader
from utils.tools import ToolUtils
from ctf_tool.base_tool import BaseTool
from utils.skill_loader import load_skill_context
from utils.dynamic_resolver import extract_tool_mentions

logger = logging.getLogger(__name__)


class SolveAgent:
    def __init__(self, problem: str, agent_options: dict = None, knowledge_base=None, mode: str = "ctf"):
        self.config = Config.load_config()
        self.solve_llm = LLMRequest("solve_agent")
        self.problem = problem
        self.mode = mode
        # 根据模式加载不同的 Prompt 文件
        prompt_file = "pentest_prompt.yaml" if mode == "pentest" else "prompt.yaml"
        prompt_path = f"./prompts/{self.config.get('prompt_version', 'v1')}/{prompt_file}"
        with open(prompt_path, "r", encoding="utf-8") as f:
            self.prompt: dict = yaml.safe_load(f)
        self.knowledge_base = knowledge_base or KnowledgeBase()  # 复用外部 KB 或新建
        # 初始化Jinja2模板环境
        self.env = Environment(loader=FileSystemLoader("."))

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
        self.auto_mode = options.get("auto_mode", False)
        self._stop_event = options.get("stop_event")

        # 添加模式设置（非自动模式下让用户选择）
        if not self.auto_mode:
            self._select_mode()

        # 添加flag确认回调函数
        self.confirm_flag_callback = None  # 将由Workflow设置

        # ---- 僵局检测与策略切换 ----
        self._stuck_counter = 0
        self._max_stuck_steps = self.config.get("max_stuck_steps", 5)
        self._recent_output_signatures: List[str] = []
        self._recent_tools: List[str] = []
        self._tried_strategies: List[str] = []
        self._strategy_switch_count = 0
        # 新增：原始输出体指纹（用于检测真正的输出重复，不受 LLM 摘要影响）
        self._recent_raw_bodies: List[int] = []

    def _select_mode(self):
        """让用户选择交互模式"""
        print("\n请选择交互模式:")
        print("1. 自动模式（Agent自动生成和执行所有操作）")
        print("2. 手动模式（每一步需要操作者批准，可提供反馈引导方向）")
        while True:
            choice = input("请输入选项编号: ").strip()
            if choice == "1":
                self.auto_mode = True
                logger.info("已选择自动模式")
                return
            elif choice == "2":
                self.auto_mode = False
                logger.info("已选择手动模式")
                return
            else:
                print("无效选项，请重新选择")

    def solve(self) -> str:
        """
        主解题函数 - 采用逐步执行方式
        :return: 获取的flag
        """
        step_count = 0

        while True:
            # 检查外部终止信号
            if self._stop_event and self._stop_event.is_set():
                logger.info("收到外部终止信号")
                return "解题终止"

            step_count += 1
            print(f"\n正在思考第 {step_count} 步...")

            # 生成下一步执行命令
            if self._stop_event and self._stop_event.is_set():
                return "解题终止"
            next_step = self.next_instruction()
            if not next_step:
                print("生成执行内容失败")
                continue
            think, tool_arg = next_step

            # 提取工具名称和参数
            tool_name = tool_arg.get("tool_name")
            arguments: dict = tool_arg.get("arguments", {})
            output = ""

            # 手动模式：需要用户批准命令
            if not self.auto_mode:
                approved, next_step = self.manual_approval_step(next_step)
                if not approved:
                    print("用户终止解题")
                    return "解题终止"
                think, tool_arg = next_step
                tool_name = tool_arg.get("tool_name")
                arguments = tool_arg.get("arguments", {})

            if tool_name in self.tools:
                try:
                    tool = self.tools[tool_name]
                    result = tool.execute(tool_name, arguments)
                    output = (
                        self.tool.output_summary(tool_name, tool_arg, think, result)
                        if result
                        else "注意！无输出内容！"
                    )
                except Exception as e:
                    output = f"工具执行出错: {str(e)}"
            else:
                # 尝试执行动态/远程工具
                dynamic_result = self.tool.execute_dynamic_tool(tool_name, arguments)
                if dynamic_result is not None:
                    output = dynamic_result
                else:
                    output = f"错误: 未找到工具 '{tool_name}'"

            logger.info(f"命令输出:\n{output}")

            # 使用LLM分析输出
            analysis_result: Dict = self.analyzer.analyze_step_output(
                self.memory, think, output, step_count
            )

            # ── CTF 模式: 检查 flag ──
            if self.mode == "ctf" and analysis_result.get("flag_found", False):
                flag_candidate = analysis_result.get("flag", "")
                logger.info(f"LLM报告发现flag: {flag_candidate}")
                if self.confirm_flag_callback and self.confirm_flag_callback(
                    flag_candidate
                ):
                    return flag_candidate
                else:
                    logger.info("用户确认flag不正确，继续解题")

            # ── 渗透模式: 收集漏洞发现 ──
            if self.mode == "pentest" and analysis_result.get("vulnerability_found", False):
                vuln = analysis_result.get("vulnerability", {})
                if vuln and isinstance(vuln, dict):
                    logger.info(f"发现漏洞: {vuln.get('type', '未知')} ({vuln.get('severity', 'unknown')})")
                    print(f"\n⚠ 发现漏洞: {vuln.get('type', '未知')} — {vuln.get('severity', 'unknown')}")
                    print(f"   置信度: {vuln.get('confidence', 'unknown')}")
                    print(f"   受影响: {vuln.get('affected_component', 'N/A')}")

            # 添加执行历史到记忆系统
            self.memory.add_step(
                {
                    "step": step_count,
                    "think": think,
                    "tool_args": arguments,
                    "output": output,
                    "analysis": analysis_result,
                }
            )

            # 僵局检测：检查是否在重复无进展的操作
            if self._detect_stuck_step(step_count, think, tool_name, output, analysis_result):
                self._stuck_counter += 1
                logger.warning(f"检测到可能的僵局 (第 {self._stuck_counter}/{self._max_stuck_steps} 次)")

                if self._stuck_counter >= self._max_stuck_steps:
                    # 触发策略切换
                    logger.info("达到最大僵局次数，触发策略切换")
                    self._strategy_switch_count += 1
                    # 记录当前失败的策略
                    self._tried_strategies.append(think)
                    # 重置计数器
                    self._stuck_counter = 0
                    # 生成切换提示，注入到 next_instruction 用的记忆摘要中
                    switch_instruction = self._build_switch_prompt()
                    self.memory.add_fact(f"[策略切换 #{self._strategy_switch_count}] {switch_instruction[:200]}")
            elif self._has_progress(analysis_result):
                # 只有在真正有进展时才重置计数器（而非每个非僵局步都递减）
                self._stuck_counter = 0

            # ── 终止条件 (模式感知) ──
            if self.mode == "pentest":
                if analysis_result.get("terminate_all", False):
                    print("LLM 判断渗透测试覆盖率已足够，建议终止")
                    return "渗透测试完成"
            else:
                if analysis_result.get("terminate", False):
                    print("LLM建议提前终止解题")
                    return "未找到flag：提前终止"

            if self._stop_event and self._stop_event.is_set():
                logger.info("收到外部终止信号")
                return "解题终止"

    def manual_approval_step(
        self, next_step: Tuple[str, Dict]
    ) -> Tuple[bool, Tuple[str, Dict]]:
        """手动模式：让用户无限次反馈/重思，直到 ta 主动选 1 或 3"""
        while True:
            think, _ = next_step

            print("1. 批准并执行")
            print("2. 提供反馈并重新思考")
            print("3. 终止解题")
            choice = input("请输入选项编号: ").strip()

            if choice == "1":
                return True, next_step
            elif choice == "2":
                feedback = input("请提供改进建议: ").strip()
                next_step = self.reflection(think, feedback)
                if not next_step:
                    print("（思考失败，可继续反馈或选 3 终止）")
            elif choice == "3":
                return False, None
            else:
                print("无效选项，请重新选择")

    def reflection(self, think: str, feedback: str) -> Tuple[str, Dict]:
        """根据用户反馈重新生成思考内容, 返回重新思考后的 next_step, 后续仍需让用户再次确认。"""
        history_summary = self.memory.get_summary(self.problem)
        template = self.env.from_string(self.prompt.get("reflection", self.prompt.get("think_next", "")))
        think_prompt = template.render(
            question=self.problem,
            scope=self.problem,
            history_summary=history_summary,
            original_purpose=think,
            feedback=feedback,
            findings="" if self.mode != "pentest" else self.memory.get_summary(include_key_facts=True)[:500],
        )
        # 注入技能库上下文
        if self.skill_context:
            think_prompt += f"\n{self.skill_context}\n"

        response = self.solve_llm.text_completion(prompt=think_prompt, json_check=False)
        think_content = response.choices[0].message.content
        logger.info(f"执行目的: {think_content}")

        # 从反馈和思考内容中提取工具名，动态发现
        mentioned = extract_tool_mentions(feedback)
        mentioned |= extract_tool_mentions(think_content)
        category_tools = self.tool.recommend_tools(think_content, 3, force_tools=mentioned)
        tool_arg = self.tool_general(history_summary, think_content, category_tools)
        return think_content, tool_arg

    def next_instruction(self) -> Tuple[str, Dict]:
        """
        生成下一步执行命令
        :return: 下一步命令字典和工具类别
        """
        # 获取记忆摘要
        history_summary = self.memory.get_summary(self.problem)
        # 使用Jinja2渲染提示
        template = self.env.from_string(self.prompt.get("think_next", ""))
        think_prompt = template.render(
            question=self.problem, history_summary=history_summary
        )
        # 用题目 + 最近关键事实作为 RAG 检索 query（比纯题目更聚焦技术细节）
        rag_query = self._build_rag_query()
        relevant_knowledge = self.knowledge_base.get_relevant_knowledge(rag_query)
        think_prompt += f"\n相关知识库内容仅供参考:\n{relevant_knowledge}\n"

        # 注入安全技能库上下文（索引 + 现象路由表）
        if self.skill_context:
            think_prompt += f"\n{self.skill_context}\n"
        # 调用LLM思考下一步
        response = self.solve_llm.text_completion(prompt=think_prompt, json_check=False)
        think_content = response.choices[0].message.content
        logger.info(f"执行目的: {think_content}")
        # 从思考内容中提取工具名，动态发现
        mentioned = extract_tool_mentions(think_content)
        tools = self.tool.recommend_tools(think_content, 3, force_tools=mentioned)

        tool_arg = self.tool_general(history_summary, think_content, tools)
        return think_content, tool_arg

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

    def tool_general(
        self, history_summary: str, think: str, tool_configs: List[Dict] = None
    ) -> Dict:
        """生成工具调用。"""
        if tool_configs is None:
            tool_configs = self.function_configs
        template = self.env.from_string(self.prompt.get("general_next", ""))
        step_prompt = template.render(
            question=self.problem,
            scope=self.problem,
            solution_plan=think,
            history_summary=history_summary,
            tools=tool_configs,
            attack_surface="" if self.mode != "pentest" else history_summary[:500],
            mode=self.mode,
        )
        response = self.solve_llm.text_completion(
            prompt=step_prompt,
            json_check=True,
        )
        return ToolUtils.parse_tool_response(response)

    # ── 僵局检测与策略切换 ──────────────────────────────────────────

    def _detect_stuck_step(self, step_count: int, think: str, tool_name: str,
                           output: str, analysis: dict) -> bool:
        """检测当前步骤是否表明解题陷入僵局。

        检测维度:
        1. 连续相同工具调用
        2. 输出内容重复（相同错误、相同结果）
        3. 原始输出体重复（不受 LLM 摘要影响的工具原始输出）
        4. LLM 自身标记为无进展
        """
        # 维度 1: LLM 分析器标记无进展
        if analysis.get("no_progress", False):
            return True

        # 维度 2: 连续相同工具名出现多次
        self._recent_tools.append(tool_name or "none")
        if len(self._recent_tools) > 8:
            self._recent_tools.pop(0)

        # 如果最近 4 步中有 3 步使用同一工具，可能陷入僵局
        if len(self._recent_tools) >= 4:
            from collections import Counter
            recent = self._recent_tools[-4:]
            most_common = Counter(recent).most_common(1)
            if most_common and most_common[0][1] >= 3:
                return True

        # 维度 3: 输出内容重复（对 LLM 摘要后的输出取前 200 字符签名）
        sig = hash(output[:200]) if output else 0
        self._recent_output_signatures.append(sig)
        if len(self._recent_output_signatures) > 6:
            self._recent_output_signatures.pop(0)

        # 如果最近 3 步中有 2 步输出完全相同
        if len(self._recent_output_signatures) >= 3:
            last3 = self._recent_output_signatures[-3:]
            if last3[0] == last3[1] == last3[2] and last3[0] != 0:
                return True

        # 维度 4: 步骤数无进展但已有很多步
        if step_count >= 15 and not self._has_progress(analysis):
            return True

        return False

    def _has_progress(self, analysis: dict) -> bool:
        """检查分析结果中是否有进展信号 (模式感知)。"""
        if self.mode == "pentest":
            progress_signals = [
                analysis.get("vulnerability_found", False),
                analysis.get("new_info", False),
                bool(analysis.get("attack_surface_covered")),
            ]
        else:
            progress_signals = [
                analysis.get("flag_found", False),
                analysis.get("new_info", False),
                "flag{" in str(analysis.get("analysis", "")).lower(),
                "flag" in str(analysis.get("key_findings", "")).lower(),
            ]
        return any(progress_signals)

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
