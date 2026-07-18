from config import Config
from agent.workflow import Workflow
from agent.checkpoint import CheckpointManager
from agent.user_interface import CLIUserInterface
from datetime import datetime
import argparse
import hashlib
import os
import logging



def setup_logging():
    log_dir = "logs"
    os.makedirs(log_dir, exist_ok=True)

    # 清理 30 天前的旧日志
    _cleanup_old_logs(log_dir, days=30)

    # 生成带时间戳的日志文件名
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_file = os.path.join(log_dir, f"log_{timestamp}.log")

    root_logger = logging.getLogger()
    root_logger.setLevel(logging.DEBUG)

    formatter_file = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    formatter_console = logging.Formatter(
        '%(asctime)s - %(levelname)s - %(message)s'
    )

    file_handler = logging.FileHandler(log_file, encoding='utf-8')
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(formatter_file)

    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(formatter_console)

    root_logger.handlers.clear()
    root_logger.addHandler(file_handler)
    root_logger.addHandler(console_handler)


    logging.getLogger("LiteLLM").setLevel(logging.WARNING)
    logging.getLogger("paramiko").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def _cleanup_old_logs(log_dir: str, days: int):
    """删除 days 天前的 .log 文件。"""
    cutoff = datetime.now().timestamp() - days * 86400
    for fname in os.listdir(log_dir):
        if fname.endswith(".log"):
            fpath = os.path.join(log_dir, fname)
            try:
                if os.path.isfile(fpath) and os.path.getmtime(fpath) < cutoff:
                    os.remove(fpath)
            except OSError:
                pass


def _parse_question_file(raw: str) -> dict:
    """解析 question.txt 结构化字段，返回 dict。

    支持的字段:
      题目、题目类型、提示 / 提　　示、描述、题目链接

    未匹配到结构化字段时，返回 {"question": raw}（全文回退）。
    """
    import re
    result = {}
    lines = raw.strip().split("\n")

    # 键名映射: question.txt 标签 → 内部 key
    KEY_MAP = {
        "题目类型": "category",
        "题目": "question",
        "描述": "description",
        "题目链接": "challenge_url",
    }

    # 第一遍: 用正则匹配 "键: 值" / "键：值" 格式
    # 注意 提示 字段可能包含全角空格（如 "提　　示"）
    hint_pattern = re.compile(r"提[\s　]*示[：:]\s*(.+)", re.UNICODE)
    kv_pattern = re.compile(r"(.+?)[：:]\s*(.+)")

    current_key = None
    current_value = []

    for line in lines:
        stripped = line.strip()
        if not stripped:
            if current_key and current_value:
                value = "\n".join(current_value).strip()
                new_key = KEY_MAP.get(current_key, current_key)
                result[new_key] = value
                current_key = None
                current_value = []
            continue

        # 检查是否新字段开始
        hint_m = hint_pattern.match(stripped)
        if hint_m:
            if current_key and current_value:
                value = "\n".join(current_value).strip()
                new_key = KEY_MAP.get(current_key, current_key)
                result[new_key] = value
            result["hint"] = hint_m.group(1).strip()
            current_key = None
            current_value = []
            continue

        kv_m = kv_pattern.match(stripped)
        if kv_m:
            label = kv_m.group(1).strip()
            val = kv_m.group(2).strip()
            # 检查 label 是否匹配已知字段
            if label in KEY_MAP or "提示" in label or "提  示" in label:
                # 保存上一个字段
                if current_key and current_value:
                    prev_val = "\n".join(current_value).strip()
                    new_key = KEY_MAP.get(current_key, current_key)
                    result[new_key] = prev_val
                current_key = label
                current_value = [val] if val else []
                continue

        # 未匹配则为上一字段的续行
        if current_key and stripped:
            current_value.append(stripped)

    # 最后一个字段
    if current_key and current_value:
        value = "\n".join(current_value).strip()
        new_key = KEY_MAP.get(current_key, current_key)
        result[new_key] = value

    # 无结构化字段 → 全文回退
    if not result or (len(result) == 1 and "question" not in result):
        return {"question": raw}

    # 如果有 description 但没有 question，description 作为 question
    if "description" in result and "question" not in result:
        result["question"] = result.pop("description")

    return result


if __name__ == "__main__":

    parser = argparse.ArgumentParser(description="CTF Agent / 渗透测试 Agent — 自动化安全测试助手")
    parser.add_argument(
        "--export-writeup",
        action="store_true",
        help="解题/测试成功后自动导出报告",
    )
    parser.add_argument(
        "--mode",
        choices=["ctf", "pentest"],
        help="运行模式: ctf=CTF解题, pentest=渗透测试 (不指定则交互选择)",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="从上次中断的 checkpoint 继续（自动检测匹配的存档）",
    )
    parser.add_argument(
        "--auto", dest="auto_mode", action="store_true", default=None,
        help="强制自动模式（Agent 自主执行所有操作）",
    )
    parser.add_argument(
        "--manual", dest="auto_mode", action="store_false", default=None,
        help="强制手动模式（每一步需用户批准）",
    )
    parser.add_argument(
        "--interactive", action="store_true", default=False,
        help="启用交互模式选择（运行模式和手动/自动模式均通过终端提示选择）",
    )
    parser.add_argument(
        "--single-agent", action="store_true", default=False,
        help="使用单 Agent 架构 (SolveAgent，默认是多 Agent)",
    )
    args = parser.parse_args()

    setup_logging()
    logger = logging.getLogger(__name__)
    config: dict = Config.load_config()
    ui = CLIUserInterface()

    if args.mode:
        mode = args.mode
    else:
        mode = "ctf"
        choice = ui.choose(
            "请选择运行模式:",
            ["CTF Agent", "渗透测试 Agent"],
        )
        mode = "pentest" if "渗透" in choice else "ctf"

    if mode == "ctf":
        ui.display("如题目中含有附件，请放附件文件到项目根目录的attachments文件夹下")
        ui.display("提示: 将题目文本写入 question.txt")
        ui.prompt_text("将题目文本放在Agent根目录下的question.txt回车以结束")
    else:
        ui.display("如有附件 (网络拓扑图/资产清单等)，请放入 attachments/ 目录")
        ui.display("提示: 将授权范围文档写入 scope.txt")
        ui.prompt_text("将授权范围文档写入 scope.txt 后回车以开始")

    input_file = "scope.txt" if mode == "pentest" else "question.txt"
    try:
        with open(input_file, "r", encoding="utf-8") as f:
            task = f.read()
    except FileNotFoundError:
        logger.error(f"找不到 {input_file} 文件，请先将{'授权范围' if mode == 'pentest' else '题目文本'}写入该文件")
        exit(1)

    # ── CTF 模式: 解析 question.txt 结构化字段 ──
    ctf_meta = {}
    if mode == "ctf":
        ctf_meta = _parse_question_file(task)
        logger.info("question.txt 解析: 题型=%s, 有提示=%s, 有链接=%s",
                    ctf_meta.get("category", ""),
                    bool(ctf_meta.get("hint", "")),
                    bool(ctf_meta.get("challenge_url", "")))
        # 用「题目」字段替代全文（更纯净），回退到原始文本
        task = ctf_meta.get("question", task)

    # ── Checkpoint 恢复 ──
    checkpoint_data = None
    if args.resume:
        ck_data = CheckpointManager.load(task, mode)
        if ck_data:
            checkpoint_data = ck_data
            logger.info("找到 checkpoint，将从第 %d 步继续", ck_data["meta"]["step_count"])
        else:
            logger.warning("未找到匹配的 checkpoint，将从头开始")

    logger.debug(f"{'授权范围' if mode == 'pentest' else '题目'}内容：{task}")
    # 处理 auto_mode：--auto/--manual 明确指定；未指定时 None（由 SolveAgent 内部交互选择）
    auto_mode = args.auto_mode
    if auto_mode is None and not args.interactive:
        # 非交互模式默认自动模式，避免 stdin 阻塞
        auto_mode = True
    if not args.single_agent:
        from agent.multi_agent_workflow import MultiAgentWorkflow
        logger.info("使用多 Agent 协作架构")
        result = MultiAgentWorkflow(config=config, mode=mode, ui=ui).solve(
            task, export_writeup=args.export_writeup,
            checkpoint_data=checkpoint_data,
            auto_mode=auto_mode, interactive=args.interactive,
            hint=ctf_meta.get("hint", ""),
            category=ctf_meta.get("category", ""),
            challenge_url=ctf_meta.get("challenge_url", ""),
        )
    else:
        result = Workflow(config=config, mode=mode, ui=ui).solve(
            task, export_writeup=args.export_writeup,
            checkpoint_data=checkpoint_data,
            auto_mode=auto_mode, interactive=args.interactive,
            hint=ctf_meta.get("hint", ""),
            category=ctf_meta.get("category", ""),
            challenge_url=ctf_meta.get("challenge_url", ""),
        )
    logger.info(f"最终结果:{result}")


"""
python main.py --mode ctf --export-writeup         ctf模式,输出WP

"""

"""


"""


"""
 "burp": {
            "type": "stdio",
            "command": "C:\\Program Files\\Common Files\\Oracle\\Java\\javapath\\java.exe",
            "args": [
                "-jar",
                "D:\\MCP\\mcp-proxy.jar",
                "--sse-url",
                "http://127.0.0.1:9876"
            ],
            "lazy": true
        }

"""





"""
章节	内容	工作量	为什么重要
2.2	MCTS 执行模型	🔴 大	ToT 有 beam search 但缺 UCB1 探索/利用平衡
4.1-4.5	自主学习（RLHF/GRPO/博弈/蒸馏/影子执行）	🔴 极大	需要 GPU 训练流水线
5.5	工具反馈学习	🟢 小	每次工具调用记录成功/失败，推荐最优参数
6.1	12月路线图	🟡 中	无里程碑追踪
6.4	200 题 Benchmark	🟡 中	框架已集成但题库未补齐
7.1	AgentState 统一数据结构	🟡 中	当前 AttackSurface = pentest only, 缺统一状态
7.3	Neo4j 知识图谱	🔴 大	新基础设施
7.5	漏
洞模式库	🟡 中	结构化 WAF 绕过/payload 模板
7.6	实时 CVE/ExploitDB 集成	🟡 中	API 集成
8.4	沙箱化 Exploit 验证	🟡 中	Docker 沙箱
8.6	持续性安全监控	🟢 小	Cron/Webhook

"""



"""
Web UI 使用说明
启动
一行启动（推荐）：


python -m webui.app
默认绑 http://127.0.0.1:8001，打开浏览器访问即可。

开发模式（前后端热更新）：


# 终端 1 — 后端
WEBUI_DEBUG=1 python -m webui.app

# 终端 2 — 前端 HMR
cd webui/frontend;npx vite
前端在 :5173，后端在 :8001，CORS 已自动配置。

页面功能
页面	路径	功能
首页	/	粘贴 CTF 题目文本，点击「开始解题」创建会话
会话	/session/{id}	实时查看 Agent 思考过程、工具调用、日志输出
操作流程
首页 → 粘贴题目（支持结构化格式：题目类型、提示、链接、描述）
开始 → 创建会话，自动跳转到会话页面，Agent 开始解题
实时观察 → 按 Step 分组折叠的思考链，每步可展开/收起
交互决策 → Agent 遇到选择时会弹出对话框，你做出决策后继续
停止/完成 → 可随时点击「停止」；完成时弹出 Flag 通知
安全配置

# 设置 API Key（可选，建议生产环境设置）
export WEBUI_API_KEY="your-random-key"

# 修改端口
export WEBUI_PORT=8080
python -m webui.app

# 自定义 CORS（多前端地址用逗号分隔）
export CORS_ORIGINS="https://frontend.example.com"
首页下方可输入 API Key，会保存到浏览器 localStorage。WebSocket 通过 ?token= 参数自动附加。

其他功能
知识库：/knowledge 页面管理 RAG 知识
Writeup：/writeups 页面查看历史解题报告
统计：REST API /api/stats 查看 Token 用量等


# 查看谁占用了 8001
netstat -ano | findstr :8001

# 杀掉对应 PID（假设是 25876）
taskkill /PID 25876 /F


"""