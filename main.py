from config import Config
from agent.workflow import Workflow
from datetime import datetime
import argparse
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
    args = parser.parse_args()

    setup_logging()
    logger = logging.getLogger(__name__)
    config: dict = Config.load_config()


    if args.mode:
        mode = args.mode
    else:
        print("\n=== CTF Agent | 渗透测试 Agent ===")
        print("请选择运行模式:")
        print("1. CTF Agent  ")
        print("2. 渗透 Agent ")
        while True:
            choice = input("请输入选项编号 (1/2): ").strip()
            if choice == "1":
                mode = "ctf"
                break
            elif choice == "2":
                mode = "pentest"
                break
            else:
                print("无效选项，请输入 1 或 2")

    if mode == "ctf":
        print("如题目中含有附件，请放附件文件到项目根目录的attachments文件夹下")
        print("提示: 将题目文本写入 question.txt")
        prompt_msg = "将题目文本放在Agent根目录下的question.txt回车以结束"
    else:
        print("如有附件 (网络拓扑图/资产清单等)，请放入 attachments/ 目录")
        print("提示: 将授权范围文档写入 scope.txt")
        prompt_msg = "将授权范围文档写入 scope.txt 后回车以开始"

    input(prompt_msg)

    input_file = "scope.txt" if mode == "pentest" else "question.txt"
    try:
        with open(input_file, "r", encoding="utf-8") as f:
            task = f.read()
    except FileNotFoundError:
        logger.error(f"找不到 {input_file} 文件，请先将{'授权范围' if mode == 'pentest' else '题目文本'}写入该文件")
        exit(1)

    logger.debug(f"{'授权范围' if mode == 'pentest' else '题目'}内容：{task}")
    result = Workflow(config=config, mode=mode).solve(task, export_writeup=args.export_writeup)
    logger.info(f"最终结果:{result}")


"""
python main.py --mode ctf --export-writeup         ctf模式,输出WP

"""