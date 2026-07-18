#!/usr/bin/env python3
"""Cortex 一键启动脚本（Windows / Linux 通用）。

默认启动 Web UI（生产模式）：
  - 自动检测前端是否已构建，未构建则执行 npm install && npm run build
  - 然后启动后端 uvicorn

常用用法：
  python start.py              # Web UI 生产模式（自动构建前端）
  python start.py --dev        # Web UI 开发模式（后端自动重载）
  python start.py --cli        # CLI 交互模式（默认 ctf）
  python start.py --cli pentest  # CLI 渗透测试模式
  python start.py -p 9000      # 指定端口
  python start.py --host 0.0.0.0
  python start.py --no-build   # 跳过前端构建检测
"""
import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FRONTEND_DIR = ROOT / "webui" / "frontend"
DIST_INDEX = FRONTEND_DIR / "dist" / "index.html"


def _ok(msg):
    print(f"[OK]  {msg}")


def _info(msg):
    print(f"[..]  {msg}")


def _warn(msg):
    print(f"[!!]  {msg}")


def _err(msg):
    print(f"[ERR] {msg}", file=sys.stderr)


def ensure_frontend():
    """检测前端 dist，缺失则自动 npm install + build。"""
    if DIST_INDEX.exists():
        _ok("前端已构建")
        return True

    npm = shutil.which("npm")
    if not npm:
        _err("未找到 npm，请先安装 Node.js (https://nodejs.org)")
        return False

    if not (FRONTEND_DIR / "node_modules").exists():
        _info("安装前端依赖 (npm install)…")
        rc = subprocess.call([npm, "install"], cwd=str(FRONTEND_DIR))
        if rc != 0:
            _err("npm install 失败")
            return False

    _info("构建前端 (npm run build)…")
    rc = subprocess.call([npm, "run", "build"], cwd=str(FRONTEND_DIR))
    if rc != 0:
        _err("npm run build 失败")
        return False

    _ok("前端构建完成")
    return True


def start_web(args):
    """启动 Web UI。"""
    if not args.no_build and not args.dev:
        if not ensure_frontend():
            _err("前端未就绪，启动中止。可用 --no-build 跳过检测。")
            return 1

    os.environ["WEBUI_PORT"] = str(args.port)
    os.environ["WEBUI_HOST"] = args.host
    if args.dev:
        os.environ["WEBUI_DEBUG"] = "1"
        _warn("开发模式：后端自动重载。前端需另开终端运行: cd webui/frontend && npx vite")
    else:
        os.environ.pop("WEBUI_DEBUG", None)

    url = f"http://{args.host}:{args.port}"
    _info(f"启动 Web UI -> {url}")
    print("-" * 50)
    try:
        return subprocess.call([sys.executable, "-m", "webui.app"])
    except KeyboardInterrupt:
        _info("已停止")
        return 0


def start_cli(args):
    """启动 CLI 模式。"""
    _info(f"启动 CLI 模式 (mode={args.cli})")
    print("-" * 50)
    cmd = [sys.executable, "main.py", "--mode", args.cli]
    try:
        return subprocess.call(cmd, cwd=str(ROOT))
    except KeyboardInterrupt:
        _info("已停止")
        return 0


def main():
    ap = argparse.ArgumentParser(
        description="Cortex 一键启动 (Windows/Linux 通用)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument(
        "--cli", nargs="?", const="ctf",
        help="启动 CLI 模式（默认 ctf，可选 pentest）",
    )
    mode.add_argument(
        "--dev", "-d", action="store_true",
        help="Web UI 开发模式（后端自动重载）",
    )
    ap.add_argument("-p", "--port", type=int, default=8001,
                    help="Web UI 端口 (默认 8001)")
    ap.add_argument("--host", default="127.0.0.1",
                    help="Web UI 监听地址 (默认 127.0.0.1)")
    ap.add_argument("--no-build", action="store_true",
                    help="跳过前端构建检测")
    args = ap.parse_args()

    print("=" * 50)
    print("  Cortex Launcher")
    print("=" * 50)

    if args.cli is not None:
        sys.exit(start_cli(args))
    sys.exit(start_web(args))


if __name__ == "__main__":
    main()
