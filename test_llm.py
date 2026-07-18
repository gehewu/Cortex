"""连接测试 CLI — 封装 utils.diagnostics 的命令行入口。

    python test_llm.py                     测试全部
    python test_llm.py --timeout 10        自定义超时（秒）
    python test_llm.py --skip-mcp         跳过 MCP 服务测试
"""

import sys
import argparse
import time

from utils.diagnostics import (
    test_llm_endpoints,
    test_mcp_servers,
    run_all_diagnostics,
)


def main():
    parser = argparse.ArgumentParser(description="CTF Agent 连接测试")
    parser.add_argument("--timeout", type=int, default=15, help="单次请求超时秒数 (默认 15)")
    parser.add_argument("--skip-mcp", action="store_true", help="跳过 MCP 服务测试")
    args = parser.parse_args()

    print(f"====== LLM 端点测试 (超时 {args.timeout}s) ======\n")
    llm_results = test_llm_endpoints(timeout=args.timeout)
    for r in llm_results:
        _print_line(r)

    mcp_results: list = []
    if not args.skip_mcp:
        mcp_results = test_mcp_servers(timeout=args.timeout)
        if mcp_results:
            print(f"\n====== MCP 服务测试 ======\n")
            for r in mcp_results:
                _print_line(r)
        else:
            print(f"\n====== MCP 服务测试 ======\n")
            print("  [SKIP] 未配置 mcp_server")

    # 汇总
    all_items = list(llm_results)
    all_items.extend(mcp_results)

    print()
    passed = sum(1 for it in all_items if it.get("status") == "pass")
    failed = sum(1 for it in all_items if it.get("status") == "fail")
    skipped = sum(1 for it in all_items if it.get("status") == "skip")
    total = len(all_items)

    if failed == 0 and total > 0:
        print(f"全部通过 ({passed}/{total}) — 可以启动项目")
    else:
        failed_names = [it.get("name", "?") for it in all_items if it.get("status") == "fail"]
        print(f"通过 {passed}/{total}（含跳过 {skipped}），失败: {', '.join(failed_names)}")
        print("请检查相关服务的配置是否正确、网络是否可达。")
        sys.exit(1 if failed > 0 else 0)


def _print_line(r: dict):
    """Print a single result line in CLI format."""
    status = r.get("status", "?")
    if status == "pass":
        prefix = "  [PASS]"
    elif status == "fail":
        prefix = "  [FAIL]"
    elif status == "skip":
        prefix = "  [SKIP]"
    else:
        prefix = f"  [{status.upper()}]"
    name = r.get("name", "?")
    elapsed = r.get("elapsed_s", 0.0)
    detail = r.get("detail", "")
    if elapsed and status == "pass":
        print(f"{prefix} {name} — {elapsed:.1f}s, {detail}")
    else:
        print(f"{prefix} {name} — {detail}")


if __name__ == "__main__":
    main()
