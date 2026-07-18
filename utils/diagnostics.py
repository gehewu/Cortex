"""连接诊断模块 — 复用 test_llm.py 的核心检测逻辑，供 Web UI / CLI 共同调用。

提供 4 个对外函数:
    - test_llm_endpoints(timeout, skip_empty)         -> List[dict]
    - test_mcp_servers(timeout)                       -> List[dict]
    - run_all_diagnostics(timeout, skip)              -> dict

每个返回结构均带 status: "pass" | "fail" | "skip"，便于前端直接渲染。
"""
import asyncio
import json
import logging
import time
from typing import List, Optional

from config import get_project_root

logger = logging.getLogger(__name__)

CONFIG_PATH = "config.json"
TEST_PROMPT = "回复 'OK'，只回复这两个字母，不要回复其他内容。"


# ═════════════════════════════════════════════════════════════════════
# 配置加载
# ═════════════════════════════════════════════════════════════════════

def load_full_config() -> dict:
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        raise FileNotFoundError(f"找不到配置文件: {CONFIG_PATH}")
    except json.JSONDecodeError as e:
        raise ValueError(f"配置文件 JSON 解析错误: {e}")


# ═════════════════════════════════════════════════════════════════════
# LLM 端点
# ═════════════════════════════════════════════════════════════════════

def test_completion(name: str, cfg: dict, timeout: int) -> dict:
    import litellm
    model = cfg.get("model", "unknown")
    api_base = cfg.get("api_base", "")
    api_key = cfg.get("api_key", "")

    if not api_key:
        return {
            "name": name,
            "type": "completion",
            "model": model,
            "status": "skip",
            "detail": "未配置 api_key",
            "elapsed_s": 0.0,
        }

    try:
        start = time.time()
        response = litellm.completion(
            model=model,
            api_key=api_key,
            api_base=api_base,
            messages=[{"role": "user", "content": TEST_PROMPT}],
            timeout=timeout,
            max_tokens=5,
        )
        elapsed = time.time() - start
        content = response.choices[0].message.content.strip()
        return {
            "name": name,
            "type": "completion",
            "model": model,
            "status": "pass",
            "detail": f"响应: {content[:40]}",
            "elapsed_s": round(elapsed, 2),
        }
    except Exception as e:
        return {
            "name": name,
            "type": "completion",
            "model": model,
            "status": "fail",
            "detail": str(e)[:200],
            "elapsed_s": 0.0,
        }


def test_embedding(name: str, cfg: dict, timeout: int) -> dict:
    import litellm
    model = cfg.get("model", "unknown")
    api_base = cfg.get("api_base", "")
    api_key = cfg.get("api_key", "")

    if not api_key:
        return {
            "name": name,
            "type": "embedding",
            "model": model,
            "status": "skip",
            "detail": "未配置 api_key",
            "elapsed_s": 0.0,
        }

    try:
        start = time.time()
        response = litellm.embedding(
            model=model,
            api_key=api_key,
            api_base=api_base,
            input=["connection test"],
            timeout=timeout,
        )
        elapsed = time.time() - start
        dim = len(response.data[0]["embedding"]) if response.data else "?"
        return {
            "name": name,
            "type": "embedding",
            "model": model,
            "status": "pass",
            "detail": f"维度: {dim}",
            "elapsed_s": round(elapsed, 2),
        }
    except Exception as e:
        return {
            "name": name,
            "type": "embedding",
            "model": model,
            "status": "fail",
            "detail": str(e)[:200],
            "elapsed_s": 0.0,
        }


def test_llm_endpoints(timeout: int = 15, skip_empty: bool = True) -> List[dict]:
    """测试 config.json 中所有 LLM 端点。"""
    try:
        config = load_full_config()
    except Exception as e:
        return [{
            "name": "config",
            "type": "config",
            "model": "",
            "status": "fail",
            "detail": str(e),
            "elapsed_s": 0.0,
        }]

    llm_configs = config.get("llm", {})
    if not llm_configs:
        return [{
            "name": "config.llm",
            "type": "config",
            "model": "",
            "status": "fail",
            "detail": "config.json 中未配置 llm 字段",
            "elapsed_s": 0.0,
        }]

    results = []
    for name, cfg in llm_configs.items():
        if name == "embedding":
            results.append(test_embedding(name, cfg, timeout))
        else:
            results.append(test_completion(name, cfg, timeout))
    return results


# ═════════════════════════════════════════════════════════════════════
# MCP
# ═════════════════════════════════════════════════════════════════════

def _tool_name(tool) -> str:
    return tool.name if hasattr(tool, "name") else tool.get("name", "unknown")


def _pick_safe_tool(tools) -> Optional[dict]:
    safe_keywords = ["list", "status", "check", "get", "info", "read", "ping", "health"]
    for tool in tools:
        name = tool.name if hasattr(tool, "name") else tool.get("name", "")
        if any(kw in name.lower() for kw in safe_keywords):
            return tool
    return tools[0] if tools else None


def _test_mcp_http(name: str, cfg: dict, timeout: int) -> dict:
    import requests
    url = cfg.get("url", "")
    if not url:
        return {
            "name": name, "type": "http", "url": "",
            "status": "fail", "detail": "缺少 url 配置",
            "tool_count": 0, "elapsed_s": 0.0,
        }
    auth_token = cfg.get("auth_token", "")
    headers = {}
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token}"

    start = time.time()
    try:
        resp = requests.get(
            f"{url}/tools", headers=headers, timeout=min(timeout, 10),
        )
        resp.raise_for_status()
        tools_data = resp.json()
        tools = tools_data if isinstance(tools_data, list) else []
        tool_count = len(tools)
        elapsed = time.time() - start

        # 冒烟测试
        safe_tool = _pick_safe_tool(tools)
        invoked_name = ""
        invoke_ok = True
        invoke_detail = ""
        if safe_tool:
            invoked_name = _tool_name(safe_tool)
            try:
                call_resp = requests.post(
                    f"{url}/tools/{invoked_name}",
                    json={}, headers=headers, timeout=min(timeout, 10),
                )
                if call_resp.status_code < 500:
                    invoke_detail = str(call_resp.json() if call_resp.text else "(空)")[:80]
                else:
                    invoke_ok = False
                    invoke_detail = f"HTTP {call_resp.status_code}"
            except Exception as exc:
                invoke_ok = False
                invoke_detail = str(exc)[:80]

        if invoked_name and not invoke_ok:
            return {
                "name": name, "type": "http", "url": url,
                "status": "fail",
                "detail": f"{tool_count} 工具；冒烟 [{invoked_name}] 失败: {invoke_detail}",
                "tool_count": tool_count, "elapsed_s": round(elapsed, 2),
            }

        detail = f"{tool_count} 工具"
        if invoked_name:
            detail += f"，冒烟 [{invoked_name}] → {invoke_detail}"
        else:
            detail += " (无可冒烟工具)"
        return {
            "name": name, "type": "http", "url": url,
            "status": "pass", "detail": detail,
            "tool_count": tool_count, "elapsed_s": round(elapsed, 2),
        }
    except Exception as e:
        return {
            "name": name, "type": "http", "url": url,
            "status": "fail", "detail": str(e)[:200],
            "tool_count": 0, "elapsed_s": round(time.time() - start, 2),
        }


def _test_mcp_stdio(name: str, cfg: dict, timeout: int) -> dict:
    command = cfg.get("command", "")
    if not command:
        return {
            "name": name, "type": "stdio", "url": "",
            "status": "fail", "detail": "缺少 command 配置",
            "tool_count": 0, "elapsed_s": 0.0,
        }
    args = cfg.get("args", [])

    try:
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
    except ImportError:
        return {
            "name": name, "type": "stdio", "url": f"{command} {' '.join(args)}",
            "status": "fail", "detail": "mcp 库未安装，请运行: pip install mcp",
            "tool_count": 0, "elapsed_s": 0.0,
        }

    async def _try_stdio_connect():
        server_params = StdioServerParameters(
            command=command, args=args, env=None,
        )
        async with stdio_client(server_params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools_resp = await session.list_tools()
                tools = tools_resp.tools
                tool_count = len(tools)
                safe_tool = _pick_safe_tool(tools)
                invoke_result = None
                if safe_tool:
                    try:
                        invoke_result = await session.call_tool(
                            _tool_name(safe_tool), arguments={}
                        )
                    except Exception as exc:
                        invoke_result = f"调用失败: {exc}"
                return tool_count, _tool_name(safe_tool) if safe_tool else None, invoke_result

    start = time.time()
    try:
        tool_count, invoked_name, invoke_result = asyncio.run(asyncio.wait_for(
            _try_stdio_connect(), timeout=min(timeout, 15)
        ))
        elapsed = time.time() - start

        if invoked_name and isinstance(invoke_result, str) and invoke_result.startswith("调用失败"):
            return {
                "name": name, "type": "stdio",
                "url": f"{command} {' '.join(args)}",
                "status": "fail",
                "detail": f"{tool_count} 工具；冒烟 [{invoked_name}] 失败: {invoke_result}",
                "tool_count": tool_count, "elapsed_s": round(elapsed, 2),
            }

        detail = f"{tool_count} 工具"
        if invoked_name and invoke_result is not None:
            result_preview = str(invoke_result)[:80] if invoke_result else "(空)"
            detail += f"，冒烟 [{invoked_name}] → {result_preview}"
        else:
            detail += " (无可冒烟工具)"

        return {
            "name": name, "type": "stdio",
            "url": f"{command} {' '.join(args)}",
            "status": "pass", "detail": detail,
            "tool_count": tool_count, "elapsed_s": round(elapsed, 2),
        }
    except asyncio.TimeoutError:
        return {
            "name": name, "type": "stdio",
            "url": f"{command} {' '.join(args)}",
            "status": "fail", "detail": f"stdio 连接超时 ({min(timeout, 15)}s)",
            "tool_count": 0, "elapsed_s": round(time.time() - start, 2),
        }
    except Exception as e:
        return {
            "name": name, "type": "stdio",
            "url": f"{command} {' '.join(args)}",
            "status": "fail", "detail": str(e)[:200],
            "tool_count": 0, "elapsed_s": round(time.time() - start, 2),
        }


def test_mcp_servers(timeout: int = 15) -> List[dict]:
    """测试 config.json 中所有 MCP 服务。空列表表示未配置。"""
    try:
        config = load_full_config()
    except Exception as e:
        return [{
            "name": "config",
            "type": "config", "url": "",
            "status": "fail", "detail": str(e),
            "tool_count": 0, "elapsed_s": 0.0,
        }]

    mcp_servers = config.get("mcp_server", {})
    if not mcp_servers:
        return []

    results = []
    for name, cfg in mcp_servers.items():
        comm_mode = cfg.get("type", "http")
        if comm_mode == "http":
            results.append(_test_mcp_http(name, cfg, timeout))
        elif comm_mode == "stdio":
            results.append(_test_mcp_stdio(name, cfg, timeout))
        else:
            results.append({
                "name": name, "type": comm_mode, "url": "",
                "status": "fail", "detail": f"不支持的通信模式: {comm_mode}",
                "tool_count": 0, "elapsed_s": 0.0,
            })
    return results


# ═════════════════════════════════════════════════════════════════════
# 一键运行
# ═════════════════════════════════════════════════════════════════════

def run_all_diagnostics(timeout: int = 15, skip_mcp: bool = False) -> dict:
    """一次性返回所有诊断结果。"""
    llm = test_llm_endpoints(timeout=timeout)
    mcp = [] if skip_mcp else test_mcp_servers(timeout=timeout)

    # 汇总统计
    all_items = list(llm) + list(mcp)
    passed = sum(1 for it in all_items if it.get("status") == "pass")
    failed = sum(1 for it in all_items if it.get("status") == "fail")
    skipped = sum(1 for it in all_items if it.get("status") == "skip")
    total = len(all_items)

    return {
        "llm": llm,
        "mcp": mcp,
        "summary": {
            "total": total,
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "all_ok": failed == 0 and total > 0,
        },
        "tested_at": time.time(),
    }
