"""工具结果缓存 — 相同参数的工具调用在 TTL 内直接返回缓存结果。"""

import json
import time
import hashlib
import logging
from typing import Dict, Tuple, Optional

logger = logging.getLogger(__name__)


class ToolCache:
    """工具结果缓存。

    缓存键 = MD5(tool_name + sorted(arguments))
    默认 TTL 300 秒，可配置。
    """

    def __init__(self, ttl_seconds: int = 300):
        self._cache: Dict[str, Dict[str, Tuple[float, str]]] = {}
        self._ttl = ttl_seconds

    def _make_key(self, tool_name: str, arguments: dict) -> str:
        key_str = json.dumps(
            {tool_name: arguments}, sort_keys=True, ensure_ascii=False,
        )
        return hashlib.md5(key_str.encode()).hexdigest()

    def get(self, tool_name: str, arguments: dict) -> Optional[str]:
        """获取缓存结果，过期或不存在返回 None。"""
        tool_cache = self._cache.get(tool_name)
        if not tool_cache:
            return None
        key = self._make_key(tool_name, arguments)
        entry = tool_cache.get(key)
        if entry and (time.time() - entry[0]) < self._ttl:
            logger.debug("工具缓存命中: %s", tool_name)
            return entry[1]
        return None

    def set(self, tool_name: str, arguments: dict, output: str):
        """写入缓存结果。"""
        key = self._make_key(tool_name, arguments)
        if tool_name not in self._cache:
            self._cache[tool_name] = {}
        self._cache[tool_name][key] = (time.time(), output)

    def invalidate(self, tool_name: str):
        """清除指定工具的全部缓存。"""
        self._cache.pop(tool_name, None)
        logger.info("工具缓存已清除: %s", tool_name)

    def clear(self):
        """清除全部工具缓存。"""
        count = sum(len(v) for v in self._cache.values())
        self._cache.clear()
        if count:
            logger.info("工具缓存已全部清除 (%d 条)", count)
