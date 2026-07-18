"""Token 用量追踪器 — 线程安全的全局 LLM Token 计数器。

设计：内存层为热查询缓存（record 高频调用不落盘），DB 层为持久化层
（atexit/reset 时把累计值聚合写入 token_usage 表）。
"""
import atexit
import logging
import threading
import time

logger = logging.getLogger(__name__)

# 常见模型定价 ($/1M tokens)，用于成本估算
_MODEL_PRICING = {
    "gpt-4o":                     (2.50, 10.00),
    "gpt-4o-mini":                (0.15,  0.60),
    "gpt-4-turbo":                (10.00, 30.00),
    "gpt-4":                      (30.00, 60.00),
    "gpt-3.5-turbo":              (0.50,  1.50),
    "claude-3-opus":              (15.00, 75.00),
    "claude-3.5-sonnet":          (3.00, 15.00),
    "claude-3.5-haiku":           (0.80,  4.00),
    "claude-4-opus":              (15.00, 75.00),
    "claude-4-sonnet":            (3.00, 15.00),
    "claude-haiku-4-5":           (0.80,  4.00),
    "deepseek-v3":                (0.27,  1.10),
    "deepseek-r1":                (0.55,  2.19),
    "deepseek-chat":              (0.27,  1.10),
    "deepseek-reasoner":          (0.55,  2.19),
    "qwen-plus":                  (0.40,  1.20),
    "qwen-max":                   (2.00,  6.00),
    "glm-4":                      (1.00,  1.00),
    "moonshot-v1":                (0.60,  1.20),
}


def _match_model_price(model_id: str) -> tuple:
    """模糊匹配模型定价（输入/输出 $/1M tokens）。"""
    model_lower = model_id.lower().replace("_", "-")
    for key, price in _MODEL_PRICING.items():
        if key in model_lower or model_lower in key:
            return price
    return (0.0, 0.0)


class TokenTracker:
    """线程安全的 Token 用量累加器（单例）。"""

    _instance = None
    _lock = threading.Lock()

    def __new__(cls):
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    obj = super().__new__(cls)
                    obj._mtx = threading.Lock()
                    obj._reset()
                    # 进程退出时把内存累计值刷入 DB（聚合写入，不记录单次调用）
                    atexit.register(obj._persist_to_db)
                    cls._instance = obj
        return cls._instance

    def _reset(self):
        # 按 model_id 分别记账,避免多模型(voter/embedding/solve_agent)共用
        # 首个模型定价导致成本计算失真
        self._per_model: dict[str, dict] = {}
        self._start_time: float = time.time()

    def _persist_to_db(self):
        """把内存中的累计用量写入 token_usage 表（聚合值，不记录单次调用）。

        - 不清空内存（仅在 reset() 中清空），避免 atexit 与 reset 双写；
        - DB 不可用时不影响主流程。
        """
        try:
            from utils.database import get_db
            db = get_db()
            with self._mtx:
                items = list(self._per_model.items())
            for model_id, e in items:
                db.record_token_usage(
                    model_id=model_id,
                    prompt_tokens=e["prompt_tokens"],
                    completion_tokens=e["completion_tokens"],
                    total_tokens=e["total_tokens"],
                    input_price=e["input_price"],
                    output_price=e["output_price"],
                )
        except Exception as e:
            logger.debug("Token 用量持久化失败（不影响主流程）: %s", e)

    def record(self, model_id: str, prompt_tokens: int,
               completion_tokens: int, total_tokens: int = 0):
        """记录一次 LLM 调用的用量(按 model_id 分别累计)。"""
        if not model_id:
            return
        with self._mtx:
            entry = self._per_model.get(model_id)
            if entry is None:
                in_price, out_price = _match_model_price(model_id)
                entry = {
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "total_tokens": 0,
                    "call_count": 0,
                    "input_price": in_price,
                    "output_price": out_price,
                }
                self._per_model[model_id] = entry
            entry["prompt_tokens"] += prompt_tokens
            entry["completion_tokens"] += completion_tokens
            entry["total_tokens"] += total_tokens or (prompt_tokens + completion_tokens)
            entry["call_count"] += 1

    def snapshot(self) -> dict:
        """获取当前累计用量快照(线程安全)。

        返回聚合总量 + per_model 明细。各模型按自身定价计价后求和,
        避免旧实现中"首个模型定价用于全部"的成本失真。
        """
        with self._mtx:
            total_prompt = 0
            total_completion = 0
            total_tokens = 0
            total_calls = 0
            total_cost = 0.0
            per_model = {}
            for mid, e in self._per_model.items():
                p_in = e["prompt_tokens"]
                p_out = e["completion_tokens"]
                total_prompt += p_in
                total_completion += p_out
                total_tokens += e["total_tokens"]
                total_calls += e["call_count"]
                cost = (p_in / 1_000_000 * e["input_price"] +
                        p_out / 1_000_000 * e["output_price"])
                total_cost += cost
                per_model[mid] = {
                    "prompt_tokens": p_in,
                    "completion_tokens": p_out,
                    "total_tokens": e["total_tokens"],
                    "call_count": e["call_count"],
                    "cost": round(cost, 4),
                }
            # model_id: 保留首个记录的模型(向后兼容只读该字段的调用方)
            first_model = next(iter(self._per_model), "")
            return {
                "prompt_tokens": total_prompt,
                "completion_tokens": total_completion,
                "total_tokens": total_tokens,
                "call_count": total_calls,
                "cost": round(total_cost, 4),
                "elapsed_s": round(time.time() - self._start_time, 1),
                "model_id": first_model,
                "per_model": per_model,
            }

    def reset(self):
        """重置用量统计：先持久化当前累计值到 DB，再清空 DB 表与内存。

        顺序很重要：先落盘 → 再清 DB → 再清内存，避免数据丢失。
        """
        self._persist_to_db()
        try:
            from utils.database import get_db
            get_db().reset_token_usage()
        except Exception as e:
            logger.debug("重置 DB token_usage 失败: %s", e)
        with self._mtx:
            self._reset()


def get_token_tracker() -> TokenTracker:
    return TokenTracker()
