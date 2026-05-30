import litellm
import logging
import threading
import time
from config import Config
from utils.text import optimize_text
from litellm.utils import ModelResponse, CustomStreamWrapper
from typing import Union, List

logger = logging.getLogger(__name__)

_REQUEST_TIMEOUT = 120  # 单次请求超时（秒）
_MAX_RETRIES = 2        # 最大重试次数
_RETRY_DELAY = 3        # 重试间隔（秒）
_json_schema_lock = threading.Lock()  # 保护 litellm 全局状态


class LLMRequest:
    def __init__(self, model: str):
        config: dict = Config.load_config()
        self.llm_config = config["llm"][model]

    def text_completion(
        self, prompt: str, json_check: bool, **kwargs
    ) -> Union[ModelResponse, CustomStreamWrapper]:
        message = litellm.Message(role="user", content=optimize_text(prompt))

        with _json_schema_lock:
            _old_schema_validation = litellm.enable_json_schema_validation
            if json_check is True:
                litellm.enable_json_schema_validation = True

        try:
            last_exception = None
            for attempt in range(_MAX_RETRIES + 1):
                try:
                    response = litellm.completion(
                        model=self.llm_config["model"],
                        api_key=self.llm_config["api_key"],
                        api_base=self.llm_config["api_base"],
                        messages=[message],
                        timeout=_REQUEST_TIMEOUT,
                        **kwargs
                    )
                    logger.debug(f"LLM Response Message: {response.choices[0].message.content}")
                    return response
                except Exception as e:
                    last_exception = e
                    logger.warning(f"LLM 请求失败 (第{attempt + 1}次): {e}")
                    if attempt < _MAX_RETRIES:
                        time.sleep(_RETRY_DELAY)
                    continue

            raise RuntimeError(f"LLM 请求失败，已重试{_MAX_RETRIES}次") from last_exception
        finally:
            with _json_schema_lock:
                litellm.enable_json_schema_validation = _old_schema_validation

    def embedding(
        self, text: Union[str, List[str]], **kwargs
    ) -> Union[ModelResponse, CustomStreamWrapper]:
        if isinstance(text, str):
            text = [text]

        last_exception = None
        for attempt in range(_MAX_RETRIES + 1):
            try:
                response = litellm.embedding(
                    model=self.llm_config["model"],
                    api_key=self.llm_config["api_key"],
                    api_base=self.llm_config["api_base"],
                    input=text,
                    timeout=_REQUEST_TIMEOUT,
                    **kwargs
                )
                return response
            except Exception as e:
                last_exception = e
                logger.warning(f"Embedding 请求失败 (第{attempt + 1}次): {e}")
                if attempt < _MAX_RETRIES:
                    time.sleep(_RETRY_DELAY)
                continue

        raise RuntimeError(f"Embedding 请求失败，已重试{_MAX_RETRIES}次") from last_exception
