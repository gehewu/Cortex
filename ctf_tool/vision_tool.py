"""视觉多模态工具 — OCR 文字识别 + 二维码识别 + 视觉模型 LLM 分析。

三个核心能力:
  1. OCR — 识别图片中的文字(Tesseract / EasyOCR,优先 Tesseract)
  2. QR Code — 识别图片中的二维码/条形码(pyzbar / cv2)
  3. Vision LLM — 将图片发送给视觉大模型进行理解和分析(需配置 vision LLM)

设计原则:
  - 每个引擎在调用前检测可用性,缺失时返回安装提示并优雅降级
  - Vision LLM 默认关闭,需在 config.json 中 vision.enabled 设为 true
  - 图片支持本地路径和网络 URL(自动下载)
  - 大图片自动缩放(> 4MB 时按比例缩小),防止 API 超时
"""

from __future__ import annotations

import base64
import io
import logging
import os
import re
import shutil
import tempfile
from typing import Dict, List, Optional

from ctf_tool.base_tool import BaseTool

logger = logging.getLogger(__name__)

# 输出截断
_MAX_OUTPUT = 8000

# 图片大小阈值(字节),超过则缩放
_MAX_IMAGE_SIZE = 4 * 1024 * 1024  # 4MB


def _truncate(text: str, limit: int = _MAX_OUTPUT) -> str:
    if len(text) <= limit:
        return text
    head = text[: limit // 2]
    tail = text[-(limit // 2):]
    return f"{head}\n\n... (截断,共 {len(text)} 字节) ...\n\n{tail}"


def _resolve_path(path: str) -> str:
    """路径解析:支持相对路径和 attachments/ 目录。"""
    if not path:
        return path
    if os.path.exists(path):
        return path
    alt = os.path.join("attachments", path)
    if os.path.exists(alt):
        return alt
    return path


def _is_url(text: str) -> bool:
    """判断是否为 HTTP(S) URL。"""
    return text.startswith("http://") or text.startswith("https://")


def _download_image(url: str) -> str:
    """下载网络图片到临时文件,返回本地路径。"""
    import urllib.request
    suffix = os.path.splitext(url.split("?")[0])[1] or ".png"
    tmp = tempfile.NamedTemporaryFile(suffix=suffix, delete=False, prefix="cortex_vision_")
    try:
        urllib.request.urlretrieve(url, tmp.name)
        return tmp.name
    except Exception as e:
        try:
            os.unlink(tmp.name)
        except Exception:
            pass
        raise RuntimeError(f"下载图片失败: {e}")


def _load_image(path: str):
    """加载图片为 PIL Image 对象(若可用),否则返回 None。"""
    try:
        from PIL import Image
        return Image.open(path)
    except ImportError:
        return None
    except Exception:
        return None


def _resize_if_large(path: str) -> str:
    """如果图片过大,按比例缩小并保存到临时文件。"""
    size = os.path.getsize(path)
    if size <= _MAX_IMAGE_SIZE:
        return path

    try:
        from PIL import Image
        img = Image.open(path)
        # 计算缩放比例
        ratio = (_MAX_IMAGE_SIZE / size) ** 0.5
        new_w = int(img.width * ratio)
        new_h = int(img.height * ratio)
        img = img.resize((new_w, new_h), Image.LANCZOS)

        tmp = tempfile.NamedTemporaryFile(
            suffix=os.path.splitext(path)[1] or ".png",
            delete=False, prefix="cortex_resized_",
        )
        img.save(tmp.name)
        logger.info("图片缩放: %d×%d → %d×%d (%.1fMB → ?)",
                     int(img.width / ratio), int(img.height / ratio),
                     new_w, new_h, size / 1024 / 1024)
        return tmp.name
    except ImportError:
        logger.warning("PIL 未安装,无法缩放大图片")
        return path
    except Exception as e:
        logger.warning("图片缩放失败: %s", e)
        return path


def _image_to_base64(path: str) -> str:
    """将图片编码为 base64 字符串。"""
    with open(path, "rb") as f:
        return base64.b64encode(f.read()).decode("utf-8")


def _get_image_mime(path: str) -> str:
    """根据文件扩展名推断 MIME 类型。"""
    ext = os.path.splitext(path)[1].lower()
    mime_map = {
        ".png": "image/png",
        ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
        ".gif": "image/gif",
        ".bmp": "image/bmp",
        ".webp": "image/webp",
        ".tiff": "image/tiff", ".tif": "image/tiff",
    }
    return mime_map.get(ext, "image/png")


# ══════════════════════════════════════════════════════════════════════
# Action: ocr — 文字识别
# ══════════════════════════════════════════════════════════════════════

def _ocr_tesseract(path: str, lang: str = "eng") -> str:
    """使用 Tesseract OCR 识别图片中的文字。"""
    if not shutil.which("tesseract"):
        return (
            "Tesseract OCR 未安装。请安装:\n"
            "  Windows: https://github.com/UB-Mannheim/tesseract/wiki\n"
            "  Linux: apt install tesseract-ocr tesseract-ocr-eng\n"
            "  macOS: brew install tesseract tesseract-lang\n"
            "\n替代方案: 使用 EasyOCR (pip install easyocr) 或 vision LLM (action=vlm_analyze)"
        )

    try:
        import pytesseract
        from PIL import Image
    except ImportError:
        return (
            "pytesseract 或 Pillow 未安装。请安装:\n"
            "  pip install pytesseract Pillow\n"
            "\n替代方案: 使用 vision LLM (action=vlm_analyze)"
        )

    try:
        img = Image.open(path)
        text = pytesseract.image_to_string(img, lang=lang)
        if not text.strip():
            return "OCR 未识别到文字。可能原因:\n  1. 图片中无文字\n  2. 文字太小/模糊\n  3. 语言不对(尝试 lang='chi_sim' 中文)"
        return _truncate(f"=== OCR 识别结果 ===\n{text}")
    except Exception as e:
        return f"OCR 识别失败: {e}"


def _ocr_easyocr(path: str, lang: List[str] = None) -> str:
    """使用 EasyOCR 识别图片中的文字。"""
    try:
        import easyocr
    except ImportError:
        return (
            "EasyOCR 未安装。请安装: pip install easyocr\n"
            "  注意: EasyOCR 首次运行会下载模型文件(约 100MB)\n"
            "\n替代方案: 使用 Tesseract OCR (action=ocr) 或 vision LLM (action=vlm_analyze)"
        )

    try:
        langs = lang or ["en"]
        reader = easyocr.Reader(langs, gpu=False)
        results = reader.readtext(path)

        if not results:
            return "EasyOCR 未识别到文字。"

        lines = ["=== EasyOCR 识别结果 ==="]
        for bbox, text, confidence in results:
            lines.append(f"  [{confidence:.2f}] {text}")
        return _truncate("\n".join(lines))
    except Exception as e:
        return f"EasyOCR 识别失败: {e}"


def _do_ocr(path: str, engine: str = "auto", lang: str = "eng") -> str:
    """OCR 文字识别主入口。

    Args:
        path: 图片路径
        engine: 识别引擎 (auto/tesseract/easyocr)
        lang: 语言代码 (eng/chi_sim 等)
    """
    if engine == "auto":
        # 优先 Tesseract(快),其次 EasyOCR
        if shutil.which("tesseract"):
            return _ocr_tesseract(path, lang)
        try:
            import easyocr  # noqa: F401
            return _ocr_easyocr(path, ["ch_sim", "en"] if "chi" in lang else ["en"])
        except ImportError:
            return (
                "OCR 引擎均不可用。请安装以下任一:\n"
                "  1. Tesseract: apt install tesseract-ocr + pip install pytesseract Pillow\n"
                "  2. EasyOCR: pip install easyocr\n"
                "  3. 或使用视觉模型: action=vlm_analyze"
            )
    elif engine == "tesseract":
        return _ocr_tesseract(path, lang)
    elif engine == "easyocr":
        langs = ["ch_sim", "en"] if "chi" in lang else ["en"]
        return _ocr_easyocr(path, langs)
    else:
        return f"未知 OCR 引擎: {engine} (支持 auto/tesseract/easyocr)"


# ══════════════════════════════════════════════════════════════════════
# Action: qr_decode — 二维码/条形码识别
# ══════════════════════════════════════════════════════════════════════

def _decode_qr(path: str) -> str:
    """识别图片中的二维码和条形码。

    使用 pyzbar (优先) 或 OpenCV 的 QRCodeDetector。
    """
    results = []

    # 尝试 pyzbar
    try:
        from pyzbar.pyzbar import decode as zbar_decode
        from PIL import Image

        img = Image.open(path)
        decoded = zbar_decode(img)
        for d in decoded:
            results.append({
                "type": d.type,
                "data": d.data.decode("utf-8", errors="replace"),
            })
    except ImportError:
        pass
    except Exception as e:
        logger.debug("pyzbar 解码失败: %s", e)

    # 尝试 OpenCV QRCodeDetector
    if not results:
        try:
            import cv2

            img = cv2.imread(path)
            if img is not None:
                detector = cv2.QRCodeDetector()
                data, points, _ = detector.detectAndDecode(img)
                if data:
                    results.append({"type": "QRCODE", "data": data})

                # 尝试多层二维码
                try:
                    multi_detector = cv2.QRCodeDetector()
                    retval, decoded_info, points, _ = multi_detector.detectAndDecodeMulti(img)
                    if retval and decoded_info:
                        for info in decoded_info:
                            if info:
                                results.append({"type": "QRCODE", "data": info})
                except Exception:
                    pass
        except ImportError:
            pass
        except Exception as e:
            logger.debug("OpenCV QR 解码失败: %s", e)

    if not results:
        # 检查是否安装了相关库
        has_pyzbar = False
        has_cv2 = False
        try:
            import pyzbar  # noqa: F401
            has_pyzbar = True
        except ImportError:
            pass
        try:
            import cv2  # noqa: F401
            has_cv2 = True
        except ImportError:
            pass

        if not has_pyzbar and not has_cv2:
            return (
                "二维码识别库均未安装。请安装以下任一:\n"
                "  1. pyzbar: pip install pyzbar (推荐,支持二维码+条形码)\n"
                "     Windows 还需安装 ZBar: https://sourceforge.net/projects/zbar/\n"
                "     Linux: apt install libzbar0\n"
                "  2. OpenCV: pip install opencv-python-headless\n"
                "  3. 或使用视觉模型: action=vlm_analyze"
            )
        return "未检测到二维码/条形码。可能原因:\n  1. 图片中无二维码\n  2. 二维码变形/模糊\n  3. 尝试先裁剪/增强对比度"

    # 格式化输出
    lines = [f"=== 二维码/条形码识别结果 ({len(results)} 个) ==="]
    for i, r in enumerate(results, 1):
        data = r["data"]
        lines.append(f"\n--- #{i} [{r['type']}] ---")
        lines.append(data)

        # 检测是否为 flag
        if re.search(r"flag\{.*?\}|CTF\{.*?\}", data, re.IGNORECASE):
            lines.append("  ★ 检测到 flag 格式!")

        # 检测是否为 URL
        if _is_url(data):
            lines.append("  → 这是一个 URL,可用 web_tools 访问")

        # 检测是否为 Base64
        if re.match(r"^[A-Za-z0-9+/]{20,}={0,2}$", data):
            lines.append("  → 疑似 Base64 编码,可用 codec_tool 解码")

    return _truncate("\n".join(lines))


# ══════════════════════════════════════════════════════════════════════
# Action: vlm_analyze — 视觉大模型分析
# ══════════════════════════════════════════════════════════════════════

def _vlm_analyze(path: str, prompt: str = "") -> str:
    """使用视觉大模型分析图片。

    Args:
        path: 图片路径
        prompt: 提示词(默认为通用分析提示)

    Returns:
        视觉模型的文本响应
    """
    from config import Config

    config = Config.load_config()
    vision_cfg = config.get("vision", {})

    # 检查是否启用
    if not vision_cfg.get("enabled", False):
        return (
            "视觉模型功能未启用。请在 config.json 中配置:\n"
            '  "vision": {\n'
            '    "enabled": true,\n'
            '    "model": "openai/gpt-4o",\n'
            '    "api_key": "sk-xxx",\n'
            '    "api_base": "https://api.openai.com/v1"\n'
            '  }\n'
            "\n支持的视觉模型:\n"
            "  - OpenAI: gpt-4o, gpt-4o-mini\n"
            "  - DeepSeek: deepseek-vl-chat\n"
            "  - Qwen: qwen-vl-max, qwen-vl-plus\n"
            "  - Gemini: gemini/gemini-2.0-flash\n"
            "  - 其他: 任何兼容 OpenAI Vision API 的模型\n"
            "\n替代方案: 使用 OCR (action=ocr) 或 二维码识别 (action=qr_decode)"
        )

    # 读取模型配置
    model = vision_cfg.get("model", "")
    api_key = vision_cfg.get("api_key", "")
    api_base = vision_cfg.get("api_base", "")

    if not model or not api_key:
        return (
            "视觉模型配置不完整。请在 config.json 的 vision 字段中填入:\n"
            "  - model: 视觉模型名称 (如 openai/gpt-4o)\n"
            "  - api_key: API 密钥\n"
            f"  当前配置: model={model or '(空)'}, api_key={'已设置' if api_key else '(空)'}"
        )

    # 处理图片
    resized_path = _resize_if_large(path)
    try:
        b64 = _image_to_base64(resized_path)
    except Exception as e:
        return f"读取图片失败: {e}"
    finally:
        # 清理临时文件
        if resized_path != path:
            try:
                os.unlink(resized_path)
            except Exception:
                pass

    mime = _get_image_mime(path)

    # 默认提示词
    if not prompt:
        prompt = (
            "请分析这张图片。如果你在解决一个 CTF 挑战赛题目，请特别关注:\n"
            "1. 图片中是否有文字/数字/符号(可能是 flag 或线索)\n"
            "2. 图片中是否有二维码/条形码\n"
            "3. 图片是否有隐藏信息(如隐写、LSB、水印)\n"
            "4. 图片的颜色分布/异常区域\n"
            "5. 图片的内容描述\n"
            "请尽可能详细地描述你看到的内容。"
        )

    # 构造 OpenAI Vision API 请求
    try:
        import litellm

        image_url = f"data:{mime};base64,{b64}"

        response = litellm.completion(
            model=model,
            api_key=api_key,
            api_base=api_base or None,
            messages=[
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": prompt},
                        {
                            "type": "image_url",
                            "image_url": {"url": image_url},
                        },
                    ],
                }
            ],
            timeout=60,
            max_tokens=2000,
        )

        result = response.choices[0].message.content
        if not result:
            return "视觉模型返回空响应。"

        return _truncate(f"=== 视觉模型分析结果 ===\n模型: {model}\n\n{result}")

    except ImportError:
        return "litellm 未安装。请安装: pip install litellm"
    except Exception as e:
        return f"视觉模型调用失败: {e}\n提示: 检查 config.json 中 vision 配置(model/api_key/api_base)"


# ══════════════════════════════════════════════════════════════════════
# Action: image_info — 图片基本信息
# ══════════════════════════════════════════════════════════════════════

def _image_info(path: str) -> str:
    """获取图片基本信息(尺寸/格式/文件大小/EXIF)。"""
    lines = [f"=== 图片信息: {path} ==="]

    # 文件大小
    size = os.path.getsize(path)
    lines.append(f"文件大小: {size:,} 字节 ({size / 1024:.1f} KB)")

    # 用 PIL 获取详细信息
    try:
        from PIL import Image

        img = Image.open(path)
        lines.append(f"格式: {img.format}")
        lines.append(f"尺寸: {img.width} × {img.height}")
        lines.append(f"模式: {img.mode}")

        # EXIF 数据
        exif = img._getexif() if hasattr(img, "_getexif") else None
        if exif:
            from PIL.ExifTags import TAGS
            lines.append("\n--- EXIF 数据 ---")
            for tag_id, value in exif.items():
                tag = TAGS.get(tag_id, tag_id)
                val_str = str(value)
                if len(val_str) > 100:
                    val_str = val_str[:97] + "..."
                lines.append(f"  {tag}: {val_str}")
        else:
            lines.append("\nEXIF: 无")

    except ImportError:
        # 用文件头简单判断
        with open(path, "rb") as f:
            head = f.read(32)

        if head[:8] == b"\x89PNG\r\n\x1a\n":
            lines.append("格式: PNG")
        elif head[:2] == b"\xff\xd8":
            lines.append("格式: JPEG")
        elif head[:4] == b"GIF8":
            lines.append("格式: GIF")
        elif head[:4] == b"RIFF":
            lines.append("格式: WebP")
        else:
            lines.append(f"格式: 未知 (magic: {head[:8].hex()})")

        lines.append("\n提示: 安装 Pillow 可获取更详细的图片信息 (pip install Pillow)")

    return "\n".join(lines)


# ══════════════════════════════════════════════════════════════════════
# 工具类
# ══════════════════════════════════════════════════════════════════════

class VisionTool(BaseTool):
    """视觉多模态工具 — OCR 文字识别 + 二维码识别 + 视觉模型分析。

    CTF 场景常见用途:
      - Misc 隐写题: OCR 提取图片中的文字/flag
      - 二维码题: 识别 QR Code 中的内容(URL/flag/编码数据)
      - 图片分析题: 视觉模型理解图片内容(截图/文档/复杂数据)
    """

    @property
    def tags(self):
        return ("vision", "ocr", "qr", "multimodal", "image")

    def execute(self, tool_name: str, arguments: dict) -> str:
        action = arguments.get("action", "")
        path = arguments.get("path", "")

        if not path:
            return "错误: 需要 path 参数(图片文件路径或 URL)"

        # 处理 URL
        tmp_path = None
        if _is_url(path):
            try:
                tmp_path = _download_image(path)
                path = tmp_path
            except Exception as e:
                return f"下载图片失败: {e}"
        else:
            path = _resolve_path(path)

        if not os.path.exists(path):
            return f"错误: 文件不存在: {path}"

        try:
            if action == "ocr":
                return _do_ocr(
                    path,
                    engine=arguments.get("engine", "auto"),
                    lang=arguments.get("lang", "eng"),
                )

            elif action == "qr_decode":
                return _decode_qr(path)

            elif action == "vlm_analyze":
                return _vlm_analyze(
                    path,
                    prompt=arguments.get("prompt", ""),
                )

            elif action == "image_info":
                return _image_info(path)

            else:
                return (
                    f"未知 action: {action}\n"
                    "可用:\n"
                    "  ocr — OCR 文字识别 (参数: engine=auto/tesseract/easyocr, lang=eng/chi_sim)\n"
                    "  qr_decode — 二维码/条形码识别\n"
                    "  vlm_analyze — 视觉大模型分析 (参数: prompt, 需 config.json vision 配置)\n"
                    "  image_info — 图片基本信息(尺寸/格式/EXIF)"
                )
        finally:
            # 清理下载的临时文件
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except Exception:
                    pass

    @property
    def function_config(self) -> Dict:
        return {
            "type": "function",
            "function": {
                "name": "vision_tool",
                "description": (
                    "视觉多模态工具。支持:\n"
                    "1) ocr — 图片文字识别(支持 Tesseract/EasyOCR,参数: engine, lang);\n"
                    "2) qr_decode — 二维码/条形码识别(自动检测,输出解码内容);\n"
                    "3) vlm_analyze — 视觉大模型分析图片(需 config.json vision 配置,参数: prompt);\n"
                    "4) image_info — 图片基本信息(尺寸/格式/EXIF)。\n"
                    "图片支持本地路径和 HTTP URL。"
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["ocr", "qr_decode", "vlm_analyze", "image_info"],
                            "description": "操作类型",
                        },
                        "path": {
                            "type": "string",
                            "description": "图片文件路径或 URL",
                        },
                        "engine": {
                            "type": "string",
                            "enum": ["auto", "tesseract", "easyocr"],
                            "description": "OCR 引擎(ocr 操作,默认 auto 自动选择)",
                        },
                        "lang": {
                            "type": "string",
                            "description": "OCR 语言(ocr 操作,默认 eng,中文用 chi_sim)",
                        },
                        "prompt": {
                            "type": "string",
                            "description": "视觉模型提示词(vlm_analyze 操作,默认为 CTF 分析提示)",
                        },
                    },
                    "required": ["action", "path"],
                },
                "x-returns": {
                    "description": "视觉分析的结构化结果",
                    "fields": {
                        "ocr_text": "str # OCR 识别的文字(ocr)",
                        "qr_data": "str # 二维码解码内容(qr_decode)",
                        "qr_type": "str # 码类型 QRCODE/CODE128 等(qr_decode)",
                        "vlm_analysis": "str # 视觉模型分析文本(vlm_analyze)",
                        "image_format": "str # 图片格式(image_info)",
                        "image_dimensions": "str # 图片尺寸(image_info)",
                        "has_exif": "bool # 是否有 EXIF 数据(image_info)",
                    },
                },
            },
        }
