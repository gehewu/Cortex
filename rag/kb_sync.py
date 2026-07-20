"""知识库目录扫描同步器 — 从 knowledge/ 目录批量导入 Markdown 知识到 ChromaDB。

核心能力:
  - 扫描 knowledge/**/*.md，按文件夹名分类、文件名为标题
  - 与 ChromaDB 现有条目比对（通过 file_path 元数据去重）
  - 增量同步：新增/变更 → 入库，未变更 → 跳过，已删除 → 移除
  - 全量重建：清除所有条目，重新扫描入库
  - 支持 Markdown 前置元数据（YAML front matter）解析 tags/tools
  - 兼容 .json 格式种子文件（旧格式）

使用方式:
    from rag.kb_sync import KnowledgeSync
    sync = KnowledgeSync()
    stats = sync.sync()        # 增量同步
    stats = sync.rebuild()     # 全量重建
"""

import hashlib
import json
import logging
import os
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


def _parse_front_matter(text: str) -> Tuple[dict, str]:
    """解析 Markdown YAML front matter，返回 (metadata_dict, body_text)。

    格式:
        ---
        tags: web,sqli,database
        tools: sqlmap,network_tool
        ---
        # 标题
        正文...
    """
    if not text.startswith("---"):
        return {}, text

    end = text.find("---", 3)
    if end == -1:
        return {}, text

    yaml_text = text[3:end].strip()
    body = text[end + 3:].strip()

    meta: Dict[str, str] = {}
    for line in yaml_text.splitlines():
        line = line.strip()
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        meta[key.strip()] = value.strip()

    return meta, body


def _compute_content_hash(content: str) -> str:
    """计算内容哈希，用于检测变更。"""
    return hashlib.md5(content.encode("utf-8")).hexdigest()


class KnowledgeSync:
    """知识库目录扫描同步器。"""

    def __init__(self, base_path: str = None, knowledge_base=None):
        """初始化同步器。

        Args:
            base_path: 知识文件根目录，默认从 config 读取或使用 ./knowledge
            knowledge_base: KnowledgeBase 实例，None 时自动创建
        """
        if base_path is None:
            try:
                from config import Config
                cfg = Config.load_config()
                base_path = cfg.get("knowledge", {}).get("base_path", "./knowledge")
            except Exception:
                base_path = "./knowledge"

        self.base_path = os.path.abspath(base_path)
        self._kb = knowledge_base

    @property
    def kb(self):
        """延迟初始化 KnowledgeBase。"""
        if self._kb is None:
            from rag.knowledge_base import KnowledgeBase
            self._kb = KnowledgeBase()
        return self._kb

    @property
    def collection(self):
        """获取 ChromaDB collection。"""
        return getattr(self.kb, "collection", None) or getattr(self.kb, "_collection", None)

    # ── 扫描文件 ────────────────────────────────────────────────────

    def _scan_files(self) -> List[Dict[str, Any]]:
        """扫描 base_path 下所有 .md 和 .json 文件，返回文件信息列表。"""
        if not os.path.isdir(self.base_path):
            logger.warning("知识目录不存在: %s", self.base_path)
            return []

        files = []
        for root, _dirs, filenames in os.walk(self.base_path):
            for fname in sorted(filenames):
                fpath = os.path.join(root, fname)
                ext = os.path.splitext(fname)[1].lower()

                if ext == ".md":
                    info = self._parse_md_file(fpath)
                    if info:
                        files.append(info)
                elif ext == ".json":
                    # 兼容旧格式 JSON 种子文件
                    infos = self._parse_json_file(fpath)
                    files.extend(infos)

        return files

    def _parse_md_file(self, fpath: str) -> Optional[Dict[str, Any]]:
        """解析单个 Markdown 文件。"""
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                raw = f.read()
        except Exception as e:
            logger.warning("读取文件失败 %s: %s", fpath, e)
            return None

        # 解析 front matter
        front_meta, body = _parse_front_matter(raw)

        # 分类 = 相对路径的第一级目录名
        rel_path = os.path.relpath(fpath, self.base_path)
        parts = rel_path.replace("\\", "/").split("/")
        category = parts[0] if len(parts) > 1 else "未分类"

        # 标题 = 文件名去 .md 后缀（front matter 中可覆盖）
        title = os.path.splitext(os.path.basename(fpath))[0]

        # 如果 body 第一行是 # 标题，则用之覆盖文件名标题
        first_line = body.splitlines()[0] if body else ""
        if first_line.startswith("# "):
            h1_title = first_line[2:].strip()
            if h1_title:
                title = h1_title

        # 从 front matter 获取 tags 和 tools
        tags_str = front_meta.get("tags", category)
        tools_str = front_meta.get("tools", "")

        content_hash = _compute_content_hash(raw)

        return {
            "file_path": fpath,
            "rel_path": rel_path.replace("\\", "/"),
            "category": category,
            "title": title,
            "content": body,
            "tags": tags_str,
            "tools": tools_str,
            "content_hash": content_hash,
            "format": "md",
        }

    def _parse_json_file(self, fpath: str) -> List[Dict[str, Any]]:
        """解析旧格式 JSON 种子文件（数组格式），兼容 rag/seed_data/。"""
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                items = json.load(f)
        except Exception as e:
            logger.warning("读取 JSON 失败 %s: %s", fpath, e)
            return []

        if not isinstance(items, list):
            items = [items]

        # JSON 文件名作为分类
        category = os.path.splitext(os.path.basename(fpath))[0]
        results = []
        for item in items:
            content = item.get("content", "")
            if not content:
                continue

            title = item.get("title", "")
            tags_str = item.get("tags", category)
            tools_str = item.get("tools", "")
            checklist = item.get("checklist", "")

            # 组装完整内容（包含标题和 checklist）
            full_content = f"# {title}\n\n{content}" if title else content
            if checklist:
                full_content += f"\n\n## Checklist\n{checklist}"

            content_hash = _compute_content_hash(json.dumps(item, ensure_ascii=False))

            results.append({
                "file_path": fpath,
                "rel_path": os.path.relpath(fpath, self.base_path).replace("\\", "/"),
                "category": category,
                "title": title,
                "content": full_content,
                "tags": tags_str,
                "tools": tools_str,
                "content_hash": content_hash,
                "format": "json",
            })

        return results

    # ── 获取现有条目 ────────────────────────────────────────────────

    def _get_existing_entries(self) -> Dict[str, Dict]:
        """从 ChromaDB 获取所有条目，以 file_path 为 key。

        Returns:
            {file_path: {"id": doc_id, "content_hash": "...", "metadata": {...}}}
        """
        existing = {}
        if self.collection is None:
            return existing

        try:
            # ChromaDB 限制单次获取量，分批拉取
            all_ids = self.collection.get(include=[])["ids"]
            if not all_ids:
                return existing

            batch_size = 500
            for i in range(0, len(all_ids), batch_size):
                batch_ids = all_ids[i:i + batch_size]
                result = self.collection.get(
                    ids=batch_ids,
                    include=["metadatas", "documents"],
                )
                for j, doc_id in enumerate(result.get("ids", [])):
                    meta = (result.get("metadatas") or [{}])[j] or {}
                    doc = (result.get("documents") or [""])[j] or ""
                    fp = meta.get("file_path", "")
                    if fp:
                        existing[fp] = {
                            "id": doc_id,
                            "content_hash": meta.get("content_hash", ""),
                            "metadata": meta,
                            "document": doc,
                        }
        except Exception as e:
            logger.warning("获取现有条目失败: %s", e)

        return existing

    # ── 同步操作 ────────────────────────────────────────────────────

    def sync(self) -> Dict[str, int]:
        """增量同步：对比文件系统与 ChromaDB，只处理变更。

        Returns:
            {"added": N, "updated": N, "deleted": N, "skipped": N, "errors": N}
        """
        stats = {"added": 0, "updated": 0, "deleted": 0, "skipped": 0, "errors": 0}

        # 1. 扫描文件
        files = self._scan_files()
        file_paths = {f["file_path"] for f in files}
        logger.info("扫描到 %d 个知识文件", len(files))

        # 2. 获取现有条目
        existing = self._get_existing_entries()
        logger.info("ChromaDB 现有 %d 条（含 file_path 的）", len(existing))

        # 3. 处理新增和更新
        for file_info in files:
            fp = file_info["file_path"]
            content_hash = file_info["content_hash"]

            if fp in existing:
                entry = existing[fp]
                if entry["content_hash"] == content_hash:
                    # 无变更，跳过
                    stats["skipped"] += 1
                    continue

                # 内容变更 → 删除旧条目，重新添加
                try:
                    self.collection.delete(ids=[entry["id"]])
                except Exception as e:
                    logger.warning("删除旧条目失败 %s: %s", fp, e)

                if self._add_entry(file_info):
                    stats["updated"] += 1
                else:
                    stats["errors"] += 1
            else:
                # 新增
                if self._add_entry(file_info):
                    stats["added"] += 1
                else:
                    stats["errors"] += 1

        # 4. 处理删除（文件系统中已不存在但 ChromaDB 中有记录的条目）
        for fp, entry in existing.items():
            if fp not in file_paths:
                try:
                    self.collection.delete(ids=[entry["id"]])
                    stats["deleted"] += 1
                    logger.info("已删除（文件不存在）: %s", fp)
                except Exception as e:
                    logger.warning("删除条目失败 %s: %s", fp, e)
                    stats["errors"] += 1

        logger.info("同步完成: +%d 更新%d 删除%d 跳过%d 错误%d",
                     stats["added"], stats["updated"], stats["deleted"],
                     stats["skipped"], stats["errors"])
        return stats

    def rebuild(self) -> Dict[str, int]:
        """全量重建：清除所有条目，重新扫描入库。

        Returns:
            {"added": N, "errors": N, "total_files": N}
        """
        stats = {"added": 0, "errors": 0, "total_files": 0}

        # 1. 清除现有集合
        if self.collection is not None:
            try:
                all_ids = self.collection.get(include=[])["ids"]
                if all_ids:
                    self.collection.delete(ids=all_ids)
                    logger.info("已清除 %d 条旧数据", len(all_ids))
            except Exception as e:
                logger.warning("清除旧数据失败: %s", e)

        # 2. 重新扫描入库
        files = self._scan_files()
        stats["total_files"] = len(files)

        for file_info in files:
            if self._add_entry(file_info):
                stats["added"] += 1
            else:
                stats["errors"] += 1

        logger.info("全量重建完成: %d/%d 成功", stats["added"], stats["total_files"])
        return stats

    def _add_entry(self, file_info: Dict[str, Any]) -> bool:
        """将单个文件信息添加到 ChromaDB。"""
        try:
            content = file_info["content"]
            tags_str = file_info["tags"]

            # 用 file_path 生成确定性 doc_id（同一文件始终映射同一 ID）
            doc_id = hashlib.md5(file_info["file_path"].encode("utf-8")).hexdigest()

            metadata = {
                "type": "knowledge_file",
                "category": file_info["category"],
                "title": file_info["title"][:200],
                "file_path": file_info["file_path"],
                "rel_path": file_info["rel_path"],
                "tags": tags_str,
                "tools": file_info.get("tools", ""),
                "content_hash": file_info["content_hash"],
                "format": file_info["format"],
                "timestamp": datetime.now().isoformat(),
            }

            self.kb.add_entry(content=content, metadata=metadata, doc_id=doc_id)
            return True
        except Exception as e:
            logger.warning("添加知识失败 [%s]: %s", file_info.get("file_path", ""), e)
            return False

    # ── 状态查询 ────────────────────────────────────────────────────

    def get_status(self) -> Dict[str, Any]:
        """获取知识库同步状态。"""
        files = self._scan_files()
        existing = self._get_existing_entries()

        # 统计各分类文件数
        categories = {}
        for f in files:
            cat = f["category"]
            categories[cat] = categories.get(cat, 0) + 1

        synced = sum(1 for f in files if f["file_path"] in existing and
                     existing[f["file_path"]]["content_hash"] == f["content_hash"])
        pending = len(files) - synced

        return {
            "base_path": self.base_path,
            "total_files": len(files),
            "synced_files": synced,
            "pending_files": pending,
            "db_entries": len(existing),
            "categories": categories,
            "base_path_exists": os.path.isdir(self.base_path),
        }
