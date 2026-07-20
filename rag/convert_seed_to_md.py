"""将 rag/seed_data/*.json 转换为 knowledge/**/*.md 格式。

用法: python rag/convert_seed_to_md.py
"""
import json
import os

SEED_DIR = os.path.join(os.path.dirname(__file__), "seed_data")
OUT_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "knowledge")

os.makedirs(OUT_DIR, exist_ok=True)

total = 0
for fname in sorted(os.listdir(SEED_DIR)):
    if not fname.endswith(".json"):
        continue

    category = fname[:-5]  # web, crypto, etc.
    cat_dir = os.path.join(OUT_DIR, category)
    os.makedirs(cat_dir, exist_ok=True)

    with open(os.path.join(SEED_DIR, fname), "r", encoding="utf-8") as f:
        items = json.load(f)

    for item in items:
        title = item.get("title", "untitled")
        # 文件名安全化
        safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in title)[:80]
        md_path = os.path.join(cat_dir, f"{safe_name}.md")

        # 构建 Markdown 内容
        lines = []

        # Front matter
        tags = item.get("tags", category)
        tools = item.get("tools", "")
        lines.append("---")
        lines.append(f"tags: {tags}")
        if tools:
            lines.append(f"tools: {tools}")
        lines.append("---")
        lines.append("")

        # 标题
        lines.append(f"# {title}")
        lines.append("")

        # 正文
        content = item.get("content", "")
        lines.append(content)

        # Checklist
        checklist = item.get("checklist", "")
        if checklist:
            lines.append("")
            lines.append("## Checklist")
            lines.append("")
            lines.append(checklist)

        with open(md_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))

        total += 1
        print(f"  {category}/{safe_name}.md")

print(f"\n转换完成: {total} 个文件 → {OUT_DIR}/")
