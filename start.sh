#!/usr/bin/env bash
# Cortex Linux/macOS 一键启动（薄包装，实际逻辑在 start.py）
cd "$(dirname "$0")"
python3 start.py "$@"
