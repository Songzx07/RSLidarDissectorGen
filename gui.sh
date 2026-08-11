#!/usr/bin/env bash
# RSLidar Dissector 生成器 - 图形界面启动 (Ubuntu/Linux/macOS)
cd "$(dirname "$0")" || exit 1
exec python3 gui.py
