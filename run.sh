#!/usr/bin/env bash
# 便捷入口：把任意雷达协议表(xlsx/csv)或规范化 JSON 生成 Wireshark Lua dissector。
#
# 用法:
#   ./run.sh <输入文件> [协议名] [附加参数...]
# 示例:
#   ./run.sh ~/Documents/Protocol/Helios.xlsx RS-Helios
#   ./run.sh mytable.xlsx RS-Foo --llm off        # 仅确定性解析，不调用大模型
#
# 默认使用 LLM 规范化(--llm force)，输出 <协议名>.lua 与 <协议名>.norm.json 到当前目录。

set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

IN="${1:?请提供输入文件路径 (.xlsx/.csv/.json)}"
NAME="${2:-$(basename "${IN%.*}")}"
shift || true; shift || true

python3 "$DIR/gen_lidar_lua.py" "$IN" \
    --name "$NAME" \
    -o "./$NAME.lua" \
    --norm-out "./$NAME.norm.json" \
    --llm force \
    "$@"
