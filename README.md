---
title: RSLidar Dissector Forge
emoji: 🛰️
colorFrom: red
colorTo: gray
sdk: gradio
sdk_version: 6.22.0
app_file: app.py
pinned: false
---

# RS-Lidar Dissector Generator

把**任意格式**的雷达协议表格（xlsx / csv）一键转换成 **Wireshark Lua dissector 插件**，
用于在 Wireshark 中直接解析、区分并展示雷达 UDP 报文（MSOP 点云包 / DIFOP 设备信息包）。

面向速腾聚创（RoboSense）系列雷达的 MSOP+DIFOP 协议表设计，也适用于其它结构类似的线性字段协议。

---

## 它解决什么问题

不同雷达、不同版本的协议表格式千差万别：列名不统一、有无 offset 列、一个 sheet 里塞多张子表
（例如两个不同长度的 DIFOP）、MSOP 拆成 Header/Data/Tail 多段、点云是变长重复块、帧头字段写法五花八门……
手写或用死板规则去适配，永远追不完这些特例。

本工具采用**「LLM 规范化中间层 + 确定性生成核心」**的架构，把“看懂千变万化的表格”这件事交给大模型，
把“生成稳定 Lua”这件事交给程序，两者用一份**规范化 JSON**解耦。面对新雷达通常**无需改代码**。

---

## 工作原理

```
输入(xlsx / csv / 规范化 json)
        │
        ▼
┌─────────────────────────────┐
│ 规范化层                     │
│  · xlsx/csv：确定性解析(内置)  │
│  · LLM：按规则集把任意表 → JSON │   ← 规则集见 gen_lidar_lua.py 的 _LLM_SYSTEM_PROMPT
└─────────────────────────────┘
        │  规范化 JSON(可落盘 .norm.json，可审阅/手改/复现)
        ▼
┌─────────────────────────────┐
│ 自动修复 autofix_norm        │   ← 无需人工介入，程序自愈
│  · 合并 block 的边界几何配平    │      (起点对齐前一字段结尾、
│  · 仅动 role:block 字段        │       末块长度补齐到下一锚点)
└─────────────────────────────┘
        │
        ▼
┌─────────────────────────────┐
│ 校验护栏 validate_norm       │   ← 拦截 LLM 幻觉 / 结构错误
│  · Schema 完整性             │
│  · offset 连续、不越界        │
│  · Σlen ≤ total_len          │
│  · magic 为偶数位十六进制      │      不通过 → 回填错误让 LLM 自修正(重试)
└─────────────────────────────┘
        │
        ▼
┌─────────────────────────────┐
│ 生成层 render_lua            │
│  · 每个 packet → 一个 Proto   │
│  · 帧头字段 → 启发式识别(端口无关) │
│  · 端口兜底 + Decode As       │
│  · 枚举/中文名/时间戳/点云 block │
└─────────────────────────────┘
        │
        ▼
   单个 .lua 插件
```

### 关键能力
- **多包分离**：一个 sheet 内的多张子表（如 `DIFOP_1` / `DIFOP_2`）各自生成独立 dissector。
- **MSOP 合并**：Header + 点云 Data + Tail 合成一个包，点云用 `block` 一笔带过（只显示标题，不展开 hex）。
- **端口无关识别**：从帧头字段生成 heuristic，跨端口也能识别；同时保留默认端口兜底（MSOP 6699 / DIFOP 7788）。
- **可读性**：字段名自动中文化、整型字段挂枚举含义、时间戳解析为 unix 秒.微秒、预留字段跳过。
- **可复现可审阅**：中间产物 `.norm.json` 可保存、手改后再生成，产物完全由脚本产生。

---

## 目录结构

```
RSLidarDissectorGen/
├── gen_lidar_lua.py        # 主程序(生成器 + LLM 规范化层 + 校验护栏)
├── gui.py                  # 图形界面(仅包裹主程序,不改任何生成逻辑)
├── gui.sh                  # 图形界面启动(Linux / macOS)
├── gui.bat                 # 图形界面启动(Windows,可双击)
├── run.sh                  # 命令行便捷入口(Linux / macOS)
├── run.bat                 # 命令行便捷入口(Windows)
├── requirements.txt        # Python 依赖
├── README.md               # 本文档(介绍)
├── USAGE.md                # 使用说明(命令/参数/常见问题)
└── examples/
    ├── protocols/          # 示例协议表
    └── output/             # 示例产物(.lua 与 .norm.json)
```

---

## 快速开始

### 方式 A：图形界面（推荐，零命令行）

```bash
cd RSLidarDissectorGen
pip install -r requirements.txt

# Linux / macOS:  ./gui.sh   (或 python3 gui.py)
# Windows:        双击 gui.bat  (或 python gui.py)
```

打开窗口后：**选择协议表 → 填协议名(如 RS-EM4) → 点「生成 Lua」**，日志实时显示、完成弹窗提示。
Linux 若报缺 tkinter：`sudo apt install python3-tk`。

### 方式 B：命令行

```bash
# 一键生成(默认走 LLM 规范化)
# Linux / macOS:
./run.sh /path/to/YourLidar_MSOP_DIFOP.xlsx RS-YourLidar
# Windows:
#   run.bat C:\path\to\YourLidar_MSOP_DIFOP.xlsx RS-YourLidar
# 产物：./RS-YourLidar.lua 和 ./RS-YourLidar.norm.json
```

把生成的 `.lua` 放进 Wireshark 的 plugins 目录即可（详见 USAGE.md）。

> 跨平台：主程序为纯 Python 3，Windows / Linux / macOS 通用（文件读写均按 UTF-8 处理，
> 中文字段名不乱码）。`run.sh` / `run.bat` 只是便捷封装，也可直接 `python gen_lidar_lua.py ...`。

更多命令、参数、模型配置与常见问题见 [USAGE.md](./USAGE.md)。


---

## 说明
- LLM 规范化层默认接入**智谱开放平台** `glm-4.7-flash`（OpenAI 兼容接口）。
  可用环境变量覆盖：`LIDAR_LLM_BASE` / `LIDAR_LLM_MODEL` / `LIDAR_LLM_KEY`。