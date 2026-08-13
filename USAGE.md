# 使用说明 (USAGE)

## 1. 安装依赖

```bash
cd RSLidarDissectorGen
pip install -r requirements.txt
```

- `openpyxl`：读取 `.xlsx`
- `openai`：调用 LLM 规范化层（默认智谱，OpenAI 兼容）
- `lupa`：可选，本地校验生成的 Lua 语法

> 图形界面额外需要 `tkinter`（Windows/macOS 的 Python 自带）。Ubuntu 若缺失：
> `sudo apt install python3-tk`。

---

## 1.5 图形界面 (GUI)

无需记命令，双击/运行即可：

```bash
# Linux / macOS
./gui.sh          # 或  python3 gui.py
# Windows
gui.bat           # 或双击 gui.bat / 运行 python gui.py
```

操作：**浏览选择协议表 → 填协议名(如 RS-EM4) → 点「生成 Lua」**。
- 「LLM 模式 / 端口覆盖 / 导出 .norm.json」与命令行参数一一对应。
- 「大模型连接」区填 API Key / 模型名 / Base URL（Key 必填；模型/URL 留空用默认智谱；等价于设置
  `LIDAR_LLM_KEY / LIDAR_LLM_MODEL / LIDAR_LLM_BASE`）。
- 运行日志实时着色显示 `[autofix]/[warn]/[error]`，完成后可一键「打开输出目录」。

> GUI 只是通过子进程调用 `gen_lidar_lua.py`，**不改动任何生成逻辑**；命令行能做的它都能做。

---

## 2. 命令行

```
python3 gen_lidar_lua.py <输入> [选项]
```

| 参数            | 说明 |
|-----------------|------|
| `<输入>`        | 输入路径：`.xlsx` / `.csv` 协议表，或已规范化的 `.norm.json` |
| `-o, --output`  | 输出 lua 路径（默认与输入同名 `.lua`） |
| `--name`        | 协议名（默认取输入文件名），会作为 Proto 前缀 |
| `--port`        | 默认 UDP 端口（仅单包时生效；多包按名自动分配 MSOP=6699 / DIFOP=7788） |
| `--llm`         | 规范化策略：`off`(默认，仅确定性解析) / `auto`(解析失败转LLM) / `force`(直接用LLM) |
| `--norm-out`    | 把规范化中间 JSON 落盘到此路径（供审阅、手改、复现） |

### 便捷入口

Linux / macOS：
```bash
./run.sh <输入文件> [协议名] [附加参数...]
```

Windows（cmd / PowerShell）：
```bat
run.bat <输入文件> [协议名] [附加参数...]
```

两者等价于 `--llm force` 并把 `.lua` / `.norm.json` 输出到当前目录。

---

## 3. 典型用法

```bash
# ① 一键生成(推荐)：LLM 规范化 + 落盘中间 JSON
python3 gen_lidar_lua.py Helios.xlsx --name RS-Helios -o RS-Helios.lua \
        --llm force --norm-out RS-Helios.norm.json

# ② 只用确定性解析(表格已较规范时；零成本、无幻觉)
python3 gen_lidar_lua.py mytable.xlsx --name RS-Foo --llm off

# ③ 从已保存/手改过的规范化 JSON 直接再生成 lua(完全离线、可复现)
python3 gen_lidar_lua.py RS-Helios.norm.json -o RS-Helios.lua
```

---

## 4. 配置 LLM(默认智谱 glm-4.7-flash)

**使用 LLM 规范化(`--llm auto/force`)前必须先配置 API Key**（出于安全，key 不内置在代码里）。
默认接入智谱开放平台的 `glm-4.7-flash`；换模型 / 换供应商 / 设置 key 都通过环境变量：

Linux / macOS：
```bash
export LIDAR_LLM_KEY="你的APIKey"
export LIDAR_LLM_MODEL="glm-4.7-flash"                       # 或其它 OpenAI 兼容模型
export LIDAR_LLM_BASE="https://open.bigmodel.cn/api/paas/v4" # 供应商 base_url
```

Windows（PowerShell）：
```powershell
$env:LIDAR_LLM_KEY  = "你的APIKey"
$env:LIDAR_LLM_MODEL = "glm-4.7-flash"
$env:LIDAR_LLM_BASE  = "https://open.bigmodel.cn/api/paas/v4"
```

Windows（cmd）：
```bat
set LIDAR_LLM_KEY=你的APIKey
set LIDAR_LLM_MODEL=glm-4.7-flash
set LIDAR_LLM_BASE=https://open.bigmodel.cn/api/paas/v4
```

任何 OpenAI Chat Completions 兼容接口均可（智谱、DMXAPI、OpenAI 等）。

---

## 5. 在 Wireshark 中加载插件

1. Wireshark 菜单 `Help → About Wireshark → Folders`，找到 **Personal Lua Plugins** 目录。
2. 把生成的 `*.lua` 复制进去。
3. 菜单 `Analyze → Reload Lua Plugins`（或重启 Wireshark）。
4. 打开雷达 pcap：
   - 若端口匹配默认（6699/7788），自动解析；
   - 否则右键报文 `Decode As...`，选择对应 Proto。
   - 帧头字段会被 heuristic 自动识别，通常无需手动指定。

---

## 6. 理解输出中的提示

生成时可能打印 `[autofix]` / `[warn]` / `[error]`：

- `[autofix]`（来自 `autofix_norm`）：**已自动纠正**，无需任何人工介入。目前自动修复
  点云等重复块合并成单个 `block` 时的**边界错误**——用相邻确定性字段的边界唯一地
  反推正确的 offset/len（起点对齐前一字段结尾、末块长度补齐到下一字段起点或 total_len）。
  只动 `role:block` 字段，绝不改其它字段，因此不会掩盖真实结构错误。
- `[error]`（来自 `validate_norm`）：**会中止生成**。如字段越界（Σlen > total_len）、magic 非法。
- `[warn]`（来自 `validate_norm`，autofix 之后仍存在的）：**不中止**，仅提醒。最常见：
  - `字段合计 N < total_len M` —— 变长/尾部结构，或 LLM 漏解析了中段，需看 `.norm.json`。
  - `offset 不连续` 且发生在**非 block 字段**上 —— 表格本身有跳跃或 LLM 推断偏差，需人工核对
    （autofix 不会擅自改动非 block 字段的偏移）。

排查时优先看 `.norm.json`（落盘的是 **autofix 之后**的版本）：它是 lua 的唯一来源，改它再重跑即可。

---

## 7. 规范化 JSON Schema

`.norm.json` 是本系统的核心中间产物：

```json
{
  "protocol": "RS-Helios",
  "packets": [
    {
      "name": "MSOP",
      "total_len": 1248,
      "default_port": 6699,
      "magic": "55aa055a00010000",      // 帧头十六进制串，或 null
      "fields": [
        {
          "offset": 0, "len": 8,
          "name": "header", "zh": "帧头",
          "desc": "...",
          "role": "magic",               // magic|timestamp|reserved|block|normal
          "type": "bytes",               // uint|int|float|ipv4|ether|bytes
          "enum": {"0": "单回波", "1": "双回波"}   // 可选，键为整数或 "0x.." 字符串
        }
      ]
    }
  ]
}
```

手改这份 JSON 后用「用法 ③」重新生成，即可精修任何字段。

---

## 8. 常见问题

- **LLM 返回 5xx / 满载 / 超时**：程序已对 524/429/超时做指数退避重试。若持续失败，多为模型侧繁忙，稍后重试或换 `LIDAR_LLM_MODEL`。
- **认证 403 / 余额不足**：检查 `LIDAR_LLM_KEY` 与供应商余额。
- **生成的 lua 语法报错**：装 `lupa` 后本工具会本地校验；也可把 `.norm.json` 发出来核对。
- **想零成本、可预期**：对规范表格用 `--llm off`，全程离线不调模型。
