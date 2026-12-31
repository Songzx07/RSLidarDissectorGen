#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RSLidarDissectorGen · Web 版 (Gradio + FastAPI)
===============================================

面向多人、跨设备的浏览器访问入口(适配 Render.com 免费实例)。
本文件只是一层 Web 包装，不改动任何生成逻辑：通过 subprocess 流式调用同目录下的
gen_lidar_lua.py，把日志逐行、按阶段实时推送到浏览器，并可视化展示解析摘要与产物预览。

本地运行:  python3 app.py   然后浏览器打开终端提示的地址。
"""
import html
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time

# 关闭 Gradio 启动时的联网统计/版本检查，避免在 Render 等环境因外网请求
# 阻塞而拖慢端口绑定(导致 Render 端口扫描超时)。必须在导入 gradio 前设置。
os.environ.setdefault('GRADIO_ANALYTICS_ENABLED', 'False')
os.environ.setdefault('HF_HUB_OFFLINE', '1')

import gradio as gr

HERE = os.path.dirname(os.path.abspath(__file__))
GEN_SCRIPT = os.path.join(HERE, 'gen_lidar_lua.py')
SAMPLE_XLSX = os.path.join(HERE, 'examples', 'protocols', 'Airy_MSOP_DIFOP.xlsx')
SAMPLE_JSON = os.path.join(HERE, 'examples', 'output', 'em4.norm.json')

# 单次任务上限，避免有人上传超大文件拖垮免费实例(单位: 字节)。
_MAX_UPLOAD = 8 * 1024 * 1024

# ---- Cyber Noir · 速腾红黑霓虹配色 ----------------------------------------
BG = '#12151c'        # 深石墨主底
BG2 = '#171b24'       # 次级底/头部
CARD = '#1b202b'      # 卡片面
CARD_HI = '#232938'   # 输入/浮起底
ACCENT = '#e63950'    # 速腾霓虹红
ACCENT_ACT = '#ff5269'
TEAL = '#38d9c0'      # 青蓝辅助色
SKY = '#38bdf8'       # autofix 亮蓝
AMBER = '#fbbf24'     # warn 琥珀
GREEN = '#4ade80'     # ok 翠绿
FG = '#edf0f5'        # 主文字
SUBFG = '#9ea6b8'     # 次级文字
MUTED = '#666e80'     # 占位/弱文字
BORDER = '#2c3344'    # 常规边框
LOG_BG = '#0f1218'    # 终端底
LOG_FG = '#cfd6e3'    # 终端文字

_LLM_MODE_CHOICES = [
    ('智能解析（AI 规范化，推荐）', 'force'),
    ('自动回退（先规则，失败转 AI）', 'auto'),
    ('纯离线规则（0 耗时，适合规范表）', 'off'),
]

_STEPS = [
    (1, '载入表格'),
    (2, '解析规范化'),
    (3, '修复与校验'),
    (4, '生成 Lua'),
]


def _file_path(file_obj):
    if file_obj is None:
        return None
    if isinstance(file_obj, str):
        return file_obj
    return getattr(file_obj, 'name', None)


def _default_name(path):
    base = os.path.splitext(os.path.basename(path))[0]
    if base.lower().endswith('.norm'):
        base = base[:-5]
    head = base.split('_')[0].split(' ')[0]
    if head.upper().startswith('RS-'):
        rest = head[3:]
        return 'RS-' + (rest.upper() if len(rest) <= 4 else rest)
    return 'RS-' + (head.upper() if len(head) <= 4 else head)


def _stage_for(line):
    """从 gen_lidar_lua.py 日志推断 (step_index 1..4, 阶段文案)。"""
    low = line.lower()
    if '429' in line or 'rate limit' in low or '正忙' in line or '重试' in line:
        return 2, 'AI 服务器较忙，正在自动重试…'
    if 'ai 已返回' in low:
        return 2, 'AI 已返回结果，正在整理字段…'
    if '正在等待 ai' in low or '等待 ai' in low:
        return 2, '正在等待 AI 分析协议表…'
    if '正在连接 ai' in low:
        return 2, '正在连接 AI 模型…'
    if '读懂协议表' in line:
        return 2, '正在用 AI 读懂协议表…'
    if '整理 ai 返回' in low:
        return 2, '正在整理 AI 返回的字段…'
    if '检查并修正字段边界' in line or '[autofix]' in low:
        return 3, '正在自动修复边界与语义…'
    if '核对字段' in line or '[warn]' in low:
        return 3, '正在校验偏移、位域与帧头…'
    if '正在生成 lua' in low:
        return 4, '正在生成 Wireshark Lua 插件…'
    if line.startswith('已生成 Lua 插件'):
        return 4, '生成完成'
    return None, None


def _stepper_html(step=0, text='就绪 · 等待上传协议表', kind='idle', elapsed=None):
    """顶部 4 阶段进度条 + 右侧状态胶囊。step=0 空态, 1..4 运行中, 5 全部完成。"""
    dot_color = {'idle': MUTED, 'run': ACCENT, 'ok': GREEN, 'err': ACCENT_ACT}.get(kind, ACCENT)
    pulse = ' rs-pulse' if kind == 'run' else ''
    items = []
    for idx, label in _STEPS:
        if kind == 'ok' or step > idx:
            cls, mark = 'done', '✓'
        elif step == idx:
            cls = 'err' if kind == 'err' else 'active'
            mark = '!' if kind == 'err' else str(idx)
        else:
            cls, mark = 'todo', str(idx)
        items.append(
            '<div class="rs-step %s"><span class="rs-step-num">%s</span>'
            '<span class="rs-step-lbl">%s</span></div>' % (cls, mark, html.escape(label))
        )
    steps_html = '<div class="rs-steps">%s</div>' % '<span class="rs-step-sep"></span>'.join(items)
    time_badge = ('<span class="rs-elapsed">%.1fs</span>' % elapsed) if elapsed is not None else ''
    pill = (
        '<div class="rs-status-pill rs-kind-%s">'
        '<span class="rs-dot%s" style="background:%s;box-shadow:0 0 8px %s;"></span>'
        '<span class="rs-status-txt">%s</span>%s</div>'
        % (kind, pulse, dot_color, dot_color, html.escape(text), time_badge)
    )
    return '<div class="rs-progress-bar">%s%s</div>' % (steps_html, pill)


def _log_html(lines):
    """渲染彩色高亮的终端日志(用 gr.HTML 保证 Gradio 6 流式刷新稳定)。"""
    if not lines:
        return (
            '<div id="rs-log-pre" class="empty">'
            '<span class="rs-log-ph">等待运行 · 上传协议表并点击「⚡ 生成 Wireshark Lua 插件」后，此处实时显示各阶段日志</span>'
            '</div>'
        )
    rendered = []
    for raw in lines:
        safe = html.escape(str(raw))
        low = raw.lower()
        if '[error]' in low or '[失败]' in raw or 'traceback' in low:
            cls = 'log-err'
        elif '[warn]' in low:
            cls = 'log-warn'
        elif '[autofix]' in low:
            cls = 'log-fix'
        elif '[完成]' in raw or raw.startswith(('已生成 Lua', '解析完成')):
            cls = 'log-ok'
        elif raw.startswith('$') or raw.startswith('正在'):
            cls = 'log-stage'
        else:
            cls = 'log-def'
        rendered.append('<div class="rs-log-line %s">%s</div>' % (cls, safe or '&nbsp;'))
    return '<div id="rs-log-pre">%s</div>' % ''.join(rendered)


def _onboarding_summary_html():
    """初始空态：3 步引导卡片，消除右侧大面积空白。"""
    return """
    <div class="rs-summary rs-empty-guide">
      <div class="rs-guide-title">快速开始 · 3 步拿到 Wireshark 解析插件</div>
      <div class="rs-guide-grid">
        <div class="rs-guide-item">
          <div class="rs-guide-n">01</div>
          <div class="rs-guide-b">
            <div class="rs-guide-h">上传协议表</div>
            <div class="rs-guide-p">支持任意排版 <code>.xlsx</code> / <code>.csv</code>，或已导出的 <code>.norm.json</code> 离线重生成</div>
          </div>
        </div>
        <div class="rs-guide-item">
          <div class="rs-guide-n">02</div>
          <div class="rs-guide-b">
            <div class="rs-guide-h">规范化与防错位校验</div>
            <div class="rs-guide-p">按 Sheet 拆分解析，自动修复偏移/块长、补全枚举位域、裁决 HEX/DEC 进制</div>
          </div>
        </div>
        <div class="rs-guide-item">
          <div class="rs-guide-n">03</div>
          <div class="rs-guide-b">
            <div class="rs-guide-h">下载即用 · 多雷达共存</div>
            <div class="rs-guide-p">放进 Wireshark 插件目录，自带完整帧头+包长识别与同端口链式分发</div>
          </div>
        </div>
      </div>
    </div>
    """


def _running_summary_html(filename, proto_name, mode_label):
    return (
        '<div class="rs-summary rs-run-card">'
        '<div class="rs-run-head">'
        '<span class="rs-spinner"></span>'
        '<span>正在处理 <strong>%s</strong></span>'
        '</div>'
        '<div class="rs-run-meta">'
        '<span class="rs-chip">协议名：%s</span>'
        '<span class="rs-chip">%s</span>'
        '<span class="rs-chip">校验护栏：已开启</span>'
        '</div>'
        '<div class="rs-run-tip">轻量模型解析较长协议表通常需要 15~60 秒，连接会自动保活，请勿关闭页面。</div>'
        '</div>'
        % (html.escape(filename), html.escape(proto_name), html.escape(mode_label))
    )


def _error_summary_html(msg):
    return (
        '<div class="rs-summary rs-err-card">'
        '<div class="rs-err-title">生成未完成</div>'
        '<div class="rs-err-msg">%s</div>'
        '<div class="rs-err-tip">可展开下方「运行日志」查看具体报错；若模型侧繁忙可重试，或在左侧「高级设置」切换自定义 API / 纯离线规则模式。</div>'
        '</div>' % html.escape(msg)
    )


def _result_summary_html(norm_doc, autofix_cnt, warn_cnt, elapsed):
    """根据落盘的 .norm.json 渲染结构化解析结果摘要卡片。"""
    packets = (norm_doc or {}).get('packets') or []
    total_fields = sum(len(p.get('fields') or []) for p in packets)
    proto = html.escape(str((norm_doc or {}).get('protocol') or 'RS-Lidar'))

    kpis = (
        '<div class="rs-kpi-row">'
        '<div class="rs-kpi"><div class="rs-kpi-v">%d</div><div class="rs-kpi-k">数据包</div></div>'
        '<div class="rs-kpi"><div class="rs-kpi-v">%d</div><div class="rs-kpi-k">解析字段</div></div>'
        '<div class="rs-kpi"><div class="rs-kpi-v rs-c-sky">%d</div><div class="rs-kpi-k">自动修复</div></div>'
        '<div class="rs-kpi"><div class="rs-kpi-v %s">%d</div><div class="rs-kpi-k">提醒项</div></div>'
        '<div class="rs-kpi"><div class="rs-kpi-v rs-c-teal">%.1fs</div><div class="rs-kpi-k">总耗时</div></div>'
        '</div>'
        % (len(packets), total_fields, autofix_cnt,
           'rs-c-amber' if warn_cnt else 'rs-c-green', warn_cnt, elapsed)
    )

    cards = []
    for p in packets:
        flds = p.get('fields') or []
        pname = html.escape(str(p.get('name') or 'Packet'))
        tlen = p.get('total_len') or 0
        port = p.get('default_port') or 0
        mg = p.get('magic')
        mg_txt = ('0x' + str(mg).upper()) if mg else '无固定帧头'
        port_txt = ('UDP %d' % port) if port else 'Decode As / 启发式'
        n_enum = sum(1 for f in flds if f.get('enum'))
        n_bits = sum(1 for f in flds if f.get('bits'))
        n_hex = sum(1 for f in flds if f.get('base') == 'hex')
        n_form = sum(1 for f in flds if f.get('formula'))
        cards.append(
            '<div class="rs-pkt-card">'
            '<div class="rs-pkt-top">'
            '<span class="rs-pkt-name">%s</span>'
            '<div class="rs-pkt-badges">'
            '<span class="rs-badge rs-b-len">%d B</span>'
            '<span class="rs-badge rs-b-port">%s</span>'
            '<span class="rs-badge rs-b-mg">%s</span>'
            '</div></div>'
            '<div class="rs-pkt-stats">'
            '<span>字段 <b>%d</b></span>'
            '<span>枚举 <b>%d</b></span>'
            '<span>位域 <b>%d</b></span>'
            '<span>公式 <b>%d</b></span>'
            '<span>HEX <b>%d</b></span>'
            '</div></div>'
            % (pname, tlen, html.escape(port_txt), html.escape(mg_txt),
               len(flds), n_enum, n_bits, n_form, n_hex)
        )

    return (
        '<div class="rs-summary rs-ok-card">'
        '<div class="rs-ok-head"><span class="rs-ok-dot">✓</span>'
        '<span><strong>%s</strong> 解析完成，插件已就绪</span></div>'
        '%s<div class="rs-pkt-list">%s</div></div>'
        % (proto, kpis, ''.join(cards))
    )


def on_file_change(file_obj, cur_name):
    """上传协议表后自动填充默认协议名，并在顶部给出文件就绪提示。"""
    src = _file_path(file_obj)
    if not src or not os.path.isfile(src):
        return cur_name, _stepper_html(0, '就绪 · 等待上传协议表', 'idle')
    suggested = _default_name(src)
    ext = os.path.splitext(src)[1].lower()
    kb = max(1, os.path.getsize(src) // 1024)
    if ext == '.json':
        hint = '已载入 %s (%d KB) · 规范化 JSON 将离线极速重生成' % (os.path.basename(src), kb)
    else:
        hint = '已载入 %s (%d KB) · 点击下方按钮开始生成' % (os.path.basename(src), kb)
    return suggested, _stepper_html(0, hint, 'idle')


def load_sample_xlsx():
    if not os.path.isfile(SAMPLE_XLSX):
        return gr.update(), gr.update(), gr.update(), _stepper_html(0, '未找到示例文件 Airy_MSOP_DIFOP.xlsx', 'err')
    return (
        SAMPLE_XLSX,
        'RS-Airy',
        'off',
        _stepper_html(0, '已载入示例 Airy_MSOP_DIFOP.xlsx（已切至离线规则模式，点击即可极速体验）', 'idle'),
    )


def load_sample_json():
    if not os.path.isfile(SAMPLE_JSON):
        return gr.update(), gr.update(), gr.update(), _stepper_html(0, '未找到示例文件 em4.norm.json', 'err')
    return (
        SAMPLE_JSON,
        'RS-EM4',
        'force',
        _stepper_html(0, '已载入示例 em4.norm.json（离线极速重生成，含位域/枚举/HEX自动修复）', 'idle'),
    )


def generate(file_obj, proto_name, export_norm, llm_mode, port_override, api_key, llm_model, llm_base):
    """生成器: 逐行 yield (进度条, 摘要卡片, 日志HTML, lua文件, norm文件, lua代码预览, json代码预览)。"""
    src = _file_path(file_obj)
    if not src or not os.path.isfile(src):
        yield (
            _stepper_html(1, '请先上传协议表文件', 'err'),
            _error_summary_html('未选择文件，请先在左侧上传 .xlsx / .csv / 规范化 .json 文件，或点击下方示例快速试用。'),
            _log_html(['[error] 未选择输入文件。']),
            None, None, '', '',
        )
        return

    if os.path.getsize(src) > _MAX_UPLOAD:
        yield (
            _stepper_html(1, '文件超出 8 MB 上限', 'err'),
            _error_summary_html('上传文件超过 8 MB 限制，请只保留 MSOP / DIFOP 协议 sheet 后重试。'),
            _log_html(['[error] 文件过大(>8MB)，已中止。']),
            None, None, '', '',
        )
        return

    name = (proto_name or '').strip() or _default_name(src)
    ext = os.path.splitext(src)[1].lower()
    mode = llm_mode or 'force'
    workdir = tempfile.mkdtemp(prefix='rsdiss_')
    out_lua = os.path.join(workdir, name + '.lua')
    # 始终落盘一份临时 norm.json 用于渲染右侧摘要卡片和 JSON 预览；仅勾选 export_norm 时暴露下载
    norm_path = os.path.join(workdir, name + '.norm.json')

    cmd = [sys.executable, '-u', GEN_SCRIPT, src,
           '--name', name, '-o', out_lua, '--llm', mode, '--norm-out', norm_path]
    port_txt = (port_override or '').strip()
    if port_txt and port_txt != '0':
        if not port_txt.isdigit() or not (1 <= int(port_txt) <= 65535):
            yield (
                _stepper_html(1, '端口参数无效', 'err'),
                _error_summary_html('UDP 端口须为 1~65535 的整数（默认留空或填 0 自动分配 6699/7788）。'),
                _log_html(['[error] 非法端口参数: %s' % port_txt]),
                None, None, '', '',
            )
            return
        cmd += ['--port', port_txt]

    env = dict(os.environ)
    if (api_key or '').strip():
        env['LIDAR_LLM_KEY'] = api_key.strip()
    if (llm_model or '').strip():
        env['LIDAR_LLM_MODEL'] = llm_model.strip()
    if (llm_base or '').strip():
        env['LIDAR_LLM_BASE'] = llm_base.strip()

    mode_label = (
        '规范化 JSON 离线重生成' if ext == '.json'
        else {'force': 'AI 规范化模式', 'auto': '自动回退模式', 'off': '纯离线规则模式'}.get(mode, mode)
    )

    t0 = time.monotonic()
    step = 1
    stage = '正在启动解析流程…'
    lines = ['$ 开始处理：%s（协议名：%s，%s）' % (os.path.basename(src), name, mode_label)]
    run_card = _running_summary_html(os.path.basename(src), name, mode_label)

    yield (
        _stepper_html(step, stage, 'run', 0.0),
        run_card,
        _log_html(lines),
        None, None, '', '',
    )

    proc = subprocess.Popen(
        cmd, cwd=HERE, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, encoding='utf-8', errors='replace', bufsize=1,
    )

    # 后台线程读取子进程日志，主循环每 2s 发心跳保活连接(防止 Render 反代静默断连)
    q = queue.Queue()

    def _pump():
        for raw in proc.stdout:
            q.put(raw.rstrip('\n'))
        q.put(None)

    threading.Thread(target=_pump, daemon=True).start()

    beats = 0
    done = False
    while not done:
        try:
            line = q.get(timeout=2)
        except queue.Empty:
            beats += 1
            dots = '.' * (beats % 4)
            base = stage[:-1] if stage.endswith('…') else stage
            yield (
                _stepper_html(step, '%s%s' % (base, dots), 'run', time.monotonic() - t0),
                run_card,
                _log_html(lines),
                None, None, '', '',
            )
            continue
        if line is None:
            done = True
            break
        if not line:
            continue
        lines.append(line)
        st_idx, st_txt = _stage_for(line)
        if st_idx is not None:
            step = max(step, st_idx)
            stage = st_txt
        yield (
            _stepper_html(step, stage, 'run', time.monotonic() - t0),
            run_card,
            _log_html(lines),
            None, None, '', '',
        )
    proc.wait()
    elapsed = time.monotonic() - t0

    if proc.returncode != 0 or not os.path.isfile(out_lua):
        lines.append('[失败] 进程退出码 %s，未生成 Lua 插件。' % proc.returncode)
        err_hint = next((l for l in reversed(lines) if '[error]' in l.lower() or '失败' in l or 'Error' in l),
                        '生成失败，请查看运行日志。')
        yield (
            _stepper_html(step, '生成失败', 'err', elapsed),
            _error_summary_html(err_hint),
            _log_html(lines),
            None, None, '', '',
        )
        return

    lines.append('[完成] 生成成功：%s（耗时 %.1fs）' % (os.path.basename(out_lua), elapsed))

    lua_code = ''
    try:
        with open(out_lua, encoding='utf-8') as f:
            lua_code = f.read()
    except OSError:
        pass

    norm_doc = None
    norm_code = ''
    if os.path.isfile(norm_path):
        try:
            with open(norm_path, encoding='utf-8') as f:
                norm_code = f.read()
            norm_doc = json.loads(norm_code)
        except Exception:
            pass

    autofix_cnt = sum(1 for l in lines if '[autofix]' in l.lower())
    warn_cnt = sum(1 for l in lines if '[warn]' in l.lower())
    summary_html = _result_summary_html(norm_doc, autofix_cnt, warn_cnt, elapsed)
    out_norm_dl = norm_path if (export_norm and os.path.isfile(norm_path)) else None

    yield (
        _stepper_html(5, '生成完成 ✓', 'ok', elapsed),
        summary_html,
        _log_html(lines),
        out_lua,
        out_norm_dl,
        lua_code,
        norm_code,
    )


_CSS = """
:root {--rs-accent:%(ACCENT)s; --rs-teal:%(TEAL)s; color-scheme: dark only;}
html, body, gradio-app, .gradio-container {
    color-scheme: dark only !important;
    background: radial-gradient(ellipse 80%% 40%% at 18%% -10%%, rgba(230,57,80,.14), transparent 60%%),
                radial-gradient(ellipse 60%% 35%% at 88%% 0%%, rgba(56,217,192,.08), transparent 55%%),
                %(BG)s !important;
    color: %(FG)s !important;}
gradio-app *, .gradio-container * {color-scheme: dark only;}

.gradio-container {
    max-width: 1440px !important; width: 96%% !important;
    margin: 0 auto !important; padding: 14px 20px 28px !important;
    font-family: 'Inter','Segoe UI','PingFang SC','Microsoft YaHei',sans-serif !important;}
footer {display: none !important;}

/* 全局组件暗色兜底(防止浏览器浅色主题渗白) */
gradio-app .block, gradio-app .form, gradio-app .wrap, gradio-app .container,
gradio-app .file-preview, gradio-app .file, gradio-app .head, gradio-app .empty,
gradio-app [class*="file"], gradio-app [class*="download"],
gradio-app [data-testid="block-info"],
.gradio-container .block, .gradio-container .form, .gradio-container .wrap,
.gradio-container .container, .gradio-container .file-preview, .gradio-container .file,
.gradio-container .head, .gradio-container .empty,
.gradio-container [class*="file"], .gradio-container [class*="download"],
.gradio-container [data-testid="block-info"] {
    background-color: %(CARD_HI)s !important;
    color: %(FG)s !important; border-color: %(BORDER)s !important;}
gradio-app a, .gradio-container a {color: %(TEAL)s !important;}

/* 顶部横幅 */
#rs-head {
    position: relative; overflow: hidden;
    background: linear-gradient(135deg, rgba(27,32,43,.95), rgba(20,24,33,.95)) !important;
    border: 1px solid %(BORDER)s !important; border-radius: 14px !important;
    padding: 14px 20px 12px !important; margin-bottom: 12px !important;
    box-shadow: 0 8px 28px rgba(0,0,0,.28);}
#rs-head::before {
    content: ""; position: absolute; left: 0; top: 0; right: 0; height: 2.5px;
    background: linear-gradient(90deg, %(ACCENT)s 0%%, #ff6b81 42%%, %(TEAL)s 100%%);}
#rs-head .block, #rs-head .prose {background: transparent !important; border: none !important; padding: 0 !important;}
.rs-hero {display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-wrap: wrap;}
.rs-brand-row {display: flex; align-items: center; gap: 10px;}
.rs-logo {
    display: inline-flex; align-items: center; justify-content: center;
    width: 34px; height: 34px; border-radius: 9px;
    background: linear-gradient(135deg, %(ACCENT)s, #b82238);
    color: #fff; font-weight: 900; font-size: 16px;
    box-shadow: 0 0 18px rgba(230,57,80,.42);}
.rs-title {font-size: 21px; font-weight: 800; letter-spacing: .4px; color: %(FG)s; margin: 0;}
.rs-title .rd {color: %(ACCENT)s;}
.rs-subtitle {font-size: 13px; color: %(SUBFG)s; margin-top: 4px;}
.rs-subtitle code {
    background: rgba(56,217,192,.1); color: %(TEAL)s; padding: 1px 6px;
    border-radius: 5px; border: 1px solid rgba(56,217,192,.25);
    font-family: 'JetBrains Mono','Consolas',monospace; font-size: 12px;}
.rs-pills {display: flex; flex-wrap: wrap; gap: 8px;}
.rs-pill {
    font-size: 12px; color: %(SUBFG)s; background: rgba(255,255,255,.035);
    border: 1px solid %(BORDER)s; border-radius: 999px; padding: 4px 11px;
    white-space: nowrap;}
.rs-pill b {color: %(FG)s; font-weight: 600;}

/* 主工作区两栏布局 */
#rs-main {gap: 16px !important; align-items: stretch !important;}
#rs-main > * {flex: 1 1 0 !important; min-width: 0 !important;}
@media (max-width: 920px) {
    #rs-main {flex-direction: column !important;}
}

/* 卡片 */
.rs-card {
    background: %(CARD)s !important; border: 1px solid %(BORDER)s !important;
    border-radius: 13px !important; padding: 15px 17px !important;
    box-shadow: 0 6px 24px rgba(0,0,0,.22);}
.rs-card > .block, .rs-card .form, .rs-card .container,
.rs-card [data-testid="block-info"] {
    background: transparent !important; background-color: transparent !important;
    border: none !important; box-shadow: none !important;}
.rs-sec-hdr {
    display: flex; align-items: center; justify-content: space-between;
    font-size: 12px; font-weight: 700; letter-spacing: .8px; text-transform: uppercase;
    color: %(SUBFG)s; padding-bottom: 8px; margin-bottom: 8px;
    border-bottom: 1px solid rgba(255,255,255,.06);}
.rs-sec-hdr .num {color: %(ACCENT)s; margin-right: 6px; font-family: 'JetBrains Mono',monospace;}

/* 输入框与上传框 */
.rs-card label, .rs-card label span {color: %(SUBFG)s !important; font-weight: 600 !important; font-size: 12.5px !important;}
input[type=text], input[type=password], textarea {
    background: %(CARD_HI)s !important; color: %(FG)s !important;
    border: 1px solid %(BORDER)s !important; border-radius: 9px !important;
    padding: 9px 12px !important; font-size: 13.5px !important;}
input[type=text]:focus, input[type=password]:focus, textarea:focus {
    border-color: %(ACCENT)s !important;
    box-shadow: 0 0 0 2.5px rgba(230,57,80,.22) !important;}
.rs-card ::placeholder {color: %(MUTED)s !important;}

/* 上传区全宽紧凑虚线框(修复空态被压缩成窄条的问题) */
#rs-upload {width: 100%% !important;}
#rs-upload > div, #rs-upload .file-container, #rs-upload .upload-container {
    width: 100%% !important; box-sizing: border-box !important;}
#rs-upload .wrap, #rs-upload .upload-container, #rs-upload .file-drop, #rs-upload button.upload-button {
    width: 100%% !important; max-width: 100%% !important;
    background: rgba(35,41,56,.65) !important;
    border: 1.5px dashed #3d465e !important; border-radius: 10px !important;
    min-height: 112px !important; max-height: 132px !important;
    display: flex !important; flex-direction: column !important;
    align-items: center !important; justify-content: center !important;
    transition: border-color .18s, background .18s;}
#rs-upload .wrap:hover, #rs-upload .upload-container:hover, #rs-upload button.upload-button:hover {
    border-color: %(ACCENT)s !important; background: rgba(230,57,80,.06) !important;}
#rs-upload .file-preview {
    width: 100%% !important; background: %(CARD_HI)s !important;
    border: 1px solid %(BORDER)s !important; border-radius: 9px !important;}

/* 示例试用按钮行 */
#rs-sample-row {
    gap: 8px !important; align-items: center !important; margin: 2px 0 4px !important;
    background: transparent !important; border: none !important;}
#rs-sample-lbl-wrap, #rs-sample-lbl-wrap .block, #rs-sample-lbl-wrap .prose {
    flex: 0 0 auto !important; width: auto !important; min-width: 0 !important;
    background: transparent !important; border: none !important; padding: 0 !important;
    box-shadow: none !important;}
.rs-sample-lbl {font-size: 12px; color: %(MUTED)s; white-space: nowrap; padding-right: 2px;}
.rs-demo-btn {
    background: rgba(56,217,192,.08) !important; color: %(TEAL)s !important;
    border: 1px solid rgba(56,217,192,.28) !important; border-radius: 8px !important;
    font-size: 12px !important; font-weight: 600 !important; padding: 5px 10px !important;
    min-height: 30px !important; transition: all .16s ease !important;}
.rs-demo-btn:hover {
    background: rgba(56,217,192,.16) !important; border-color: %(TEAL)s !important;}

/* 复选框(严禁覆盖 input 自身 16x16 尺寸) */
input[type=checkbox] {
    accent-color: %(TEAL)s !important;
    flex: 0 0 16px !important; width: 16px !important; height: 16px !important;
    min-width: 16px !important; min-height: 16px !important;
    -webkit-appearance: none !important; appearance: none !important; cursor: pointer !important;
    background: %(CARD_HI)s !important; border: 1.5px solid #475069 !important;
    border-radius: 4px !important; position: relative !important; vertical-align: middle !important;}
input[type=checkbox]:checked {background: %(TEAL)s !important; border-color: %(TEAL)s !important;}
input[type=checkbox]:checked::after {
    content: '' !important; position: absolute !important; left: 50%% !important; top: 45%% !important;
    width: 4px !important; height: 8px !important; border: solid #0f141a !important;
    border-width: 0 2px 2px 0 !important; transform: translate(-50%%,-50%%) rotate(45deg) !important;
    box-sizing: content-box !important;}
#rs-chk, #rs-chk .wrap, #rs-chk label {overflow: visible !important; height: auto !important; min-height: 0 !important;}
#rs-chk label {display: flex !important; align-items: center !important; gap: 8px !important; line-height: 1.4 !important;}

/* 折叠面板 (高级设置 & Wireshark 指南) */
.rs-acc {
    background: rgba(18,21,28,.55) !important; border: 1px solid %(BORDER)s !important;
    border-radius: 10px !important; margin-top: 6px !important; overflow: hidden !important;}
.rs-acc > button, .rs-acc .label-wrap {
    background: transparent !important; color: %(SUBFG)s !important;
    font-size: 12.5px !important; font-weight: 600 !important; padding: 9px 12px !important;}
.rs-acc > button:hover {color: %(FG)s !important;}
.rs-acc .block, .rs-acc .form {background: transparent !important; border: none !important;}
.rs-acc input[type=radio] {accent-color: %(ACCENT)s !important;}

/* 主按钮 */
#rs-gen {
    background: linear-gradient(135deg, %(ACCENT)s, #c92840) !important; color: #fff !important;
    border: none !important; border-radius: 10px !important; font-weight: 700 !important;
    font-size: 15px !important; letter-spacing: .3px !important;
    padding: 13px 0 !important; margin-top: 10px !important;
    box-shadow: 0 6px 20px rgba(230,57,80,.35) !important;
    transition: transform .12s ease, box-shadow .16s ease, filter .16s ease !important;}
#rs-gen:hover {
    filter: brightness(1.08); transform: translateY(-1px);
    box-shadow: 0 8px 26px rgba(230,57,80,.48) !important;}
#rs-gen:active {transform: translateY(0);}

/* 右侧摘要卡片 */
.rs-summary {
    border-radius: 11px; padding: 14px 16px; margin-bottom: 12px;
    border: 1px solid %(BORDER)s; background: rgba(18,21,28,.6);}
.rs-guide-title {font-size: 13px; font-weight: 700; color: %(FG)s; margin-bottom: 12px;}
.rs-guide-grid {display: flex; flex-direction: column; gap: 10px;}
.rs-guide-item {
    display: flex; gap: 12px; align-items: flex-start;
    background: rgba(35,41,56,.45); border: 1px solid rgba(255,255,255,.05);
    border-radius: 9px; padding: 10px 12px;}
.rs-guide-n {
    font-family: 'JetBrains Mono',monospace; font-size: 12px; font-weight: 800;
    color: %(ACCENT)s; background: rgba(230,57,80,.13); border: 1px solid rgba(230,57,80,.28);
    border-radius: 7px; padding: 3px 7px; flex: 0 0 auto;}
.rs-guide-h {font-size: 13px; font-weight: 700; color: %(FG)s; margin-bottom: 2px;}
.rs-guide-p {font-size: 12px; color: %(SUBFG)s; line-height: 1.5;}
.rs-guide-p code {
    color: %(TEAL)s; background: rgba(56,217,192,.1); padding: 0 5px; border-radius: 4px;
    font-family: 'JetBrains Mono',monospace; font-size: 11.5px;}

/* 运行中卡片 */
.rs-run-card {border-color: rgba(230,57,80,.35); background: rgba(230,57,80,.06);}
.rs-run-head {display: flex; align-items: center; gap: 10px; font-size: 13.5px; color: %(FG)s; margin-bottom: 10px;}
.rs-spinner {
    width: 14px; height: 14px; border-radius: 50%%;
    border: 2px solid rgba(230,57,80,.25); border-top-color: %(ACCENT)s;
    display: inline-block; animation: rs-spin .85s linear infinite;}
@keyframes rs-spin {to {transform: rotate(360deg);}}
.rs-run-meta {display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 8px;}
.rs-chip {
    font-size: 11.5px; color: %(SUBFG)s; background: %(CARD_HI)s;
    border: 1px solid %(BORDER)s; border-radius: 6px; padding: 3px 8px;}
.rs-run-tip {font-size: 12px; color: %(MUTED)s;}

/* 错误卡片 */
.rs-err-card {border-color: rgba(255,82,105,.45); background: rgba(230,57,80,.09);}
.rs-err-title {font-size: 13.5px; font-weight: 700; color: %(ACCENT_ACT)s; margin-bottom: 6px;}
.rs-err-msg {
    font-size: 12.5px; color: %(FG)s; font-family: 'JetBrains Mono',monospace;
    background: rgba(0,0,0,.25); border-radius: 7px; padding: 8px 10px; margin-bottom: 8px;
    word-break: break-word;}
.rs-err-tip {font-size: 12px; color: %(SUBFG)s; line-height: 1.5;}

/* 成功结果卡片 */
.rs-ok-card {border-color: rgba(74,222,128,.32); background: rgba(18,21,28,.75);}
.rs-ok-head {display: flex; align-items: center; gap: 8px; font-size: 13.5px; color: %(FG)s; margin-bottom: 12px;}
.rs-ok-dot {
    display: inline-flex; align-items: center; justify-content: center;
    width: 20px; height: 20px; border-radius: 50%%;
    background: rgba(74,222,128,.16); color: %(GREEN)s; font-weight: 800; font-size: 12px;}
.rs-kpi-row {display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; margin-bottom: 12px;}
@media (max-width: 640px) {.rs-kpi-row {grid-template-columns: repeat(3, 1fr);}}
.rs-kpi {
    background: %(CARD_HI)s; border: 1px solid %(BORDER)s; border-radius: 8px;
    padding: 8px 6px; text-align: center;}
.rs-kpi-v {font-size: 16px; font-weight: 800; color: %(FG)s; font-family: 'JetBrains Mono',monospace;}
.rs-kpi-k {font-size: 11px; color: %(MUTED)s; margin-top: 2px;}
.rs-c-sky {color: %(SKY)s !important;}
.rs-c-amber {color: %(AMBER)s !important;}
.rs-c-green {color: %(GREEN)s !important;}
.rs-c-teal {color: %(TEAL)s !important;}

.rs-pkt-list {display: flex; flex-direction: column; gap: 8px; max-height: 220px; overflow-y: auto;}
.rs-pkt-card {
    background: rgba(35,41,56,.65); border: 1px solid %(BORDER)s;
    border-radius: 9px; padding: 9px 12px;}
.rs-pkt-top {display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; margin-bottom: 6px;}
.rs-pkt-name {font-size: 13px; font-weight: 700; color: %(FG)s; font-family: 'JetBrains Mono',monospace;}
.rs-pkt-badges {display: flex; gap: 6px; flex-wrap: wrap;}
.rs-badge {
    font-size: 11px; font-family: 'JetBrains Mono',monospace; padding: 2px 7px;
    border-radius: 5px; border: 1px solid transparent;}
.rs-b-len {background: rgba(56,189,248,.12); color: %(SKY)s; border-color: rgba(56,189,248,.28);}
.rs-b-port {background: rgba(56,217,192,.12); color: %(TEAL)s; border-color: rgba(56,217,192,.28);}
.rs-b-mg {background: rgba(230,57,80,.13); color: #ff7b8d; border-color: rgba(230,57,80,.28);}
.rs-pkt-stats {display: flex; gap: 12px; flex-wrap: wrap; font-size: 11.5px; color: %(SUBFG)s;}
.rs-pkt-stats b {color: %(FG)s; font-family: 'JetBrains Mono',monospace; font-weight: 600;}

/* 下载文件框纵向全宽排版(避免长文件名如 RS-Helios.norm.json 被截断) */
#rs-dl-col {gap: 8px !important; background: transparent !important; border: none !important;}
#rs-dl-col > div {min-height: 0 !important;}
#rs-dl-col .file-preview, #rs-dl-col .wrap, #rs-dl-col .empty, #rs-dl-col .file-preview-holder {
    min-height: 52px !important; max-height: 82px !important;
    height: auto !important; padding: 6px 10px !important;
    border-radius: 9px !important;
    background: %(CARD_HI)s !important; border: 1px solid %(BORDER)s !important;}

/* 代码预览区固定高度内部滚动，避免数百行 Lua 把整页拉长至数千像素 */
#rs-tabs .cm-editor {
    max-height: 440px !important; border-radius: 9px !important;
    border: 1px solid %(BORDER)s !important; background: %(LOG_BG)s !important;}
#rs-tabs .cm-scroller {max-height: 440px !important; overflow: auto !important;}
#rs-tabs .cm-gutters {background: #141821 !important; border-right: 1px solid %(BORDER)s !important;}

/* 4 阶段进度条 */
#rs-progress-wrap {margin: 14px 0 8px !important; background: transparent !important; border: none !important; padding: 0 !important;}
.rs-progress-bar {
    display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
    background: %(CARD)s; border: 1px solid %(BORDER)s; border-radius: 11px; padding: 10px 16px;}
.rs-steps {display: flex; align-items: center; gap: 8px; flex-wrap: wrap;}
.rs-step {display: flex; align-items: center; gap: 6px; font-size: 12.5px;}
.rs-step-num {
    display: inline-flex; align-items: center; justify-content: center;
    width: 21px; height: 21px; border-radius: 50%%;
    font-size: 11px; font-weight: 700; font-family: 'JetBrains Mono',monospace;}
.rs-step.todo .rs-step-num {background: %(CARD_HI)s; color: %(MUTED)s; border: 1px solid %(BORDER)s;}
.rs-step.todo .rs-step-lbl {color: %(MUTED)s;}
.rs-step.active .rs-step-num {background: %(ACCENT)s; color: #fff; box-shadow: 0 0 10px rgba(230,57,80,.45);}
.rs-step.active .rs-step-lbl {color: %(FG)s; font-weight: 600;}
.rs-step.done .rs-step-num {background: rgba(74,222,128,.18); color: %(GREEN)s; border: 1px solid rgba(74,222,128,.4);}
.rs-step.done .rs-step-lbl {color: %(SUBFG)s;}
.rs-step.err .rs-step-num {background: rgba(255,82,105,.22); color: %(ACCENT_ACT)s; border: 1px solid %(ACCENT_ACT)s;}
.rs-step.err .rs-step-lbl {color: %(ACCENT_ACT)s; font-weight: 600;}
.rs-step-sep {width: 18px; height: 1px; background: %(BORDER)s;}

.rs-status-pill {
    display: inline-flex; align-items: center; gap: 8px;
    background: %(CARD_HI)s; border: 1px solid %(BORDER)s; border-radius: 999px;
    padding: 5px 12px; font-size: 12.5px; color: %(FG)s;}
.rs-dot {width: 8px; height: 8px; border-radius: 50%%; display: inline-block; flex: 0 0 auto;}
.rs-pulse {animation: rs-blink 1.2s ease-in-out infinite;}
@keyframes rs-blink {0%%,100%% {opacity: 1;} 50%% {opacity: .35;}}
.rs-elapsed {
    font-family: 'JetBrains Mono',monospace; font-size: 11.5px; color: %(TEAL)s;
    background: rgba(56,217,192,.1); border-radius: 5px; padding: 1px 6px;}

/* 底部 Tabs (日志 / Lua 预览 / JSON 预览) */
#rs-tabs {
    background: %(CARD)s !important; border: 1px solid %(BORDER)s !important;
    border-radius: 13px !important; padding: 10px 14px 14px !important;}
#rs-tabs .tab-nav {border-bottom: 1px solid %(BORDER)s !important; margin-bottom: 10px !important;}
#rs-tabs .tab-nav button {
    background: transparent !important; color: %(SUBFG)s !important;
    border: none !important; outline: none !important; box-shadow: none !important;
    font-weight: 600 !important; font-size: 13px !important;
    padding: 8px 14px !important; border-bottom: 2px solid transparent !important;}
#rs-tabs .tab-nav button.selected, #rs-tabs .tab-nav button[aria-selected="true"] {
    color: %(FG)s !important; border-bottom: 2px solid %(ACCENT)s !important;
    outline: none !important; box-shadow: none !important;}

/* 彩色终端日志 */
#rs-log, #rs-log .block {background: transparent !important; border: none !important; padding: 0 !important;}
#rs-log-pre {
    min-height: 240px; max-height: 440px; overflow-y: auto;
    background: %(LOG_BG)s; color: %(LOG_FG)s;
    font-family: 'JetBrains Mono','Consolas','DejaVu Sans Mono',monospace;
    font-size: 12.5px; line-height: 1.55;
    border: 1px solid %(BORDER)s; border-radius: 9px; padding: 12px 14px;}
#rs-log-pre.empty {
    display: flex; align-items: center; justify-content: center; text-align: center;}
.rs-log-ph {
    color: %(MUTED)s; font-family: 'Inter','Segoe UI','PingFang SC',sans-serif; font-size: 13px;}
.rs-log-line {white-space: pre-wrap; word-break: break-word;}
.log-err {color: %(ACCENT_ACT)s; font-weight: 600;}
.log-warn {color: %(AMBER)s;}
.log-fix {color: %(SKY)s;}
.log-ok {color: %(GREEN)s; font-weight: 600;}
.log-stage {color: %(FG)s; font-weight: 600;}
.log-def {color: %(LOG_FG)s;}

/* Wireshark 安装速查 */
.rs-ws-guide {font-size: 12.5px; color: %(SUBFG)s; line-height: 1.7; padding: 4px 4px 2px;}
.rs-ws-guide ol {margin: 0; padding-left: 18px;}
.rs-ws-guide code {
    color: %(TEAL)s; background: rgba(56,217,192,.1); padding: 1px 5px;
    border-radius: 4px; font-family: 'JetBrains Mono',monospace; font-size: 11.5px;}
""" % dict(
    BG=BG, BG2=BG2, CARD=CARD, CARD_HI=CARD_HI, ACCENT=ACCENT,
    ACCENT_ACT=ACCENT_ACT, TEAL=TEAL, SKY=SKY, AMBER=AMBER, GREEN=GREEN,
    FG=FG, SUBFG=SUBFG, MUTED=MUTED, BORDER=BORDER, LOG_BG=LOG_BG, LOG_FG=LOG_FG,
)


def _make_theme():
    # 锁死 light 与 dark 变体一致，避免在浅色系统主题下界面变白。
    return gr.themes.Base(primary_hue='red', neutral_hue='slate').set(
        body_background_fill=BG, body_background_fill_dark=BG,
        block_background_fill=CARD, block_background_fill_dark=CARD,
        block_border_color=BORDER, block_border_color_dark=BORDER,
        body_text_color=FG, body_text_color_dark=FG,
        input_background_fill=CARD_HI, input_background_fill_dark=CARD_HI,
        background_fill_primary=BG, background_fill_primary_dark=BG,
        background_fill_secondary=CARD, background_fill_secondary_dark=CARD,
        border_color_primary=BORDER, border_color_primary_dark=BORDER,
    )


def build_ui():
    with gr.Blocks(title='RSLidar Dissector Forge · 雷达协议 Lua 生成器') as demo:
        # ---- 顶部横幅 ----
        with gr.Column(elem_id='rs-head'):
            gr.HTML(
                '<div class="rs-hero">'
                '<div>'
                '<div class="rs-brand-row">'
                '<span class="rs-logo">◤</span>'
                '<h1 class="rs-title"><span class="rd">RSLIDAR</span> DISSECTOR FORGE</h1>'
                '</div>'
                '<div class="rs-subtitle">上传速腾雷达协议表（MSOP / DIFOP）一键生成 Wireshark 中文解析插件 · '
                '支持 <code>.xlsx</code> <code>.csv</code> <code>.norm.json</code></div>'
                '</div>'
                '<div class="rs-pills">'
                '<span class="rs-pill"><b>AI 规范化</b> + 确定性生成</span>'
                '<span class="rs-pill"><b>防错位</b> 偏移/块长自愈</span>'
                '<span class="rs-pill"><b>HEX / DEC</b> 智能裁决</span>'
                '<span class="rs-pill"><b>多雷达</b> 同端口共存</span>'
                '</div>'
                '</div>'
            )

        # ---- 主工作区(左:输入与参数 / 右:摘要与下载) ----
        with gr.Row(equal_height=True, elem_id='rs-main'):
            with gr.Column(scale=5, elem_classes='rs-card', elem_id='rs-left'):
                gr.HTML('<div class="rs-sec-hdr"><span><span class="num">01</span>输入协议表与参数</span><span>最大 8 MB</span></div>')
                f_in = gr.File(
                    label='协议表文件（拖放或点击上传）',
                    file_types=['.xlsx', '.csv', '.json'],
                    height=124,
                    elem_id='rs-upload',
                )
                has_xlsx = os.path.isfile(SAMPLE_XLSX)
                has_json = os.path.isfile(SAMPLE_JSON)
                btn_demo_xlsx = None
                btn_demo_json = None
                if has_xlsx or has_json:
                    with gr.Row(elem_id='rs-sample-row'):
                        gr.HTML('<span class="rs-sample-lbl">快速试用：</span>', elem_id='rs-sample-lbl-wrap')
                        if has_xlsx:
                            btn_demo_xlsx = gr.Button('📄 Airy 示例表 (.xlsx)', size='sm', elem_classes='rs-demo-btn')
                        if has_json:
                            btn_demo_json = gr.Button('⚡ EM4 极速体验 (.json)', size='sm', elem_classes='rs-demo-btn')

                t_name = gr.Textbox(
                    label='协议名（可选）',
                    placeholder='上传后自动提取；建议填 RS-型号，如 RS-Helios / RS-EM4',
                )
                c_norm = gr.Checkbox(
                    label='同时提供规范化 JSON (.norm.json) 下载（便于人工核对、微调字段后离线重生成）',
                    value=True,
                    elem_id='rs-chk',
                )

                with gr.Accordion('⚙ 高级设置 · 解析模式 / 自定义模型 API / 端口覆盖', open=False, elem_classes='rs-acc'):
                    r_mode = gr.Radio(
                        choices=_LLM_MODE_CHOICES,
                        value='force',
                        label='表格解析策略',
                    )
                    t_port = gr.Textbox(
                        label='单包 UDP 端口覆盖（可选）',
                        placeholder='留空或填 0：按包名自动分配 MSOP=6699 / DIFOP=7788',
                    )
                    with gr.Row():
                        t_key = gr.Textbox(
                            label='自定义 API Key（可选，不留存）',
                            type='password',
                            placeholder='留空使用服务端内置 Key',
                        )
                        t_model = gr.Textbox(
                            label='自定义模型名（可选）',
                            placeholder='默认 glm-4.7-flash',
                        )
                    t_base = gr.Textbox(
                        label='自定义 Base URL（OpenAI 兼容，可选）',
                        placeholder='默认 https://open.bigmodel.cn/api/paas/v4',
                    )

                btn_gen = gr.Button('⚡ 生成 Wireshark Lua 插件', variant='primary', elem_id='rs-gen')

            with gr.Column(scale=5, elem_classes='rs-card', elem_id='rs-right'):
                gr.HTML('<div class="rs-sec-hdr"><span><span class="num">02</span>解析摘要与产物下载</span><span>UTF-8 · 即装即用</span></div>')
                summary = gr.HTML(_onboarding_summary_html())
                with gr.Column(elem_id='rs-dl-col'):
                    out_lua = gr.File(label='生成的 Lua 插件 (.lua)', height=64)
                    out_norm = gr.File(label='规范化 JSON (.norm.json)', height=64)

                with gr.Accordion('💡 如何装进 Wireshark（2 分钟生效）', open=False, elem_classes='rs-acc'):
                    gr.HTML(
                        '<div class="rs-ws-guide"><ol>'
                        '<li>打开 Wireshark 菜单 <code>Help → About Wireshark → Folders</code>，打开 <code>Personal Lua Plugins</code> 目录；</li>'
                        '<li>把下载的 <code>.lua</code> 复制进去（多款速腾雷达插件可直接放在一起共存）；</li>'
                        '<li>点击 <code>Analyze → Reload Lua Plugins</code>，打开雷达 pcap 即可看到中文字段树（非默认端口也会按帧头自动识别，必要时可右键 <code>Decode As...</code>）。</li>'
                        '</ol></div>'
                    )

        # ---- 4 阶段进度条 ----
        progress_bar = gr.HTML(_stepper_html(), elem_id='rs-progress-wrap')

        # ---- 底部标签页：彩色终端日志 / Lua 预览 / JSON 预览 ----
        with gr.Tabs(elem_id='rs-tabs'):
            with gr.Tab('📟 运行日志'):
                log = gr.HTML(_log_html([]), elem_id='rs-log')
            with gr.Tab('📄 Lua 插件预览'):
                code_lua = gr.Code(
                    value='',
                    language=None,
                    interactive=False,
                    lines=18,
                    max_lines=28,
                    show_label=False,
                )
            with gr.Tab('🧩 规范化 JSON 预览'):
                code_json = gr.Code(
                    value='',
                    language='json',
                    interactive=False,
                    lines=18,
                    max_lines=28,
                    show_label=False,
                )

        # ---- 交互事件绑定 ----
        f_in.change(on_file_change, inputs=[f_in, t_name], outputs=[t_name, progress_bar], show_progress='hidden')
        if btn_demo_xlsx is not None:
            btn_demo_xlsx.click(load_sample_xlsx, outputs=[f_in, t_name, r_mode, progress_bar], show_progress='hidden')
        if btn_demo_json is not None:
            btn_demo_json.click(load_sample_json, outputs=[f_in, t_name, r_mode, progress_bar], show_progress='hidden')

        btn_gen.click(
            generate,
            inputs=[f_in, t_name, c_norm, r_mode, t_port, t_key, t_model, t_base],
            outputs=[progress_bar, summary, log, out_lua, out_norm, code_lua, code_json],
            show_progress='minimal',
        )
    return demo


if __name__ == '__main__':
    if not os.path.isfile(GEN_SCRIPT):
        print('找不到 gen_lidar_lua.py，请与本文件放在同一目录。')
        sys.exit(1)
    port = int(os.environ.get('PORT', '7890'))
    print('正在启动服务，绑定端口 %d …' % port, flush=True)

    # 用 FastAPI + uvicorn 显式启动(Render 60s 端口探测要求) + 显式传 theme/css + ssr_mode=False
    import uvicorn
    from fastapi import FastAPI

    fastapi_app = FastAPI()
    demo = build_ui().queue(max_size=16)
    app_mounted = gr.mount_gradio_app(
        fastapi_app, demo, path='/',
        theme=_make_theme(), css=_CSS, ssr_mode=False,
        head='<meta name="color-scheme" content="dark">'
             '<style>:root{color-scheme:dark only}</style>',
    )
    uvicorn.run(app_mounted, host='0.0.0.0', port=port)
