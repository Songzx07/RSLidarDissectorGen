#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RSLidarDissectorGen · Web 版 (Gradio)
======================================

面向多人、跨设备的浏览器访问入口。本文件只是一层 Web 包装，不改动任何生成
逻辑：它通过 subprocess 流式调用同目录下的 gen_lidar_lua.py，等价于命令行执行，
并把日志逐行、按阶段实时推送到浏览器(与桌面 GUI 的进度体验一致)。

部署到 Render.com:
  1. 把本仓库推到 GitHub。
  2. Render → New Web Service → 连接仓库；Build: pip install -r requirements.txt；
     Start: python app.py；Instance: Free。
  3. environment variables 可留空(用代码内置 key)；如需覆盖填 LIDAR_LLM_KEY 等。

本地运行:  python3 app.py   然后浏览器打开终端提示的地址。
"""
import os
import sys
import queue
import threading
import tempfile
import subprocess

# 关闭 Gradio 启动时的联网统计/版本检查，避免在 Render 等环境因外网请求
# 阻塞而拖慢端口绑定(导致 Render 端口扫描超时)。必须在导入 gradio 前设置。
os.environ.setdefault('GRADIO_ANALYTICS_ENABLED', 'False')
os.environ.setdefault('HF_HUB_OFFLINE', '1')

import gradio as gr

HERE = os.path.dirname(os.path.abspath(__file__))
GEN_SCRIPT = os.path.join(HERE, 'gen_lidar_lua.py')

# 单次任务上限，避免有人上传超大文件拖垮免费实例(单位: 字节)。
_MAX_UPLOAD = 8 * 1024 * 1024

# ---- 与桌面 GUI 一致的 Cyber Noir · 红黑霓虹配色 --------------------------
BG = '#1b1d23'       # 石墨主背景
BG2 = '#22252d'      # 次级背景/头部
CARD = '#262932'     # 卡片面
CARD_HI = '#2f333d'  # 输入底
ACCENT = '#e0384f'   # 霓虹红主色
ACCENT_ACT = '#ff5068'
TEAL = '#3fc8c0'     # 青蓝辅助色
FG = '#e8eaed'       # 主文字
SUBFG = '#a2a7b2'    # 次级文字
MUTED = '#6b7080'    # 占位/弱文字
BORDER = '#353945'
LOG_BG = '#171a20'
LOG_FG = '#cdd2db'


def _default_name(path):
    base = os.path.splitext(os.path.basename(path))[0]
    return 'RS-' + base.split('_')[0].split(' ')[0]


def _stage_for(line):
    """从日志关键字推断当前阶段(与 GUI 的 _stage_for 保持同一套措辞)。"""
    low = line.lower()
    if '429' in line or 'rate limit' in low or '正忙' in line or '重试' in line:
        return 'AI 服务器有点忙，正在自动重试…'
    if 'ai 已返回' in low:
        return 'AI 已返回，正在整理…'
    if '正在等待 ai' in low or '等待 ai' in low:
        return '正在等待 AI 分析…'
    if '正在连接 ai' in low:
        return '正在连接 AI…'
    if '读懂协议表' in line:
        return '正在用 AI 读懂协议表…'
    if '整理 ai 返回' in low:
        return '正在整理字段…'
    if '检查并修正字段边界' in line or '[autofix]' in low:
        return '正在检查字段边界…'
    if '核对字段' in line or '[warn]' in low:
        return '正在核对字段…'
    if '正在生成 lua' in low:
        return '正在生成 Lua 插件…'
    if line.startswith('已生成 Lua 插件'):
        return '完成 ✓'
    return None


def _status_html(text, kind='run'):
    """右上角状态胶囊: 灰=就绪 红=运行 绿=完成 亮红=失败。"""
    color = {'idle': MUTED, 'run': ACCENT, 'ok': '#4ade80',
             'err': ACCENT_ACT}.get(kind, ACCENT)
    dot = ('<span style="display:inline-block;width:9px;height:9px;'
           'border-radius:50%%;background:%s;margin-right:8px;'
           'box-shadow:0 0 8px %s;"></span>') % (color, color)
    return ('<div class="rs-status">%s<span style="color:%s">%s</span></div>'
            % (dot, FG, text))


def _log_html(text):
    """把日志文本渲染成可见的滚动 <pre>。改用 HTML 输出而非只读 Textbox：
    Gradio 6 的只读(disabled)Textbox 在流式更新下文字不渲染，而 gr.HTML
    在同一 yield 里已被证明可正常刷新(状态胶囊即如此)。"""
    safe = (str(text or '')
            .replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;'))
    if safe:
        return '<pre id="rs-log-pre">%s</pre>' % safe
    # 空态：居中、弱化的占位提示，避免顶部孤零零一行显得临时。
    return ('<pre id="rs-log-pre" class="empty">'
            '<span class="rs-log-ph">等待运行 · 点击「⚡ 生成 Lua」后这里逐行显示进度</span>'
            '</pre>')


def generate(file_obj, proto_name, export_norm):
    """生成器: 逐行 yield (状态HTML, 日志文本, lua文件, norm文件)。"""
    if file_obj is None:
        yield _status_html('未选择文件', 'err'), _log_html('请先上传协议表文件(.xlsx / .csv / .json)。'), None, None
        return

    src = file_obj.name
    if os.path.getsize(src) > _MAX_UPLOAD:
        yield _status_html('文件过大', 'err'), _log_html('文件过大(>8MB)，请精简后再试。'), None, None
        return

    name = (proto_name or '').strip() or _default_name(src)
    workdir = tempfile.mkdtemp(prefix='rsdiss_')
    out_lua = os.path.join(workdir, name + '.lua')
    norm_out = os.path.join(workdir, name + '.norm.json') if export_norm else None

    cmd = [sys.executable, '-u', GEN_SCRIPT, src,
           '--name', name, '-o', out_lua, '--llm', 'force']
    if norm_out:
        cmd += ['--norm-out', norm_out]

    lines = []
    stage = '启动中…'
    yield _status_html(stage, 'run'), _log_html('$ 启动生成任务…\n'), None, None

    proc = subprocess.Popen(cmd, cwd=HERE, env=dict(os.environ),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, encoding='utf-8', errors='replace',
                            bufsize=1)

    # 后台线程把子进程输出灌进队列，主循环即使无新日志也定期发送心跳，
    # 避免 LLM 等待期(数十秒静默)导致代理/浏览器判定连接超时而中断。
    q = queue.Queue()

    def _pump():
        for raw in proc.stdout:
            q.put(raw.rstrip('\n'))
        q.put(None)  # 结束哨兵

    threading.Thread(target=_pump, daemon=True).start()

    beats = 0
    done = False
    while not done:
        try:
            line = q.get(timeout=2)
        except queue.Empty:
            # 心跳: 每 2s 发一次以保活连接; 状态用滚动省略号，不污染日志区，
            # 避免生硬的秒数跳动。
            beats += 1
            dots = '.' * (beats % 4)
            base = stage[:-1] if stage.endswith('…') else stage
            yield (_status_html('%s%s' % (base, dots), 'run'),
                   _log_html('\n'.join(lines)), None, None)
            continue
        if line is None:
            done = True
            break
        if not line:
            continue
        lines.append(line)
        st = _stage_for(line)
        if st:
            stage = st
        yield _status_html(stage, 'run'), _log_html('\n'.join(lines)), None, None
    proc.wait()

    if proc.returncode != 0 or not os.path.isfile(out_lua):
        lines.append('')
        lines.append('[失败] 进程退出码 %s，未生成 lua。' % proc.returncode)
        yield _status_html('失败', 'err'), _log_html('\n'.join(lines)), None, None
        return

    lines.append('')
    lines.append('[完成] 生成成功：%s' % os.path.basename(out_lua))
    nf = norm_out if norm_out and os.path.isfile(norm_out) else None
    yield _status_html('完成 ✓', 'ok'), _log_html('\n'.join(lines)), out_lua, nf


_CSS = """
:root {--rs-accent:%(ACCENT)s; --rs-teal:%(TEAL)s; color-scheme: dark only;}
/* 从最外层锁定深色: html/body/gradio-app 都可能跟随系统浅色主题变白，
   必须在这几层显式设 color-scheme 与背景，才能彻底压制。 */
html, body, gradio-app, .gradio-container {
    color-scheme: dark only !important;
    background:%(BG)s !important; background-color:%(BG)s !important;}
/* 全局兜底: 强制暗底暗字，避免任何组件跟随浏览器/系统主题色而变白。 */
gradio-app *, .gradio-container * {color-scheme: dark only;}
gradio-app .block, gradio-app .form, gradio-app .wrap,
gradio-app .container, gradio-app .file-preview, gradio-app .file,
gradio-app .head, gradio-app .empty,
gradio-app [class*="file"], gradio-app [class*="download"],
gradio-app [data-testid="block-info"],
.gradio-container .block, .gradio-container .form,
.gradio-container .wrap, .gradio-container .container,
.gradio-container .file-preview, .gradio-container .file,
.gradio-container .head, .gradio-container .empty,
.gradio-container [class*="file"], .gradio-container [class*="download"],
.gradio-container [data-testid="block-info"] {
    background-color:%(CARD_HI)s !important;
    color:%(FG)s !important; border-color:%(BORDER)s !important;}
gradio-app a, .gradio-container a,
gradio-app [class*="download"] a,
.gradio-container [class*="download"] a {color:%(TEAL)s !important;}
.gradio-container {max-width: 1600px !important; width: 96%% !important;
    margin: 0 auto !important; padding: 8px 24px 24px !important;
    background: %(BG)s !important; color: %(FG)s !important;
    font-family: 'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif !important;}
footer {display:none !important;}

/* 头部 */
#rs-head {border-bottom: 1px solid %(BORDER)s; padding: 6px 0 14px;
    margin-bottom: 6px;}
#rs-head h1 {color:%(FG)s !important; font-weight:800 !important;
    font-size: 26px !important; margin:0 0 4px !important; letter-spacing:.5px;}
#rs-head h1 .rd {color:%(ACCENT)s;}
#rs-sub p {color:%(SUBFG)s !important; margin:0 !important; font-size:13px;}
/* 副标题内的行内代码: 统一暗色底，避免部分浏览器渲染成蓝色高亮块 */
#rs-sub code, .rs-card code {background:%(CARD_HI)s !important;
    color:%(TEAL)s !important; padding:1px 6px !important;
    border-radius:4px !important; border:1px solid %(BORDER)s !important;
    font-family:'JetBrains Mono','Consolas',monospace !important;
    box-shadow:none !important;}

/* 卡片 */
.rs-card {background:%(CARD)s !important; border:1px solid %(BORDER)s !important;
    border-radius:10px !important; padding:16px !important;}
.rs-card .block, .rs-card .form {background:transparent !important; border:none !important;}
label span, .rs-card label {color:%(SUBFG)s !important; font-weight:600 !important;}

/* 输入/文件框 */
input[type=text], textarea, .rs-card input {
    background:%(CARD_HI)s !important; color:%(FG)s !important;
    border:1px solid %(BORDER)s !important; border-radius:8px !important;
    padding:10px 12px !important; font-size:13.5px !important;
    line-height:1.4 !important;}
input[type=text]:focus, textarea:focus {border-color:%(ACCENT)s !important;
    box-shadow:0 0 0 2px rgba(224,56,79,.25) !important;}
.rs-card ::placeholder {color:%(MUTED)s !important;}
/* 协议名标签与输入框贴合、间距紧凑，去掉临时错乱感 */
#rs-params label {margin-bottom:6px !important;}
#rs-params .block {padding:0 !important;}
/* 消除输入框"框中框": textbox 外层容器透明无边框，只留 input 自身一个框 */
#rs-params .block, #rs-params .form, #rs-params .container,
#rs-params [data-testid="block-info"] {
    background:transparent !important; background-color:transparent !important;
    border:none !important; box-shadow:none !important;}
#rs-params input[type=text] {
    background:%(CARD_HI)s !important; border:1px solid %(BORDER)s !important;}
.file-preview, .rs-card .wrap {background:%(CARD_HI)s !important;}
/* 文件组件所有内部层(含空态/悬停态)统一暗底，避免部分状态下底变白 */
#rs-out .block, #rs-out .wrap, #rs-out .file-preview,
#rs-out [data-testid="block-info"], #rs-out .container,
#rs-out .empty, #rs-out .file, #rs-out .head,
#rs-out *:hover {background:%(CARD_HI)s !important;}
#rs-out .file-preview:hover, #rs-out .wrap:hover,
#rs-params .file-preview:hover, #rs-params .wrap:hover,
#rs-params .upload-container:hover {background:%(CARD_HI)s !important;}
#rs-out, #rs-params {color:%(FG)s !important;}
/* 文件拖放区最小高度: 防止部分浏览器/布局引擎把上传框压扁成小方块 */
#rs-params .file-preview, #rs-params .wrap,
.rs-card [data-testid="block-info"] ~ * .wrap {min-height: 220px !important;}
#rs-params .upload-container, #rs-params .file-drop {min-height: 220px !important;}
/* 上传区撑满卡片宽度，避免内容缩在中间成窄条 */
#rs-params .file-preview, #rs-params .wrap, #rs-params .upload-container,
#rs-params .file-drop, #rs-params [data-testid="block-info"] ~ * {
    width:100%% !important; box-sizing:border-box !important;}
#rs-params .wrap, #rs-params .upload-container, #rs-params .file-drop {
    display:flex !important; flex-direction:column !important;
    align-items:center !important; justify-content:center !important;}

/* 主按钮 */
#rs-gen {background:%(ACCENT)s !important; color:#fff !important;
    border:none !important; border-radius:8px !important; font-weight:700 !important;
    font-size:15px !important; box-shadow:0 0 14px rgba(224,56,79,.45) !important;}
#rs-gen:hover {background:%(ACCENT_ACT)s !important;}

/* 复选框强调用青蓝; 同时用自定义外观兜底部分不支持 accent-color 的浏览器 */
input[type=checkbox] {accent-color:%(TEAL)s !important;
    width:16px !important; height:16px !important;
    -webkit-appearance:none !important; -moz-appearance:none !important;
    appearance:none !important; cursor:pointer !important;
    background:%(CARD_HI)s !important;
    border:1.5px solid %(BORDER)s !important; border-radius:4px !important;
    position:relative !important; vertical-align:middle !important;}
input[type=checkbox]:checked {background:%(TEAL)s !important;
    border-color:%(TEAL)s !important;}
/* 自绘对勾: 用居中定位 + 匀称比例，避免固定像素导致的歪斜、偏位 */
input[type=checkbox]:checked::after {content:'' !important;
    position:absolute !important; left:50%% !important; top:47%% !important;
    width:3.5px !important; height:7.5px !important;
    border:solid #10141a !important; border-width:0 2px 2px 0 !important;
    transform:translate(-50%%, -50%%) rotate(45deg) !important;
    box-sizing:content-box !important;}
/* 复选框那行文字换行时不要出现纵向滚动条，改为自适应高度 */
#rs-chk, #rs-chk *, .rs-card label {overflow:visible !important;}
#rs-chk, #rs-chk .wrap, #rs-chk label {height:auto !important;
    min-height:0 !important; max-height:none !important;}
#rs-chk label {white-space:normal !important; line-height:1.4 !important;}

/* 状态胶囊 */
.rs-status {display:flex; align-items:center; justify-content:flex-start;
    font-size:13px; padding:6px 2px;}

/* 终端日志(gr.HTML + <pre>) */
#rs-log {display:block !important;}
#rs-log #rs-log-pre {display:block !important; margin:0 !important;
    min-height:320px !important; max-height:520px !important;
    overflow-y:auto !important; white-space:pre-wrap !important;
    word-break:break-all !important;
    background:%(LOG_BG)s !important; color:%(LOG_FG)s !important;
    -webkit-text-fill-color:%(LOG_FG)s !important;
    font-family:'JetBrains Mono','Consolas','DejaVu Sans Mono',monospace !important;
    font-size:12.5px !important; line-height:1.5 !important;
    border:1px solid %(BORDER)s !important; border-radius:8px !important;
    padding:12px 14px !important;}
/* 空态: 占位提示居中、弱化，避免顶部孤零零一行显得临时草率 */
#rs-log #rs-log-pre.empty {display:flex !important;
    align-items:center !important; justify-content:center !important;
    text-align:center !important;}
#rs-log .rs-log-ph {color:%(MUTED)s !important;
    -webkit-text-fill-color:%(MUTED)s !important;
    font-family:'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif !important;
    font-size:13px !important; letter-spacing:.3px;}
#rs-log .label-wrap span, #rs-log label span {
    color:%(ACCENT)s !important; letter-spacing:1px;}

/* 强制主区左右两栏横排；两栏等高，使左侧参数卡片底边与右侧产物卡片对齐 */
#rs-main {flex-wrap: nowrap !important; gap: 18px !important; align-items: stretch !important;}
#rs-main > * {flex: 1 1 0 !important; min-width: 0 !important;}
/* 左栏纵向布局：参数卡片撑满剩余高度，按钮固定在底部 */
#rs-left {display: flex !important; flex-direction: column !important;}
#rs-params {flex: 1 1 auto !important; display:flex !important;
    flex-direction:column !important;}
/* 上传框(协议表文件)纵向撑满参数卡片，从而与右侧"生成的 Lua 插件"框等高 */
#rs-params > .block:first-child,
#rs-params [data-testid="block-info"] {flex:0 0 auto !important;}
#rs-params .file-preview, #rs-params .wrap,
#rs-params .upload-container, #rs-params .file-drop {
    flex:1 1 auto !important; height:auto !important;}
/* 生成按钮不被拉伸过高 */
#rs-gen {margin-top: 12px !important; padding: 12px 0 !important; flex: 0 0 auto !important;}
/* 产物文件框限高，避免右栏被撑得过长 */
#rs-out .file-preview, #rs-out .wrap {min-height: 70px !important;}
/* 运行状态条: 左对齐，紧贴日志区上方 */
#rs-status-bar {margin: 8px 0 -4px 2px !important;}
""" % dict(BG=BG, BG2=BG2, CARD=CARD, CARD_HI=CARD_HI, ACCENT=ACCENT,
           ACCENT_ACT=ACCENT_ACT, TEAL=TEAL, FG=FG, SUBFG=SUBFG, MUTED=MUTED,
           BORDER=BORDER, LOG_BG=LOG_BG, LOG_FG=LOG_FG)


def _make_theme():
    # 显式把 _dark 变体设成与 light 完全相同的值：Gradio 主题默认是双模式，
    # 会跟随系统浅色/深色切换(浅色时底会变白)。锁死后无论系统什么模式都是红黑。
    return gr.themes.Base(primary_hue='red', neutral_hue='slate').set(
        body_background_fill=BG, body_background_fill_dark=BG,
        block_background_fill=CARD, block_background_fill_dark=CARD,
        block_border_color=BORDER, block_border_color_dark=BORDER,
        body_text_color=FG, body_text_color_dark=FG,
        input_background_fill=CARD_HI, input_background_fill_dark=CARD_HI,
        background_fill_primary=BG, background_fill_primary_dark=BG,
        background_fill_secondary=CARD, background_fill_secondary_dark=CARD,
        border_color_primary=BORDER, border_color_primary_dark=BORDER)


def build_ui():
    theme = _make_theme()
    with gr.Blocks(title='雷达协议 Lua 生成器', theme=theme, css=_CSS) as demo:
        with gr.Column(elem_id='rs-head'):
            gr.HTML('<h1><span class="rd">◤</span> 雷达协议 Lua 生成器</h1>')
            gr.Markdown('上传速腾雷达协议表(MSOP/DIFOP) → 一键生成 Wireshark Lua 插件。'
                        '支持 `.xlsx / .csv / 规范化 .json`。', elem_id='rs-sub')

        with gr.Row(equal_height=True, elem_id='rs-main'):
            # 左: 参数区
            with gr.Column(scale=5, elem_id='rs-left'):
                with gr.Column(elem_classes='rs-card', elem_id='rs-params'):
                    f_in = gr.File(label='协议表文件',
                                   file_types=['.xlsx', '.csv', '.json'])
                    t_name = gr.Textbox(label='协议名(可选)',
                                        placeholder='留空取文件名；建议填 RS-型号，如 RS-Helios')
                    c_norm = gr.Checkbox(
                        label='同时导出规范化 JSON(便于人工审阅字段解析)', value=True,
                        elem_id='rs-chk')
                btn = gr.Button('⚡ 生成 Lua', variant='primary', elem_id='rs-gen')
            # 右: 产物
            with gr.Column(scale=5, elem_id='rs-right'):
                with gr.Column(elem_classes='rs-card', elem_id='rs-out'):
                    out_lua = gr.File(label='生成的 Lua 插件')
                    out_norm = gr.File(label='规范化 JSON(可选)')

        # 运行状态胶囊放在日志区上方(独立一行)，避免占用右栏顶部导致两栏错位
        status = gr.HTML(_status_html('就绪', 'idle'), elem_id='rs-status-bar')
        # 用 gr.HTML 渲染日志(而非只读 Textbox)：Gradio 6 的只读 Textbox
        # 在流式更新下文字不显示，HTML 在同一 yield 里可靠刷新。
        log = gr.HTML(_log_html(''), elem_id='rs-log',
                      label='运行日志 · TERMINAL')

        btn.click(generate, inputs=[f_in, t_name, c_norm],
                  outputs=[status, log, out_lua, out_norm],
                  show_progress='minimal')
    return demo


if __name__ == '__main__':
    if not os.path.isfile(GEN_SCRIPT):
        print('找不到 gen_lidar_lua.py，请与本文件放在同一目录。')
        sys.exit(1)
    # 端口: Render 等平台通过 $PORT 注入; 本地无该变量时回退 7860。
    port = int(os.environ.get('PORT', '7890'))
    print('正在启动服务，绑定端口 %d …' % port, flush=True)

    # 用 FastAPI + uvicorn 显式启动，而非 Gradio 内建 server：
    #   - uvicorn 立即绑定端口，Render 端口扫描一定能探测到(避免超时失败)。
    #   - 挂载模式不走 SSR，前端为标准 SPA，直连挂载路由，避免"一直加载中"。
    import uvicorn
    from fastapi import FastAPI

    fastapi_app = FastAPI()
    demo = build_ui().queue(max_size=16)
    # 主题与自定义 CSS 必须显式传给 mount_gradio_app，否则挂载模式下会丢失，
    # 界面会退回默认橙色主题、布局错乱。ssr_mode=False 避免反代下的加载问题。
    app_mounted = gr.mount_gradio_app(
        fastapi_app, demo, path='/',
        theme=_make_theme(), css=_CSS, ssr_mode=False,
        head='<meta name="color-scheme" content="dark">'
             '<style>:root{color-scheme:dark only}</style>')
    uvicorn.run(app_mounted, host='0.0.0.0', port=port)
