#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RSLidarDissectorGen · Web 版 (Gradio)
======================================

面向多人、跨设备的浏览器访问入口。本文件只是一层 Web 包装，不改动任何生成
逻辑：它通过 subprocess 调用同目录下的 gen_lidar_lua.py，等价于命令行执行。

部署到 Hugging Face Spaces:
  1. 新建一个 Space，SDK 选择 Gradio。
  2. 在 Space 的 Settings → Variables and secrets 里新增 Secret:
        名称: LIDAR_LLM_KEY   值: 你的智谱 API Key
     (可选覆盖: LIDAR_LLM_MODEL / LIDAR_LLM_BASE)
  3. 把本仓库文件(app.py / gen_lidar_lua.py / requirements.txt)上传即可。

本地运行:  python3 app.py   然后浏览器打开终端提示的地址。
"""
import os
import sys
import tempfile
import subprocess

import gradio as gr

HERE = os.path.dirname(os.path.abspath(__file__))
GEN_SCRIPT = os.path.join(HERE, 'gen_lidar_lua.py')

# 单次任务上限，避免有人上传超大文件拖垮免费实例(单位: 字节)。
_MAX_UPLOAD = 8 * 1024 * 1024


def _default_name(path):
    base = os.path.splitext(os.path.basename(path))[0]
    return 'RS-' + base.split('_')[0].split(' ')[0]


def generate(file_obj, proto_name, export_norm):
    """上传协议表 → 调用 gen_lidar_lua.py → 返回(日志, lua 文件, norm 文件)。"""
    if file_obj is None:
        return '请先上传协议表文件(.xlsx / .csv / .json)。', None, None

    src = file_obj.name
    if os.path.getsize(src) > _MAX_UPLOAD:
        return '文件过大(>8MB)，请精简后再试。', None, None

    name = (proto_name or '').strip() or _default_name(src)
    # 每次任务用独立临时目录，天然隔离并发请求。
    workdir = tempfile.mkdtemp(prefix='rsdiss_')
    out_lua = os.path.join(workdir, name + '.lua')
    norm_out = os.path.join(workdir, name + '.norm.json') if export_norm else None

    cmd = [sys.executable, '-u', GEN_SCRIPT, src,
           '--name', name, '-o', out_lua, '--llm', 'force']
    if norm_out:
        cmd += ['--norm-out', norm_out]

    # key 等敏感配置从环境变量继承(Space Secrets)，不在代码里出现明文。
    try:
        proc = subprocess.run(cmd, cwd=HERE, env=dict(os.environ),
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, encoding='utf-8', errors='replace',
                              timeout=600)
        log = proc.stdout or ''
    except subprocess.TimeoutExpired:
        return '生成超时(超过 10 分钟)，可能是模型繁忙，请稍后重试。', None, None

    if proc.returncode != 0 or not os.path.isfile(out_lua):
        return (log + '\n\n[失败] 进程退出码 %s，未生成 lua。' % proc.returncode), None, None

    log += '\n\n[完成] 生成成功：%s' % os.path.basename(out_lua)
    return log, out_lua, (norm_out if norm_out and os.path.isfile(norm_out) else None)


def build_ui():
    css = """
    .gradio-container {max-width: 980px !important; margin: auto;}
    #title {color:#e0384f; font-weight:700;}
    """
    with gr.Blocks(title='RSLidar Dissector Forge', theme=gr.themes.Base(),
                   css=css) as demo:
        gr.Markdown('# ◤ RSLIDAR Dissector Forge', elem_id='title')
        gr.Markdown('上传速腾雷达协议表(MSOP/DIFOP) → 一键生成 Wireshark Lua 插件。'
                    '支持 `.xlsx / .csv / 规范化 .json`。')
        with gr.Row():
            with gr.Column(scale=1):
                f_in = gr.File(label='协议表文件',
                               file_types=['.xlsx', '.csv', '.json'])
                t_name = gr.Textbox(label='协议名(可选)',
                                    placeholder='留空取文件名；建议填 RS-型号，如 RS-Helios')
                c_norm = gr.Checkbox(label='同时导出规范化 JSON(便于人工审阅字段解析)',
                                     value=True)
                btn = gr.Button('⚡ 生成 Lua', variant='primary')
            with gr.Column(scale=1):
                out_lua = gr.File(label='生成的 Lua 插件')
                out_norm = gr.File(label='规范化 JSON(可选)')
        log = gr.Textbox(label='运行日志', lines=16, max_lines=30, autoscroll=True)

        btn.click(generate, inputs=[f_in, t_name, c_norm],
                  outputs=[log, out_lua, out_norm])
    return demo


if __name__ == '__main__':
    if not os.path.isfile(GEN_SCRIPT):
        print('找不到 gen_lidar_lua.py，请与本文件放在同一目录。')
        sys.exit(1)
    # 端口: Render 等平台通过 $PORT 注入; 本地无该变量时回退 7860。
    port = int(os.environ.get('PORT', '7860'))
    build_ui().queue().launch(server_name='0.0.0.0', server_port=port)
