#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RSLidarDissectorGen 图形化操作界面 (GUI)
============================================

这是一层"包裹"，不改动任何生成逻辑：它通过 subprocess 调用同目录下的
gen_lidar_lua.py，等价于在命令行里敲命令。所有解析/规范化/校验/自愈能力
全部来自 gen_lidar_lua.py 本身，本文件只负责收集参数、启动进程、显示日志。

跨平台：仅依赖 Python 标准库 tkinter，Windows 与 Ubuntu 自带 Python 即可运行，
无需安装任何额外 GUI 依赖。

运行:  python3 gui.py   (或 Windows 下双击 / python gui.py)
"""
import os
import sys
import queue
import threading
import subprocess
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

HERE = os.path.dirname(os.path.abspath(__file__))
GEN_SCRIPT = os.path.join(HERE, 'gen_lidar_lua.py')

# ---- 配色(Cyber Noir · 石墨红调，护眼版) ----
BG = '#1b1d23'          # 石墨主背景(不再纯黑，降低疲劳)
BG2 = '#22252d'         # 次级背景/头部
CARD = '#262932'        # 卡片面
CARD_HI = '#2f333d'     # 卡片高亮/输入底
ACCENT = '#e0384f'      # 霓虹红主色(略柔和)
ACCENT_ACT = '#ff5068'  # 悬停亮红
ACCENT_DIM = '#7a2230'  # 暗红(禁用/边线)
TEAL = '#3fc8c0'        # 青蓝辅助色(点缀/次强调)
FG = '#e8eaed'          # 主文字(柔白，非纯白)
SUBFG = '#a2a7b2'       # 次级文字(灰)
MUTED = '#6b7080'       # 更弱文字/占位符
BORDER = '#353945'      # 常规边线
BORDER_HI = '#5a2836'   # 红调边线
LOG_BG = '#171a20'      # 终端底(比背景略深)
LOG_FG = '#cdd2db'      # 终端文字
GLOW = '#ff5068'        # 发光红(标题/装饰)

# 复选框自绘图案(XBM, 14x14)。位=1 用 foreground 色，位=0 用 background 色。
# OFF：只画一圈边框(空心方框)。
_XBM_CHECK_OFF = """
#define off_width 14
#define off_height 14
static unsigned char off_bits[] = {
 0xfc,0x0f,0x04,0x08,0x04,0x08,0x04,0x08,0x04,0x08,0x04,0x08,0x04,0x08,
 0x04,0x08,0x04,0x08,0x04,0x08,0x04,0x08,0x04,0x08,0xfc,0x0f,0x00,0x00};
"""
# ON：整块填充(背景色=TEAL)，再叠一个对勾(前景色=深色)。
_XBM_CHECK_ON = """
#define on_width 14
#define on_height 14
static unsigned char on_bits[] = {
 0x00,0x00,0x00,0x00,0x00,0x08,0x00,0x0c,0x00,0x06,0x00,0x03,0x80,0x01,
 0xc6,0x00,0xee,0x00,0x7c,0x00,0x38,0x00,0x10,0x00,0x00,0x00,0x00,0x00};
"""


class App:
    def __init__(self, root):
        self.root = root
        self.proc = None
        self.q = queue.Queue()
        self._ph = {}

        root.title('RSLidar Dissector 生成器')
        root.configure(bg=BG)
        root.minsize(860, 700)

        self._init_style()
        self._build()
        self._poll_log()

    # ------------------------------------------------------------------ 样式
    def _init_style(self):
        st = ttk.Style()
        try:
            st.theme_use('clam')
        except tk.TclError:
            pass
        base_font = ('Segoe UI', 10) if sys.platform.startswith('win') else ('DejaVu Sans', 10)
        self._fonts = {
            'base': base_font,
            'mono': ('Consolas', 10) if sys.platform.startswith('win') else ('DejaVu Sans Mono', 10),
        }
        st.configure('.', background=BG, foreground=FG, font=base_font,
                     fieldbackground=CARD_HI, bordercolor=BORDER, troughcolor=BG2)

        # 卡片与容器
        st.configure('Bg.TFrame', background=BG)
        st.configure('Card.TFrame', background=CARD)
        st.configure('Head.TFrame', background=BG2)

        # 文字
        st.configure('TLabel', background=CARD, foreground=FG)
        st.configure('Sub.TLabel', background=CARD, foreground=SUBFG, font=(base_font[0], 9))
        st.configure('Title.TLabel', background=BG2, foreground=FG, font=(base_font[0], 18, 'bold'))
        st.configure('Accent.TLabel', background=BG2, foreground=ACCENT, font=(base_font[0], 18, 'bold'))
        st.configure('SubHead.TLabel', background=BG2, foreground=SUBFG, font=(base_font[0], 9))
        st.configure('Status.TLabel', background=BG, foreground=SUBFG, font=(base_font[0], 9))

        # 卡片标题框：暗底 + 红标题
        st.configure('Card.TLabelframe', background=CARD, bordercolor=BORDER,
                     relief='solid', borderwidth=1)
        st.configure('Card.TLabelframe.Label', background=CARD, foreground=ACCENT,
                     font=(base_font[0], 10, 'bold'))

        # 输入框
        st.configure('TEntry', fieldbackground=CARD_HI, foreground=FG,
                     bordercolor=BORDER, insertcolor=ACCENT, borderwidth=1, padding=6)
        st.map('TEntry', bordercolor=[('focus', ACCENT)], fieldbackground=[('focus', '#353a45')])

        # 复选框：选中用青蓝勾选底，不用刺眼的填充
        st.configure('TCheckbutton', background=CARD, foreground=SUBFG, focuscolor=CARD,
                     indicatorbackground=CARD_HI, indicatormargin=3)
        st.map('TCheckbutton',
               foreground=[('active', FG), ('selected', TEAL)],
               indicatorbackground=[('selected', TEAL), ('active', BORDER)],
               indicatorforeground=[('selected', BG)])

        # 主按钮：霓虹红
        st.configure('Accent.TButton', background=ACCENT, foreground='#ffffff',
                     font=(base_font[0], 11, 'bold'), borderwidth=0, focuscolor=ACCENT,
                     padding=(10, 8))
        st.map('Accent.TButton',
               background=[('active', ACCENT_ACT), ('disabled', ACCENT_DIM)],
               foreground=[('disabled', '#c9a2a8')])

        # 次级按钮：暗片 + 红字悬停
        st.configure('Ghost.TButton', background=CARD_HI, foreground=SUBFG,
                     borderwidth=1, focuscolor=CARD_HI, padding=(10, 6))
        st.map('Ghost.TButton',
               background=[('active', '#26262e')],
               foreground=[('active', ACCENT_ACT), ('disabled', MUTED)],
               bordercolor=[('active', ACCENT)])

        # 进度条：红槽红条
        st.configure('Neon.Horizontal.TProgressbar', background=ACCENT,
                     troughcolor=CARD_HI, bordercolor=BORDER, lightcolor=GLOW, darkcolor=ACCENT_DIM)

        # 滚动条
        st.configure('Vertical.TScrollbar', background=CARD_HI, troughcolor=LOG_BG,
                     bordercolor=LOG_BG, arrowcolor=SUBFG)
        st.map('Vertical.TScrollbar', background=[('active', ACCENT)])

        # 复选框指示图案(自绘 XBM)：未选=空心方框，选中=带对勾的填充方框
        self._chk_off = tk.BitmapImage(data=_XBM_CHECK_OFF, foreground=SUBFG, background=CARD_HI)
        self._chk_on = tk.BitmapImage(data=_XBM_CHECK_ON, foreground=BG, background=TEAL)

    # ------------------------------------------------------------------ 布局
    def _build(self):
        # ---- 顶部标题头：暗色横幅 + 红色霓虹装饰条 ----
        header = tk.Frame(self.root, bg=BG2)
        header.pack(fill='x')
        accent_bar = tk.Frame(header, bg=ACCENT, height=3)
        accent_bar.pack(fill='x', side='top')
        htext = tk.Frame(header, bg=BG2)
        htext.pack(fill='x', padx=22, pady=(16, 14))
        titlerow = tk.Frame(htext, bg=BG2)
        titlerow.pack(anchor='w')
        tk.Label(titlerow, text='◤', bg=BG2, fg=ACCENT,
                 font=(self._fonts['base'][0], 16, 'bold')).pack(side='left', padx=(0, 8))
        tk.Label(titlerow, text='RSLIDAR', bg=BG2, fg=ACCENT,
                 font=(self._fonts['base'][0], 18, 'bold')).pack(side='left')
        tk.Label(titlerow, text=' DISSECTOR FORGE', bg=BG2, fg=FG,
                 font=(self._fonts['base'][0], 18, 'bold')).pack(side='left')
        ttk.Label(htext, text='协议表  →  Wireshark Lua 插件',
                  style='SubHead.TLabel').pack(anchor='w', pady=(4, 0))

        body = tk.Frame(self.root, bg=BG)
        body.pack(fill='both', expand=True, padx=22, pady=(14, 8))

        # ---- 参数卡片 ----
        form = ttk.Labelframe(body, text=' 生成参数 ', style='Card.TLabelframe', padding=16)
        form.pack(fill='x')
        form.columnconfigure(1, weight=1)

        self.v_input = tk.StringVar()
        self.v_output = tk.StringVar()
        self.v_name = tk.StringVar()
        self.v_port = tk.StringVar(value='0')
        self.v_llm = tk.StringVar(value='force')
        self.v_norm = tk.BooleanVar(value=True)

        r = 0
        self._file_row(form, r, '协议表文件', self.v_input,
                       '选择 .xlsx / .csv / 规范化 .json 文件', self._pick_input)
        r += 1
        self._file_row(form, r, '输出 Lua', self.v_output,
                       '留空 = 与输入文件同名的 .lua', self._pick_output, save=True)
        r += 1
        ttk.Label(form, text='协议名').grid(row=r, column=0, sticky='w', pady=7, padx=(0, 12))
        e = ttk.Entry(form, textvariable=self.v_name)
        e.grid(row=r, column=1, columnspan=2, sticky='ew', pady=7)
        self._add_placeholder(e, self.v_name, '留空取文件名；建议填 RS-型号，如 RS-Helios')
        r += 1

        opt = ttk.Frame(form, style='Card.TFrame')
        opt.grid(row=r, column=0, columnspan=3, sticky='ew', pady=(12, 2))
        ttk.Label(opt, text='端口覆盖', style='TLabel').pack(side='left')
        pe = ttk.Entry(opt, textvariable=self.v_port, width=7)
        pe.pack(side='left', padx=(8, 8))
        ttk.Label(opt, text='仅单包协议生效，强制其 UDP 端口；多包(如 MSOP+DIFOP)时忽略，各用默认端口',
                  style='Sub.TLabel').pack(side='left', padx=(0, 20))
        r += 1
        chk = ttk.Frame(form, style='Card.TFrame')
        chk.grid(row=r, column=0, columnspan=3, sticky='ew', pady=(6, 2))
        cbx = tk.Checkbutton(
            chk, text=' 导出规范化 JSON (.norm.json)', variable=self.v_norm,
            image=self._chk_off, selectimage=self._chk_on, indicatoron=False,
            compound='left', bg=CARD, fg=SUBFG, activebackground=CARD,
            activeforeground=FG, selectcolor=CARD, borderwidth=0,
            highlightthickness=0, cursor='hand2', anchor='w',
            font=self._fonts['base'])
        cbx.pack(side='left')
        ttk.Label(chk, text='  额外产出中间文档，便于人工审阅字段解析结果',
                  style='Sub.TLabel').pack(side='left')
        r += 1

        # ---- 操作按钮 ----
        bar = tk.Frame(body, bg=BG)
        bar.pack(fill='x', pady=(16, 8))
        self.btn_run = ttk.Button(bar, text='⚡ 生成 Lua', style='Accent.TButton', command=self._run)
        self.btn_run.pack(side='left', ipadx=14)
        self.btn_stop = ttk.Button(bar, text='停止', style='Ghost.TButton',
                                   command=self._stop, state='disabled')
        self.btn_stop.pack(side='left', padx=8)
        ttk.Button(bar, text='打开输出目录', style='Ghost.TButton',
                   command=self._open_out).pack(side='left', padx=(0, 8))
        ttk.Button(bar, text='清空日志', style='Ghost.TButton',
                   command=self._clear_log).pack(side='left')

        # 状态胶囊：圆点指示灯 + 文字
        cap = tk.Frame(bar, bg=CARD_HI, highlightbackground=BORDER, highlightthickness=1)
        cap.pack(side='right')
        self.dot = tk.Label(cap, text='●', bg=CARD_HI, fg=MUTED,
                            font=(self._fonts['base'][0], 11))
        self.dot.pack(side='left', padx=(10, 4), pady=3)
        self.v_status = tk.StringVar(value='就绪')
        tk.Label(cap, textvariable=self.v_status, bg=CARD_HI, fg=SUBFG,
                 font=(self._fonts['base'][0], 9)).pack(side='left', padx=(0, 12))
        self.progress = ttk.Progressbar(bar, mode='indeterminate', length=180,
                                        style='Neon.Horizontal.TProgressbar')
        self.progress.pack(side='right', padx=(0, 12))

        # ---- 日志 ----
        logf = ttk.Labelframe(body, text=' 运行日志 · TERMINAL ', style='Card.TLabelframe', padding=6)
        logf.pack(fill='both', expand=True, pady=(6, 14))
        self.log = tk.Text(logf, bg=LOG_BG, fg=LOG_FG, insertbackground=ACCENT,
                           relief='flat', wrap='word', font=self._fonts['mono'], height=12,
                           padx=10, pady=8, selectbackground=ACCENT_DIM,
                           highlightthickness=0, borderwidth=0)
        self.log.pack(side='left', fill='both', expand=True)
        sb = ttk.Scrollbar(logf, command=self.log.yview, style='Vertical.TScrollbar')
        sb.pack(side='right', fill='y')
        self.log['yscrollcommand'] = sb.set
        self.log.tag_config('ok', foreground='#4ade80')
        self.log.tag_config('warn', foreground='#fbbf24')
        self.log.tag_config('err', foreground=ACCENT_ACT)
        self.log.tag_config('fix', foreground='#38bdf8')
        self.log.configure(state='disabled')

    def _file_row(self, parent, r, label, var, hint, cmd, save=False):
        ttk.Label(parent, text=label).grid(row=r, column=0, sticky='w', pady=7, padx=(0, 12))
        ent = ttk.Entry(parent, textvariable=var)
        ent.grid(row=r, column=1, sticky='ew', pady=7)
        self._add_placeholder(ent, var, hint)
        ttk.Button(parent, text='浏览…', style='Ghost.TButton',
                   command=cmd).grid(row=r, column=2, sticky='e', padx=(10, 0))

    def _add_placeholder(self, entry, var, text):
        """未输入且未聚焦时显示淡化占位提示，聚焦即消失；失焦为空则复现。
        占位激活状态集中记录在 self._ph 中，真实取值走 self._val()。"""
        self._ph[str(var)] = {'text': text, 'active': False, 'entry': entry}

        def show():
            if not var.get():
                self._ph[str(var)]['active'] = True
                entry.configure(foreground=MUTED)
                var.set(text)

        def clear(_=None):
            if self._ph[str(var)]['active']:
                self._ph[str(var)]['active'] = False
                var.set('')
                entry.configure(foreground=FG)

        def restore(_=None):
            if not var.get():
                show()

        entry.bind('<FocusIn>', clear)
        entry.bind('<FocusOut>', restore)
        show()

    def _val(self, var):
        """读取输入框真实值：占位提示态视为空。"""
        info = self._ph.get(str(var))
        if info and info['active']:
            return ''
        return var.get().strip()

    def _set_val(self, var, value):
        """程序化写入真实值，并清除占位态、恢复正常字色。"""
        info = self._ph.get(str(var))
        if info:
            info['active'] = False
            info['entry'].configure(foreground=FG)
        var.set(value)

    # ------------------------------------------------------------------ 选择文件
    def _pick_input(self):
        p = filedialog.askopenfilename(
            title='选择协议表',
            filetypes=[('协议表', '*.xlsx *.csv *.json'), ('所有文件', '*.*')])
        if p:
            self._set_val(self.v_input, p)
            if not self._val(self.v_name):
                base = os.path.splitext(os.path.basename(p))[0]
                self._set_val(self.v_name, 'RS-' + base.split('_')[0])

    def _pick_output(self):
        p = filedialog.asksaveasfilename(
            title='保存 Lua 为', defaultextension='.lua',
            filetypes=[('Lua 文件', '*.lua')])
        if p:
            self._set_val(self.v_output, p)

    # ------------------------------------------------------------------ 运行
    def _build_cmd(self):
        src = self._val(self.v_input)
        if not src:
            messagebox.showwarning('缺少输入', '请先选择协议表文件。')
            return None
        if not os.path.isfile(src):
            messagebox.showerror('文件不存在', '找不到输入文件：\n%s' % src)
            return None
        cmd = [sys.executable, '-u', GEN_SCRIPT, src, '--llm', self.v_llm.get()]
        out = self._val(self.v_output)
        if out:
            cmd += ['-o', out]
        else:
            out = os.path.splitext(src)[0] + '.lua'
        self._last_out = out
        name = self._val(self.v_name)
        if name:
            cmd += ['--name', name]
        port = self.v_port.get().strip()
        if port and port != '0':
            cmd += ['--port', port]
        if self.v_norm.get():
            cmd += ['--norm-out', os.path.splitext(out)[0] + '.norm.json']
        return cmd

    def _run(self):
        if self.proc is not None:
            return
        cmd = self._build_cmd()
        if not cmd:
            return
        env = dict(os.environ)

        self._clear_log()
        self._log('$ ' + ' '.join(cmd) + '\n\n')
        self.btn_run['state'] = 'disabled'
        self.btn_stop['state'] = 'normal'
        self.v_status.set('启动中…')
        self.dot.configure(fg=ACCENT_ACT)
        self.progress.start(12)
        threading.Thread(target=self._worker, args=(cmd, env), daemon=True).start()

    def _worker(self, cmd, env):
        try:
            self.proc = subprocess.Popen(
                cmd, cwd=HERE, env=env, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, encoding='utf-8',
                errors='replace', bufsize=1)
            for line in self.proc.stdout:
                self.q.put(('line', line))
            code = self.proc.wait()
            self.q.put(('done', code))
        except Exception as e:  # noqa: BLE001
            self.q.put(('line', '[GUI] 启动失败: %s\n' % e))
            self.q.put(('done', -1))

    def _stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            self.v_status.set('正在停止…')
            self._log('\n[GUI] 已请求停止…\n', 'warn')

    # ------------------------------------------------------------------ 日志泵
    def _poll_log(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == 'line':
                    tag = self._tag_for(payload)
                    self._log(payload, tag)
                    stage = self._stage_for(payload)
                    if stage:
                        self.v_status.set(stage)
                elif kind == 'done':
                    self._finish(payload)
        except queue.Empty:
            pass
        self.root.after(80, self._poll_log)

    @staticmethod
    def _stage_for(line):
        """从日志关键字推断当前阶段文字，用于右下角状态显示。无匹配返回 None。"""
        low = line.lower()
        # 顺序即递进阶段，命中最具体的先返回
        if '正忙' in line or '服务器繁忙' in line or '重试' in line or '429' in line:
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

    @staticmethod
    def _tag_for(line):
        low = line.lower()
        if '[error]' in low or 'error' in low or 'traceback' in low or '找不到' in line:
            return 'err'
        if '[warn]' in low or 'warn' in low:
            return 'warn'
        if '[autofix]' in low:
            return 'fix'
        if 'lua ok' in low or '已生成 lua' in line or '解析完成' in line:
            return 'ok'
        return None

    def _finish(self, code):
        self.proc = None
        self.btn_run['state'] = 'normal'
        self.btn_stop['state'] = 'disabled'
        self.progress.stop()
        if code == 0:
            self.v_status.set('完成 ✓')
            self.dot.configure(fg='#4ade80')
            self._log('\n[GUI] 生成完成，输出: %s\n' % getattr(self, '_last_out', ''), 'ok')
            messagebox.showinfo('完成', '生成成功！\n\n%s' % getattr(self, '_last_out', ''))
        else:
            self.v_status.set('失败 (code %s)' % code)
            self.dot.configure(fg=ACCENT_ACT)
            self._log('\n[GUI] 进程退出，code=%s\n' % code, 'err')

    def _log(self, text, tag=None):
        self.log.configure(state='normal')
        self.log.insert('end', text, tag or ())
        self.log.see('end')
        self.log.configure(state='disabled')

    def _clear_log(self):
        self.log.configure(state='normal')
        self.log.delete('1.0', 'end')
        self.log.configure(state='disabled')

    def _open_out(self):
        out = getattr(self, '_last_out', '') or self._val(self.v_output)
        d = os.path.dirname(out) if out else HERE
        if not os.path.isdir(d):
            d = HERE
        try:
            if sys.platform.startswith('win'):
                os.startfile(d)  # noqa: SLF001 (Windows)
            elif sys.platform == 'darwin':
                subprocess.Popen(['open', d])
            else:
                subprocess.Popen(['xdg-open', d])
        except Exception as e:  # noqa: BLE001
            messagebox.showinfo('目录', d + '\n\n(' + str(e) + ')')


def main():
    if not os.path.isfile(GEN_SCRIPT):
        print('找不到 gen_lidar_lua.py，请把 gui.py 放在项目目录内。')
        sys.exit(1)
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == '__main__':
    main()
