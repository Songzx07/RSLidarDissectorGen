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

# ---- 配色(浅色扁平主题) ----
BG = '#f4f6fa'
CARD = '#ffffff'
ACCENT = '#2d6cdf'
ACCENT_ACT = '#1f57bf'
FG = '#1f2733'
SUBFG = '#6b7280'
BORDER = '#e2e6ee'
LOG_BG = '#1e2430'
LOG_FG = '#d6e2f0'


class App:
    def __init__(self, root):
        self.root = root
        self.proc = None
        self.q = queue.Queue()

        root.title('RSLidar Dissector 生成器')
        root.configure(bg=BG)
        root.minsize(760, 620)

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
        st.configure('.', background=BG, foreground=FG, font=('', 10))
        st.configure('Card.TFrame', background=CARD)
        st.configure('TLabel', background=CARD, foreground=FG)
        st.configure('Sub.TLabel', background=CARD, foreground=SUBFG, font=('', 9))
        st.configure('Head.TLabel', background=BG, foreground=FG, font=('', 15, 'bold'))
        st.configure('Card.TLabelframe', background=CARD, bordercolor=BORDER, relief='solid', borderwidth=1)
        st.configure('Card.TLabelframe.Label', background=CARD, foreground=ACCENT, font=('', 10, 'bold'))
        st.configure('TEntry', fieldbackground='#fbfcfe', bordercolor=BORDER)
        st.configure('TCombobox', fieldbackground='#fbfcfe')
        st.configure('Accent.TButton', background=ACCENT, foreground='#ffffff',
                     font=('', 11, 'bold'), borderwidth=0, focuscolor=ACCENT)
        st.map('Accent.TButton',
               background=[('active', ACCENT_ACT), ('disabled', '#9db8ea')])
        st.configure('TButton', background='#e9edf5', foreground=FG, borderwidth=0)
        st.map('TButton', background=[('active', '#dbe2ee')])

    # ------------------------------------------------------------------ 布局
    def _build(self):
        header = tk.Frame(self.root, bg=BG)
        header.pack(fill='x', padx=18, pady=(16, 8))
        ttk.Label(header, text='RSLidar 协议 → Wireshark Lua 生成器', style='Head.TLabel').pack(anchor='w')
        ttk.Label(header, text='选择协议表 → 一键生成 Lua 插件（LLM 规范化 · 自动校验 · 边界自愈）',
                  background=BG, foreground=SUBFG).pack(anchor='w', pady=(2, 0))

        body = tk.Frame(self.root, bg=BG)
        body.pack(fill='both', expand=True, padx=18, pady=6)

        # ---- 参数卡片 ----
        form = ttk.Labelframe(body, text=' 生成参数 ', style='Card.TLabelframe', padding=14)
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
                       '输入 .xlsx / .csv / 规范化 .json', self._pick_input)
        r += 1
        self._file_row(form, r, '输出 Lua', self.v_output,
                       '留空 = 与输入同名 .lua', self._pick_output, save=True)
        r += 1
        ttk.Label(form, text='协议名').grid(row=r, column=0, sticky='w', pady=6, padx=(0, 10))
        e = ttk.Entry(form, textvariable=self.v_name)
        e.grid(row=r, column=1, columnspan=2, sticky='ew', pady=6)
        ttk.Label(form, text='留空 = 取输入文件名（建议填 RS-型号，如 RS-EM4）',
                  style='Sub.TLabel').grid(row=r + 1, column=1, columnspan=2, sticky='w')
        r += 2

        opt = ttk.Frame(form, style='Card.TFrame')
        opt.grid(row=r, column=0, columnspan=3, sticky='ew', pady=(10, 2))
        ttk.Label(opt, text='LLM 模式', style='TLabel').pack(side='left')
        cb = ttk.Combobox(opt, textvariable=self.v_llm, width=8, state='readonly',
                          values=('force', 'auto', 'off'))
        cb.pack(side='left', padx=(8, 20))
        ttk.Label(opt, text='端口覆盖', style='TLabel').pack(side='left')
        ttk.Entry(opt, textvariable=self.v_port, width=8).pack(side='left', padx=(8, 20))
        ttk.Checkbutton(opt, text='导出规范化 JSON (.norm.json)',
                        variable=self.v_norm).pack(side='left')
        r += 1
        ttk.Label(form, text='force=始终用大模型规范化  ·  auto=先确定性解析失败再用大模型  ·  off=仅确定性解析',
                  style='Sub.TLabel').grid(row=r, column=0, columnspan=3, sticky='w', pady=(4, 0))

        # ---- LLM 连接(可选覆盖) ----
        adv = ttk.Labelframe(body, text=' 大模型连接（可选，留空用内置默认）',
                             style='Card.TLabelframe', padding=14)
        adv.pack(fill='x', pady=(12, 0))
        adv.columnconfigure(1, weight=1)
        adv.columnconfigure(3, weight=1)
        self.v_key = tk.StringVar(value=os.environ.get('LIDAR_LLM_KEY', ''))
        self.v_model = tk.StringVar(value=os.environ.get('LIDAR_LLM_MODEL', ''))
        self.v_base = tk.StringVar(value=os.environ.get('LIDAR_LLM_BASE', ''))
        ttk.Label(adv, text='API Key').grid(row=0, column=0, sticky='w', padx=(0, 8), pady=4)
        ttk.Entry(adv, textvariable=self.v_key, show='•').grid(row=0, column=1, columnspan=3, sticky='ew', pady=4)
        ttk.Label(adv, text='模型名').grid(row=1, column=0, sticky='w', padx=(0, 8), pady=4)
        ttk.Entry(adv, textvariable=self.v_model).grid(row=1, column=1, sticky='ew', padx=(0, 16), pady=4)
        ttk.Label(adv, text='Base URL').grid(row=1, column=2, sticky='w', padx=(0, 8), pady=4)
        ttk.Entry(adv, textvariable=self.v_base).grid(row=1, column=3, sticky='ew', pady=4)

        # ---- 操作按钮 ----
        bar = tk.Frame(body, bg=BG)
        bar.pack(fill='x', pady=(14, 6))
        self.btn_run = ttk.Button(bar, text='生成 Lua', style='Accent.TButton', command=self._run)
        self.btn_run.pack(side='left', ipadx=18, ipady=6)
        self.btn_stop = ttk.Button(bar, text='停止', command=self._stop, state='disabled')
        self.btn_stop.pack(side='left', padx=8, ipady=4)
        ttk.Button(bar, text='打开输出目录', command=self._open_out).pack(side='left', padx=8, ipady=4)
        ttk.Button(bar, text='清空日志', command=self._clear_log).pack(side='left', ipady=4)
        self.v_status = tk.StringVar(value='就绪')
        ttk.Label(bar, textvariable=self.v_status, background=BG, foreground=SUBFG).pack(side='right')

        # ---- 日志 ----
        logf = ttk.Labelframe(body, text=' 运行日志 ', style='Card.TLabelframe', padding=6)
        logf.pack(fill='both', expand=True, pady=(6, 12))
        self.log = tk.Text(logf, bg=LOG_BG, fg=LOG_FG, insertbackground=LOG_FG,
                           relief='flat', wrap='word', font=('Consolas', 10), height=12)
        self.log.pack(side='left', fill='both', expand=True)
        sb = ttk.Scrollbar(logf, command=self.log.yview)
        sb.pack(side='right', fill='y')
        self.log['yscrollcommand'] = sb.set
        self.log.tag_config('ok', foreground='#7ee787')
        self.log.tag_config('warn', foreground='#f2cc60')
        self.log.tag_config('err', foreground='#ff7b72')
        self.log.tag_config('fix', foreground='#79c0ff')
        self.log.configure(state='disabled')

    def _file_row(self, parent, r, label, var, hint, cmd, save=False):
        ttk.Label(parent, text=label).grid(row=r, column=0, sticky='w', pady=6, padx=(0, 10))
        ttk.Entry(parent, textvariable=var).grid(row=r, column=1, sticky='ew', pady=6)
        ttk.Button(parent, text='浏览…', command=cmd).grid(row=r, column=2, sticky='e', padx=(8, 0))

    # ------------------------------------------------------------------ 选择文件
    def _pick_input(self):
        p = filedialog.askopenfilename(
            title='选择协议表',
            filetypes=[('协议表', '*.xlsx *.csv *.json'), ('所有文件', '*.*')])
        if p:
            self.v_input.set(p)
            if not self.v_name.get():
                base = os.path.splitext(os.path.basename(p))[0]
                self.v_name.set('RS-' + base.split('_')[0])

    def _pick_output(self):
        p = filedialog.asksaveasfilename(
            title='保存 Lua 为', defaultextension='.lua',
            filetypes=[('Lua 文件', '*.lua')])
        if p:
            self.v_output.set(p)

    # ------------------------------------------------------------------ 运行
    def _build_cmd(self):
        src = self.v_input.get().strip()
        if not src:
            messagebox.showwarning('缺少输入', '请先选择协议表文件。')
            return None
        if not os.path.isfile(src):
            messagebox.showerror('文件不存在', '找不到输入文件：\n%s' % src)
            return None
        cmd = [sys.executable, GEN_SCRIPT, src, '--llm', self.v_llm.get()]
        out = self.v_output.get().strip()
        if out:
            cmd += ['-o', out]
        else:
            out = os.path.splitext(src)[0] + '.lua'
        self._last_out = out
        name = self.v_name.get().strip()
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
        if self.v_key.get().strip():
            env['LIDAR_LLM_KEY'] = self.v_key.get().strip()
        if self.v_model.get().strip():
            env['LIDAR_LLM_MODEL'] = self.v_model.get().strip()
        if self.v_base.get().strip():
            env['LIDAR_LLM_BASE'] = self.v_base.get().strip()

        self._clear_log()
        self._log('$ ' + ' '.join(cmd) + '\n\n')
        self.btn_run['state'] = 'disabled'
        self.btn_stop['state'] = 'normal'
        self.v_status.set('生成中…')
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
            self._log('\n[GUI] 已请求停止…\n', 'warn')

    # ------------------------------------------------------------------ 日志泵
    def _poll_log(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == 'line':
                    tag = self._tag_for(payload)
                    self._log(payload, tag)
                elif kind == 'done':
                    self._finish(payload)
        except queue.Empty:
            pass
        self.root.after(80, self._poll_log)

    @staticmethod
    def _tag_for(line):
        low = line.lower()
        if '[error]' in low or 'error' in low or 'traceback' in low or '找不到' in line:
            return 'err'
        if '[warn]' in low or 'warn' in low:
            return 'warn'
        if '[autofix]' in low:
            return 'fix'
        if 'lua ok' in low or 'wrote' in low or '协议:' in line:
            return 'ok'
        return None

    def _finish(self, code):
        self.proc = None
        self.btn_run['state'] = 'normal'
        self.btn_stop['state'] = 'disabled'
        if code == 0:
            self.v_status.set('完成 ✓')
            self._log('\n[GUI] 生成完成，输出: %s\n' % getattr(self, '_last_out', ''), 'ok')
            messagebox.showinfo('完成', '生成成功！\n\n%s' % getattr(self, '_last_out', ''))
        else:
            self.v_status.set('失败 (code %s)' % code)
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
        out = getattr(self, '_last_out', '') or self.v_output.get().strip()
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
