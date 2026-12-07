"""Single local desktop workspace for authorization evidence and analyst feedback."""
from __future__ import annotations

import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import webbrowser


def launch(root):
    # Import here so doctor and offline CLI never depend on a working display.
    import authz54 as app

    root = Path(root).resolve()
    win = tk.Tk()
    win.title(f'BurpAgent {app.VERSION} | Authorization Intelligence')
    win.geometry('1180x820')
    win.minsize(900, 650)
    style = ttk.Style(win)
    if 'clam' in style.theme_names():
        style.theme_use('clam')
    style.configure('Title.TLabel', font=('Segoe UI', 20, 'bold'))
    style.configure('Subtitle.TLabel', font=('Segoe UI', 10), foreground='#425563')
    style.configure('TButton', padding=(10, 6))
    style.configure('Treeview', rowheight=28, font=('Segoe UI', 10))
    style.configure('Treeview.Heading', font=('Segoe UI', 10, 'bold'))

    frame = ttk.Frame(win, padding=18)
    frame.pack(fill='both', expand=True)
    ttk.Label(frame, text=f'BURPAGENT {app.VERSION}  /  AUTHORIZATION', style='Title.TLabel').pack(anchor='w')
    ttk.Label(frame, text='IDOR / BOLA · Chính sách quyền · Bằng chứng A/B · Một Qwen local',
              style='Subtitle.TLabel').pack(anchor='w', pady=(3, 14))
    selected = tk.StringVar(value='Chọn hồ sơ JSON hoặc mở ca mẫu để bắt đầu.')
    status = tk.StringVar(value='Sẵn sàng')
    model = tk.StringVar(value='qwen3.5-9b')
    adaptive = tk.BooleanVar(value=True)
    tokens = tk.StringVar(value='1024')
    timeout = tk.StringVar(value='180')
    observation = tk.StringVar()
    check = tk.StringVar()
    current = {'case': None, 'result': None, 'paths': {}, 'busy': False, 'alive': True}
    work = queue.Queue()
    controls = []
    normal_states = {}

    def register(widget, state='normal'):
        controls.append(widget)
        normal_states[widget] = state
        return widget

    def button(parent, label, callback):
        item = register(ttk.Button(parent, text=label, command=callback))
        item.pack(side='left', padx=(0, 6))
        return item

    def text_tab(book, title):
        panel = ttk.Frame(book)
        book.add(panel, text=title)
        box = tk.Text(panel, wrap='word', font=('Consolas', 10), padx=12, pady=12,
                      relief='flat', state='disabled', background='#f8fafb', foreground='#182c3b')
        scroll = ttk.Scrollbar(panel, orient='vertical', command=box.yview)
        box.configure(yscrollcommand=scroll.set)
        scroll.pack(side='right', fill='y')
        box.pack(fill='both', expand=True)
        return box

    def set_text(box, value):
        box.configure(state='normal')
        box.delete('1.0', 'end')
        box.insert('1.0', value)
        box.configure(state='disabled')

    def update_checks(*_):
        result = current['result'] or {}
        plans = result.get('plans', [])
        choices = [item['id'] for plan in plans
                   if plan.get('observation_id') == observation.get()
                   for item in plan.get('checks', [])]
        check_picker.configure(values=choices)
        check.set(choices[0] if choices else '')

    def display_result(result, paths=None):
        current['result'] = result
        current['paths'] = paths or {}
        set_text(overview, app.render_text(result))
        set_text(raw, json.dumps(result, ensure_ascii=False, indent=2))
        matrix.delete(*matrix.get_children())
        for row in result.get('matrix', []):
            matrix.insert('', 'end', values=(
                row.get('principal_id', ''), row.get('tenant_id', ''),
                row.get('object_id', ''), row.get('object_tenant_id', ''),
                row.get('action', ''), row.get('verdict', ''),
                row.get('function', ''), row.get('object', ''),
                ', '.join(row.get('rule_ids', [])),
            ))
        lines = []
        for plan in result.get('plans', []):
            lines.append('QUAN SÁT: ' + plan.get('observation_id', ''))
            for item in plan.get('checks', []):
                lines.append(f"  {item.get('id')}  |  {item.get('title')}  |  ưu tiên={item.get('priority')}")
                lines.append('    ' + str(item.get('reason', '')))
                if item.get('feedback_samples'):
                    lines.append('    Phản hồi analyst: ' + str(item['feedback_samples']))
            lines.append('')
        set_text(plan_box, '\n'.join(lines) or 'Không có bước kiểm tra nào trong kết quả này.')
        observation_ids = [plan['observation_id'] for plan in result.get('plans', [])]
        observation_picker.configure(values=observation_ids)
        observation.set(observation_ids[0] if observation_ids else '')
        update_checks()
        if paths:
            report = paths.get('html') or paths.get('json')
            report_path.set('Báo cáo: ' + str(report))
        else:
            report_path.set('')

    def clear_review(message='Chọn Phân tích offline hoặc Qwen phân tích.'):
        current['result'] = None
        current['paths'] = {}
        observation.set('')
        check.set('')
        observation_picker.configure(values=[])
        check_picker.configure(values=[])
        matrix.delete(*matrix.get_children())
        report_path.set('')
        set_text(overview, message)
        set_text(plan_box, '')
        set_text(raw, '')

    def finish_poll():
        if not current['alive']:
            return
        try:
            success, kind, payload = work.get_nowait()
        except queue.Empty:
            win.after(120, finish_poll)
            return
        current['busy'] = False
        for widget in controls:
            widget.configure(state=normal_states[widget])
        if not success:
            status.set('Chưa hoàn tất — xem thông báo lỗi')
            messagebox.showerror('BurpAgent', payload, parent=win)
            return
        if kind == 'analysis':
            result, paths = payload
            display_result(result, paths)
            model_info = result.get('model_review', {})
            model_status = model_info.get('status', 'OFFLINE')
            status.set('Đã phân tích hồ sơ | ' + model_status
                       + ' | Nhất quán: ' + str(model_info.get('consistency_status', 'NOT_CHECKED'))
                       + ' | Chưa giải quyết: ' + str(model_info.get('unresolved_consistency_count', 0)))
        elif kind == 'benchmark':
            result, paths = payload
            display_result(result, paths)
            set_text(overview, 'BENCHMARK TỔNG HỢP OFFLINE\n'
                     'Đây là kết quả bộ quy tắc trên ca tổng hợp, không phải độ chính xác Qwen.\n\n'
                     + json.dumps(result, ensure_ascii=False, indent=2))
            book.select(0)
            status.set('Đã chạy benchmark tổng hợp offline')
        elif kind == 'doctor':
            set_text(overview, json.dumps(payload, ensure_ascii=False, indent=2))
            book.select(0)
            status.set('Đã kiểm tra môi trường local')

    def background(kind, operation):
        if current['busy']:
            return
        current['busy'] = True
        for widget in controls:
            widget.configure(state='disabled')
        status.set('Đang xử lý: ' + kind)

        def worker():
            try:
                work.put((True, kind, operation()))
            except Exception as exc:
                work.put((False, kind, str(exc)))

        threading.Thread(target=worker, daemon=True).start()
        win.after(120, finish_poll)

    def choose_case():
        path = filedialog.askopenfilename(parent=win, title='Mở hồ sơ authorization',
                                          filetypes=[('Authorization case JSON', '*.json')])
        if path:
            current['case'] = Path(path)
            clear_review()
            selected.set(path)
            status.set('Đã chọn hồ sơ. Bấm Phân tích offline hoặc Qwen phân tích.')

    def sample_case():
        try:
            path = app.create_demo(root)
            current['case'] = Path(path)
            clear_review('Đã tạo hồ sơ tổng hợp. Bấm Phân tích offline để thử bộ quy tắc.')
            selected.set('CA TỔNG HỢP · ' + str(path))
            status.set('Đã tạo ca tổng hợp. Bấm Phân tích offline để thử.')
        except Exception as exc:
            messagebox.showerror('Không tạo được ca mẫu', str(exc), parent=win)

    def analyze(use_model):
        if current['case'] is None:
            messagebox.showinfo('Chọn hồ sơ', 'Mở một case.json hoặc bấm Ca mẫu trước.', parent=win)
            return
        try:
            selected_tokens = int(tokens.get())
            selected_timeout = int(timeout.get())
            if not 256 <= selected_tokens <= 8192 or not 1 <= selected_timeout <= 300:
                raise ValueError('Tokens: 256–8192. Timeout: 1–300 giây.')
        except ValueError as exc:
            messagebox.showerror('Cấu hình', str(exc), parent=win)
            return
        case_path = current['case']
        selected_model = model.get().strip()
        selected_adaptive = adaptive.get()

        def operation():
            result = app.run_analysis(root, case_path, use_model=use_model,
                                      adaptive=selected_adaptive, model=selected_model,
                                      tokens=selected_tokens, timeout=selected_timeout)
            return result, app.save_result(root, result)

        background('analysis', operation)

    def feedback(rating):
        if current['result'] is None or not observation.get() or not check.get():
            messagebox.showinfo('Chọn bước kiểm tra', 'Phân tích hồ sơ rồi chọn quan sát và bước kiểm tra.', parent=win)
            return
        try:
            app.record_feedback(root, current['result'], observation.get(), check.get(), rating)
            status.set('Đã lưu phản hồi. Chạy lại ở chế độ Thích ứng để cập nhật thứ tự ưu tiên.')
        except Exception as exc:
            messagebox.showerror('Phản hồi', str(exc), parent=win)

    def benchmark():
        def operation():
            result = app.run_benchmark(root)
            return result, app.save_result(root, result)

        background('benchmark', operation)

    def open_html():
        path = current['paths'].get('html')
        if path and Path(path).is_file():
            webbrowser.open(Path(path).resolve().as_uri())
        else:
            messagebox.showinfo('Báo cáo', 'Phân tích một hồ sơ trước để tạo báo cáo HTML.', parent=win)

    def open_legacy():
        entry = Path(__file__).parent / 'legacy53' / 'adaptive53.py'
        try:
            subprocess.Popen([sys.executable, '-B', str(entry), '--root', str(root), 'gui'],
                             cwd=entry.parent,
                             env=dict(os.environ, PYTHONUTF8='1', PYTHONDONTWRITEBYTECODE='1'))
            status.set('Đã mở bộ đọc báo cáo V5.3')
        except OSError as exc:
            messagebox.showerror('Báo cáo V5.3', str(exc), parent=win)

    row = ttk.Frame(frame)
    row.pack(fill='x', pady=(0, 8))
    button(row, 'Mở case.json', choose_case)
    button(row, 'Ca mẫu', sample_case)
    button(row, 'Phân tích offline', lambda: analyze(False))
    button(row, 'Qwen phân tích', lambda: analyze(True))
    button(row, 'Benchmark', benchmark)
    button(row, 'Báo cáo V5.3', open_legacy)
    settings = ttk.Frame(frame)
    settings.pack(fill='x', pady=(0, 8))
    register(ttk.Checkbutton(settings, text='Thích ứng từ phản hồi', variable=adaptive)).pack(side='left', padx=(0, 14))
    ttk.Label(settings, text='Model:').pack(side='left')
    register(ttk.Entry(settings, textvariable=model, width=19)).pack(side='left', padx=(4, 12))
    ttk.Label(settings, text='Tokens:').pack(side='left')
    register(ttk.Spinbox(settings, from_=256, to=8192, increment=256, textvariable=tokens, width=6)).pack(side='left', padx=(4, 12))
    ttk.Label(settings, text='Timeout (s):').pack(side='left')
    register(ttk.Spinbox(settings, from_=1, to=300, increment=30, textvariable=timeout, width=5)).pack(side='left', padx=(4, 10))
    button(settings, 'Kiểm tra môi trường', lambda: background('doctor', lambda: app.doctor(root)))
    ttk.Label(frame, textvariable=selected, wraplength=1080).pack(anchor='w', pady=(0, 8))

    book = ttk.Notebook(frame)
    book.pack(fill='both', expand=True)
    overview = text_tab(book, 'Kết luận & bằng chứng')
    matrix_panel = ttk.Frame(book)
    book.add(matrix_panel, text='Ma trận quyền')
    columns = ('user', 'tenant', 'object_id', 'object_tenant', 'action', 'verdict', 'function', 'object', 'rules')
    matrix = ttk.Treeview(matrix_panel, columns=columns, show='headings')
    headings = ('Tài khoản', 'Tenant', 'Đối tượng', 'Tenant đối tượng', 'Hành động', 'Chính sách', 'Function', 'Object', 'Rule IDs')
    widths = (95, 80, 100, 100, 75, 90, 85, 85, 200)
    for col, title, width in zip(columns, headings, widths):
        matrix.heading(col, text=title)
        matrix.column(col, width=width, minwidth=65, stretch=True)
    vertical = ttk.Scrollbar(matrix_panel, orient='vertical', command=matrix.yview)
    horizontal = ttk.Scrollbar(matrix_panel, orient='horizontal', command=matrix.xview)
    matrix.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
    vertical.pack(side='right', fill='y')
    horizontal.pack(side='bottom', fill='x')
    matrix.pack(fill='both', expand=True)
    plan_box = text_tab(book, 'Bước kiểm tra tiếp theo')
    raw = text_tab(book, 'JSON & truy vết')
    set_text(overview, 'Mở case.json hoặc Ca mẫu, sau đó bấm Phân tích offline.\n\n'
             'Qwen phân tích dùng model được chọn trên LM Studio tại 127.0.0.1:1234; mặc định native với reasoning off.\n'
             'Kết quả phân tích chỉ dựa trên chính sách và bằng chứng có trong hồ sơ.\n'
             'Phản hồi model có phần kiểm tra nhất quán riêng; đề xuất bị từ chối vẫn hiện trong trace dù retry đã sửa.\n'
             'Phản hồi analyst giúp sắp xếp bước kiểm tra cho các phiên sau.')

    feedback_row = ttk.Frame(frame)
    feedback_row.pack(fill='x', pady=(10, 6))
    ttk.Label(feedback_row, text='Quan sát:').pack(side='left')
    observation_picker = register(ttk.Combobox(feedback_row, textvariable=observation,
                                              state='readonly', width=16), 'readonly')
    observation_picker.pack(side='left', padx=(4, 10))
    observation_picker.bind('<<ComboboxSelected>>', update_checks)
    ttk.Label(feedback_row, text='Bước:').pack(side='left')
    check_picker = register(ttk.Combobox(feedback_row, textvariable=check, state='readonly', width=22), 'readonly')
    check_picker.pack(side='left', padx=(4, 10))
    button(feedback_row, 'Hữu ích', lambda: feedback(1))
    button(feedback_row, 'Ít hữu ích', lambda: feedback(-1))
    button(feedback_row, 'Mở HTML', open_html)
    report_path = tk.StringVar()
    ttk.Label(frame, textvariable=report_path, wraplength=1080, style='Subtitle.TLabel').pack(anchor='w')
    ttk.Label(frame, textvariable=status, wraplength=1080).pack(anchor='w', pady=(6, 0))

    def close():
        current['alive'] = False
        win.destroy()

    win.protocol('WM_DELETE_WINDOW', close)
    win.mainloop()
