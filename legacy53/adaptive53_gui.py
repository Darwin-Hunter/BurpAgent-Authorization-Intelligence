"""Tkinter desktop: one window for local report-quality review and feedback."""
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from adaptive53 import MODES, TOPICS, doctor, load_report, project_report, render, review, sample, save_review, vote


def launch(root):
    win=tk.Tk(); win.title('BurpAgent V5.3 | Adaptive Local Review'); win.geometry('980x740'); win.minsize(720,540)
    style=ttk.Style(win); style.configure('Title.TLabel',font=('Segoe UI',18,'bold')); style.configure('Sub.TLabel',font=('Segoe UI',10))
    frame=ttk.Frame(win,padding=18); frame.pack(fill='both',expand=True)
    ttk.Label(frame,text='BURPAGENT / ADAPTIVE 5.3',style='Title.TLabel').pack(anchor='w')
    ttk.Label(frame,text='Single Qwen3.5-9B  |  Local report QA  |  Analyst-approved memory',style='Sub.TLabel').pack(anchor='w',pady=(3,16))
    selected=tk.StringVar(value='Synthetic benchmark (no target data)'); status=tk.StringVar(value='Ready. No model calls yet.'); topic=tk.StringVar(value=''); lang=tk.StringVar(value='vi'); mode=tk.StringVar(value='adaptive')
    current=[project_report(sample())]; last=[None]; busy=[False]; jobs=queue.Queue()
    ttk.Label(frame,textvariable=selected,wraplength=870).pack(anchor='w',pady=(0,7))
    buttons=ttk.Frame(frame); buttons.pack(fill='x',pady=4)
    controls=[]
    def add_button(parent,label,fn):
        b=ttk.Button(parent,text=label,command=fn); b.pack(side='left',padx=(0,6)); controls.append(b); return b
    def refresh_topics():
        vals=list(current[0]['weights']); picker.configure(values=vals); topic.set(vals[0]); last[0]=None
    def output(text):
        box.configure(state='normal'); box.delete('1.0','end'); box.insert('1.0',text); box.configure(state='disabled')
    def open_report():
        p=filedialog.askopenfilename(filetypes=[('BurpAgent JSON reports','*.json')])
        if not p:return
        try: current[0]=load_report(p); selected.set(p); refresh_topics(); status.set('Report loaded (metadata projection only).'); output('Choose Offline plan or Qwen review.')
        except Exception as e:messagebox.showerror('Report error',str(e))
    def load_sample():
        current[0]=project_report(sample()); selected.set('Synthetic benchmark (no target data)'); refresh_topics(); output('Synthetic report loaded.'); status.set('Ready')
    def finish_poll():
        try: ok,data=jobs.get_nowait()
        except queue.Empty: win.after(100,finish_poll); return
        busy[0]=False
        for c in controls:c.configure(state='normal')
        if ok:
            res,path=data; last[0]=res; output(render(res,lang.get())+'\n\n[REPORT] '+str(path)); status.set(res['status'])
        else: status.set('Review failed'); messagebox.showerror('Review error',data)
    def start(use_model):
        if busy[0]:return
        if use_model and not messagebox.askyesno('Local model','Call Qwen3.5-9B through 127.0.0.1:1234? Only allowlisted report metadata will be sent.'):return
        report=current[0]; adaptive=mode.get()=='adaptive'; busy[0]=True
        for c in controls:c.configure(state='disabled')
        status.set('Running local Qwen review...' if use_model else 'Preparing offline plan...')
        def task():
            try:
                res=review(root,report,use_model=use_model,adaptive=adaptive); jobs.put((True,(res,save_review(root,res))))
            except Exception as e:jobs.put((False,str(e)))
        threading.Thread(target=task,daemon=True).start(); win.after(100,finish_poll)
    add_button(buttons,'Open V5.2 / V5.2.1 report',open_report)
    add_button(buttons,'Sample',load_sample)
    add_button(buttons,'Offline plan',lambda:start(False))
    add_button(buttons,'Qwen review',lambda:start(True))
    settings=ttk.Frame(frame); settings.pack(fill='x',pady=7)
    ttk.Label(settings,text='Mode:').pack(side='left'); ttk.Combobox(settings,textvariable=mode,values=['adaptive','baseline'],state='readonly',width=12).pack(side='left',padx=(3,12)); ttk.Label(settings,text='Language:').pack(side='left'); ttk.Combobox(settings,textvariable=lang,values=['vi','en'],state='readonly',width=6).pack(side='left',padx=3)
    main=ttk.Frame(frame); main.pack(fill='both',expand=True,pady=5)
    box=tk.Text(main,wrap='word',font=('Consolas',11),padx=10,pady=10,state='disabled'); bar=ttk.Scrollbar(main,command=box.yview); box.configure(yscrollcommand=bar.set); bar.pack(side='right',fill='y'); box.pack(side='left',fill='both',expand=True)
    bottom=ttk.Frame(frame); bottom.pack(fill='x',pady=(10,4)); ttk.Label(bottom,text='Analyst feedback:').pack(side='left',padx=(0,6)); picker=ttk.Combobox(bottom,textvariable=topic,state='readonly',width=14); picker.pack(side='left',padx=(0,8)); refresh_topics()
    def rate(r):
        if busy[0]:return
        try: vote(root,current[0],topic.get(),r); status.set('Feedback saved. Adaptive ordering changes on next review.');
        except Exception as e:messagebox.showerror('Feedback error',str(e))
    add_button(bottom,'Useful',lambda:rate(1)); add_button(bottom,'Less useful',lambda:rate(-1))
    ttk.Label(frame,textvariable=status,wraplength=870).pack(anchor='w',pady=(5,0)); output('Open an existing report or use the synthetic example. Offline plan does not call Qwen.\nFeedback changes priorities, not verified facts.'); win.mainloop()
