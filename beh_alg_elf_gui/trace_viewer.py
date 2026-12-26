"""Read-only replay of action / changed memory pairs."""

import re
import tkinter as tk
from bisect import bisect_right
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .traces import read_trace
from .value_view import (
    HIGHLIGHT,
    RegisterView,
    affected_registers,
    byte_text,
    literals,
    render_memory,
    scrollable_text,
)


def latest_trace(source):
    if not source:
        return None
    source = Path(source)
    root = source.parent / "traces"
    pattern = re.compile(re.escape(source.stem) + r"(?:_\d{8}_\d{6}_\d{6})?")
    candidates = (p for p in root.glob("*/summary.json") if pattern.fullmatch(p.parent.name))
    latest = max(candidates, key=lambda p: p.stat().st_mtime_ns, default=None)
    if latest:
        trace = latest.with_name("trace_000001.json")
        if trace.is_file():
            return trace
    return None


class TraceViewer(tk.Toplevel):
    def __init__(self, app, path=None):
        super().__init__(app)
        self.title(app._tr("trace_viewer"))
        self.geometry("970x650")
        self.minsize(620, 340)
        self.tr = tr = lambda uk, en: uk if app.language_var.get() == "uk" else en
        self.index = -1
        self.pairs = []
        self.lines = []
        self.path = None
        self.initial_dir = Path(app.current_beh_path or app.current_disasm_path or ".").resolve()
        if self.initial_dir.is_file():
            self.initial_dir = self.initial_dir.parent
        bar = ttk.Frame(self, padding=8)
        bar.pack(fill="x")
        ttk.Button(bar, text=tr("Відкрити трасу…", "Open trace…"), command=self.choose).pack(side="left")
        self.previous = ttk.Button(
            bar, text=tr("← Назад", "← Back"), command=lambda: self.select(self.index - 1)
        )
        self.previous.pack(side="left", padx=(16, 4))
        self.next = ttk.Button(
            bar, text=tr("Далі →", "Next →"), command=lambda: self.select(self.index + 1)
        )
        self.next.pack(side="left")
        self.counter = ttk.Label(bar)
        self.counter.pack(side="left", padx=12)
        self.file_label = ttk.Label(self, anchor="w", padding=(10, 0, 10, 6))
        self.file_label.pack(fill="x")
        panes = ttk.Panedwindow(self, orient="horizontal")
        panes.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.timeline = self.panel(panes, tr("Дія та зміни Mem", "Action and Mem changes"), 3)
        right = ttk.Panedwindow(panes, orient="vertical")
        panes.add(right, weight=2)
        self.registers = RegisterView(right, tr)
        right.add(self.registers, weight=1)
        self.memory = self.panel(right, tr("Пам’ять після кроку", "Memory after step"), 2)
        self.timeline.tag_configure("action", foreground="#164780", spacing1=8, spacing3=4)
        self.timeline.tag_configure("selected", background="#24558a", foreground="white")
        self.timeline.bind("<Button-1>", self.clicked)
        for key, delta in (("Left", -1), ("Right", 1), ("Up", -1), ("Down", 1)):
            self.bind(f"<{key}>", lambda e, d=delta: self.select(self.index + d))
        self.bind("<Home>", lambda e: self.select(0))
        self.bind("<End>", lambda e: self.select(len(self.pairs) - 1))
        self.bind("<Escape>", lambda e: self.destroy())
        self.select(-1)
        if path:
            self.load(path)
        else:
            self.after_idle(self.choose)

    def panel(self, panes, title, weight):
        box = ttk.LabelFrame(panes, text=title, padding=5)
        panes.add(box, weight=weight)
        view = scrollable_text(box)
        view.tag_configure("changed", background=HIGHLIGHT, foreground="black")
        view.configure(state="disabled")
        return view

    def choose(self):
        path = filedialog.askopenfilename(
            parent=self,
            title=self.title(),
            initialdir=self.path.parent if self.path else self.initial_dir,
            filetypes=[(self.tr("Траси", "Traces"), "trace_*.json"), ("JSON", "*.json")],
        )
        if path:
            self.load(path)
        elif not self.path:
            self.destroy()

    def load(self, path):
        try:
            pairs = read_trace(path)
        except (OSError, TypeError, ValueError) as exc:
            messagebox.showerror(self.title(), str(exc), parent=self)
            return
        self.path = Path(path)
        self.file_label.configure(text=str(self.path))
        self.pairs = pairs
        self.lines = []
        self.index = -1
        self.state_mem = {}
        view = self.timeline
        view.configure(state="normal")
        view.delete("1.0", "end")
        for i, (action, changes) in enumerate(pairs, 1):
            self.lines.append(int(view.index("end-1c").split(".")[0]))
            view.insert("end", f"{i:04}   {literals(action)}\n", "action")
            for key, value in changes.items():
                view.insert("end", f"       {literals(key)} = {byte_text(value)}\n", "changed")
            if not changes:
                view.insert("end", self.tr("       Без змін\n", "       No changes\n"))
        view.configure(state="disabled")
        self.select(0)
        self.focus_set()

    def clicked(self, event):
        line = int(self.timeline.index(f"@{event.x},{event.y}").split(".")[0])
        self.select(bisect_right(self.lines, line) - 1, scroll=False)

    def select(self, index, scroll=True):
        count = len(self.pairs)
        index = min(max(index, 0), count - 1)
        self.previous.configure(state="normal" if index > 0 else "disabled")
        self.next.configure(state="normal" if index + 1 < count else "disabled")
        self.counter.configure(text=f"{index + 1} / {count}")
        if not count:
            render_memory(self.memory, {}, {})
            self.registers.render({}, {}, set())
            return
        if index < self.index:
            self.state_mem.clear()
            self.index = -1
        for i in range(self.index + 1, index + 1):
            self.state_mem.update(self.pairs[i][1])
        self.index = index
        line = self.lines[index]
        self.timeline.tag_remove("selected", "1.0", "end")
        self.timeline.tag_add("selected", f"{line}.0", f"{line}.end")
        if scroll:
            self.timeline.see(f"{line}.0")
        changed = self.pairs[index][1]
        render_memory(self.memory, self.state_mem, changed)
        self.registers.render(self.state_mem, changed, affected_registers(self.state_mem))
        return "break"
