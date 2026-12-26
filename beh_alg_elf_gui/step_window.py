"""Built-in instruction controls and read-only views of the current model."""

import re
import tkinter as tk
from tkinter import ttk

from .memory_map import REGISTERS
from .simulation import _resolve_x86_add
from .value_view import (
    HIGHLIGHT,
    RegisterView,
    affected_registers,
    assembly_text,
    literals,
    render_memory,
    scrollable_text,
    state_text,
)


def source_ranges(text, assembly, graphs):
    if assembly:
        addresses = {int(n[1:], 16): n for n in graphs if re.fullmatch(r"B[\da-fA-F]+", n)}
        for line, content in enumerate(text.splitlines(), 1):
            match = re.match(r"\s*(?:0x)?([\da-fA-F]+):", content)
            if match and (name := addresses.get(int(match[1], 16))):
                yield name, f"{line}.0", f"{line}.end"
    else:
        for line, content in enumerate(text.splitlines(), 1):
            for match in re.finditer(r"\b(\w+)\s*(?:\([^()]*\))?\s*=(?!=)", content.split("//")[0]):
                if match[1] in graphs:
                    yield match[1], f"{line}.{match.start()}", f"{line}.{match.end(1)}"


def cells(expression):
    pairs = re.findall(r"\b((?:R|M|Mem)\([^()]+\)|[A-Z][A-Z0-9_.]*)\s*==\s*([^\s)&|]+)", expression)
    return {k: v for k, v in pairs if "(" in k or k.lower() in REGISTERS or k in ("ZF", "CF", "OF")}


def changes_at(environment, before):
    if hasattr(environment, "mem_changes"):
        return environment.mem_changes
    previous = cells(before.expression)
    return {k for k, v in cells(environment.expression).items() if previous.get(k) != v}


class StepWindow(tk.Toplevel):
    def __init__(self, app, session, behaviour, assembly):
        super().__init__(app)
        self.session = session
        self.tr = lambda uk, en: uk if app.language_var.get() == "uk" else en
        tr = self.tr
        self.title(app._tr("step_mode"))
        self.geometry("1120x720")
        self.transient(app)
        self.running = None
        self.pending = None
        self.protocol("WM_DELETE_WINDOW", self.close)
        bar = ttk.Frame(self, padding=6)
        bar.pack(fill="x")
        self.buttons = []
        for label, command in [
            (tr("← Назад", "← Back"), self.back),
            (tr("Дія", "Action"), lambda: self.start("action")),
            (tr("Інструкція", "Instruction"), lambda: self.start("instruction")),
            (tr("Продовжити", "Continue"), lambda: self.start("run")),
            (tr("Пауза", "Pause"), self.pause),
        ]:
            button = ttk.Button(bar, text=label, command=command)
            button.pack(side="left", padx=2)
            self.buttons.append(button)
        self.choice = ttk.Combobox(bar, state="readonly", width=35)
        self.choice.pack(side="left", fill="x", expand=True, padx=8)
        ttk.Label(
            self,
            text=tr(
                "F9 або подвійне клацання на адресі чи імені поведінки — точка зупинки.   ∅ — дія відсутня в .act",
                "F9 or double-click an address or behaviour name to toggle a breakpoint.   ∅ means absent from .act",
            ),
        ).pack(anchor="w", padx=10)
        self.status = ttk.Label(self, padding=8, wraplength=1020)
        self.status.pack(fill="x", side="bottom")
        panes = ttk.Panedwindow(self, orient="vertical")
        panes.pack(fill="both", expand=True, padx=6)
        top = ttk.Panedwindow(panes, orient="horizontal")
        bottom = ttk.Panedwindow(panes, orient="horizontal")
        panes.add(top, weight=3)
        panes.add(bottom, weight=2)
        controls = ttk.Frame(panes, padding=(4, 3))
        panes.insert(1, controls, weight=0)
        ttk.Label(controls, text=tr("Значення стану та пам’яті", "State and memory values")).pack(
            side="left", padx=5
        )
        self.radix = tk.IntVar(self, value=16)
        self.radix_buttons = {}
        for base, label in ((16, "HEX"), (2, "BIN"), (10, "DEC")):
            button = ttk.Radiobutton(
                controls, text=label, value=base, variable=self.radix, command=self.refresh_values
            )
            button.pack(side="left", padx=5)
            self.radix_buttons[base] = button
        self.show_all = tk.BooleanVar(self, value=False)
        self.register_toggle = ttk.Checkbutton(
            controls,
            text=tr("Усі регістри", "All registers"),
            variable=self.show_all,
            command=self.refresh_values,
        )
        self.register_toggle.pack(side="left", padx=16)
        self.stack_label = ttk.Label(controls)
        self.stack_label.pack(side="left", padx=4)
        self.active_by_depth = [frozenset()]
        self.instruction_changes = None
        self.last_source = None
        self.sources = []
        self.targets = {}
        for asm, title, text in (
            (True, app._tr("disassembled_code"), assembly),
            (False, app._tr("behaviour_algebra"), _resolve_x86_add(behaviour)),
        ):
            if asm:
                text = assembly_text(text)
            else:
                text = "\n".join(
                    literals(code) + sep + comment
                    for code, sep, comment in (line.partition("//") for line in text.split("\n"))
                )
            view = self.panel(top, title, text)
            ranges = {name: (start, end) for name, start, end in source_ranges(text, asm, session.graphs)}
            self.sources.append((view, ranges))
            lines = self.targets[view] = {}
            for name, (start, _) in ranges.items():
                line, column = map(int, start.split("."))
                lines.setdefault(line, []).append((column, name))
            view.tag_configure("current", background="#ffdf80", foreground="black")
            view.tag_configure("stop", foreground="#bd1230", underline=True, background="#ffd6dc")
            view.bind("<Double-Button-1>", lambda e: self.toggle(e.widget, f"@{e.x},{e.y}"))
            view.bind("<F9>", lambda e: self.toggle(e.widget, "insert"))
        self.env = self.panel(bottom, tr("Середовище", "Environment"), "")
        self.registers = RegisterView(bottom, tr)
        bottom.add(self.registers, weight=1)
        self.memory = self.panel(bottom, tr("Пам’ять", "Memory"), "")
        self.memory.tag_configure("changed", background=HIGHLIGHT, foreground="black")
        self.refresh()
        self.grab_set()

    def panel(self, parent, title, text):
        box = ttk.LabelFrame(parent, text=title, padding=4)
        parent.add(box, weight=1)
        view = scrollable_text(box)
        view.insert("1.0", text)
        view.configure(state="disabled")
        return view

    def toggle(self, view, index):
        line, column = map(int, view.index(index).split("."))
        targets = self.targets[view].get(line)
        if targets:
            name = next((n for start, n in reversed(targets) if start <= column), targets[0][1])
            self.session.breakpoints.symmetric_difference_update({name})
            for widget, mapping in self.sources:
                if name in mapping:
                    change = widget.tag_add if name in self.session.breakpoints else widget.tag_remove
                    change("stop", *mapping[name])
        return "break"

    def refresh(self):
        s, tr = self.session, self.tr
        name = s.frame.name if s.frame else ""
        for view, ranges in self.sources:
            view.tag_remove("current", "1.0", "end")
            if name in ranges:
                start, end = ranges[name]
                view.tag_add("current", start, end)
                if name != self.last_source:
                    view.see(start)
                    if start.endswith(".0"):
                        view.xview_moveto(0)
        self.last_source = name
        choices = s.choices()
        self.choice.set("")
        self.choice.configure(values=[f"{i}. {literals(s.call(n))}" for i, n in enumerate(choices, 1)])
        if len(choices) == 1:
            self.choice.current(0)
        elif choices:
            self.choice.set(tr("Оберіть гілку", "Select a branch"))
        self.choice.configure(state="readonly" if len(choices) > 1 and not self.running else "disabled")
        forward = bool(choices) and not self.running
        for button, enabled in zip(
            self.buttons, [s.history and not self.running, forward, forward, forward, self.running]
        ):
            button.configure(state="normal" if enabled else "disabled")
        info = name or tr("Завершено", "Finished")
        if s.blocked:
            info += tr(" • Рух уперед заблоковано • ", " • Forward blocked • ") + s.blocked
        elif s.at_breakpoint:
            info += tr(" • Точка зупинки", " • Breakpoint")
        if s.last:
            info += tr(" • Остання дія ", " • Last action ") + literals(s.last)
        self.status.configure(text=info, foreground="#b31f35" if s.blocked else "")
        self.refresh_values()

    def refresh_values(self):
        s = self.session
        radix = self.radix.get()
        stack = getattr(s.environment, "stack", None)
        self.stack_label.configure(
            text=(
                self.tr("Стек", "Stack") + f" Mem[{stack.start:#X} … {stack.stop - 1:#X}]"
                if stack
                else ""
            )
        )
        x, y = self.env.xview()[0], self.env.yview()[0]
        self.env.configure(state="normal")
        self.env.delete("1.0", "end")
        self.env.insert("1.0", state_text(s.environment.expression, radix))
        self.env.configure(state="disabled")
        self.env.yview_moveto(y)
        self.env.xview_moveto(x)
        if hasattr(s.environment, "mem_changes"):
            from .bit_runtime import display

            memory = {k: display(v) for k, v in s.environment.cells.items() if k.startswith("Mem(")}
        else:
            memory = cells(s.environment.expression)
        changed = changes_at(s.environment, s.history[-1][1]) if s.history else {}
        depth = len(s.history)
        del self.active_by_depth[depth + 1 :]
        while len(self.active_by_depth) <= depth:
            i = len(self.active_by_depth)
            changes = changed if i == depth else changes_at(s.history[i][1], s.history[i - 1][1])
            self.active_by_depth.append(self.active_by_depth[-1] | affected_registers(changes))
        if self.instruction_changes is not None:
            changed = self.instruction_changes
        self.registers.render(memory, changed, self.active_by_depth[-1], radix, self.show_all.get())
        render_memory(self.memory, memory, changed, radix)

    def back(self):
        self.instruction_changes = None
        self.session.back()
        self.refresh()

    def start(self, mode):
        if self.choice.current() < 0:
            self.choice.focus_set()
            return
        self.instruction_changes = set() if mode == "instruction" else None
        self.running = mode
        self.tick(self.choice.current())

    def tick(self, branch=0):
        self.pending = None
        s = self.session
        before = s.environment
        performed = s.step(branch)
        if self.instruction_changes is not None and performed and before is not s.environment:
            self.instruction_changes.update(changes_at(s.environment, before))
        if (
            self.running == "action"
            and performed
            or s.blocked
            or not s.frame
            or s.at_breakpoint
            or len(s.choices()) > 1
            or self.running == "instruction"
            and s.at_instruction
        ):
            self.running = None
        self.refresh()
        if self.running:
            self.pending = self.after(15, self.tick)

    def pause(self):
        if self.pending:
            self.after_cancel(self.pending)
        self.pending = self.running = None
        self.refresh()

    def close(self):
        if self.pending:
            self.after_cancel(self.pending)
        self.destroy()
