"""Numeric presentation and register projections. Never rewrite model inputs."""

import re
import tkinter as tk
from tkinter import ttk
from tkinter.font import nametofont

from .memory_map import REGISTERS

HIGHLIGHT = "#fff4b8"
_LITERAL = re.compile(
    r"(?<![\w.])(?:0[xX][\da-fA-F]+|(?:0b|_binary_)[01w]+|#x[\da-fA-F]+|#b[01]+|\d+)(?![\w.])"
)
_ADDRESS = re.compile(r"Mem\((\d+)\)")
_LAYOUT = sorted(
    ((base, size, name.upper()) for name, (base, size) in REGISTERS.items()),
    key=lambda row: (row[0], -row[1]),
)
_BY_BYTE = {}
for base, size, name in _LAYOUT:
    for address in range(base, base + size):
        _BY_BYTE.setdefault(f"Mem({address})", set()).add(name)


def number(value, radix=16, bits=0):
    if radix == 10:
        return str(value)
    if value < 0:
        return "-" + number(-value, radix, bits)
    if radix == 2:
        return "0b" + format(value, f"0{bits}b")
    return "0x" + format(value, f"0{(bits + 3) // 4}X")


def literals(text, radix=16):
    """Keep names, behaviour labels, floating-point literals and unknown bits intact."""

    def convert(match):
        token = match[0].replace("_binary_", "0b").replace("#", "0")
        if "w" in token:
            return token
        base = 16 if token[:2].lower() == "0x" else 2 if token.startswith("0b") else 10
        width = (len(token) - 2) * (4 if base == 16 else 1) if base != 10 else 0
        return number(int(token, base), radix, width)

    return _LITERAL.sub(convert, str(text))


def assembly_text(text):
    # Instruction addresses and machine-code bytes are already hex, even without a prefix.
    def line(raw):
        match = re.match(r"^(\s*(?:0x)?[0-9A-Fa-f]+:\s*(?:[0-9A-Fa-f]{2}\s+)*)(.*)$", raw)
        if not match:
            return raw
        code, sep, comment = match[2].partition(";")
        return match[1] + literals(code) + sep + comment

    return "\n".join(line(raw) for raw in text.split("\n"))


def byte_text(value, radix=16):
    if isinstance(value, int) or str(value).isdecimal():
        return number(int(value), radix, 8)
    return literals(value, radix)


def state_text(expression, radix):
    # A memory index always remains hexadecimal, even in decimal/binary value mode.
    def fact(match):
        return f"Mem({number(int(match[1]))})" + ("==" + byte_text(match[2], radix) if match[2] else "")

    pattern = re.compile(r"Mem\((\d+)\)(?:==(\d+)(?=\)|$|&&))?")
    result = []
    start = 0
    for match in pattern.finditer(expression):
        result.extend((literals(expression[start : match.start()], radix), fact(match)))
        start = match.end()
    result.append(literals(expression[start:], radix))
    return "".join(result).replace("&&", "\n&&")


def affected_registers(keys):
    names = set()
    for key in keys:
        names.update(_BY_BYTE.get(key, ()))
        if key.lower() in REGISTERS:
            names.add(key.upper())
    return frozenset(names)


def register_value(memory, base, size, radix):
    # Implicit zero bytes and explicit symbolic values have different meanings.
    values = [memory.get(f"Mem({base + i})", 0) for i in reversed(range(size))]
    if all(str(v).isdecimal() and int(v) < 256 for v in values):
        return number(int.from_bytes(bytes(map(int, values)), "big"), radix, 8 * size)
    return "[" + " ".join(byte_text(v, radix) for v in values) + "]"


def scrollable_text(parent, width=36, height=10):
    """Keep both axes independently accessible for long, unwrapped source lines."""
    parent.rowconfigure(0, weight=1)
    parent.columnconfigure(0, weight=1)
    view = tk.Text(parent, width=width, height=height, wrap="none", font="TkFixedFont", padx=5, pady=4)
    vertical = ttk.Scrollbar(parent, orient="vertical", command=view.yview)
    horizontal = ttk.Scrollbar(parent, orient="horizontal", command=view.xview)
    view.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
    view.grid(row=0, column=0, sticky="nsew")
    vertical.grid(row=0, column=1, sticky="ns")
    horizontal.grid(row=1, column=0, sticky="ew")
    bind_horizontal_scroll(view)
    return view


def bind_horizontal_scroll(view):
    def horizontal(event):
        direction = -1 if event.num == 4 or event.delta > 0 else 1
        view.xview_scroll(3 * direction, "units")
        return "break"

    for sequence in ("<Shift-MouseWheel>", "<Shift-Button-4>", "<Shift-Button-5>"):
        view.bind(sequence, horizontal)


class RegisterView(ttk.LabelFrame):
    def __init__(self, parent, tr):
        super().__init__(parent, text=tr("Регістри", "Registers"), padding=4)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        # Some Tk themes override row tag colours for unselected rows.
        ttk.Style(self).map("Registers.Treeview", background=[], foreground=[])
        self.table = tree = ttk.Treeview(
            self,
            columns=("name", "value"),
            show="headings",
            height=6,
            style="Registers.Treeview",
            selectmode="none",
        )
        bind_horizontal_scroll(tree)
        tree.heading("name", text=tr("Регістр", "Register"))
        tree.heading("value", text=tr("Значення", "Value"))
        tree.column("name", width=94, stretch=False)
        tree.column("value", width=190, anchor="w")
        tree.tag_configure("changed", background=HIGHLIGHT, foreground="black")
        tree.tag_configure("value", font="TkFixedFont")
        self.font = nametofont("TkFixedFont")
        y = ttk.Scrollbar(self, orient="vertical", command=tree.yview)
        x = ttk.Scrollbar(self, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=y.set, xscrollcommand=x.set)
        tree.grid(row=0, column=0, sticky="nsew")
        y.grid(row=0, column=1, sticky="ns")
        x.grid(row=1, column=0, sticky="ew")

    def render(self, memory, changed, active, radix=16, show_all=False):
        tree = self.table
        current = affected_registers(changed)
        keep = []
        width = 190
        for base, size, name in _LAYOUT:
            if not show_all and name not in active:
                continue
            value = (
                literals(memory[name], radix)
                if name in memory
                else register_value(memory, base, size, radix)
            )
            width = max(width, self.font.measure(value) + 18)
            tags = ("changed", "value") if name in current else ("value",)
            if tree.exists(name):
                tree.item(name, values=(name, value), tags=tags)
            else:
                tree.insert("", "end", iid=name, values=(name, value), tags=tags)
            keep.append(name)
        stale = set(tree.get_children()) - set(keep)
        if stale:
            tree.delete(*stale)
        tree.set_children("", *keep)
        tree.column("value", width=width, minwidth=width)
        if current:
            first = next(name for name in keep if name in current)
            if not tree.bbox(first):
                tree.see(first)


def render_memory(view, memory, changed, radix=16):
    x, y = view.xview()[0], view.yview()[0]
    view.configure(state="normal")
    view.delete("1.0", "end")
    for key, value in memory.items():
        label = literals(key)
        shown = byte_text(value, radix) if _ADDRESS.fullmatch(key) else literals(value, radix)
        view.insert("end", f"{label:<18} {shown}\n", "changed" if key in changed else ())
    view.yview_moveto(y)
    if view.tag_ranges("changed") and not view.dlineinfo("changed.first"):
        view.see("changed.first")
    view.xview_moveto(x)
    view.configure(state="disabled")
