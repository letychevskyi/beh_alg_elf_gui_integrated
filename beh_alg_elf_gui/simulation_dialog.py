"""Bilingual editor for the library's forward modelling options."""
import tkinter as tk
from tkinter import messagebox, ttk

from .simulation import CHOICES, DEFAULTS, options


LABELS = {
    "INTERPRETED": ("Інтерпретований режим", "Interpreted mode"),
    "SEMANTICS": ("Семантика дій", "Action semantics"),
    "ACCUMULATE_RUNS": ("Накопичувати запуски", "Keep separate runs"),
    "USE_LOCAL_INI": ("Читати локальний .ini", "Read local .ini"),
    "START_BEH": ("Початкова поведінка", "Start behaviour"),
    "START_ARGS": ("Аргументи через кому", "Arguments separated by commas"),
    "BEH_INPUT": ("Входи в поведінку", "Entries per behaviour"),
    "TRACE_COUNT": ("Кількість трас", "Trace count"),
    "TRACE_LENGTH": ("Довжина траси", "Trace length"),
    "STATE_COUNT": ("Кількість станів", "State count"),
    "TIME_LIMIT_MS": ("Час, мс", "Time, ms"),
    "ACTION_EVALUATION_MODE": ("Обчислення дій (GENERAL)", "Action evaluation (GENERAL)"),
    "SOLVER": ("Розв’язувач", "Solver"),
    "SOLVER_TIMEOUT_MS": ("Час розв’язувача, мс", "Solver timeout, ms"),
    "NUMERIC_PRECISION": ("Числова точність", "Numeric precision"),
    "SIMPLIFY_ENVIRONMENT": ("Спрощувати середовище", "Simplify environment"),
    "VISITED_STATE_CHECK": ("Перевіряти відвідані стани", "Check visited states"),
    "DUPLICATE_TRACE_POLICY": ("Дублікати трас", "Duplicate traces"),
    "SAVE_VISITED_TRACES": ("Зберігати траси до відвіданих станів", "Save traces to visited states"),
}


def show_settings(app):
    lang = int(app.language_var.get() == "en")
    dialog = tk.Toplevel(app)
    dialog.title(app._tr("model_settings"))
    dialog.transient(app)
    frame = ttk.Frame(dialog, padding=12)
    frame.pack(fill="both", expand=True)
    frame.columnconfigure(1, weight=1)
    config = app.app_config.get("modelling", {})
    variables = {}
    for row, (key, labels) in enumerate(LABELS.items()):
        default = DEFAULTS[key]
        ttk.Label(frame, text=labels[lang]).grid(row=row, column=0, sticky="w", padx=(0, 14))
        if isinstance(default, bool):
            var = tk.BooleanVar(dialog)
            widget = ttk.Checkbutton(frame, variable=var)
        else:
            var = tk.StringVar(dialog)
            if key in CHOICES:
                widget = ttk.Combobox(frame, textvariable=var, values=CHOICES[key], state="readonly")
            else:
                widget = ttk.Entry(frame, textvariable=var)
        variables[key] = var
        widget.grid(row=row, column=1, sticky="ew", pady=2)

    def populate(values):
        for key, var in variables.items():
            value = values.get(key, DEFAULTS[key])
            var.set("" if value is None else value)

    def save():
        try:
            app.app_config["modelling"] = options({key: var.get() for key, var in variables.items()})
        except ValueError as exc:
            field = LABELS.get(str(exc), (str(exc), str(exc)))[lang]
            messagebox.showerror(dialog.title(), ("Некоректне значення для поля ", "Invalid value for ")[lang]
                                 + field, parent=dialog)
            return
        app._save_app_config()
        dialog.destroy()

    populate(config)
    hint = (
        "Порожній старт — перше рівняння. Порожній ліміт — без обмеження.\n"
        "by_mode — 2 входи без інтерпретації, без ліміту з інтерпретацією.\n"
        "За замовчуванням пам’ять заповнюють дії під час виконання.",
        "Blank start uses the first equation. Blank limits are unlimited.\n"
        "by_mode allows 2 entries in structural mode and unlimited entries in interpreted mode.\n"
        "By default, actions populate memory during execution.",
    )
    ttk.Label(frame, text=hint[lang]).grid(row=len(LABELS), columnspan=2, pady=10, sticky="w")
    buttons = ttk.Frame(frame)
    buttons.grid(row=len(LABELS) + 1, columnspan=2, sticky="ew")
    ttk.Button(buttons, text=("Типові значення", "Defaults")[lang],
               command=lambda: populate({**DEFAULTS, "INTERPRETED": True})).pack(side="left")
    ttk.Button(buttons, text=("Зберегти", "Save")[lang], command=save).pack(side="right")
    ttk.Button(buttons, text=app._tr("cancel"), command=dialog.destroy).pack(side="right", padx=6)
    dialog.bind("<Escape>", lambda event: dialog.destroy())
    dialog.grab_set()
