# ELF Behaviour Algebra Translator

PyCharm/Tkinter project.

Run:

```bash
pip install -r requirements.txt
python main.py
```

Main GUI entry point: `beh_alg_elf_gui/gui.py`.

The menu item `Optimization -> Concretize Undetermined Control Flow` now invokes the real concretization pass from `beh_alg_elf_gui/concretizer.py`.
