from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Optional

from .elf_utils import ElfScanResult, human_size
from .memory_map import DEFAULT_STACK_TOP


@dataclass
class DisassemblyOptions:
    output_path: str
    intel_syntax: bool = True
    synthetic_main_base: int = 0x400000
    synthetic_gap: int = 0x10000000
    synthetic_stack_top: int = DEFAULT_STACK_TOP


def objdump_available() -> bool:
    return shutil.which("objdump") is not None


def _objdump_command(path: str, adjust_vma: int, intel_syntax: bool) -> List[str]:
    cmd = ["objdump", "-d", "-w"]
    if intel_syntax:
        cmd.append("-Mintel")
    if adjust_vma:
        cmd.append(f"--adjust-vma=0x{adjust_vma:x}")
    cmd.append(path)
    return cmd


def _run_objdump_to_file(path: str, adjust_vma: int, intel_syntax: bool, out, cancel_event=None) -> None:
    """Run objdump and stream stdout directly into the combined output file.

    This avoids a deadlock that happens when stdout=PIPE is used for large
    binaries/libraries: objdump can fill the OS pipe buffer and block while the
    GUI worker waits for the process to exit.
    """
    cmd = _objdump_command(path, adjust_vma, intel_syntax)
    out.flush()
    proc = subprocess.Popen(cmd, text=True, stdout=out, stderr=subprocess.PIPE)
    stderr_chunks: list[str] = []

    while proc.poll() is None:
        if cancel_event is not None and cancel_event.is_set():
            proc.terminate()
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=1.0)
            raise RuntimeError("Operation cancelled")
        time.sleep(0.05)

    _stdout, stderr = proc.communicate()
    if stderr:
        stderr_chunks.append(stderr)
    if proc.returncode != 0:
        raise RuntimeError(f"objdump failed for {path}:\n{''.join(stderr_chunks)}")


def disassemble_combined(
    scan: ElfScanResult,
    options: DisassemblyOptions,
    progress: Optional[Callable[[str], None]] = None,
    cancel_event=None,
) -> str:
    if not objdump_available():
        raise RuntimeError("objdump not found. Install binutils: sudo apt install binutils")

    out_path = Path(options.output_path).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    objects: List[tuple[str, str, str, int, int]] = []
    base = options.synthetic_main_base

    # Full-process model: if PT_INTERP exists, the dynamic loader is the first code.
    loader_entry = 0
    loader_label = "static/no PT_INTERP loader"
    if scan.loader and scan.loader.found and scan.loader.path:
        loader_entry = base + scan.loader.entry_point
        loader_label = f"{scan.loader.name} ({scan.loader.path})"
        objects.append(("LOADER", scan.loader.name, scan.loader.path, base, scan.loader.entry_point))
        base += options.synthetic_gap

    main_base = base
    main_entry = main_base + scan.entry_point
    objects.append(("MAIN", "program", scan.elf_path, main_base, scan.entry_point))
    base += options.synthetic_gap

    for lib in scan.libraries:
        if lib.found and lib.path:
            objects.append((f"LIB {lib.name}", lib.name, lib.path, base, 0))
            base += options.synthetic_gap

    process_entry = loader_entry if loader_entry else main_entry

    with open(out_path, "w", encoding="utf-8", errors="replace") as out:
        out.write("; Combined disassembly in a synthetic unified address space\n")
        out.write("; Full process model: B0 starts at the dynamic loader entry when PT_INTERP exists.\n")
        out.write(f"; Main ELF: {scan.elf_path}\n")
        out.write(f"; Loader: {loader_label}\n")
        out.write(f"; Original main entry_point = 0x{scan.entry_point:x}\n")
        out.write(f"; Main synthetic_base = 0x{main_base:x}\n")
        out.write(f"; Main synthetic entry_point = 0x{main_entry:x}\n")
        if loader_entry:
            out.write(f"; Loader original entry_point = 0x{scan.loader.entry_point:x}\n")
            out.write(f"; Loader synthetic entry_point = 0x{loader_entry:x}\n")
        else:
            out.write("; Loader synthetic entry_point = none\n")
        out.write(f"; Process start entry_point = 0x{process_entry:x}\n")
        out.write(f"; Synthetic stack_top = 0x{options.synthetic_stack_top:x}\n")
        out.write(f"; Estimated size before generation: {human_size(scan.estimated_asm_size_bytes)}\n")
        out.write("; Addressing: objdump --adjust-vma is used per object.\n\n")

        for label, module_name, path, obj_base, obj_entry in objects:
            if cancel_event is not None and cancel_event.is_set():
                raise RuntimeError("Operation cancelled")
            if progress:
                progress(f"Disassembling {label}: {path}")
            out.write("\n")
            out.write("=" * 100 + "\n")
            out.write(f"; {label}\n")
            out.write(f"; module = {module_name}\n")
            out.write(f"; path = {path}\n")
            out.write(f"; synthetic_base = 0x{obj_base:x}\n")
            if obj_entry:
                out.write(f"; original_entry = 0x{obj_entry:x}\n")
                out.write(f"; synthetic_entry = 0x{obj_base + obj_entry:x}\n")
            out.write("=" * 100 + "\n\n")
            _run_objdump_to_file(path, obj_base, options.intel_syntax, out, cancel_event=cancel_event)
            out.write("\n")

    return str(out_path)
