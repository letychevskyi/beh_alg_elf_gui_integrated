from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from elftools.elf.elffile import ELFFile
from elftools.elf.dynamic import DynamicSection


DEFAULT_LIBRARY_DIRS = [
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/lib64",
    "/lib/x86_64-linux-gnu",
    "/usr/lib/x86_64-linux-gnu",
    "/lib/i386-linux-gnu",
    "/usr/lib/i386-linux-gnu",
    "/lib/aarch64-linux-gnu",
    "/usr/lib/aarch64-linux-gnu",
]


@dataclass
class LibraryInfo:
    name: str
    path: Optional[str]
    found: bool
    size_bytes: int = 0
    executable_bytes: int = 0
    source: str = ""


@dataclass
class LoaderInfo:
    name: str = ""
    path: Optional[str] = None
    found: bool = False
    entry_point: int = 0
    size_bytes: int = 0
    executable_bytes: int = 0
    source: str = ""
    kind: str = "static/no PT_INTERP"


@dataclass
class ElfScanResult:
    elf_path: str
    needed: List[str]
    rpath: List[str]
    runpath: List[str]
    libraries: List[LibraryInfo]
    main_size_bytes: int
    main_executable_bytes: int
    total_libraries_size_bytes: int
    total_libraries_executable_bytes: int
    estimated_asm_size_bytes: int
    entry_point: int = 0
    interpreter: Optional[str] = None
    loader: LoaderInfo | None = None


def hex_addr(value: int | None) -> str:
    if value is None:
        return "-"
    return f"0x{int(value):x}"


def human_size(value: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    size = float(value)
    for unit in units:
        if size < 1024 or unit == units[-1]:
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024
    return f"{value} B"


def _split_path_list(value: str, elf_dir: str) -> List[str]:
    result: List[str] = []
    for item in value.split(":"):
        if not item:
            continue
        item = item.replace("$ORIGIN", elf_dir).replace("${ORIGIN}", elf_dir)
        result.append(item)
    return result


def read_elf_entry_point(path: str) -> int:
    with open(path, "rb") as fh:
        elf = ELFFile(fh)
        return int(elf.header.get("e_entry", 0) or 0)


def read_pt_interp(path: str) -> Optional[str]:
    try:
        with open(path, "rb") as fh:
            elf = ELFFile(fh)
            for segment in elf.iter_segments():
                if segment.header.p_type == "PT_INTERP":
                    try:
                        return segment.get_interp_name()
                    except Exception:
                        data = segment.data().rstrip(b"\x00")
                        return data.decode("utf-8", errors="replace") if data else None
    except Exception:
        return None
    return None


def parse_dynamic_entries(elf_path: str) -> Tuple[List[str], List[str], List[str]]:
    elf_dir = str(Path(elf_path).resolve().parent)
    needed: List[str] = []
    rpath: List[str] = []
    runpath: List[str] = []

    with open(elf_path, "rb") as fh:
        elf = ELFFile(fh)
        for section in elf.iter_sections():
            if not isinstance(section, DynamicSection):
                continue
            for tag in section.iter_tags():
                if tag.entry.d_tag == "DT_NEEDED":
                    needed.append(tag.needed)
                elif tag.entry.d_tag == "DT_RPATH":
                    rpath.extend(_split_path_list(tag.rpath, elf_dir))
                elif tag.entry.d_tag == "DT_RUNPATH":
                    runpath.extend(_split_path_list(tag.runpath, elf_dir))
    return needed, rpath, runpath


def get_ldconfig_cache() -> Dict[str, str]:
    cache: Dict[str, str] = {}
    try:
        proc = subprocess.run(["ldconfig", "-p"], text=True, capture_output=True, check=False)
    except FileNotFoundError:
        return cache
    pattern = re.compile(r"\s*(\S+)\s+\([^)]*\)\s+=>\s+(\S+)")
    for line in proc.stdout.splitlines():
        match = pattern.match(line)
        if match:
            name, path = match.groups()
            if name not in cache:
                cache[name] = path
    return cache


def resolve_library(name: str, search_dirs: Iterable[str], cache: Dict[str, str]) -> Tuple[Optional[str], str]:
    candidate_path = Path(name)
    if candidate_path.is_absolute() and candidate_path.exists():
        return str(candidate_path.resolve()), "absolute"
    for directory in search_dirs:
        candidate = Path(directory) / name
        if candidate.exists():
            return str(candidate.resolve()), str(directory)
    if name in cache and Path(cache[name]).exists():
        return str(Path(cache[name]).resolve()), "ldconfig"
    return None, "not found"


def file_size(path: Optional[str]) -> int:
    if not path:
        return 0
    try:
        return Path(path).stat().st_size
    except OSError:
        return 0


def executable_section_bytes(path: Optional[str]) -> int:
    if not path or not Path(path).exists():
        return 0
    total = 0
    try:
        with open(path, "rb") as fh:
            elf = ELFFile(fh)
            for section in elf.iter_sections():
                flags = int(section["sh_flags"])
                size = int(section["sh_size"])
                # SHF_EXECINSTR = 0x4
                if flags & 0x4:
                    total += size
    except Exception:
        return 0
    return total


def estimate_disassembly_size(main_exec_bytes: int, library_exec_bytes: int, loader_exec_bytes: int = 0) -> int:
    # Objdump textual output is commonly several times larger than instruction bytes.
    return int((main_exec_bytes + library_exec_bytes + loader_exec_bytes) * 7.5) + 64 * 1024


def scan_elf(elf_path: str) -> ElfScanResult:
    path = str(Path(elf_path).resolve())
    if not Path(path).exists():
        raise FileNotFoundError(path)

    # Validate as ELF and read main metadata.
    entry_point = read_elf_entry_point(path)
    interpreter = read_pt_interp(path)

    needed, rpath, runpath = parse_dynamic_entries(path)
    elf_dir = str(Path(path).parent)
    ld_library_path = [p for p in os.environ.get("LD_LIBRARY_PATH", "").split(":") if p]

    search_dirs: List[str] = []
    # Linux loader order is more nuanced; this order is a practical approximation.
    search_dirs.extend(runpath)
    search_dirs.extend(rpath)
    search_dirs.extend(ld_library_path)
    search_dirs.append(elf_dir)
    search_dirs.extend(DEFAULT_LIBRARY_DIRS)

    cache = get_ldconfig_cache()

    loader = LoaderInfo()
    if interpreter:
        loader_path, loader_source = resolve_library(interpreter, search_dirs, cache)
        loader = LoaderInfo(
            name=Path(interpreter).name,
            path=loader_path,
            found=loader_path is not None,
            entry_point=read_elf_entry_point(loader_path) if loader_path else 0,
            size_bytes=file_size(loader_path),
            executable_bytes=executable_section_bytes(loader_path),
            source=loader_source,
            kind="dynamic PT_INTERP loader",
        )

    libraries: List[LibraryInfo] = []
    for name in needed:
        lib_path, source = resolve_library(name, search_dirs, cache)
        libraries.append(
            LibraryInfo(
                name=name,
                path=lib_path,
                found=lib_path is not None,
                size_bytes=file_size(lib_path),
                executable_bytes=executable_section_bytes(lib_path),
                source=source,
            )
        )

    main_size = file_size(path)
    main_exec = executable_section_bytes(path)
    total_lib_size = sum(lib.size_bytes for lib in libraries)
    total_lib_exec = sum(lib.executable_bytes for lib in libraries)
    estimated = estimate_disassembly_size(main_exec, total_lib_exec, loader.executable_bytes if loader else 0)
    return ElfScanResult(
        elf_path=path,
        needed=needed,
        rpath=rpath,
        runpath=runpath,
        libraries=libraries,
        main_size_bytes=main_size,
        main_executable_bytes=main_exec,
        total_libraries_size_bytes=total_lib_size,
        total_libraries_executable_bytes=total_lib_exec,
        estimated_asm_size_bytes=estimated,
        entry_point=entry_point,
        interpreter=interpreter,
        loader=loader,
    )
