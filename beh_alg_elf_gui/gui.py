from __future__ import annotations

import threading
import time
import os
import re
import json
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

from .disassembler import DisassemblyOptions, disassemble_combined, objdump_available
from .elf_utils import ElfScanResult, human_size, scan_elf, hex_addr
from .translator import TranslateAlgebraBehaviour, analyse_behaviour_algebra_file, BehaviourAlgebraStats
from .x86_kb_translator import default_knowledge_base_path
from .knowledge_base import (
    build_actions_project_text,
    build_behaviour_project_text,
    build_environment_project_text,
    parse_knowledge_base,
    update_guard_actions_project_text,
)
from .optimizer import (
    remove_unreachable_code_from_file,
    remove_unreachable_code_from_text,
    reduce_linear_zone_from_file,
    reduce_linear_zone_from_text,
)
from .mock_actions import optimize_behavior_algebra_specifications
from .concretizer import (
    build_concretizer_elf_info,
    concretize_undetermined_control_flow_from_file,
    concretize_undetermined_control_flow_from_text,
    replace_inline_guard_actions_in_text,
)
from .stack_map import StackMapResult, build_stack_map


CONFIG_PATH = Path(__file__).resolve().parent.parent / "beh_alg_elf_gui_config.json"


TRANSLATIONS = {
    "uk": {
        "app_title": "Транслятор алгебри поведінок",
        "ready": "Готово",
        "no_search": "Пошук не задано",
        "working": "Виконується...",
        "menu_file": "Файл",
        "menu_edit": "Редагування",
        "menu_scan": "Сканування",
        "menu_actions": "Дії",
        "menu_knowledge_base": "База знань",
        "menu_settings": "Налаштування",
        "menu_optimization": "Оптимізація",
        "menu_operations": "Операції",
        "menu_view": "Вигляд",
        "menu_language": "Мова",
        "menu_about": "About",
        "open_elf": "Відкрити ELF...",
        "load_arm_binary": "Завантажити ARM бінарний код...",
        "open_disasm": "Відкрити дизасембльований файл...",
        "exit": "Вихід",
        "find": "Знайти...",
        "find_undefined": "Знайти Undefined",
        "find_undetbeh": "Знайти UndetBeh",
        "scan_elf_files": "Сканування ELF файлів",
        "scan_network": "Сканування локальної мережі",
        "scan_loaded_apps": "Сканування завантажених застосунків",
        "disassemble_combined": "Дизасемблювати разом",
        "translate_beh": "Транслювати в алгебру поведінок",
        "create_stack_maps": "Створення карт стеків",
        "load_knowledge_base": "Завантажити базу знань...",
        "deactivate_knowledge_base": "Деактивувати базу знань",
        "view_knowledge_base": "Продивитись базу знань у вікні",
        "create_algebraic_project": "Створити алгебраїчний проект",
        "translate": "Транслювати",
        "optimize_beh": "Оптимізувати специфікації алгебри поведінок",
        "remove_unreachable": "Видалити недосяжний код",
        "reduce_linear_zone": "Скоротити лінійну зону",
        "concretize": "Конкретизувати невизначений потік керування",
        "cancel_operation": "Скасувати операцію",
        "view_libraries": "Бібліотеки і статистика",
        "view_disassembly": "Дизасемблювання",
        "view_behaviour": "Алгебра поведінок",
        "view_log": "Журнал",
        "language_uk": "Українська",
        "language_en": "English",
        "toolbar_open_elf": "Відкрити ELF",
        "toolbar_scan": "Сканувати ELF",
        "toolbar_disassemble": "Дизасемблювати",
        "toolbar_open_disasm": "Відкрити дизасм.",
        "toolbar_translate": "Транслювати",
        "toolbar_concretize": "Конкретизувати",
        "toolbar_remove_unreachable": "Видалити недосяжне",
        "no_elf_selected": "ELF не вибрано",
        "statistics": "Статистика",
        "libraries_panel": "Динамічний завантажувач і бібліотеки",
        "disassembled_code": "Дизасембльований код",
        "behaviour_algebra": "Алгебра поведінок",
        "log": "Журнал",
        "object": "Об'єкт",
        "status": "Статус",
        "size": "Розмір",
        "path": "Шлях",
        "find_title": "Знайти",
        "find_label": "Знайти:",
        "next": "Далі",
        "previous": "Назад",
        "close": "Закрити",
        "no_search_status": "Пошук не задано",
        "found_zero": "0 знайдено",
        "found_count": "{current} з {total} знайдено",
        "undefined_title": "Undefined",
        "undefined_not_found_title": "Undefined не знайдено",
        "undefined_not_found_msg": "У поточному тексті алгебри поведінок немає Undefined.",
        "undefined_count": "{current} з {total} Undefined",
        "undetbeh_title": "UndetBeh",
        "undetbeh_not_found_title": "UndetBeh не знайдено",
        "undetbeh_not_found_msg": "У поточному тексті алгебри поведінок немає UndetBeh.",
        "undetbeh_count": "{current} з {total} UndetBeh",
        "about_title": "About",
        "about_text": (
            "Транслятор алгебри поведінок\n\n"
            "Програма аналізує ELF-файли, динамічні бібліотеки та завантажувач, "
            "будує об'єднане дизасемблювання і транслює інструкції в алгебру поведінок.\n\n"
            "Oleksandr Letychevskyi Copyright 2025-2026.\n"
            "All rights reserved under UK copyright law."
        ),
        "all_files": "Усі файли",
        "load_cancelled": "Завантаження скасовано.",
        "restore_session_title": "Відновити сесію",
        "restore_session_msg": "Для цього ELF знайдена попередня сесія.\n\nЧас сесії: {time}\nЗроблено: {actions}\n\nВідновити сесію?",
        "restore_session_loaded": "Попередню сесію відновлено: {path}",
        "restore_session_missing": "Попередня сесія є в конфігурації, але файли сесії більше не знайдено.",
        "session_action_open": "відкрито ELF",
        "session_action_scan": "сканування ELF",
        "session_action_disassemble": "дизасемблювання",
        "session_action_translate": "трансляція",
        "session_action_stack_map": "карта стеку",
        "stack_map_loaded": "Файл карти стеку завантажено: {path}",
        "select_elf": "Виберіть ELF файл",
        "elf_or_all": "ELF або всі файли",
        "selected_elf": "Вибрано ELF: {path}",
        "arm_binary_loaded_mock": "ARM бінарний код завантажено mock: {path}",
        "arm_binary_files": "ARM бінарні файли",
        "select_scan_dir": "Виберіть директорію для пошуку ELF файлів",
        "scanning_dir": "Сканування директорії для пошуку ELF файлів...",
        "dir_scan_cancelled": "Сканування директорії скасовано.",
        "dir_scan_completed": "Сканування директорії завершено.",
        "dir_scan_found": "Сканування директорії завершено: знайдено {count} ELF файл(ів).",
        "no_elf_files_title": "ELF файли не знайдено",
        "no_elf_files_msg": "У вибраній директорії ELF файлів не знайдено.",
        "dir_scan_failed": "Помилка сканування директорії",
        "elf_files_title": "ELF файли",
        "file": "Файл",
        "no_selection_title": "Немає вибору",
        "no_selection_msg": "Виберіть ELF файл для відкриття.",
        "open": "Відкрити",
        "cancel": "Скасувати",
        "mock_title": "Mock up",
        "mock_network": "Сканування локальної мережі поки не імплементовано.",
        "mock_loaded_apps": "Сканування завантажених застосунків поки не імплементовано.",
        "no_elf_title": "Немає ELF",
        "no_elf_msg": "Спочатку виберіть ELF файл.",
        "scanning_elf": "Сканування ELF і інформації завантажувача...",
        "scan_cancelled": "Сканування скасовано.",
        "elf_scan_completed": "Сканування ELF завершено.",
        "scan_failed": "Помилка сканування",
        "not_generated_estimated": "ще не створено; оцінка {size}",
        "not_generated": "ще не створено",
        "loader_static": "статичний/без PT_INTERP",
        "loader_found": "знайдено",
        "loader_not_used": "не використовується",
        "loader_missing": "відсутній",
        "lib_found": "знайдено",
        "lib_missing": "відсутня",
        "summary_template": (
            "ELF файл: {elf_path}\n"
            "Розмір ELF файлу: {elf_size}\n"
            "Точка входу основного ELF: {entry_point}\n"
            "Завантажувач процесу: {loader_name}\n"
            "Статус завантажувача: {loader_status}\n"
            "Шлях завантажувача: {loader_path}\n"
            "Точка входу завантажувача: {loader_entry}\n"
            "Загальний розмір бібліотек: {libraries_size}\n"
            "DT_NEEDED бібліотеки: {needed_count}\n"
            "Знайдені бібліотеки: {found_count}\n"
            "Відсутні бібліотеки: {missing_count}\n"
            "Розмір дизасембльованого файлу: {asm_size}\n"
            "Розмір трансльованого .beh файлу: {beh_size}\n\n"
            "Статистика трансльованого файлу:\n"
            "Поведінки: {behaviour_count}\n"
            "Undefined: {undefined_count}\n"
            "UndetBeh: {undetbeh_count}\n"
            "Розв'язані конкретизації: {resolved}\n"
            "Нерозв'язані конкретизації: {unresolved}\n\n"
            "RPATH: {rpath}\n"
            "RUNPATH: {runpath}\n"
        ),
        "objdump_title": "objdump не знайдено",
        "objdump_msg": "Встановіть binutils: sudo apt install binutils",
        "save_disassembly": "Зберегти об'єднане дизасемблювання",
        "assembly_files": "Файли Assembly",
        "text_files": "Текстові файли",
        "disassembly_running": "Виконується дизасемблювання...",
        "disassembly_cancelled": "Дизасемблювання скасовано.",
        "disassembly_completed": "Дизасемблювання завершено.",
        "disassembly_completed_path": "Дизасемблювання завершено: {path}",
        "starting_disassembly": "Запуск об'єднаного повнопроцесного дизасемблювання...",
        "disassembly_failed": "Помилка дизасемблювання",
        "open_disassembled_title": "Відкрити дизасембльований файл",
        "assembly_text_files": "Assembly/текстові файли",
        "loading_disassembled": "Завантаження дизасембльованого файлу...",
        "disassembled_loaded": "Дизасембльований файл завантажено.",
        "loaded_disassembled": "Завантажено дизасембльований файл: {path}",
        "no_disassembly_title": "Немає дизасемблювання",
        "no_disassembly_msg": "Спочатку дизасемблюйте ELF або завантажте існуючий дизасембльований файл.",
        "translation_running": "Виконується трансляція в алгебру поведінок...",
        "translation_cancelled": "Трансляцію скасовано.",
        "translation_completed": "Трансляцію завершено.",
        "translation_completed_path": "Трансляцію в алгебру поведінок завершено: {path}",
        "trace_created": "Створено файл трасування інструкцій: {path}",
        "starting_beh_translation": "Запуск трансляції в алгебру поведінок з явною семантикою rip...",
        "translation_failed": "Помилка трансляції",
        "no_beh_title": "Немає алгебри поведінок",
        "no_beh_msg": "Спочатку виконайте трансляцію або завантажте текст алгебри поведінок.",
        "removing_unreachable": "Видалення недосяжного коду...",
        "remove_cancelled": "Видалення недосяжного коду скасовано.",
        "remove_completed": "Видалення недосяжного коду завершено.",
        "remove_completed_stats": "Видалення недосяжного коду завершено: видалено {removed}; залишилось {remaining}.",
        "remove_failed": "Помилка видалення недосяжного коду",
        "reducing_linear": "Скорочення лінійних зон...",
        "reduce_cancelled": "Скорочення лінійної зони скасовано.",
        "reduce_completed": "Скорочення лінійної зони завершено.",
        "reduce_completed_stats": "Скорочення лінійної зони завершено: об'єднано {merged}; залишилось {remaining}.",
        "reduce_failed": "Помилка скорочення лінійної зони",
        "optimizing": "Оптимізація специфікацій алгебри поведінок...",
        "optimization_cancelled": "Оптимізацію скасовано.",
        "optimization_completed": "Оптимізацію специфікацій алгебри поведінок завершено.",
        "optimization_completed_mock": "Оптимізацію специфікацій алгебри поведінок завершено. Застосовано MOCK реалізацію.",
        "optimization_failed": "Помилка оптимізації специфікацій алгебри поведінок",
        "no_disassembly_corresponding_msg": "Спочатку дизасемблюйте ELF або завантажте відповідний дизасембльований файл.",
        "concretizing": "Конкретизація невизначеного потоку керування...",
        "concretize_cancelled": "Конкретизацію скасовано.",
        "concretize_completed": "Конкретизацію невизначеного потоку керування завершено.",
        "concretize_completed_file": "Конкретизацію завершено: розв'язано {resolved}; залишилось {unresolved}. Файл: {path}",
        "concretize_completed_text": "Конкретизацію завершено: розв'язано {resolved}; залишилось {unresolved}.",
        "concretization_report": "Звіт конкретизації: {path}",
        "concretize_failed": "Помилка конкретизації невизначеного потоку керування",
        "file_truncated": "\n\n--- Попередній перегляд файлу обрізано на {size}. Повний файл збережено на диску. ---\n",
        "cancel_requested": "Надіслано запит на скасування. Очікування безпечної зупинки поточного кроку...",
        "cancel_requested_status": "Запит на скасування...",
        "config_save_failed": "Помилка збереження конфігурації: {error}",
        "generate_trace_json": "Генерувати trace JSON",
        "generate_trace_tsv": "Генерувати trace TSV",
        "generate_concretization_report": "Генерувати report конкретизації",
        "stack_map_running": "Створення карт стеків...",
        "stack_map_cancelled": "Створення карт стеків скасовано.",
        "stack_map_completed": "Карти стеків створено.",
        "stack_map_completed_path": "Карти стеків створено: {path}",
        "stack_map_failed": "Помилка створення карт стеків",
        "stack_map_title": "Карти стеків",
        "stack_map_functions": "Функції",
        "stack_map_calls": "Виклики",
        "stack_map_variables": "Змінні",
        "stack_map_stack": "Стек",
        "stack_map_preview": "Перегляд .smap",
        "knowledge_base_files": "Файли бази знань",
        "knowledge_base_loaded": "Базу знань завантажено: {path}",
        "knowledge_base_default_loaded": "Базу знань x86 завантажено за замовчуванням: {path}",
        "knowledge_base_default_missing": "База знань x86 за замовчуванням не знайдена: {path}",
        "knowledge_base_deactivated": "Базу знань деактивовано.",
        "knowledge_base_not_active_title": "База знань не активна",
        "knowledge_base_not_active_msg": "Спочатку завантажте базу знань.",
        "knowledge_base_view_title": "База знань",
        "algebraic_project_running": "Створення алгебраїчного проекту...",
        "algebraic_project_completed": "Алгебраїчний проект створено.",
        "algebraic_project_completed_paths": "Алгебраїчний проект створено: {beh_path}; дії: {act_path}; середовище: {ini_path}",
        "algebraic_project_failed": "Помилка створення алгебраїчного проекту",
        "save_behaviour_project": "Зберегти файл поведінок проекту",
        "behaviour_files": "Файли поведінок",
        "actions_files": "Файли дій",
    },
    "en": {
        "app_title": "Translator Behaviour Algebra",
        "ready": "Ready",
        "no_search": "No search",
        "working": "Working...",
        "menu_file": "File",
        "menu_edit": "Edit",
        "menu_scan": "Scan",
        "menu_actions": "Actions",
        "menu_knowledge_base": "Knowledge Base",
        "menu_settings": "Settings",
        "menu_optimization": "Optimization",
        "menu_operations": "Operations",
        "menu_view": "View",
        "menu_language": "Language",
        "menu_about": "About",
        "open_elf": "Open ELF...",
        "load_arm_binary": "Load ARM binary code...",
        "open_disasm": "Open Disassembled File...",
        "exit": "Exit",
        "find": "Find...",
        "find_undefined": "Find Undefined",
        "find_undetbeh": "Find UndetBeh",
        "scan_elf_files": "Scan ELF files",
        "scan_network": "Scan local network",
        "scan_loaded_apps": "Scan loaded applications",
        "disassemble_combined": "Disassemble Combined",
        "translate_beh": "Translate to Behaviour Algebra",
        "create_stack_maps": "Create stack maps",
        "load_knowledge_base": "Load Knowledge Base...",
        "deactivate_knowledge_base": "Deactivate Knowledge Base",
        "view_knowledge_base": "View Knowledge Base in Window",
        "create_algebraic_project": "Create Algebraic Project",
        "translate": "Translate",
        "optimize_beh": "Optimize Behavior Algebra Specifications",
        "remove_unreachable": "Remove unreachable code",
        "reduce_linear_zone": "Reduce Linear Zone",
        "concretize": "Concretize Undetermined Control Flow",
        "cancel_operation": "Cancel operation",
        "view_libraries": "Libraries and Statistics",
        "view_disassembly": "Disassembly",
        "view_behaviour": "Behaviour Algebra",
        "view_log": "Log",
        "language_uk": "Українська",
        "language_en": "English",
        "toolbar_open_elf": "Open ELF",
        "toolbar_scan": "Scan ELF",
        "toolbar_disassemble": "Disassemble",
        "toolbar_open_disasm": "Open Disasm",
        "toolbar_translate": "Translate",
        "toolbar_concretize": "Concretize",
        "toolbar_remove_unreachable": "Remove Unreachable",
        "no_elf_selected": "No ELF selected",
        "statistics": "Statistics",
        "libraries_panel": "Dynamic loader and libraries",
        "disassembled_code": "Disassembled code",
        "behaviour_algebra": "Behaviour Algebra",
        "log": "Log",
        "object": "Object",
        "status": "Status",
        "size": "Size",
        "path": "Path",
        "find_title": "Find",
        "find_label": "Find:",
        "next": "Next",
        "previous": "Previous",
        "close": "Close",
        "no_search_status": "No search",
        "found_zero": "0 found",
        "found_count": "{current} of {total} found",
        "undefined_title": "Undefined",
        "undefined_not_found_title": "Undefined not found",
        "undefined_not_found_msg": "There is no Undefined in the current Behaviour Algebra text.",
        "undefined_count": "{current} of {total} Undefined",
        "undetbeh_title": "UndetBeh",
        "undetbeh_not_found_title": "UndetBeh not found",
        "undetbeh_not_found_msg": "There is no UndetBeh in the current Behaviour Algebra text.",
        "undetbeh_count": "{current} of {total} UndetBeh",
        "about_title": "About",
        "about_text": (
            "Translator Behaviour Algebra\n\n"
            "The program analyzes ELF files, dynamic libraries, and the loader, "
            "builds combined disassembly, and translates instructions into Behaviour Algebra.\n\n"
            "Oleksandr Letychevskyi Copyright 2025-2026.\n"
            "All rights reserved under UK copyright law."
        ),
        "all_files": "All files",
        "load_cancelled": "Load cancelled.",
        "restore_session_title": "Restore session",
        "restore_session_msg": "A previous session was found for this ELF.\n\nSession time: {time}\nCompleted: {actions}\n\nRestore session?",
        "restore_session_loaded": "Previous session restored: {path}",
        "restore_session_missing": "A previous session exists in the config, but the session files are no longer present.",
        "session_action_open": "opened ELF",
        "session_action_scan": "ELF scan",
        "session_action_disassemble": "disassembly",
        "session_action_translate": "translation",
        "session_action_stack_map": "stack map",
        "stack_map_loaded": "Stack map file loaded: {path}",
        "select_elf": "Select ELF file",
        "elf_or_all": "ELF or all files",
        "selected_elf": "Selected ELF: {path}",
        "arm_binary_loaded_mock": "ARM binary code loaded mock: {path}",
        "arm_binary_files": "ARM binary files",
        "select_scan_dir": "Select directory to scan for ELF files",
        "scanning_dir": "Scanning directory for ELF files...",
        "dir_scan_cancelled": "Directory scan cancelled.",
        "dir_scan_completed": "Directory scan completed.",
        "dir_scan_found": "Directory scan completed: found {count} ELF file(s).",
        "no_elf_files_title": "No ELF files",
        "no_elf_files_msg": "No ELF files were found in the selected directory.",
        "dir_scan_failed": "Directory scan failed",
        "elf_files_title": "ELF files",
        "file": "File",
        "no_selection_title": "No selection",
        "no_selection_msg": "Please select an ELF file to open.",
        "open": "Open",
        "cancel": "Cancel",
        "mock_title": "Mock up",
        "mock_network": "Local network scanning is not implemented yet.",
        "mock_loaded_apps": "Loaded applications scanning is not implemented yet.",
        "no_elf_title": "No ELF",
        "no_elf_msg": "Please select an ELF file first.",
        "scanning_elf": "Scanning ELF and loader information...",
        "scan_cancelled": "Scan cancelled.",
        "elf_scan_completed": "ELF scan completed.",
        "scan_failed": "Scan failed",
        "not_generated_estimated": "not generated yet; estimated {size}",
        "not_generated": "not generated yet",
        "loader_static": "static/no PT_INTERP",
        "loader_found": "found",
        "loader_not_used": "not used",
        "loader_missing": "missing",
        "lib_found": "found",
        "lib_missing": "missing",
        "summary_template": (
            "ELF file: {elf_path}\n"
            "ELF file size: {elf_size}\n"
            "Main ELF entry point: {entry_point}\n"
            "Process loader: {loader_name}\n"
            "Loader status: {loader_status}\n"
            "Loader path: {loader_path}\n"
            "Loader entry point: {loader_entry}\n"
            "Total libraries size: {libraries_size}\n"
            "DT_NEEDED libraries: {needed_count}\n"
            "Resolved libraries: {found_count}\n"
            "Missing libraries: {missing_count}\n"
            "Disassembled file size: {asm_size}\n"
            "Translated .beh file size: {beh_size}\n\n"
            "Translated file statistics:\n"
            "Behaviours: {behaviour_count}\n"
            "Undefined: {undefined_count}\n"
            "UndetBeh: {undetbeh_count}\n"
            "Resolved concretizations: {resolved}\n"
            "Unresolved concretizations: {unresolved}\n\n"
            "RPATH: {rpath}\n"
            "RUNPATH: {runpath}\n"
        ),
        "objdump_title": "objdump not found",
        "objdump_msg": "Install binutils: sudo apt install binutils",
        "save_disassembly": "Save combined disassembly",
        "assembly_files": "Assembly files",
        "text_files": "Text files",
        "disassembly_running": "Disassembly is running...",
        "disassembly_cancelled": "Disassembly cancelled.",
        "disassembly_completed": "Disassembly completed.",
        "disassembly_completed_path": "Disassembly completed: {path}",
        "starting_disassembly": "Starting combined full-process disassembly...",
        "disassembly_failed": "Disassembly failed",
        "open_disassembled_title": "Open disassembled file",
        "assembly_text_files": "Assembly/Text files",
        "loading_disassembled": "Loading disassembled file...",
        "disassembled_loaded": "Disassembled file loaded.",
        "loaded_disassembled": "Loaded disassembled file: {path}",
        "no_disassembly_title": "No disassembly",
        "no_disassembly_msg": "Please disassemble an ELF or load an existing disassembled file first.",
        "translation_running": "Translation to Behaviour Algebra is running...",
        "translation_cancelled": "Translation cancelled.",
        "translation_completed": "Translation completed.",
        "translation_completed_path": "Behaviour Algebra translation completed: {path}",
        "trace_created": "Instruction trace file created: {path}",
        "starting_beh_translation": "Starting Behaviour Algebra translation with explicit rip semantics...",
        "translation_failed": "Translation failed",
        "no_beh_title": "No Behaviour Algebra",
        "no_beh_msg": "Please translate or load Behaviour Algebra text first.",
        "removing_unreachable": "Removing unreachable code...",
        "remove_cancelled": "Remove unreachable code cancelled.",
        "remove_completed": "Remove unreachable code completed.",
        "remove_completed_stats": "Remove unreachable code completed: removed {removed}; remaining {remaining}.",
        "remove_failed": "Remove unreachable code failed",
        "reducing_linear": "Reducing linear zones...",
        "reduce_cancelled": "Reduce Linear Zone cancelled.",
        "reduce_completed": "Reduce Linear Zone completed.",
        "reduce_completed_stats": "Reduce Linear Zone completed: merged {merged}; remaining {remaining}.",
        "reduce_failed": "Reduce Linear Zone failed",
        "optimizing": "Optimizing Behaviour Algebra specifications...",
        "optimization_cancelled": "Optimization cancelled.",
        "optimization_completed": "Optimize Behavior Algebra Specifications completed.",
        "optimization_completed_mock": "Optimize Behavior Algebra Specifications completed. MOCK implementation applied.",
        "optimization_failed": "Optimize Behavior Algebra Specifications failed",
        "no_disassembly_corresponding_msg": "Please disassemble an ELF or load the corresponding disassembled file first.",
        "concretizing": "Concretizing undetermined control flow...",
        "concretize_cancelled": "Concretize cancelled.",
        "concretize_completed": "Concretize Undetermined Control Flow completed.",
        "concretize_completed_file": "Concretize completed: resolved {resolved}; remaining {unresolved}. Output: {path}",
        "concretize_completed_text": "Concretize completed: resolved {resolved}; remaining {unresolved}.",
        "concretization_report": "Concretization report: {path}",
        "concretize_failed": "Concretize Undetermined Control Flow failed",
        "file_truncated": "\n\n--- File truncated in GUI preview at {size}. Full file is saved on disk. ---\n",
        "cancel_requested": "Cancel requested. Waiting for current step to stop safely...",
        "cancel_requested_status": "Cancel requested...",
        "config_save_failed": "Config save failed: {error}",
        "generate_trace_json": "Generate trace JSON",
        "generate_trace_tsv": "Generate trace TSV",
        "generate_concretization_report": "Generate concretization report",
        "stack_map_running": "Creating stack maps...",
        "stack_map_cancelled": "Stack map creation cancelled.",
        "stack_map_completed": "Stack maps created.",
        "stack_map_completed_path": "Stack maps created: {path}",
        "stack_map_failed": "Stack map creation failed",
        "stack_map_title": "Stack maps",
        "stack_map_functions": "Functions",
        "stack_map_calls": "Calls",
        "stack_map_variables": "Variables",
        "stack_map_stack": "Stack",
        "stack_map_preview": ".smap preview",
        "knowledge_base_files": "Knowledge base files",
        "knowledge_base_loaded": "Knowledge base loaded: {path}",
        "knowledge_base_default_loaded": "Default x86 knowledge base loaded: {path}",
        "knowledge_base_default_missing": "Default x86 knowledge base was not found: {path}",
        "knowledge_base_deactivated": "Knowledge base deactivated.",
        "knowledge_base_not_active_title": "Knowledge base is not active",
        "knowledge_base_not_active_msg": "Please load a knowledge base first.",
        "knowledge_base_view_title": "Knowledge Base",
        "algebraic_project_running": "Creating algebraic project...",
        "algebraic_project_completed": "Algebraic project created.",
        "algebraic_project_completed_paths": "Algebraic project created: {beh_path}; actions: {act_path}; environment: {ini_path}",
        "algebraic_project_failed": "Create algebraic project failed",
        "save_behaviour_project": "Save project behaviour file",
        "behaviour_files": "Behaviour files",
        "actions_files": "Action files",
    },
}


class BehaviourAlgebraElfGui(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.language_var = tk.StringVar(value="uk")
        self.title(self._tr("app_title"))
        self.geometry("1280x820")
        self.minsize(900, 620)

        self.scan_result: ElfScanResult | None = None
        self.current_elf_path: str | None = None
        self.current_disasm_path: str | None = None
        self.current_beh_path: str | None = None
        self.current_stack_map_path: str | None = None
        self.current_trace_path: str | None = None
        self.current_beh_stats: BehaviourAlgebraStats | None = None
        self.current_concretization_resolved: int | None = None
        self.current_concretization_unresolved: int | None = None
        self.current_guard_actions: list[tuple[str, str]] = []
        self.config_path = CONFIG_PATH
        self.app_config = self._load_app_config()
        configured_kb_path = self.app_config.get("knowledge_base_path")
        self.knowledge_base_path: str | None = configured_kb_path if configured_kb_path else default_knowledge_base_path()
        self.knowledge_base_active = bool(self.knowledge_base_path and Path(self.knowledge_base_path).exists())

        self._cancel_event: threading.Event | None = None
        self._busy = False
        self._toolbar_buttons: list[ttk.Button] = []
        self._toolbar_button_by_key: dict[str, ttk.Button] = {}
        self._menus: list[tk.Menu] = []
        self._progress_animation_after_id: str | None = None
        self._progress_animation_offset: int = 0
        self._cancel_menu: tk.Menu | None = None
        self._cancel_menu_index: int | None = None

        self.search_dialog: tk.Toplevel | None = None
        self.search_entry: ttk.Entry | None = None
        self.search_query_var = tk.StringVar(value="")
        self.search_count_var = tk.StringVar(value=self._tr("no_search"))
        self.search_widget: tk.Text | None = None
        self.search_matches: list[tuple[str, str]] = []
        self.search_current_index: int = -1
        self.undefined_dialog: tk.Toplevel | None = None
        self.undefined_matches: list[dict[str, str | None]] = []
        self.undefined_current_index: int = -1
        self.undefined_count_var = tk.StringVar(value="")
        self.undefined_search_phrase = "Undefined"
        self.undefined_title_key = "undefined_title"
        self.undefined_not_found_title_key = "undefined_not_found_title"
        self.undefined_not_found_msg_key = "undefined_not_found_msg"
        self.undefined_count_key = "undefined_count"

        self.var_show_libraries = tk.BooleanVar(value=True)
        self.var_show_disassembly = tk.BooleanVar(value=True)
        self.var_show_behaviour = tk.BooleanVar(value=True)
        self.var_show_log = tk.BooleanVar(value=True)
        self.var_generate_trace_json = tk.BooleanVar(value=self.app_config.get("generate_trace_json") is True)
        self.var_generate_trace_tsv = tk.BooleanVar(value=self.app_config.get("generate_trace_tsv") is True)
        self.var_generate_concretization_report = tk.BooleanVar(value=self.app_config.get("generate_concretization_report") is True)

        self._create_menu()
        self._create_toolbar()
        self._create_layout()
        self.bind_all("<Control-f>", self.show_find_dialog)
        self.bind_all("<Control-F>", self.show_find_dialog)
        if self.knowledge_base_active and self.knowledge_base_path:
            self._log(self._tr("knowledge_base_default_loaded", path=self.knowledge_base_path))
        elif self.knowledge_base_path:
            self._log(self._tr("knowledge_base_default_missing", path=self.knowledge_base_path))
        self._set_status(self._tr("ready"))

    def _tr(self, key: str, **kwargs) -> str:
        language = self.language_var.get() if hasattr(self, "language_var") else "uk"
        text = TRANSLATIONS.get(language, TRANSLATIONS["uk"]).get(key, TRANSLATIONS["en"].get(key, key))
        return text.format(**kwargs) if kwargs else text

    def _load_app_config(self) -> dict[str, str]:
        try:
            with open(self.config_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _save_app_config(self) -> None:
        try:
            with open(self.config_path, "w", encoding="utf-8") as fh:
                json.dump(self.app_config, fh, indent=2, ensure_ascii=False)
                fh.write("\n")
        except OSError as exc:
            self._log(self._tr("config_save_failed", error=exc))

    def _last_elf_directory(self) -> str | None:
        directory = self.app_config.get("last_elf_directory")
        if directory and Path(directory).is_dir():
            return directory
        return None

    def _remember_elf_directory(self, elf_path: str) -> None:
        directory = str(Path(elf_path).resolve().parent)
        self.app_config["last_elf_directory"] = directory
        self._save_app_config()

    def _save_generation_settings(self) -> None:
        self.app_config["generate_trace_json"] = bool(self.var_generate_trace_json.get())
        self.app_config["generate_trace_tsv"] = bool(self.var_generate_trace_tsv.get())
        self.app_config["generate_concretization_report"] = bool(self.var_generate_concretization_report.get())
        self._save_app_config()

    def _session_key(self, elf_path: str | None = None) -> str | None:
        path = elf_path or self.current_elf_path
        if not path:
            return None
        return str(Path(path).resolve())

    def _sessions_config(self) -> dict:
        sessions = self.app_config.setdefault("sessions", {})
        if not isinstance(sessions, dict):
            sessions = {}
            self.app_config["sessions"] = sessions
        return sessions

    def _current_session(self, elf_path: str | None = None) -> dict | None:
        key = self._session_key(elf_path)
        if not key:
            return None
        session = self._sessions_config().get(key)
        return session if isinstance(session, dict) else None

    def _session_existing_artifacts(self, session: dict) -> dict[str, str]:
        artifacts: dict[str, str] = {}
        for key in ("disasm_path", "beh_path", "stack_map_path"):
            value = session.get(key)
            if isinstance(value, str) and value and Path(value).exists():
                artifacts[key] = value
        return artifacts

    def _session_actions_text(self, session: dict, artifacts: dict[str, str]) -> str:
        action_keys = [item for item in session.get("actions", []) if isinstance(item, str)]
        labels = [self._tr(f"session_action_{key}") for key in action_keys if f"session_action_{key}" in TRANSLATIONS["uk"]]
        if "disasm_path" in artifacts and self._tr("session_action_disassemble") not in labels:
            labels.append(self._tr("session_action_disassemble"))
        if "beh_path" in artifacts and self._tr("session_action_translate") not in labels:
            labels.append(self._tr("session_action_translate"))
        if "stack_map_path" in artifacts and self._tr("session_action_stack_map") not in labels:
            labels.append(self._tr("session_action_stack_map"))
        return ", ".join(labels) if labels else "-"

    def _record_session(self, action: str | None = None, **paths: str | None) -> None:
        key = self._session_key()
        if not key:
            return
        sessions = self._sessions_config()
        session = sessions.setdefault(key, {})
        if not isinstance(session, dict):
            session = {}
            sessions[key] = session
        session["elf_path"] = key
        session["updated_at"] = datetime.now().isoformat(timespec="seconds")
        actions = session.setdefault("actions", [])
        if not isinstance(actions, list):
            actions = []
            session["actions"] = actions
        if action and action not in actions:
            actions.append(action)
        for field, path in paths.items():
            if path:
                session[field] = str(Path(path).resolve())
        self._save_app_config()

    def _restore_session_if_available(self, elf_path: str) -> bool:
        session = self._current_session(elf_path)
        if not session:
            return False
        artifacts = self._session_existing_artifacts(session)
        if not artifacts:
            self._log(self._tr("restore_session_missing"))
            return False
        session_time = str(session.get("updated_at") or "-")
        actions = self._session_actions_text(session, artifacts)
        restore = messagebox.askyesno(
            self._tr("restore_session_title"),
            self._tr("restore_session_msg", time=session_time, actions=actions),
        )
        if not restore:
            return False
        self._restore_session_artifacts(artifacts)
        self._log(self._tr("restore_session_loaded", path=elf_path))
        return True

    def _restore_session_artifacts(self, artifacts: dict[str, str]) -> None:
        disasm_path = artifacts.get("disasm_path")
        if disasm_path:
            self.current_disasm_path = disasm_path
            self._load_text_file(disasm_path, self.disasm_text)
        beh_path = artifacts.get("beh_path")
        if beh_path:
            self.current_beh_path = beh_path
            trace_paths = [
                str(Path(beh_path).with_suffix(".trace.tsv")),
                str(Path(beh_path).with_suffix(".trace.json")),
            ]
            existing_trace_paths = [path for path in trace_paths if Path(path).exists()]
            self.current_trace_path = existing_trace_paths[0] if existing_trace_paths else None
            self.current_beh_stats = analyse_behaviour_algebra_file(beh_path)
            self._load_text_file(beh_path, self.beh_text)
        stack_map_path = artifacts.get("stack_map_path")
        if stack_map_path:
            self.current_stack_map_path = stack_map_path
            self._show_stack_map_file_dialog(stack_map_path)
            self._log(self._tr("stack_map_loaded", path=stack_map_path))
        self._refresh_statistics()

    def _elf_named_artifact_path(self, extension: str, directory: str | Path | None = None) -> Path:
        if not extension.startswith("."):
            extension = "." + extension
        if self.current_elf_path:
            base = Path(self.current_elf_path).stem
        elif self.scan_result:
            base = Path(self.scan_result.elf_path).stem
        else:
            base = Path(self.current_beh_path or self.current_disasm_path or "project").stem
            changed = True
            while changed:
                changed = False
                for suffix in (".combined", ".concretized"):
                    if not base.endswith(suffix):
                        continue
                    base = base[: -len(suffix)]
                    changed = True
        if directory is None:
            source = Path(self.current_beh_path or self.current_disasm_path or self.current_elf_path or ".")
            directory_path = source.resolve().parent if source != Path(".") else Path.cwd()
        else:
            directory_path = Path(directory).resolve()
        return directory_path / f"{base}{extension}"

    def _set_language(self, language: str) -> None:
        self.language_var.set(language)
        self.title(self._tr("app_title"))
        self.search_count_var.set(self._tr("no_search"))
        self._create_menu()
        self._refresh_static_text()
        self._apply_input_mode_ui()
        self._refresh_statistics()
        self._set_status(self._tr("ready"))

    def _refresh_static_text(self) -> None:
        if hasattr(self, "progress_label") and not self._busy:
            self.progress_label.configure(text=self._tr("working"))
        if hasattr(self, "progress_cancel_button"):
            self.progress_cancel_button.configure(text=self._tr("cancel_operation"))
        if hasattr(self, "summary_frame"):
            self.summary_frame.configure(text=self._tr("statistics"))
        if hasattr(self, "libs_frame"):
            self.libs_frame.configure(text=self._tr("libraries_panel"))
        if hasattr(self, "beh_frame"):
            self.beh_frame.configure(text=self._tr("behaviour_algebra"))
        if hasattr(self, "log_frame"):
            self.log_frame.configure(text=self._tr("log"))
        if hasattr(self, "libs_tree"):
            for col, title in [
                ("name", self._tr("object")),
                ("status", self._tr("status")),
                ("size", self._tr("size")),
                ("path", self._tr("path")),
            ]:
                self.libs_tree.heading(col, text=title)
        self._refresh_toolbar_labels()

    def _refresh_toolbar_labels(self) -> None:
        if not hasattr(self, "_toolbar_button_by_key"):
            return
        for key, button in self._toolbar_button_by_key.items():
            button.configure(text=self._tr(key))

    # -------------------------- menu / layout --------------------------
    def _create_menu(self) -> None:
        menubar = tk.Menu(self)
        self.menubar = menubar

        file_menu = tk.Menu(menubar, tearoff=False)
        file_menu.add_command(label=self._tr("open_elf"), command=self.open_elf)
        file_menu.add_command(label=self._tr("load_arm_binary"), command=self.load_arm_binary_mock)
        file_menu.add_command(label=self._tr("open_disasm"), command=self.open_disassembled_file)
        file_menu.add_separator()
        file_menu.add_command(label=self._tr("exit"), command=self.destroy)
        menubar.add_cascade(label=self._tr("menu_file"), menu=file_menu)

        edit_menu = tk.Menu(menubar, tearoff=False)
        edit_menu.add_command(label=self._tr("find"), accelerator="Ctrl+F", command=self.show_find_dialog)
        edit_menu.add_command(label=self._tr("find_undefined"), command=self.show_undefined_finder)
        edit_menu.add_command(label=self._tr("find_undetbeh"), command=self.show_undetbeh_finder)
        menubar.add_cascade(label=self._tr("menu_edit"), menu=edit_menu)

        scan_menu = tk.Menu(menubar, tearoff=False)
        scan_menu.add_command(label=self._tr("scan_elf_files"), command=self.scan_elf_files_in_directory)
        scan_menu.add_command(label=self._tr("scan_network"), command=self.scan_local_network_mock)
        scan_menu.add_command(label=self._tr("scan_loaded_apps"), command=self.scan_loaded_applications_mock)
        menubar.add_cascade(label=self._tr("menu_scan"), menu=scan_menu)

        actions_menu = tk.Menu(menubar, tearoff=False)
        actions_menu.add_command(label=self._tr("disassemble_combined"), command=self.disassemble_current)
        actions_menu.add_command(label=self._tr("translate_beh"), command=self.translate_current)
        actions_menu.add_command(label=self._tr("create_stack_maps"), command=self.create_stack_maps_current)
        menubar.add_cascade(label=self._tr("menu_actions"), menu=actions_menu)

        knowledge_base_menu = tk.Menu(menubar, tearoff=False)
        knowledge_base_menu.add_command(label=self._tr("load_knowledge_base"), command=self.load_knowledge_base_current)
        knowledge_base_menu.add_command(label=self._tr("deactivate_knowledge_base"), command=self.deactivate_knowledge_base_current)
        knowledge_base_menu.add_command(label=self._tr("view_knowledge_base"), command=self.view_knowledge_base_current)
        knowledge_base_menu.add_separator()
        knowledge_base_menu.add_command(label=self._tr("create_algebraic_project"), command=self.create_algebraic_project_current)
        menubar.add_cascade(label=self._tr("menu_knowledge_base"), menu=knowledge_base_menu)

        settings_menu = tk.Menu(menubar, tearoff=False)
        settings_menu.add_checkbutton(label=self._tr("generate_trace_json"), variable=self.var_generate_trace_json, command=self._save_generation_settings)
        settings_menu.add_checkbutton(label=self._tr("generate_trace_tsv"), variable=self.var_generate_trace_tsv, command=self._save_generation_settings)
        settings_menu.add_checkbutton(label=self._tr("generate_concretization_report"), variable=self.var_generate_concretization_report, command=self._save_generation_settings)
        menubar.add_cascade(label=self._tr("menu_settings"), menu=settings_menu)

        optimization_menu = tk.Menu(menubar, tearoff=False)
        optimization_menu.add_command(label=self._tr("optimize_beh"), command=self.optimize_behavior_algebra_specifications_current)
        optimization_menu.add_separator()
        optimization_menu.add_command(label=self._tr("remove_unreachable"), command=self.remove_unreachable_code_current)
        optimization_menu.add_command(label=self._tr("reduce_linear_zone"), command=self.reduce_linear_zone_current)
        optimization_menu.add_command(label=self._tr("concretize"), command=self.concretize_undetermined_control_flow_current)
        menubar.add_cascade(label=self._tr("menu_optimization"), menu=optimization_menu)

        operations_menu = tk.Menu(menubar, tearoff=False)
        operations_menu.add_command(label=self._tr("cancel_operation"), command=self.cancel_current_operation, state=tk.DISABLED)
        self._cancel_menu = operations_menu
        self._cancel_menu_index = 0
        menubar.add_cascade(label=self._tr("menu_operations"), menu=operations_menu)

        view_menu = tk.Menu(menubar, tearoff=False)
        view_menu.add_checkbutton(label=self._tr("view_libraries"), variable=self.var_show_libraries, command=self._apply_view_visibility)
        view_menu.add_checkbutton(label=self._tr("view_disassembly"), variable=self.var_show_disassembly, command=self._apply_view_visibility)
        view_menu.add_checkbutton(label=self._tr("view_behaviour"), variable=self.var_show_behaviour, command=self._apply_view_visibility)
        view_menu.add_checkbutton(label=self._tr("view_log"), variable=self.var_show_log, command=self._apply_view_visibility)
        menubar.add_cascade(label=self._tr("menu_view"), menu=view_menu)

        language_menu = tk.Menu(menubar, tearoff=False)
        language_menu.add_radiobutton(label=self._tr("language_uk"), variable=self.language_var, value="uk", command=lambda: self._set_language("uk"))
        language_menu.add_radiobutton(label=self._tr("language_en"), variable=self.language_var, value="en", command=lambda: self._set_language("en"))
        menubar.add_cascade(label=self._tr("menu_language"), menu=language_menu)

        menubar.add_command(label=self._tr("menu_about"), command=self.show_about)

        self._menus = [file_menu, edit_menu, scan_menu, actions_menu, knowledge_base_menu, settings_menu, optimization_menu, operations_menu, view_menu, language_menu]
        self.config(menu=menubar)

    def _create_toolbar(self) -> None:
        toolbar = ttk.Frame(self, padding=(6, 4))
        toolbar.pack(side=tk.TOP, fill=tk.X)
        for key, command in [
            ("toolbar_open_elf", self.open_elf),
            ("toolbar_scan", self.scan_elf_files_in_directory),
            ("toolbar_disassemble", self.disassemble_current),
            ("toolbar_open_disasm", self.open_disassembled_file),
            ("toolbar_translate", self.translate_current),
            ("toolbar_concretize", self.concretize_undetermined_control_flow_current),
            ("toolbar_remove_unreachable", self.remove_unreachable_code_current),
        ]:
            btn = ttk.Button(toolbar, text=self._tr(key), command=command)
            btn.pack(side=tk.LEFT, padx=2)
            self._toolbar_buttons.append(btn)
            self._toolbar_button_by_key[key] = btn
        self.elf_label = ttk.Label(toolbar, text=self._tr("no_elf_selected"), anchor=tk.W)
        self.elf_label.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=12)
        self._create_visible_progress_panel()

    def _create_visible_progress_panel(self) -> None:
        """Create a highly visible colored progress strip.

        This is intentionally a Canvas instead of a themed ttk.Progressbar,
        because some Linux themes render ttk progress bars almost invisibly.
        The strip is about 25% of the screen width and is shown for long tasks.
        """
        self.progress_frame = tk.Frame(self, bg="#111827", bd=2, relief=tk.RIDGE, height=48)
        self.progress_frame.pack_propagate(False)

        self.progress_label = tk.Label(
            self.progress_frame,
            text=self._tr("working"),
            bg="#111827",
            fg="#f9fafb",
            font=("TkDefaultFont", 10, "bold"),
            anchor="w",
        )
        self.progress_label.pack(side=tk.LEFT, padx=(12, 10), fill=tk.Y)

        progress_width = max(420, int(self.winfo_screenwidth() * 0.25))
        self.progress_canvas = tk.Canvas(
            self.progress_frame,
            width=progress_width,
            height=26,
            bg="#374151",
            highlightthickness=1,
            highlightbackground="#fbbf24",
        )
        self.progress_canvas.pack(side=tk.LEFT, padx=(0, 10), pady=8)
        self.progress_canvas.create_rectangle(0, 0, progress_width, 26, fill="#4b5563", outline="")
        self.progress_bar_rect = self.progress_canvas.create_rectangle(0, 0, 120, 26, fill="#22c55e", outline="")

        self.progress_cancel_button = tk.Button(
            self.progress_frame,
            text=self._tr("cancel_operation"),
            command=self.cancel_current_operation,
            bg="#dc2626",
            fg="white",
            activebackground="#991b1b",
            activeforeground="white",
            relief=tk.RAISED,
            width=18,
        )
        self.progress_cancel_button.pack(side=tk.LEFT, padx=(4, 12), pady=8)
        self.progress_frame.pack_forget()

    def _create_layout(self) -> None:
        self.main_pane = ttk.PanedWindow(self, orient=tk.HORIZONTAL)
        self.main_pane.pack(fill=tk.BOTH, expand=True)
        self.left_frame = ttk.Frame(self.main_pane, padding=4)
        self.right_pane = ttk.PanedWindow(self.main_pane, orient=tk.VERTICAL)
        self.main_pane.add(self.left_frame, weight=1)
        self.main_pane.add(self.right_pane, weight=4)
        self._create_library_panel(self.left_frame)
        self._create_text_panels()

        bottom = ttk.Frame(self)
        bottom.pack(side=tk.BOTTOM, fill=tk.X)
        bottom.columnconfigure(0, weight=1)
        self._progress_started_at = 0.0
        self.status = ttk.Label(bottom, text="", relief=tk.SUNKEN, anchor=tk.W, padding=(6, 3))
        self.status.grid(row=0, column=0, sticky="ew")

    def _create_library_panel(self, parent: ttk.Frame) -> None:
        self.summary_frame = ttk.LabelFrame(parent, text=self._tr("statistics"), padding=6)
        self.summary_frame.pack(fill=tk.X, expand=False)
        self.summary_text = tk.Text(self.summary_frame, height=20, wrap=tk.WORD)
        self.summary_text.pack(fill=tk.BOTH, expand=True)
        self.summary_text.configure(state=tk.DISABLED)

        self.libs_frame = ttk.LabelFrame(parent, text=self._tr("libraries_panel"), padding=6)
        self.libs_frame.pack(fill=tk.BOTH, expand=True, pady=(6, 0))
        columns = ("name", "status", "size", "path")
        self.libs_tree = ttk.Treeview(self.libs_frame, columns=columns, show="headings", height=14)
        for col, title, width in [("name", self._tr("object"), 170), ("status", self._tr("status"), 70), ("size", self._tr("size"), 90), ("path", self._tr("path"), 360)]:
            self.libs_tree.heading(col, text=title)
            self.libs_tree.column(col, width=width, stretch=(col in {"name", "path"}))
        self.libs_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar = ttk.Scrollbar(self.libs_frame, orient=tk.VERTICAL, command=self.libs_tree.yview)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.libs_tree.configure(yscrollcommand=scrollbar.set)

    def _create_text_panels(self) -> None:
        self.disasm_frame = ttk.LabelFrame(self.right_pane, text=self._tr("disassembled_code"), padding=4)
        self.beh_frame = ttk.LabelFrame(self.right_pane, text=self._tr("behaviour_algebra"), padding=4)
        self.log_frame = ttk.LabelFrame(self.right_pane, text=self._tr("log"), padding=4)
        self.disasm_text = ScrolledText(self.disasm_frame, wrap=tk.NONE, undo=False)
        self.disasm_text.pack(fill=tk.BOTH, expand=True)
        self.beh_text = ScrolledText(self.beh_frame, wrap=tk.NONE, undo=False)
        self.beh_text.pack(fill=tk.BOTH, expand=True)
        self.log_text = ScrolledText(self.log_frame, wrap=tk.WORD, height=8, undo=False)
        self.log_text.pack(fill=tk.BOTH, expand=True)
        self.right_pane.add(self.disasm_frame, weight=3)
        self.right_pane.add(self.beh_frame, weight=2)
        self.right_pane.add(self.log_frame, weight=1)

    # -------------------------- view/search --------------------------
    def _apply_view_visibility(self) -> None:
        try:
            if self.var_show_libraries.get():
                if str(self.left_frame) not in self.main_pane.panes():
                    self.main_pane.insert(0, self.left_frame, weight=1)
            else:
                if str(self.left_frame) in self.main_pane.panes():
                    self.main_pane.forget(self.left_frame)
        except Exception:
            pass
        desired = [
            (self.disasm_frame, self.var_show_disassembly.get(), 3),
            (self.beh_frame, self.var_show_behaviour.get(), 2),
            (self.log_frame, self.var_show_log.get(), 1),
        ]
        current = set(self.right_pane.panes())
        for frame, visible, weight in desired:
            frame_id = str(frame)
            if visible and frame_id not in current:
                self.right_pane.add(frame, weight=weight)
            elif not visible and frame_id in current:
                self.right_pane.forget(frame)

    def _active_search_widget(self) -> tk.Text:
        focused = self.focus_get()
        if focused in (self.disasm_text, self.beh_text):
            return focused
        # Prefer the behaviour panel when it is focused indirectly or visible; otherwise use disassembly.
        return self.beh_text if self.var_show_behaviour.get() else self.disasm_text

    def show_find_dialog(self, event=None) -> str:
        self.search_widget = self._active_search_widget()
        if self.search_dialog and self.search_dialog.winfo_exists():
            self.search_dialog.lift()
            if self.search_entry:
                self.search_entry.focus_set()
                self.search_entry.select_range(0, tk.END)
            return "break"
        dialog = tk.Toplevel(self)
        dialog.title(self._tr("find_title"))
        dialog.transient(self)
        dialog.resizable(False, False)
        self.search_dialog = dialog
        frame = ttk.Frame(dialog, padding=10)
        frame.pack(fill=tk.BOTH, expand=True)
        ttk.Label(frame, text=self._tr("find_label")).grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.search_entry = ttk.Entry(frame, textvariable=self.search_query_var, width=36)
        self.search_entry.grid(row=0, column=1, columnspan=3, sticky="ew")
        ttk.Button(frame, text=self._tr("next"), command=self.find_next).grid(row=1, column=1, padx=3, pady=(8, 0))
        ttk.Button(frame, text=self._tr("previous"), command=self.find_previous).grid(row=1, column=2, padx=3, pady=(8, 0))
        ttk.Button(frame, text=self._tr("close"), command=dialog.destroy).grid(row=1, column=3, padx=3, pady=(8, 0))
        ttk.Label(frame, textvariable=self.search_count_var).grid(row=2, column=0, columnspan=4, sticky="w", pady=(8, 0))
        self.search_entry.bind("<Return>", lambda _e: self.find_next())
        self.search_entry.bind("<KeyRelease>", lambda _e: self._run_find(reset_index=True))
        self.search_entry.focus_set()
        self.search_entry.select_range(0, tk.END)
        self._run_find(reset_index=True)
        return "break"

    def _clear_search_tags(self, widget: tk.Text) -> None:
        widget.tag_remove("search_match", "1.0", tk.END)
        widget.tag_remove("search_current", "1.0", tk.END)
        widget.tag_configure("search_match", background="#fff2a8")
        widget.tag_configure("search_current", background="#ffb347")

    def _run_find(self, reset_index: bool = False) -> None:
        widget = self.search_widget or self._active_search_widget()
        self.search_widget = widget
        self._clear_search_tags(widget)
        query = self.search_query_var.get()
        self.search_matches = []
        if not query:
            self.search_count_var.set(self._tr("no_search_status"))
            return
        start = "1.0"
        while True:
            pos = widget.search(query, start, stopindex=tk.END, nocase=True)
            if not pos:
                break
            end = f"{pos}+{len(query)}c"
            self.search_matches.append((pos, end))
            widget.tag_add("search_match", pos, end)
            start = end
        if not self.search_matches:
            self.search_current_index = -1
            self.search_count_var.set(self._tr("found_zero"))
            return
        if reset_index or self.search_current_index < 0:
            self.search_current_index = 0
        self._show_current_search_match()

    def _show_current_search_match(self) -> None:
        widget = self.search_widget or self._active_search_widget()
        widget.tag_remove("search_current", "1.0", tk.END)
        if not self.search_matches:
            self.search_count_var.set(self._tr("found_zero"))
            return
        self.search_current_index %= len(self.search_matches)
        start, end = self.search_matches[self.search_current_index]
        widget.tag_add("search_current", start, end)
        widget.mark_set(tk.INSERT, start)
        widget.see(start)
        self.search_count_var.set(self._tr("found_count", current=self.search_current_index + 1, total=len(self.search_matches)))

    def find_next(self) -> None:
        if not self.search_matches:
            self._run_find(reset_index=True)
            return
        self.search_current_index = (self.search_current_index + 1) % len(self.search_matches)
        self._show_current_search_match()

    def find_previous(self) -> None:
        if not self.search_matches:
            self._run_find(reset_index=True)
            return
        self.search_current_index = (self.search_current_index - 1) % len(self.search_matches)
        self._show_current_search_match()

    def show_undefined_finder(self) -> None:
        self._configure_undefined_finder(
            phrase="Undefined",
            title_key="undefined_title",
            not_found_title_key="undefined_not_found_title",
            not_found_msg_key="undefined_not_found_msg",
            count_key="undefined_count",
        )
        self._show_undefined_like_finder()

    def show_undetbeh_finder(self) -> None:
        self._configure_undefined_finder(
            phrase="UndetBeh",
            title_key="undetbeh_title",
            not_found_title_key="undetbeh_not_found_title",
            not_found_msg_key="undetbeh_not_found_msg",
            count_key="undetbeh_count",
        )
        self._show_undefined_like_finder()

    def _configure_undefined_finder(
        self,
        phrase: str,
        title_key: str,
        not_found_title_key: str,
        not_found_msg_key: str,
        count_key: str,
    ) -> None:
        self.undefined_search_phrase = phrase
        self.undefined_title_key = title_key
        self.undefined_not_found_title_key = not_found_title_key
        self.undefined_not_found_msg_key = not_found_msg_key
        self.undefined_count_key = count_key

    def _show_undefined_like_finder(self) -> None:
        self.var_show_disassembly.set(True)
        self.var_show_behaviour.set(True)
        self._apply_view_visibility()
        self._build_undefined_matches()
        if not self.undefined_matches:
            self._clear_undefined_tags()
            messagebox.showinfo(self._tr(self.undefined_not_found_title_key), self._tr(self.undefined_not_found_msg_key))
            return
        if self.undefined_dialog and self.undefined_dialog.winfo_exists():
            self.undefined_dialog.title(self._tr(self.undefined_title_key))
            self.undefined_dialog.lift()
        else:
            dialog = tk.Toplevel(self)
            dialog.title(self._tr(self.undefined_title_key))
            dialog.transient(self)
            dialog.resizable(False, False)
            self.undefined_dialog = dialog
            frame = ttk.Frame(dialog, padding=10)
            frame.pack(fill=tk.BOTH, expand=True)
            ttk.Button(frame, text=self._tr("next"), command=self.find_next_undefined).grid(row=0, column=0, padx=3)
            ttk.Button(frame, text=self._tr("previous"), command=self.find_previous_undefined).grid(row=0, column=1, padx=3)
            ttk.Button(frame, text=self._tr("close"), command=dialog.destroy).grid(row=0, column=2, padx=3)
            ttk.Label(frame, textvariable=self.undefined_count_var).grid(row=1, column=0, columnspan=3, sticky="w", pady=(8, 0))
        self.undefined_current_index = 0
        self._show_current_undefined()

    def _normalise_search_addr(self, addr: str) -> str:
        addr = addr.strip().lower()
        if addr.startswith("0x"):
            addr = addr[2:]
        return addr.lstrip("0") or "0"

    def _build_disassembly_line_index(self) -> dict[str, tuple[str, str]]:
        result: dict[str, tuple[str, str]] = {}
        for line_no, line in enumerate(self.disasm_text.get("1.0", tk.END).splitlines(), start=1):
            match = re.match(r"^\s*([0-9a-fA-F]+):", line)
            if match:
                result[self._normalise_search_addr(match.group(1))] = (f"{line_no}.0", f"{line_no}.end")
        return result

    def _clear_undefined_tags(self) -> None:
        for widget in (self.beh_text, self.disasm_text):
            widget.tag_remove("undefined_match", "1.0", tk.END)
            widget.tag_remove("undefined_current", "1.0", tk.END)
            widget.tag_remove("undefined_disasm_current", "1.0", tk.END)
        self.beh_text.tag_configure("undefined_match", background="#fff2a8")
        self.beh_text.tag_configure("undefined_current", background="#ff9f1c")
        self.disasm_text.tag_configure("undefined_disasm_current", background="#ff9f1c")

    def _build_undefined_matches(self) -> None:
        self._clear_undefined_tags()
        self.undefined_matches = []
        self.undefined_current_index = -1
        disasm_by_addr = self._build_disassembly_line_index()
        behaviour_pattern = re.compile(r"^\s*B(?:0x)?([0-9a-fA-F]+)\s*=")
        phrase = self.undefined_search_phrase
        phrase_len = len(phrase)
        for line_no, line in enumerate(self.beh_text.get("1.0", tk.END).splitlines(), start=1):
            if phrase not in line:
                continue
            behaviour_match = behaviour_pattern.match(line)
            if not behaviour_match:
                continue
            undefined_col = line.find(phrase)
            if undefined_col < 0:
                continue
            beh_start = f"{line_no}.{undefined_col}"
            beh_end = f"{line_no}.{undefined_col + phrase_len}"
            self.beh_text.tag_add("undefined_match", beh_start, beh_end)
            disasm_range = disasm_by_addr.get(self._normalise_search_addr(behaviour_match.group(1)))
            self.undefined_matches.append(
                {
                    "beh_start": beh_start,
                    "beh_end": beh_end,
                    "disasm_start": disasm_range[0] if disasm_range else None,
                    "disasm_end": disasm_range[1] if disasm_range else None,
                }
            )

    def _show_current_undefined(self) -> None:
        if not self.undefined_matches:
            self.undefined_count_var.set("")
            return
        self.beh_text.tag_remove("undefined_current", "1.0", tk.END)
        self.disasm_text.tag_remove("undefined_disasm_current", "1.0", tk.END)
        self.undefined_current_index %= len(self.undefined_matches)
        match = self.undefined_matches[self.undefined_current_index]
        beh_start = str(match["beh_start"])
        beh_end = str(match["beh_end"])
        self.beh_text.tag_add("undefined_current", beh_start, beh_end)
        self.beh_text.mark_set(tk.INSERT, beh_start)
        self.beh_text.see(beh_start)
        disasm_start = match.get("disasm_start")
        disasm_end = match.get("disasm_end")
        if disasm_start and disasm_end:
            self.disasm_text.tag_add("undefined_disasm_current", str(disasm_start), str(disasm_end))
            self.disasm_text.mark_set(tk.INSERT, str(disasm_start))
            self.disasm_text.see(str(disasm_start))
        self.undefined_count_var.set(
            self._tr(self.undefined_count_key, current=self.undefined_current_index + 1, total=len(self.undefined_matches))
        )

    def find_next_undefined(self) -> None:
        if not self.undefined_matches:
            self._show_undefined_like_finder()
            return
        self.undefined_current_index = (self.undefined_current_index + 1) % len(self.undefined_matches)
        self._show_current_undefined()

    def find_previous_undefined(self) -> None:
        if not self.undefined_matches:
            self._show_undefined_like_finder()
            return
        self.undefined_current_index = (self.undefined_current_index - 1) % len(self.undefined_matches)
        self._show_current_undefined()

    # -------------------------- busy/progress/cancel --------------------------
    def _animate_progress_strip(self) -> None:
        if not getattr(self, "_busy", False):
            return
        if not hasattr(self, "progress_canvas"):
            return
        width = max(1, int(self.progress_canvas.cget("width")))
        bar_width = max(90, width // 3)
        self._progress_animation_offset = (self._progress_animation_offset + 14) % (width + bar_width)
        x0 = self._progress_animation_offset - bar_width
        x1 = self._progress_animation_offset
        self.progress_canvas.coords(self.progress_bar_rect, x0, 0, x1, 26)
        self._progress_animation_after_id = self.after(35, self._animate_progress_strip)

    def _set_status(self, message: str) -> None:
        if threading.current_thread() is not threading.main_thread():
            self.after(0, self._set_status, message)
            return
        self.status.configure(text=message)
        self.update_idletasks()

    def _log(self, message: str) -> None:
        if threading.current_thread() is not threading.main_thread():
            self.after(0, self._log, message)
            return
        old_state = str(self.log_text.cget("state"))
        if old_state == tk.DISABLED:
            self.log_text.configure(state=tk.NORMAL)
        self.log_text.insert(tk.END, message + "\n")
        self.log_text.see(tk.END)
        if old_state == tk.DISABLED:
            self.log_text.configure(state=tk.DISABLED)
        self._set_status(message)

    def _set_busy_state(self, busy: bool) -> None:
        self._busy = busy
        state = tk.DISABLED if busy else tk.NORMAL
        for btn in self._toolbar_buttons:
            btn.configure(state=state)
        if hasattr(self, "progress_cancel_button"):
            self.progress_cancel_button.configure(state=(tk.NORMAL if busy else tk.DISABLED))
        for widget in (getattr(self, "disasm_text", None), getattr(self, "beh_text", None), getattr(self, "log_text", None)):
            if widget is not None:
                try:
                    widget.configure(state=(tk.DISABLED if busy else tk.NORMAL))
                except tk.TclError:
                    pass
        for menu in self._menus:
            end = menu.index("end")
            if end is None:
                continue
            for idx in range(end + 1):
                try:
                    menu.entryconfig(idx, state=state)
                except tk.TclError:
                    pass
        if self._cancel_menu is not None and self._cancel_menu_index is not None:
            self._cancel_menu.entryconfig(self._cancel_menu_index, state=(tk.NORMAL if busy else tk.DISABLED))

    def _start_progress(self, message: str) -> threading.Event:
        if threading.current_thread() is not threading.main_thread():
            holder: dict[str, threading.Event] = {}
            self.after(0, lambda: holder.setdefault("event", self._start_progress(message)))
            return holder.get("event", threading.Event())
        self._cancel_event = threading.Event()
        self._set_busy_state(True)
        self._progress_started_at = time.monotonic()
        self.progress_label.configure(text=message)
        self.progress_frame.pack(side=tk.TOP, fill=tk.X, before=self.main_pane)
        self.progress_frame.lift()
        self._progress_animation_offset = 0
        self._animate_progress_strip()
        self._set_status(message)
        self.update_idletasks()
        self.update()
        return self._cancel_event

    def _stop_progress(self, message: str | None = None) -> None:
        if threading.current_thread() is not threading.main_thread():
            self.after(0, self._stop_progress, message)
            return
        elapsed = time.monotonic() - getattr(self, "_progress_started_at", 0.0)
        minimum_visible_seconds = 0.45
        if elapsed < minimum_visible_seconds:
            self.after(int((minimum_visible_seconds - elapsed) * 1000), self._stop_progress, message)
            return
        if self._progress_animation_after_id is not None:
            try:
                self.after_cancel(self._progress_animation_after_id)
            except tk.TclError:
                pass
            self._progress_animation_after_id = None
        self.progress_frame.pack_forget()
        if hasattr(self, "progress_cancel_button"):
            self.progress_cancel_button.configure(state=tk.DISABLED)
        self._set_busy_state(False)
        self._apply_input_mode_ui()
        self._cancel_event = None
        if message:
            self._set_status(message)

    def cancel_current_operation(self) -> None:
        if self._cancel_event is not None:
            self._cancel_event.set()
            if hasattr(self, "progress_cancel_button"):
                self.progress_cancel_button.configure(state=tk.DISABLED)
            self._log(self._tr("cancel_requested"))
            self._set_status(self._tr("cancel_requested_status"))

    def _is_cancelled(self, event: threading.Event | None = None) -> bool:
        ev = event or self._cancel_event
        return bool(ev and ev.is_set())

    def _show_error(self, title: str, message: str) -> None:
        if threading.current_thread() is not threading.main_thread():
            self.after(0, self._show_error, title, message)
            return
        messagebox.showerror(title, message)

    def _apply_input_mode_ui(self) -> None:
        """Update toolbar/window labels for ELF mode."""
        if not hasattr(self, "_toolbar_button_by_key"):
            return

        for key in ["toolbar_open_elf", "toolbar_scan", "toolbar_disassemble", "toolbar_open_disasm", "toolbar_translate", "toolbar_concretize", "toolbar_remove_unreachable"]:
            btn = self._toolbar_button_by_key.get(key)
            if btn is not None and not btn.winfo_manager():
                btn.pack(side=tk.LEFT, padx=2, before=self.elf_label)
        if hasattr(self, "disasm_frame"):
            self.disasm_frame.configure(text=self._tr("disassembled_code"))
        if hasattr(self, "elf_label"):
            self.elf_label.configure(text=self.current_elf_path or self._tr("no_elf_selected"))

    # -------------------------- actions --------------------------
    def _knowledge_base_files(self) -> dict:
        return {
            "knowledge_base": self.knowledge_base_path,
            "knowledge_base_active": self.knowledge_base_active,
            "generate_trace_json": bool(self.var_generate_trace_json.get()),
            "generate_trace_tsv": bool(self.var_generate_trace_tsv.get()),
        }

    def _active_knowledge_base_path(self) -> str | None:
        if self.knowledge_base_active and self.knowledge_base_path and Path(self.knowledge_base_path).exists():
            return self.knowledge_base_path
        return None

    def load_knowledge_base_current(self) -> None:
        path = filedialog.askopenfilename(
            title=self._tr("load_knowledge_base"),
            initialdir=str(Path(default_knowledge_base_path()).parent),
            filetypes=[(self._tr("knowledge_base_files"), "*.knb"), (self._tr("text_files"), "*.txt"), (self._tr("all_files"), "*")],
        )
        if not path:
            return
        try:
            parse_knowledge_base(path)
        except Exception as exc:
            self._show_error(self._tr("knowledge_base_not_active_title"), str(exc))
            return
        self.knowledge_base_path = str(Path(path).resolve())
        self.knowledge_base_active = True
        self.app_config["knowledge_base_path"] = self.knowledge_base_path
        self._save_app_config()
        self._log(self._tr("knowledge_base_loaded", path=self.knowledge_base_path))

    def deactivate_knowledge_base_current(self) -> None:
        self.knowledge_base_active = False
        self._log(self._tr("knowledge_base_deactivated"))

    def view_knowledge_base_current(self) -> None:
        kb_path = self._active_knowledge_base_path()
        if not kb_path:
            messagebox.showwarning(self._tr("knowledge_base_not_active_title"), self._tr("knowledge_base_not_active_msg"))
            return
        dialog = tk.Toplevel(self)
        dialog.title(self._tr("knowledge_base_view_title"))
        dialog.transient(self)
        dialog.geometry("1100x760")
        dialog.minsize(760, 420)

        frame = ttk.LabelFrame(dialog, text=kb_path, padding=6)
        frame.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)
        preview = ScrolledText(frame, wrap=tk.NONE, undo=False)
        preview.pack(fill=tk.BOTH, expand=True)
        try:
            preview.insert(tk.END, Path(kb_path).read_text(encoding="utf-8", errors="replace"))
        except OSError as exc:
            preview.insert(tk.END, str(exc))
        preview.configure(state=tk.DISABLED)

        button_frame = ttk.Frame(dialog, padding=(8, 0, 8, 8))
        button_frame.pack(fill=tk.X)
        ttk.Button(button_frame, text=self._tr("close"), command=dialog.destroy).pack(side=tk.RIGHT)

    def create_algebraic_project_current(self) -> None:
        current = self._ensure_behaviour_text_loaded()
        if current is None:
            return
        kb_path = self._active_knowledge_base_path()
        if not kb_path:
            messagebox.showwarning(self._tr("knowledge_base_not_active_title"), self._tr("knowledge_base_not_active_msg"))
            return

        if self.current_beh_path:
            beh_path = str(self._elf_named_artifact_path(".beh", Path(self.current_beh_path).resolve().parent))
        else:
            default_beh_path = self._elf_named_artifact_path(".beh")
            beh_path = filedialog.asksaveasfilename(
                title=self._tr("save_behaviour_project"),
                initialfile=default_beh_path.name,
                initialdir=str(default_beh_path.parent),
                defaultextension=".beh",
                filetypes=[(self._tr("behaviour_files"), "*.beh"), (self._tr("text_files"), "*.txt"), (self._tr("all_files"), "*")],
            )
            if not beh_path:
                return
            beh_path = str(self._elf_named_artifact_path(".beh", Path(beh_path).resolve().parent))

        cancel_event = self._start_progress(self._tr("algebraic_project_running"))

        def finish_success(saved_beh_path: str, act_path: str, ini_path: str) -> None:
            if self._is_cancelled(cancel_event):
                self._stop_progress(self._tr("load_cancelled"))
                return
            self.current_beh_path = saved_beh_path
            self.current_beh_stats = analyse_behaviour_algebra_file(saved_beh_path)
            self._load_text_file(saved_beh_path, self.beh_text)
            self._refresh_statistics()
            self._stop_progress(self._tr("algebraic_project_completed"))
            self._log(self._tr("algebraic_project_completed_paths", beh_path=saved_beh_path, act_path=act_path, ini_path=ini_path or "-"))
            self._record_session("translate", beh_path=saved_beh_path, disasm_path=self.current_disasm_path)

        def worker() -> None:
            try:
                kb = parse_knowledge_base(kb_path)
                guarded_current, guard_actions = replace_inline_guard_actions_in_text(current)
                if not guard_actions:
                    guard_actions = self.current_guard_actions
                project_text = build_behaviour_project_text(guarded_current, kb)
                action_text = build_actions_project_text(kb, guard_actions)
                environment_text = build_environment_project_text(kb)
                saved_beh = self._elf_named_artifact_path(".beh", Path(beh_path).resolve().parent)
                saved_beh_path = str(saved_beh)
                act_path = str(saved_beh.with_suffix(".act"))
                ini_path = str(saved_beh.with_suffix(".ini"))
                Path(saved_beh_path).write_text(project_text, encoding="utf-8")
                Path(act_path).write_text(action_text, encoding="utf-8")
                Path(ini_path).write_text(environment_text, encoding="utf-8")
                self.after(0, finish_success, saved_beh_path, act_path, ini_path)
            except Exception as exc:
                self._log(f"{self._tr('algebraic_project_failed')}: {exc}")
                self._stop_progress(self._tr("algebraic_project_failed"))
                self._show_error(self._tr("algebraic_project_failed"), str(exc))

        threading.Thread(target=worker, daemon=True).start()

    def show_about(self) -> None:
        messagebox.showinfo(
            self._tr("about_title"),
            self._tr("about_text"),
        )

    def open_elf(self) -> None:
        options = {
            "title": self._tr("select_elf"),
            "filetypes": [(self._tr("elf_or_all"), "*"), (self._tr("all_files"), "*")],
        }
        last_dir = self._last_elf_directory()
        if last_dir:
            options["initialdir"] = last_dir
        path = filedialog.askopenfilename(**options)
        if not path:
            return
        self._open_elf_path(path)

    def load_arm_binary_mock(self) -> None:
        path = filedialog.askopenfilename(
            title=self._tr("load_arm_binary"),
            filetypes=[(self._tr("arm_binary_files"), "*"), (self._tr("all_files"), "*")],
        )
        if not path:
            return
        self._log(self._tr("arm_binary_loaded_mock", path=path))
        messagebox.showinfo(self._tr("mock_title"), self._tr("arm_binary_loaded_mock", path=path))

    def _open_elf_path(self, path: str) -> None:
        self._remember_elf_directory(path)
        self.current_elf_path = path
        self.current_disasm_path = None
        self.current_beh_path = None
        self.current_stack_map_path = None
        self.current_trace_path = None
        self.current_beh_stats = None
        self.current_concretization_resolved = None
        self.current_concretization_unresolved = None
        self.current_guard_actions = []
        self._apply_input_mode_ui()
        self.elf_label.configure(text=path)
        self._log(self._tr("selected_elf", path=path))
        restored = self._restore_session_if_available(path)
        self._record_session("open")
        self.scan_current_elf()
        if restored:
            self._refresh_statistics()

    def scan_elf_files_in_directory(self) -> None:
        options = {"title": self._tr("select_scan_dir")}
        last_dir = self._last_elf_directory()
        if last_dir:
            options["initialdir"] = last_dir
        directory = filedialog.askdirectory(**options)
        if not directory:
            return
        cancel_event = self._start_progress(self._tr("scanning_dir"))

        def finish_success(paths: list[Path]) -> None:
            if self._is_cancelled(cancel_event):
                self._stop_progress(self._tr("dir_scan_cancelled"))
                self._log(self._tr("dir_scan_cancelled"))
                return
            self._stop_progress(self._tr("dir_scan_completed"))
            self._log(self._tr("dir_scan_found", count=len(paths)))
            if not paths:
                messagebox.showinfo(self._tr("no_elf_files_title"), self._tr("no_elf_files_msg"))
                return
            self._show_elf_scan_results_dialog(paths)

        def worker() -> None:
            try:
                paths = self._find_elf_files(directory, cancel_event)
                self.after(0, finish_success, paths)
            except Exception as exc:
                self._log(f"{self._tr('dir_scan_failed')}: {exc}")
                self._stop_progress(self._tr("dir_scan_failed"))
                self._show_error(self._tr("dir_scan_failed"), str(exc))

        threading.Thread(target=worker, daemon=True).start()

    def _find_elf_files(self, directory: str, cancel_event: threading.Event | None = None) -> list[Path]:
        root = Path(directory).resolve()
        result: list[Path] = []
        for current_root, dirnames, filenames in os.walk(root):
            if self._is_cancelled(cancel_event):
                break
            dirnames[:] = [name for name in dirnames if not name.startswith(".git")]
            for filename in filenames:
                if self._is_cancelled(cancel_event):
                    break
                path = Path(current_root) / filename
                try:
                    with open(path, "rb") as fh:
                        if fh.read(4) == b"\x7fELF":
                            result.append(path.resolve())
                except OSError:
                    continue
        result.sort(key=lambda item: str(item).lower())
        return result

    def _show_elf_scan_results_dialog(self, paths: list[Path]) -> None:
        dialog = tk.Toplevel(self)
        dialog.title(self._tr("elf_files_title"))
        dialog.transient(self)
        dialog.geometry("820x420")
        dialog.minsize(620, 300)

        frame = ttk.Frame(dialog, padding=10)
        frame.pack(fill=tk.BOTH, expand=True)
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)

        columns = ("name", "size", "path")
        tree = ttk.Treeview(frame, columns=columns, show="headings", selectmode="browse")
        tree.heading("name", text=self._tr("file"))
        tree.heading("size", text=self._tr("size"))
        tree.heading("path", text=self._tr("path"))
        tree.column("name", width=180, stretch=False)
        tree.column("size", width=90, stretch=False, anchor=tk.E)
        tree.column("path", width=520, stretch=True)
        tree.grid(row=0, column=0, sticky="nsew")

        scrollbar = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=tree.yview)
        scrollbar.grid(row=0, column=1, sticky="ns")
        tree.configure(yscrollcommand=scrollbar.set)

        path_by_item: dict[str, Path] = {}
        for path in paths:
            try:
                size = human_size(path.stat().st_size)
            except OSError:
                size = "-"
            item_id = tree.insert("", tk.END, values=(path.name, size, str(path)))
            path_by_item[item_id] = path
        first_item = tree.get_children()
        if first_item:
            tree.selection_set(first_item[0])
            tree.focus(first_item[0])

        buttons = ttk.Frame(frame)
        buttons.grid(row=1, column=0, columnspan=2, sticky="e", pady=(8, 0))

        def open_selected() -> None:
            selection = tree.selection()
            if not selection:
                messagebox.showwarning(self._tr("no_selection_title"), self._tr("no_selection_msg"))
                return
            path = path_by_item[selection[0]]
            dialog.destroy()
            self._open_elf_path(str(path))

        tree.bind("<Double-1>", lambda _event: open_selected())
        ttk.Button(buttons, text=self._tr("open"), command=open_selected).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(buttons, text=self._tr("cancel"), command=dialog.destroy).pack(side=tk.LEFT)

    def scan_local_network_mock(self) -> None:
        messagebox.showinfo(self._tr("mock_title"), self._tr("mock_network"))

    def scan_loaded_applications_mock(self) -> None:
        messagebox.showinfo(self._tr("mock_title"), self._tr("mock_loaded_apps"))

    def scan_current_elf(self) -> None:
        if not self.current_elf_path:
            messagebox.showwarning(self._tr("no_elf_title"), self._tr("no_elf_msg"))
            return
        cancel_event = self._start_progress(self._tr("scanning_elf"))
        def finish_success(result: ElfScanResult) -> None:
            if self._is_cancelled(cancel_event):
                self._stop_progress(self._tr("scan_cancelled"))
                self._log(self._tr("scan_cancelled"))
                return
            self.scan_result = result
            self._populate_scan_result(result)
            self._stop_progress(self._tr("elf_scan_completed"))
            self._log(self._tr("elf_scan_completed"))
            self._record_session("scan")
        def worker() -> None:
            try:
                result = scan_elf(self.current_elf_path)
                self.after(0, finish_success, result)
            except Exception as exc:
                self._log(f"{self._tr('scan_failed')}: {exc}")
                self._stop_progress(self._tr("scan_failed"))
                self._show_error(self._tr("scan_failed"), str(exc))
        threading.Thread(target=worker, daemon=True).start()

    def _actual_file_size_text(self, path: str | None, estimated: int | None = None) -> str:
        if path and Path(path).exists():
            return human_size(Path(path).stat().st_size)
        if estimated is not None:
            return self._tr("not_generated_estimated", size=human_size(estimated))
        return self._tr("not_generated")

    def _populate_scan_result(self, result: ElfScanResult) -> None:
        self.summary_text.configure(state=tk.NORMAL)
        self.summary_text.delete("1.0", tk.END)
        found = sum(1 for lib in result.libraries if lib.found)
        missing = len(result.libraries) - found
        beh_size = self._actual_file_size_text(self.current_beh_path)
        asm_size = self._actual_file_size_text(self.current_disasm_path, result.estimated_asm_size_bytes)
        if self.current_beh_stats:
            behaviour_count = str(self.current_beh_stats.behaviour_count)
            undefined_count = str(self.current_beh_stats.undefined_count)
            undetbeh_count = str(self.current_beh_stats.undetbeh_count)
        else:
            behaviour_count = undefined_count = undetbeh_count = "-"
        resolved = str(self.current_concretization_resolved) if self.current_concretization_resolved is not None else "-"
        unresolved = str(self.current_concretization_unresolved) if self.current_concretization_unresolved is not None else "-"
        loader = result.loader
        loader_name = loader.name if loader and loader.name else self._tr("loader_static")
        loader_path = loader.path if loader and loader.path else "-"
        loader_entry = hex_addr(loader.entry_point) if loader else "-"
        loader_status = (self._tr("loader_found") if loader and loader.found else (self._tr("loader_not_used") if not result.interpreter else self._tr("loader_missing")))
        summary = self._tr(
            "summary_template",
            elf_path=result.elf_path,
            elf_size=human_size(result.main_size_bytes),
            entry_point=hex_addr(result.entry_point),
            loader_name=loader_name,
            loader_status=loader_status,
            loader_path=loader_path,
            loader_entry=loader_entry,
            libraries_size=human_size(result.total_libraries_size_bytes),
            needed_count=len(result.needed),
            found_count=found,
            missing_count=missing,
            asm_size=asm_size,
            beh_size=beh_size,
            behaviour_count=behaviour_count,
            undefined_count=undefined_count,
            undetbeh_count=undetbeh_count,
            resolved=resolved,
            unresolved=unresolved,
            rpath=", ".join(result.rpath) if result.rpath else "-",
            runpath=", ".join(result.runpath) if result.runpath else "-",
        )
        self.summary_text.insert(tk.END, summary)
        self.summary_text.configure(state=tk.DISABLED)
        for item in self.libs_tree.get_children():
            self.libs_tree.delete(item)
        if loader:
            self.libs_tree.insert("", tk.END, values=(f"LOADER: {loader.name or '-'}", loader_status, human_size(loader.size_bytes), loader.path or ""))
        for lib in result.libraries:
            self.libs_tree.insert("", tk.END, values=(lib.name, self._tr("lib_found") if lib.found else self._tr("lib_missing"), human_size(lib.size_bytes), lib.path or ""))

    def _refresh_statistics(self) -> None:
        if self.scan_result:
            self._populate_scan_result(self.scan_result)

    def disassemble_current(self) -> None:
        if not self.scan_result:
            self.scan_current_elf()
        if not self.scan_result:
            return
        if not objdump_available():
            messagebox.showerror(self._tr("objdump_title"), self._tr("objdump_msg"))
            return
        default = self._elf_named_artifact_path(".asm", Path(self.scan_result.elf_path).resolve().parent)
        out_path = filedialog.asksaveasfilename(
            title=self._tr("save_disassembly"),
            initialfile=default.name,
            initialdir=str(default.parent),
            defaultextension=".asm",
            filetypes=[(self._tr("assembly_files"), "*.asm"), (self._tr("text_files"), "*.txt"), (self._tr("all_files"), "*")],
        )
        if not out_path:
            return
        cancel_event = self._start_progress(self._tr("disassembly_running"))
        def finish_success(asm_path: str) -> None:
            if self._is_cancelled(cancel_event):
                self._stop_progress(self._tr("disassembly_cancelled"))
                self._log(self._tr("disassembly_cancelled"))
                return
            self.current_disasm_path = asm_path
            self._load_text_file(asm_path, self.disasm_text)
            self._refresh_statistics()
            self._stop_progress(self._tr("disassembly_completed"))
            self._log(self._tr("disassembly_completed_path", path=asm_path))
            self._record_session("disassemble", disasm_path=asm_path)
        def worker() -> None:
            try:
                self._log(self._tr("starting_disassembly"))
                options = DisassemblyOptions(output_path=out_path)
                asm_path = disassemble_combined(self.scan_result, options, progress=self._log, cancel_event=cancel_event)
                self.after(0, finish_success, asm_path)
            except Exception as exc:
                msg = str(exc)
                if "cancelled" in msg.lower():
                    self._log(self._tr("disassembly_cancelled"))
                    self._stop_progress(self._tr("disassembly_cancelled"))
                else:
                    self._log(f"{self._tr('disassembly_failed')}: {exc}")
                    self._stop_progress(self._tr("disassembly_failed"))
                    self._show_error(self._tr("disassembly_failed"), str(exc))
        threading.Thread(target=worker, daemon=True).start()

    def open_disassembled_file(self) -> None:
        path = filedialog.askopenfilename(title=self._tr("open_disassembled_title"), filetypes=[(self._tr("assembly_text_files"), "*.asm *.txt *.dump"), (self._tr("all_files"), "*")])
        if not path:
            return
        self._apply_input_mode_ui()
        cancel_event = self._start_progress(self._tr("loading_disassembled"))
        def finish() -> None:
            if self._is_cancelled(cancel_event):
                self._stop_progress(self._tr("load_cancelled"))
                return
            self.current_disasm_path = path
            self._load_text_file(path, self.disasm_text)
            self._refresh_statistics()
            self._stop_progress(self._tr("disassembled_loaded"))
            self._log(self._tr("loaded_disassembled", path=path))
            self._record_session("disassemble", disasm_path=path)
        self.after(50, finish)

    def translate_current(self) -> None:
        if not self.current_disasm_path:
            messagebox.showwarning(self._tr("no_disassembly_title"), self._tr("no_disassembly_msg"))
            return
        source_path = self.current_disasm_path

        cancel_event = self._start_progress(self._tr("translation_running"))

        def finish_success(beh_path: str) -> None:
            if self._is_cancelled(cancel_event):
                self._stop_progress(self._tr("translation_cancelled"))
                self._log(self._tr("translation_cancelled"))
                return
            self.current_beh_path = beh_path
            trace_paths = [
                str(Path(beh_path).with_suffix(".trace.tsv")),
                str(Path(beh_path).with_suffix(".trace.json")),
            ]
            existing_trace_paths = [path for path in trace_paths if Path(path).exists()]
            self.current_trace_path = existing_trace_paths[0] if existing_trace_paths else None
            self.current_concretization_resolved = None
            self.current_concretization_unresolved = None
            self.current_guard_actions = []
            self.current_beh_stats = analyse_behaviour_algebra_file(beh_path)
            self._load_text_file(beh_path, self.beh_text)
            self._refresh_statistics()
            self._stop_progress(self._tr("translation_completed"))
            self._log(self._tr("translation_completed_path", path=beh_path))
            for trace_path in existing_trace_paths:
                self._log(self._tr("trace_created", path=trace_path))
            self._record_session("translate", beh_path=beh_path, disasm_path=self.current_disasm_path)

        def worker() -> None:
            try:
                self._log(self._tr("starting_beh_translation"))
                beh_path = TranslateAlgebraBehaviour(
                    source=source_path,
                    destination=str(self._elf_named_artifact_path(".beh", Path(source_path).resolve().parent)),
                    type="x86",
                    files=self._knowledge_base_files(),
                )
                self.after(0, finish_success, beh_path)
            except Exception as exc:
                self._log(f"{self._tr('translation_failed')}: {exc}")
                self._stop_progress(self._tr("translation_failed"))
                self._show_error(self._tr("translation_failed"), str(exc))

        threading.Thread(target=worker, daemon=True).start()

    def create_stack_maps_current(self) -> None:
        if not self.current_disasm_path or not Path(self.current_disasm_path).exists():
            messagebox.showwarning(self._tr("no_disassembly_title"), self._tr("no_disassembly_corresponding_msg"))
            return
        source_path = self.current_disasm_path
        if self.current_elf_path:
            output_path = str(Path(source_path).with_name(Path(self.current_elf_path).stem + ".smap"))
        else:
            output_path = str(Path(source_path).with_suffix(".smap"))
        cancel_event = self._start_progress(self._tr("stack_map_running"))

        def finish_success(result: StackMapResult) -> None:
            if self._is_cancelled(cancel_event):
                self._stop_progress(self._tr("stack_map_cancelled"))
                self._log(self._tr("stack_map_cancelled"))
                return
            self._stop_progress(self._tr("stack_map_completed"))
            self._log(self._tr("stack_map_completed_path", path=result.output_path))
            self.current_stack_map_path = result.output_path
            self._record_session("stack_map", stack_map_path=result.output_path, disasm_path=self.current_disasm_path)
            self._show_stack_map_dialog(result)

        def worker() -> None:
            try:
                result = build_stack_map(source_path, output_path=output_path)
                self.after(0, finish_success, result)
            except Exception as exc:
                self._log(f"{self._tr('stack_map_failed')}: {exc}")
                self._stop_progress(self._tr("stack_map_failed"))
                self._show_error(self._tr("stack_map_failed"), str(exc))

        threading.Thread(target=worker, daemon=True).start()

    def _show_stack_map_dialog(self, result: StackMapResult) -> None:
        dialog = tk.Toplevel(self)
        dialog.title(self._tr("stack_map_title"))
        dialog.transient(self)
        dialog.geometry("1100x720")
        dialog.minsize(760, 420)

        pane = ttk.PanedWindow(dialog, orient=tk.VERTICAL)
        pane.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        table_frame = ttk.LabelFrame(pane, text=self._tr("stack_map_functions"), padding=6)
        text_frame = ttk.LabelFrame(pane, text=self._tr("stack_map_preview"), padding=6)
        pane.add(table_frame, weight=1)
        pane.add(text_frame, weight=3)

        columns = ("function", "stack", "calls", "variables")
        tree = ttk.Treeview(table_frame, columns=columns, show="headings", height=8)
        tree.heading("function", text=self._tr("stack_map_functions"))
        tree.heading("stack", text=self._tr("stack_map_stack"))
        tree.heading("calls", text=self._tr("stack_map_calls"))
        tree.heading("variables", text=self._tr("stack_map_variables"))
        tree.column("function", width=430, stretch=True)
        tree.column("stack", width=120, anchor=tk.E, stretch=False)
        tree.column("calls", width=90, anchor=tk.E, stretch=False)
        tree.column("variables", width=90, anchor=tk.E, stretch=False)
        tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=tree.yview)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        tree.configure(yscrollcommand=scrollbar.set)

        for function in result.functions:
            tree.insert(
                "",
                tk.END,
                values=(
                    function.display_name,
                    f"0x{function.stack_size_bytes:x}",
                    len(function.calls),
                    len(function.variables),
                ),
            )

        preview = ScrolledText(text_frame, wrap=tk.NONE, undo=False)
        preview.pack(fill=tk.BOTH, expand=True)
        preview.insert(tk.END, result.text)
        preview.configure(state=tk.DISABLED)

        button_frame = ttk.Frame(dialog, padding=(8, 0, 8, 8))
        button_frame.pack(fill=tk.X)
        ttk.Label(button_frame, text=result.output_path, anchor=tk.W).pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Button(button_frame, text=self._tr("close"), command=dialog.destroy).pack(side=tk.RIGHT)

    def _show_stack_map_file_dialog(self, path: str) -> None:
        dialog = tk.Toplevel(self)
        dialog.title(self._tr("stack_map_title"))
        dialog.transient(self)
        dialog.geometry("1100x720")
        dialog.minsize(760, 420)

        frame = ttk.LabelFrame(dialog, text=self._tr("stack_map_preview"), padding=6)
        frame.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)
        preview = ScrolledText(frame, wrap=tk.NONE, undo=False)
        preview.pack(fill=tk.BOTH, expand=True)
        try:
            preview.insert(tk.END, Path(path).read_text(encoding="utf-8", errors="replace"))
        except OSError as exc:
            preview.insert(tk.END, str(exc))
        preview.configure(state=tk.DISABLED)

        button_frame = ttk.Frame(dialog, padding=(8, 0, 8, 8))
        button_frame.pack(fill=tk.X)
        ttk.Label(button_frame, text=path, anchor=tk.W).pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Button(button_frame, text=self._tr("close"), command=dialog.destroy).pack(side=tk.RIGHT)

    def _ensure_behaviour_text_loaded(self) -> str | None:
        current = self.beh_text.get("1.0", tk.END)
        if not current.strip():
            messagebox.showwarning(self._tr("no_beh_title"), self._tr("no_beh_msg"))
            return None
        return current

    def remove_unreachable_code_current(self) -> None:
        current = self._ensure_behaviour_text_loaded()
        if current is None:
            return
        cancel_event = self._start_progress(self._tr("removing_unreachable"))
        def finish_file(out_path: str, result) -> None:
            if self._is_cancelled(cancel_event):
                self._stop_progress(self._tr("remove_cancelled"))
                return
            self.current_beh_path = out_path
            self._load_text_file(out_path, self.beh_text)
            self.current_beh_stats = analyse_behaviour_algebra_file(out_path)
            self._refresh_statistics()
            self._stop_progress(self._tr("remove_completed"))
            self._log(self._tr("remove_completed_stats", removed=result.removed_count, remaining=result.remaining_equations))
            self._record_session("translate", beh_path=out_path, disasm_path=self.current_disasm_path)
        def finish_text(result) -> None:
            if self._is_cancelled(cancel_event):
                self._stop_progress(self._tr("remove_cancelled"))
                return
            self.beh_text.delete("1.0", tk.END)
            self.beh_text.insert(tk.END, result.text)
            temp_path = Path.cwd() / ".beh_alg_gui_temp_stats.beh"
            temp_path.write_text(result.text, encoding="utf-8")
            self.current_beh_stats = analyse_behaviour_algebra_file(str(temp_path))
            temp_path.unlink(missing_ok=True)
            self._refresh_statistics()
            self._stop_progress(self._tr("remove_completed"))
            self._log(self._tr("remove_completed_stats", removed=result.removed_count, remaining=result.remaining_equations))
        def worker() -> None:
            try:
                if self.current_beh_path and Path(self.current_beh_path).exists():
                    out_path, result = remove_unreachable_code_from_file(self.current_beh_path)
                    self.after(0, finish_file, out_path, result)
                else:
                    result = remove_unreachable_code_from_text(current)
                    self.after(0, finish_text, result)
            except Exception as exc:
                self._log(f"{self._tr('remove_failed')}: {exc}")
                self._stop_progress(self._tr("remove_failed"))
                self._show_error(self._tr("remove_failed"), str(exc))
        threading.Thread(target=worker, daemon=True).start()

    def reduce_linear_zone_current(self) -> None:
        current = self._ensure_behaviour_text_loaded()
        if current is None:
            return
        cancel_event = self._start_progress(self._tr("reducing_linear"))
        def finish_file(out_path: str, result) -> None:
            if self._is_cancelled(cancel_event):
                self._stop_progress(self._tr("reduce_cancelled"))
                return
            self.current_beh_path = out_path
            self._load_text_file(out_path, self.beh_text)
            self.current_beh_stats = analyse_behaviour_algebra_file(out_path)
            self._refresh_statistics()
            self._stop_progress(self._tr("reduce_completed"))
            self._log(self._tr("reduce_completed_stats", merged=result.merged_count, remaining=result.remaining_equations))
            self._record_session("translate", beh_path=out_path, disasm_path=self.current_disasm_path)
        def finish_text(result) -> None:
            if self._is_cancelled(cancel_event):
                self._stop_progress(self._tr("reduce_cancelled"))
                return
            self.beh_text.delete("1.0", tk.END)
            self.beh_text.insert(tk.END, result.text)
            temp_path = Path.cwd() / ".beh_alg_gui_temp_stats.beh"
            temp_path.write_text(result.text, encoding="utf-8")
            self.current_beh_stats = analyse_behaviour_algebra_file(str(temp_path))
            temp_path.unlink(missing_ok=True)
            self._refresh_statistics()
            self._stop_progress(self._tr("reduce_completed"))
            self._log(self._tr("reduce_completed_stats", merged=result.merged_count, remaining=result.remaining_equations))
        def worker() -> None:
            try:
                if self.current_beh_path and Path(self.current_beh_path).exists():
                    out_path, result = reduce_linear_zone_from_file(self.current_beh_path)
                    self.after(0, finish_file, out_path, result)
                else:
                    result = reduce_linear_zone_from_text(current)
                    self.after(0, finish_text, result)
            except Exception as exc:
                self._log(f"{self._tr('reduce_failed')}: {exc}")
                self._stop_progress(self._tr("reduce_failed"))
                self._show_error(self._tr("reduce_failed"), str(exc))
        threading.Thread(target=worker, daemon=True).start()

    def optimize_behavior_algebra_specifications_current(self) -> None:
        current = self._ensure_behaviour_text_loaded()
        if current is None:
            return
        cancel_event = self._start_progress(self._tr("optimizing"))
        def finish_text(optimized: str) -> None:
            if self._is_cancelled(cancel_event):
                self._stop_progress(self._tr("optimization_cancelled"))
                return
            self.beh_text.delete("1.0", tk.END)
            self.beh_text.insert(tk.END, optimized)
            self._stop_progress(self._tr("optimization_completed"))
            self._log(self._tr("optimization_completed_mock"))
        def worker() -> None:
            try:
                optimized = optimize_behavior_algebra_specifications(current)
                self.after(0, finish_text, optimized)
            except Exception as exc:
                self._log(f"{self._tr('optimization_failed')}: {exc}")
                self._stop_progress(self._tr("optimization_failed"))
                self._show_error(self._tr("optimization_failed"), str(exc))
        threading.Thread(target=worker, daemon=True).start()

    def concretize_undetermined_control_flow_current(self) -> None:
        current = self._ensure_behaviour_text_loaded()
        if current is None:
            return
        if not self.current_disasm_path or not Path(self.current_disasm_path).exists():
            messagebox.showwarning(self._tr("no_disassembly_title"), self._tr("no_disassembly_corresponding_msg"))
            return
        cancel_event = self._start_progress(self._tr("concretizing"))
        def finish_file(out_path: str, result) -> None:
            if self._is_cancelled(cancel_event):
                self._stop_progress(self._tr("concretize_cancelled"))
                self._log(self._tr("concretize_cancelled"))
                return
            self.current_beh_path = out_path
            self._load_text_file(out_path, self.beh_text)
            self.current_beh_stats = analyse_behaviour_algebra_file(out_path)
            self.current_concretization_resolved = result.resolved_count
            self.current_concretization_unresolved = result.unresolved_count
            self.current_guard_actions = list(result.guard_actions)
            self._refresh_statistics()
            self._stop_progress(self._tr("concretize_completed"))
            self._log(self._tr("concretize_completed_file", resolved=result.resolved_count, unresolved=result.unresolved_count, path=out_path))
            if result.report_path:
                self._log(self._tr("concretization_report", path=result.report_path))
            self._record_session("translate", beh_path=out_path, disasm_path=self.current_disasm_path)
        def finish_text(result) -> None:
            if self._is_cancelled(cancel_event):
                self._stop_progress(self._tr("concretize_cancelled"))
                return
            self.beh_text.delete("1.0", tk.END)
            self.beh_text.insert(tk.END, result.text)
            temp_path = Path.cwd() / ".beh_alg_gui_temp_stats.beh"
            temp_path.write_text(result.text, encoding="utf-8")
            self.current_beh_stats = analyse_behaviour_algebra_file(str(temp_path))
            temp_path.unlink(missing_ok=True)
            self.current_concretization_resolved = result.resolved_count
            self.current_concretization_unresolved = result.unresolved_count
            self.current_guard_actions = list(result.guard_actions)
            self._refresh_statistics()
            self._stop_progress(self._tr("concretize_completed"))
            self._log(self._tr("concretize_completed_text", resolved=result.resolved_count, unresolved=result.unresolved_count))
        def worker() -> None:
            try:
                elf_info = build_concretizer_elf_info(self.scan_result)
                if self.current_beh_path and Path(self.current_beh_path).exists():
                    out_path, result = concretize_undetermined_control_flow_from_file(
                        self.current_beh_path,
                        self.current_disasm_path,
                        elf_info=elf_info,
                        generate_report=bool(self.var_generate_concretization_report.get()),
                    )
                    act_path = Path(out_path).with_suffix(".act")
                    if act_path.exists():
                        action_text = act_path.read_text(encoding="utf-8", errors="replace")
                    else:
                        kb_path = self._active_knowledge_base_path()
                        if kb_path:
                            action_text = build_actions_project_text(parse_knowledge_base(kb_path))
                        else:
                            action_text = "// Behaviour Algebra actions\n"
                    act_path.write_text(update_guard_actions_project_text(action_text, result.guard_actions), encoding="utf-8")
                    self.after(0, finish_file, out_path, result)
                else:
                    result = concretize_undetermined_control_flow_from_text(current, self.current_disasm_path, elf_info=elf_info)
                    self.after(0, finish_text, result)
            except Exception as exc:
                self._log(f"{self._tr('concretize_failed')}: {exc}")
                self._stop_progress(self._tr("concretize_failed"))
                self._show_error(self._tr("concretize_failed"), str(exc))
        threading.Thread(target=worker, daemon=True).start()

    def _load_text_file(self, path: str, widget: ScrolledText) -> None:
        old_state = str(widget.cget("state"))
        if old_state == tk.DISABLED:
            widget.configure(state=tk.NORMAL)
        widget.delete("1.0", tk.END)
        p = Path(path)
        max_bytes = 25 * 1024 * 1024
        size = p.stat().st_size
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            if size > max_bytes:
                widget.insert(tk.END, fh.read(max_bytes))
                widget.insert(tk.END, self._tr("file_truncated", size=human_size(max_bytes)))
            else:
                widget.insert(tk.END, fh.read())
        if old_state == tk.DISABLED:
            widget.configure(state=tk.DISABLED)


def main() -> None:
    app = BehaviourAlgebraElfGui()
    try:
        app.mainloop()
    except KeyboardInterrupt:
        try:
            app.destroy()
        except tk.TclError:
            pass
