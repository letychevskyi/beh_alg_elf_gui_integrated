from beh_alg_elf_gui.translator import translate_disassembly_text
from beh_alg_elf_gui.optimizer import remove_unreachable_code_from_text


def test_translate_disassembly_text_returns_only_equations() -> None:
    disassembly = """\
; Process start entry_point = 0x401000
; Synthetic stack_top = 0x7fff0000
401000: 90 nop
401001: eb 01 jmp 401004
401004: c3 ret
"""

    assert translate_disassembly_text(disassembly) == (
        "B0 = stackInit(0x7fff0000).rip(0x401000).B401000,\n"
        "B401000 = nop().rip(0x401001).B401001,\n"
        "B401001 = rip(0x401004).B401004,\n"
        "B401004 = stackPopRip().rip(stack).ReturnToLastCall(),\n"
    )


def test_translate_disassembly_text_is_empty_for_text_without_instructions() -> None:
    assert translate_disassembly_text("; no instructions\n") == ""


def test_syscall_continues_and_last_instruction_ends_with_delta() -> None:
    disassembly = """\
401000: 0f 05 syscall
401002: 90 nop
"""

    assert translate_disassembly_text(disassembly) == (
        "B401000 = SYSCALL(1,8,0x401002);(B401002),\n"
        "B401002 = nop().Delta,\n"
    )


def test_terminal_instruction_is_followed_by_delta() -> None:
    assert translate_disassembly_text("401000: f4 hlt\n") == "B401000 = hlt.Delta,\n"


def test_int_family_uses_compact_kernel_behaviour_model() -> None:
    disassembly = """\
401000: cd 80 int 0x80
401002: cc int3
401003: ce into
401004: 90 nop
"""

    assert translate_disassembly_text(disassembly) == (
        "B401000 = INT(0x80,0x401002);(B401002),\n"
        "B401002 = INT(3,0x401003);(B401003),\n"
        "B401003 = overflowSet().INT(4,0x401004);(B401004) + "
        "!overflowSet().rip(0x401004).B401004,\n"
        "B401004 = nop().Delta,\n"
    )


def test_sysret_and_iret_restore_saved_kernel_contexts() -> None:
    disassembly = """\
401000: 48 0f 07 sysret
401003: 48 cf iretq
401005: cf iret
"""

    assert translate_disassembly_text(disassembly) == (
        "B401000 = SYSRET(),\n"
        "B401003 = IRET(),\n"
        "B401005 = IRET(),\n"
    )


def test_refined_behaviours_are_uppercase_without_external_knowledge_base() -> None:
    disassembly = """\
401000: 48 c7 c0 01 00 00 00 mov rax,1
401007: 48 83 c0 02 add rax,2
"""

    assert translate_disassembly_text(disassembly) == (
        "B401000 = MOV(1,1,8,0);(rip(0x401007).B401007),\n"
        "B401007 = ADD(1,2,8,0);Delta,\n"
    )


def test_loop_creates_control_and_body_equations() -> None:
    disassembly = """\
401000: 48 c7 c0 01 00 00 00 mov rax,1
401007: e2 f7 loop 401000
401009: 90 nop
"""

    assert translate_disassembly_text(disassembly) == (
        "B401000 = MOV(1,1,8,0);(rip(0x401007).B401007_LOOP),\n"
        "B401007_LOOP = loop_B401007_start.BODY_LOOP_B401007 + "
        "!loop_B401007_start.rip(0x401009).B401009,\n"
        "BODY_LOOP_B401007 = MOV(1,1,8,0);(rip(0x401007).B401007_LOOP),\n"
        "B401009 = nop().Delta,\n"
    )


def test_all_loop_aliases_create_named_loop_behaviours() -> None:
    for mnemonic in ("loop", "loope", "loopz", "loopne", "loopnz"):
        result = translate_disassembly_text(f"401000: {mnemonic} 401000\n")
        suffix = mnemonic.upper()
        assert f"B401000_{suffix} = {mnemonic}_B401000_start.BODY_{suffix}_B401000" in result
        assert f"BODY_{suffix}_B401000 = rip(0x401000).B401000_{suffix}," in result


def test_rep_creates_controller_and_repeating_body() -> None:
    disassembly = """\
401000: f3 a4 rep movsb
401002: 90 nop
"""

    assert translate_disassembly_text(disassembly) == (
        "B401000_REP = rep_B401000_start.BODY_REP_B401000 + "
        "!rep_B401000_start.rip(0x401002).B401002,\n"
        "BODY_REP_B401000 = movsb().rip(0x401000).B401000_REP,\n"
        "B401002 = nop().Delta,\n"
    )


def test_all_rep_variants_create_named_controller_behaviours() -> None:
    for prefix in ("rep", "repe", "repz", "repne", "repnz"):
        result = translate_disassembly_text(f"401000: {prefix} movsb\n")
        suffix = prefix.upper()
        assert f"B401000_{suffix} = {prefix}_B401000_start.BODY_{suffix}_B401000" in result
        assert f"BODY_{suffix}_B401000 = movsb().rip(0x401000).B401000_{suffix}," in result
        assert f"!{prefix}_B401000_start.Delta" in result


def test_last_equation_is_accepted_without_trailing_comma() -> None:
    result = remove_unreachable_code_from_text("B0 = action().Delta\n")
    assert result.text == "B0 = action().Delta\n"
