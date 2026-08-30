# ELF Behaviour Algebra Translator

PyCharm/Tkinter project.

Run:

```bash
pip install -r requirements.txt
python main.py
```

Main GUI entry point: `beh_alg_elf_gui/gui.py`.

The menu item `Optimization -> Concretize Undetermined Control Flow` now invokes the real concretization pass from `beh_alg_elf_gui/concretizer.py`.

## File naming policy

All project files must be named after the ELF name:

- `<ELF name>.asm`
- `<ELF name>.beh`
- `<ELF name>.act`
- `<ELF name>.ini`

No generated project file may add processing-state words or suffixes to the ELF name. In particular, names such as `<ELF name>.combined.asm`, `<ELF name>.combined.beh`, `<ELF name>.concretized.beh`, or `<ELF name>.combined.ini` are invalid.

Concretization must not create another `.beh` file. All concretization changes are saved back into the same existing `<ELF name>.beh` file.

The `.ini` file must be named exactly `<ELF name>.ini`. It must not include `combined` or any other added word in the file name.

When an algebraic project is created, the behaviours file must include all behaviours from the knowledge base after the `[BEHAVIOURS]` section header.

Auxiliary generated files are optional. Instruction trace `.trace.json`, instruction trace `.trace.tsv`, and concretization `.report.txt` files are disabled by default and are generated only when enabled in the Settings menu.

The File menu includes a mocked ARM binary loader. It lets the user select an ARM binary file and records the selection in the GUI log, but it does not yet disassemble or translate ARM code.

## Control-flow concretization methods

The concretization pass is implemented in `beh_alg_elf_gui/concretizer.py`. It replaces unresolved `UndetBeh(...)` control-flow equations when a statically justified target can be inferred. The methods below are intentionally generic and must not depend on one particular register name, instruction address, or ELF test.

The pass uses these information sources:

- parsed disassembly instructions and instruction addresses;
- RIP-relative effective addresses computed from the address of the next instruction;
- ELF relocation and symbol information when available;
- initial bytes from mapped ELF load segments when a memory cell can be read from the file image;
- statically observed writes to global memory cells, especially `mov [rip+disp], value`;
- a lightweight basic-block predecessor graph for bounded backward tracking.

The currently supported concretization methods are:

1. Direct target preservation.
   Direct `call`, `jmp`, and conditional jump targets are translated directly by the normal translator and do not require `UndetBeh` concretization.

2. Register backward tracking for indirect control flow.
   For `call R` or `jmp R`, where `R` is any recognized register, the concretizer tries to recover the value of `R` before the control-flow instruction. Supported defining instructions include `mov`, `movabs`, `lea`, `xor R,R`, and simple `add/sub` with constants.

3. RIP-relative global memory tracking.
   For an instruction such as `mov R,QWORD PTR [rip+disp]`, the effective address is computed exactly as `next_rip + disp`. The memory value may come from ELF relocations, the ELF file image, or a statically observed global write.

4. Global write/read propagation.
   The concretizer indexes writes of the form `mov [rip+disp], X`. Later reads from the same computed address may use the recovered value of `X`. This generalizes chains such as:

   ```asm
   mov QWORD PTR [rip+a], r12
   mov rbx, QWORD PTR [rip+b]   ; same computed address
   mov rdx, QWORD PTR [rbx]
   call rdx
   ```

   The method is not tied to `r12`, `rbx`, or `rdx`; any supported register can participate in the chain.

5. Memory-through-register tracking.
   If a register is recovered as a concrete address, a following memory operand based on that register can be evaluated. For example, if `rbx = 0x439280`, then `mov rdx,QWORD PTR [rbx]` is treated as a read from `M(0x439280)`.

6. Bounded predecessor-block tracking.
   When a value is not defined inside the current basic block, the concretizer inspects a small number of predecessor blocks. This allows simple branch-to-block cases to be resolved without performing full symbolic execution.

7. ELF relocation and symbol resolution.
   If a computed memory cell is a relocation cell, the relocation target is converted to a concrete synthetic address using the known module base and symbol offset. Dynamic symbol lookup and loader finalizer patterns are also recognized by dedicated heuristics.

8. Guarded concretization.
   If a target set depends on a context value that cannot be collapsed to one unconditional target, the equation is emitted with generated guard actions such as `guard1.rip(target).Btarget`. Guard definitions are written to the `.act` file.

9. Shared fallback over-approximation.
   If a control-flow target cannot be concretized but fallback targets are available, the equation may be redirected to a generated fallback behaviour containing an over-approximation of possible targets.

Current limitations:

- the analysis is not a full symbolic executor;
- it does not prove all path conditions;
- predecessor tracking is intentionally bounded;
- complex indexed addressing, unknown call side effects, and opaque memory aliases may remain unresolved;
- deeper global write/read tracking is run only for control-flow addresses that appear as `UndetBeh` sites in the behaviour file, so large disassemblies do not trigger the expensive analysis for every indirect branch.

## Knowledge base translation policy

For the x86 knowledge base, names from `[BEHAVIOURS]` are behaviours and names from `[ACTIONS]` are actions.

During translation, `.` may be used only after an action followed by another action or a behaviour. If the previous component is a behaviour, the next component must be separated with sequential composition `;`.

If an instruction mnemonic is present in `[BEHAVIOURS]` but its operands cannot be specialized, the fallback translation must still treat that mnemonic as an uppercase behaviour. For example, `MOV(...);(rip(next).Bnext)` is valid, while `MOV(...).rip(next).Bnext` is invalid.

The x86 segment bases `cs`, `ds`, `es`, `ss`, `fs`, and `gs` are ignored during translation. If one of these names appears as an instruction prefix, the prefixed instruction is translated as that instruction without the segment prefix. If one appears as an operand segment qualifier, such as `es:[rdi]` or `fs:0x28`, only the plain operand address is emitted.

Non-segment x86 instruction prefixes, such as `rep`, `lock`, `notrack`, and `data16`, must not become the translated mnemonic. The prefixed instruction is translated by its real mnemonic and normal operand-parameter algorithm first; then the prefix is appended as the last instruction parameter. For example, `rep stos QWORD PTR es:[rdi],rax` is emitted as `stos([rdi],8,rax,rep)`. If several non-segment prefixes are present, their names are combined in encounter order into one final parameter using `_`.

If a control-flow transfer writes `rip(...)` from a sized memory operand, that operand must be emitted as a memory read. For example, `call QWORD PTR [rip+0x15f0c]` is emitted with `rip(getMem(rip+0x15f0c,8))`.

If an unresolved control-flow action `UndetBeh(...)` receives a sized memory operand, that operand must be emitted as a memory access parameter and byte size. For example, the same call is emitted with `UndetBeh(M(rip + 0x15f0c), 8)`. Pointer sizes are `BYTE = 1`, `WORD = 2`, `DWORD = 4`, `QWORD = 8`, `TBYTE = 10`, `OWORD/XMM = 16`, `YMM = 32`, and `ZMM = 64`.

Any instruction parameter that is emitted from a memory operand in square brackets must be wrapped as `M(...)`. For example, `[0x437a18]` is emitted as `M(0x437a18)`, `[rax+0x6]` as `M(rax+0x6)`, and `[rip+0x15f0c]` as `M(rip+0x15f0c)`. For sized memory operands the byte size remains the following parameter, for example `QWORD PTR [rip+0x15f0c]` becomes `M(rip+0x15f0c),8`.

Guard conditions must not be emitted inline in behaviour equations. A guard such as `(QWORD PTR [0x437a18] == 0x40c200 -> 1)` must be replaced in `.beh` with a generated action name such as `guard1`. The corresponding `.act` file must contain the generated action definition, for example `guard1 : QWORD PTR [0x437a18] == 0x40c200 -> 1,`, together with the actions copied from the knowledge base.

Current functional requirements: `doc/Functional_Requirements_UA_v2.md`.

Domain contract and rules for pure disassembly-text translation: `doc/Disassembly_Text_to_Behaviour_Algebra_UA.md`.
