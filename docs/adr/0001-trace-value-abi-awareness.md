# ADR 0001 — Trace Value is ABI-aware

- Status: accepted
- Date: 2026-12-13

## Context

`trace_value` (`elftrace-core/src/dataflow.rs`) started as an AArch64/ARM32
tool. The Trace dialog seeded every query with `x0`, so on ARM32 it answered
`'x0' is not a register or stack slot on arm`, and on x86-64/x86 the whole
feature was refused. Three smaller problems followed from the same shortcuts:

- A failed query returned `TraceValueReport` with an empty `registers` list, so
  the dialog had no chips to offer after the first mistake.
- Forward slicing followed the source register of a copy even when the copy
  *overwrote* the tracked value (`mov x0, sp` made `sp` the value under `x0`).
- `ret` emitted a RETURN step for any live register, so a value parked in a
  callee-saved `x19` was reported as `live in x19 at return`, which reads as if
  the caller receives it.

## Decision

1. **Targets**: `dataflow::trace_value` supports `EM_AARCH64` (183),
   `EM_ARM` (40), `EM_X86_64` (62) and `EM_386` (3); any other machine keeps one
   clean "supports AArch64, ARM32, x86-64 and x86 only" message.
2. **Register model**: one canonical name per value — `wN`→`xN`, `eax`/`ax`/`al`
   → `rax` (x86-64), `r8d`→`r8`, `eax`…`edi` on 32-bit x86. Stack slots are
   `[sp]`, `[x29]`, `[r11]`, `[r7]`, `[rsp]`, `[rbp]`, `[esp]`, `[ebp]` based,
   with the index register kept in the key; RIP-relative and absolute `lea`
   resolve to `address 0x…`.
3. **Seed register**: the ABI mapping lives on `EmuArch.traceRegister`
   (`app/.../core/models/ElfModels.kt`), read by
   `ELFTraceViewModel.traceDefaultRegister()` and used by the Trace pill in
   `DisasmScreen.kt` when the selected instruction has no register operand.
   A change of `elfInfo` resets the chosen register and clears the stale report.
4. **Failure payload**: the target is validated *after* the function is decoded,
   so an unknown register still returns the function's `registers` chips.
5. **RETURN step**: emitted only when the value is live in the ABI return
   register (`x0`, `r0`, `rax`, `eax`). A callee-saved copy produces no RETURN.

## Alternatives considered

- **Keep `x0` and translate in the UI only.** Rejected: the engine still
  rejects ARM32/x86, and the mapping would be duplicated in every caller
  (JNI, MCP, tests).
- **Default the target server-side when it is empty.** Rejected: adds a round
  trip before the dialog can show anything, and does not help a user who taps a
  chip that the engine rejected.
- **Follow the source register of a copy (previous behaviour).** Rejected:
  `mov x0, sp` is an overwrite, not a use; following it invented `sp` uses.
- **Report `live in x19 at return`.** Rejected: true about liveness, misleading
  about the calling convention.

## Consequences

- The seed register and the RETURN rule now depend on the same ABI constants as
  the emulator (`EmuArch.returnRegister` / `traceRegister`), so a new target
  needs one entry there and one `e_machine` arm in `dataflow::decode`.
- x86-64 uses the System V register order (`rdi`, `rsi`, `rdx`, `rcx`, `r8`,
  `r9`); 32-bit x86 is cdecl, so it has no argument registers and always reports
  the stack load as the origin.
- A value that is only in memory at `ret` (no RETURN) is no longer announced at
  all; the timeline simply ends at its last use.
