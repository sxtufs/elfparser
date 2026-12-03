# Conventions

## Guards (added after a mistake repeated)
- Before finishing, stop the servers and background commands you started; long-lived work goes in a job or the preview.
- A check that ran zero tests is not a passing check; make sure the runner collects the tests.
- `ladder_tests.rs` (Poweramp JNI_OnLoad gate) silently SKIPs when the gitignored fixture is missing: copy `libpowerampcore.so` into `elftrace-core/test_fixtures/accuracy/` first. It compiles the structured output with `aarch64-linux-gnu-gcc -std=c11 -Werror`, so generated C must declare all extern calls and cast pointer/int mixes through uintptr_t.
- Emulator hooks run inside a Unicorn callback: a Rust panic there aborts the process instead of failing a test. Add signed offsets in signed space (the AArch64 `va_list` `gr_offs` is negative) and never let a guest-supplied width or length size an allocation.
- 32-bit x86 return values go to `EAX`; `RAX` is a no-op in 32-bit mode, and `GS_BASE` is too, so i386 has no thread pointer to set.

## Colour semantics (Muted Annotation)
- `annotation` (warm sand `#D4A72C`) means commentary only: JNI notes, inline disassembly comments, back-edge markers. Never paint an action in it.
- Actions use `primary` (teal) for navigation/edit, `RedAccent` only for destructive or undo affordances. The instruction sheet's one warm accent is `Frida Hook`.
- In `DisasmScreen.kt` use the `SheetButton` helper for sheet actions so height (44 dp), radius (8 dp) and border stay uniform; group labels come from `SectionLabel` at 9.5 sp Medium, `textSecondary`.
- Dark surfaces are layered: `bg #0B0F14` < `surface #161C24` < `card #1E252E`. Any new panel colour must sit above `card`, and text pairs are checked by `WindowLayoutTest`.
