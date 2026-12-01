# Conventions

## Guards (added after a mistake repeated)
- Before finishing, stop the servers and background commands you started; long-lived work goes in a job or the preview.
- A check that ran zero tests is not a passing check; make sure the runner collects the tests.
- `ladder_tests.rs` (Poweramp JNI_OnLoad gate) silently SKIPs when the gitignored fixture is missing: copy `libpowerampcore.so` into `elftrace-core/test_fixtures/accuracy/` first. It compiles the structured output with `aarch64-linux-gnu-gcc -std=c11 -Werror`, so generated C must declare all extern calls and cast pointer/int mixes through uintptr_t.
- Emulator hooks run inside a Unicorn callback: a Rust panic there aborts the process instead of failing a test. Add signed offsets in signed space (the AArch64 `va_list` `gr_offs` is negative) and never let a guest-supplied width or length size an allocation.
- 32-bit x86 return values go to `EAX`; `RAX` is a no-op in 32-bit mode, and `GS_BASE` is too, so i386 has no thread pointer to set.
