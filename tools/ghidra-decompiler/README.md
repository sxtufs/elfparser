# Ghidra decompiler prototype (host, no Android wiring yet)

Proves that Ghidra's decompiler (`libdecomp` + Sleigh, Apache-2.0) can decompile
an AArch64 `.so` from a plain `<binaryimage>` XML, in-process, and cross-build
for Android arm64.

Status: host path verified end to end; arm64 `.so` links but has not been run on
a device. Nothing in the app or `elftrace-core` uses this yet.

## Layout

- `elf2xml.py` — ELF -> `<binaryimage>` XML (PT_LOAD segments as bytechunks,
  `.dynsym` functions as symbols).
- `adapter.cc` — C API over `libdecomp`: `ghidra_open(xml)`,
  `ghidra_decompile_addr(addr, name)`, `ghidra_close()`. Adapted from Ghidra's
  `consolemain.cc` / `ifacedecomp.cc`.
- `driver.cc` — host benchmark/CLI: load one XML, decompile `addr:name` pairs.
- `build-host.sh`, `build-android.sh` — reproducible builds.

## Prerequisites

- Ghidra 11.3.2 sources plus the `lifting-bits/sleigh` CMake wrapper (Ghidra
  12.2 needs JDK 25, so 11.3.2 is the safe pin).
- `SLEIGHHOME` pointing at a Ghidra install that contains the `AARCH64.sla`
  data file (`Ghidra/Processors/AARCH64/data/languages/AARCH64.sla`).
- Android: NDK r30, and `libdecomp.a` rebuilt with `CMAKE_POSITION_INDEPENDENT_CODE=ON`
  (a non-PIC archive fails to link with `R_AARCH64_ADR_PREL_PG_HI21`).

## XML gotchas (cost a day each)

- `LoadImageXml` reads `space` and `offset` as separate attributes for both
  `<bytechunk>` and `<symbol>`. `address="ram:0x400"` fails with
  `Attribute missing: space`.
- The console's `parse_machaddr` does not accept a `ram:` prefix; pass bare
  hex (`map function 0x428 emu_fill`).
- Stub the architecture in without `Analysis`: load the XML, then
  `Scope::addFunction(addr, name)` and run `conf->allacts.getCurrent()`.

## Measured on the host (x86-64, release)

- `emu_fill`, 64 B: correct C in ~1 ms after load.
- `libpowerampcore.so` (4.6 MB, 17 exported functions): 5.76 ms/function,
  one-time XML load ~0.5 s. The same 17 functions in our own engine average
  ~2.3 ms, but leak raw registers and `goto`s.
- arm64 `libdecomp.a` PIC build ~12 MB; linked `libnative_rt.so` (neutral shipped name, no "ghidra" in the filename)
  6.3 MB unstripped, plus `AARCH64.sla` 474 KB.

## Not done

- Running the arm64 `.so` on a device/emulator (no GPU and no device here).
- Rust-side XML generation, `dlopen` bridge, asset delivery of the `.sla`,
  swapping the single decompiler call site, removing our lifter/codegen.
