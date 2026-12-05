# Decisions

## 2026-12-04 — APK is a package feeding the native engine; droidsaw-dex is the DEX engine
- `apk.rs` (zip) + `axml.rs` (binary manifest) + `manifest.rs` + `resources.rs` + `dex.rs`; each DEX header yields class/method/string counts without parsing bytecode.
- `droidsaw-dex` 2.0.0 (BSD-3) is the only DEX engine. `dex::summarize` must report `roundtrip_identical: true` before any rewrite, else read-only. Look classes up with `find_class`, not positional `class_defs` (shadow rows return a stub).
- Decompiling averages ~21 ms/class: call it per class, never inline a whole DEX (MCP `dex_decompile`).
- `resources.rs` resolves `android:label`/`android:icon` through `resources.arsc`; the manifest keeps the raw ids in `label_ref`/`icon_ref` and, without a table, the raw `@0x…` text. The all-zero configuration wins, references follow 8 hops at most, complex entries are skipped, every offset is bounds-checked.
- Cost: +211 KB stripped arm64 parse-only, +699 KB with the decompiler.
- 2026-12-04: the in-app Package tab was removed on request — `PackageScreen.kt`, `PackageModels.kt`, the ViewModel package state/actions, the `JNIBridge` apk/dex declarations and its two snapshot tests are gone (`ea037cd`). APK/DEX/Hermes stay reachable only through the MCP tools; `jni_bridge.rs` still exports the entry points, so nothing on the native side changed.

## 2026-11-29 — Ghidra decompiler is the engine; one output, no size ceiling
- Backend: Ghidra's `libdecomp` (Apache-2.0) under `tools/ghidra-decompiler/`: `elf2xml.py` (mirrored by `ghidra.rs::build_image`), `adapter.cc`, `driver.cc`, `build-host.sh`, `build-android.sh` (NDK r30, aarch64-linux-android24, PIC, `--whole-archive`).
- Ships as `libnative_rt.so` plus sleigh specs in `assets/sleigh/`; `installDecompilerBackend()` unpacks them, `setBackendDirs` sets `ELFTRACE_SLEIGH_HOME`/`ELFTRACE_CACHE_DIR`. `dlopen`ed, never linked, so `libelftrace.so` keeps its size.
- Both decompile styles call `ghidra::decompile` first; in-house lifters fall back only when the `.so` is absent or an address is refused. One output, no Clean/Struct toggle.
- `arch_id`: AArch64→`AARCH64:LE:64:v8A`, ARM32→`ARM:LE:32:v7`, x86-64→`x86:LE:64:default`, i386→`x86:LE:32:default`. `assets/sleigh/` needs each arch's whole spec set (301 KB) or `startDecompilerLibrary` refuses it.
- ARM32 has no image-wide mode: `TMode` is a context register set via `ghidra_set_context` → `setVariableRegion` after `ghidra_open`. Thumb is bit 0 of `st_value` (masked before naming); stripped images are walked from every known entry along `bl`/`blx`, naming reachable targets `sub_<addr>`.
- Relocations: `.rela.*` (64-bit) and `.rel.*` (i386/ARM32, addend from the image). x86 PLT stubs matched by the relocation's GOT slot against `jmp` (`ff 25`/`ff a3`), `endbr64/32` folded in; ARM32 stubs from `add r12,pc` + `ldr pc,[r12]`; `call rel32`/`bl` targets named `sub_<addr>`.
- Traps: separate `space`/`offset` attributes; names from `.dynsym` → `syms_map` → `plt_stubs()` → scan; `Engine` recreated per image or `halt_baddata` leaks across files.
- Signatures: the XML loader has no datatypes, so `ghidra_set_signature` builds `PrototypePieces` from base types (0 `void *`, 1 `int`, 2 `long`), applied by name on arrival and again after `addFunction`. `JNI_OnLoad`/`JNI_OnUnload` and a libc/bionic table are seeded over PLT stubs; variadic imports and `Java_*` stay inference.
- libdecomp throws `LowlevelError`, not `std::exception`: catch both.
- No CI size ceiling (`Bytes: N` printed); strip and JNI-export checks stay fatal.

## 2026-11-28 — Unicorn emulation: three Android cross-build fixes (all required)
Unicorn (`unicorn-engine` 2.1.5, GPLv2 — the APK becomes GPLv2) cross-builds for arm64 only with all three:
1. bindgen: `BINDGEN_EXTRA_CLANG_ARGS_aarch64_linux_android="--target=aarch64-linux-android24 --sysroot=$NDK/sysroot -isystem $NDK/sysroot/usr/include/aarch64-linux-android"`.
2. `elftrace-core/android/android.toolchain.cmake` sets `ANDROID_ABI=arm64-v8a` before including the NDK toolchain (else Unicorn's CMake passes x86-64 flags).
