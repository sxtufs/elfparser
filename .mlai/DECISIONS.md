# Decisions

## 2026-12-04 — APK is a package feeding the native engine; droidsaw-dex is the DEX engine
- `apk.rs` (zip) + `axml.rs` (binary manifest) + `manifest.rs` + `resources.rs` + `dex.rs`; each DEX header yields class/method/string counts without parsing bytecode.
- `droidsaw-dex` 2.0.0 (BSD-3) is the only DEX engine. `dex::summarize` must report `roundtrip_identical: true` before any rewrite, else read-only. Look classes up with `find_class`, not positional `class_defs` (shadow rows return a stub).
- Decompiling averages ~21 ms/class: call it per class, never inline a whole DEX (MCP `dex_decompile`, Package screen).
- `resources.rs` resolves `android:label`/`android:icon` through `resources.arsc`; the manifest keeps the raw ids in `label_ref`/`icon_ref` and, without a table, the raw `@0x…` text. The all-zero configuration wins, references follow 8 hops at most, complex entries are skipped, every offset is bounds-checked.
- `PackageScreen.kt` (Package tab) is a package browser, not a second decompiler: identity with the resolved label, signing, ABIs, DEX classes; each `.so` row opens in the ELF analyser. Five `jni_bridge.rs` entry points return JSON errors instead of aborting.
- Cost: +211 KB stripped arm64 parse-only, +699 KB with the decompiler.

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
3. `build.rs` links `libclang_rt.builtins-aarch64-android.a` for `__clear_cache`; `android/libpthread.a` is an empty stub for Unicorn's hardcoded `-lpthread`.
`libelftrace.so` ≈ 11.2 MiB, 16 KB-page aligned.

## 2026-11-28 — Emulation in the app UI: two doors, one panel
Both render `ui/components/EmulationPanel.kt`:
- Two doors: full-width `Run Function` in the disassembly sheet (NAVIGATE) and the `Strings | Emulate` row in the Analysis tab (`EmulateScreen.kt`, filtered by name or hex with `Recover Functions`; Emulate second so Strings stays default) — both emulate the viewed or picked function.
- Panel keeps `x0..x7` (decimal or 0x) and an optional stack string, resets on address change. JNI `emulateFunction(handle, addr, argsJson)` → `emulator::emulate_function`; returns value, stop reason, strings, imports, writes, warnings. Never writes the file; non-aarch64 gets the emulator's own message; empty states read as intentional.

## 2026-11-27 — MCP reaches files through the open binary, not a permission
Scoped storage (targetSdk 36) blocks `/storage/emulated/0/*.so`, so every tool's `path` is optional and defaults to the open file (`CURRENT_FILE`, set by `loadElf`); `list_imports` lists app-storage binaries newest first; `file_arg` refuses `/storage/emulated`, `/sdcard`, `/mnt/media`, `/mnt/sdcard` with "open it in the app". The manual import picker was removed. (Home folder `/storage/emulated/0/ELFTrace`, `MANAGE_EXTERNAL_STORAGE`, sideload-only.)

## 2026-11-27 — MCP write tools exposed at user request
The "no write tools" rule was reversed: `patch`, `undo`, `save` (`readOnlyHint: false`) plus read-only `assemble`, `binary_facts`, `resolve_jni`, `rename_function`; the two tests asserting "no write tools may exist" were rewritten. `save` refuses to overwrite its input.

## 2026-11-27 — In-app MCP toggle: token-gated HTTP on 8765, desktop CI job removed
- `mcp::start_server(addr, token)` / `stop_server()` / `running_url()`; the accept loop polls an `AtomicBool` on its own thread (non-blocking listener, 50 ms).
- `serve_listener` takes `Option<token>`: `Authorization: Bearer <token>` or `X-MCP-Token`, compared length-independently. The origin guard accepts RFC1918 LAN origins; the token is the gate once bound to Wi-Fi.
- JNI `startMcp0/stopMcp0/mcpStatus0`; Kotlin `McpServerService` (foreground, `dataSync`, Stop action), `McpServer` holds token/port/LAN URL. Default port **8765** (port 1024–65535, restart on save, token off by default and shown in full with COPY); the notification shows only the LAN URL.
- The GitHub Actions `mcp` job (desktop binaries) was removed.

## 2026-11-28 — MCP `save` exports to public Download/, through a JNI sink
- `output` optional: a bare name, `Download/<name>`, `Downloads/<name>` or `/sdcard/Download/<name>` all mean public `Download/` (`export_name`); no name → `<stem>_patched.<ext>`. An absolute path is honoured only on desktop. Escapes, empty names and the input's own name are refused.
- `publish_file` uses a sink from `set_publisher`; `jni_bridge.rs` caches the `JavaVM` and a global ref to `io.elftrace.app.core.McpExport` and registers `publish_to_downloads`. Kotlin `McpExport` + `BinaryExport` (MediaStore 29+, legacy below) are shared by the viewmodel and MCP so they can't drift.
