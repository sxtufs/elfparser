# Decisions

## 2026-12-04 — APK is a package feeding the native engine; droidsaw-dex is the DEX engine
- `apk.rs` (zip) + `axml.rs` (binary manifest) + `manifest.rs` + `dex.rs`; each DEX header yields class/method/string counts without parsing bytecode.
- `droidsaw-dex` 2.0.0 (BSD-3) is the only DEX engine. `dex::summarize` must report `roundtrip_identical: true` before any rewrite, else the DEX is read-only. Look classes up with `find_class`, not positional `class_defs` (shadow rows return a stub).
- Decompiling averages ~21 ms/class: never inline a whole DEX; call it per class (MCP `dex_decompile`, Package screen).
- `PackageScreen.kt` (Package tab) is a package browser, not a second decompiler: identity, signing, ABIs, DEX classes, and each `.so` row opens in the ELF analyser. Five `jni_bridge.rs` entry points return JSON errors instead of aborting.
- Cost: +211 KB stripped arm64 parse-only, +699 KB with the decompiler.

## 2026-11-29 — Ghidra decompiler is the engine; one output, no size ceiling
- Backend: Ghidra's decompiler core (`libdecomp`, Apache-2.0) under `tools/ghidra-decompiler/`: `elf2xml.py` (mirrored by `ghidra.rs::build_image`), `adapter.cc`, `driver.cc`, `build-host.sh`, `build-android.sh` (NDK r30, aarch64-linux-android24, PIC, `--whole-archive`).
- Ships as `libnative_rt.so` plus the sleigh specs in `assets/sleigh/`; `installDecompilerBackend()` unpacks them, `setBackendDirs` sets `ELFTRACE_SLEIGH_HOME`/`ELFTRACE_CACHE_DIR`. `dlopen`ed, never linked, so `libelftrace.so` keeps its size.
- Both decompile styles call `ghidra::decompile` first; the in-house lifters only fall back when the `.so` is absent or the backend refuses an address. One output, no Clean/Struct toggle.
- `arch_id`: AArch64→`AARCH64:LE:64:v8A`, ARM32→`ARM:LE:32:v7`, x86-64→`x86:LE:64:default`, i386→`x86:LE:32:default`. `assets/sleigh/` needs each arch's whole spec set (301 KB: x86 plus five ARM files) or `startDecompilerLibrary` refuses it.
- ARM32 has no image-wide mode: `TMode` is a context register set via `ghidra_set_context` → `setVariableRegion` after `ghidra_open`. Thumb is bit 0 of `st_value` (masked before naming); stripped images are walked from every known entry along `bl`/`blx`, naming reachable targets `sub_<addr>`.
- Relocations: `.rela.*` (64-bit) and `.rel.*` (i386/ARM32, addend read from the image). x86 PLT stubs matched by the relocation's GOT slot against `jmp` (`ff 25`/`ff a3`), `endbr64/32` folded in; ARM32 stubs from `add r12,pc` + `ldr pc,[r12]`; `call rel32`/`bl` targets named `sub_<addr>`.
- Traps: separate `space`/`offset` attributes; names from `.dynsym` → `syms_map` → `plt_stubs()` → scan; the `Engine` is recreated per image or `halt_baddata` leaks across files.
- Signatures: the XML loader has no datatypes, so `ghidra_set_signature` builds `PrototypePieces` from base types (0 `void *`, 1 `int`, 2 `long`), applied by name on arrival and again after `addFunction`. `JNI_OnLoad`/`JNI_OnUnload` and a libc/bionic table are seeded over the PLT stubs; variadic imports and `Java_*` stay inference.
- libdecomp throws `LowlevelError`, not `std::exception`: catch both.
- No CI size ceiling (`Bytes: N` is printed); strip and JNI-export checks stay fatal.

## 2026-11-28 — Unicorn emulation: three Android cross-build fixes (all required)
Unicorn (`unicorn-engine` 2.1.5, GPLv2 — the APK becomes GPLv2) cross-builds for arm64 only with all three:
1. bindgen: `BINDGEN_EXTRA_CLANG_ARGS_aarch64_linux_android="--target=aarch64-linux-android24 --sysroot=$NDK/sysroot -isystem $NDK/sysroot/usr/include/aarch64-linux-android"`.
2. `elftrace-core/android/android.toolchain.cmake` sets `ANDROID_ABI=arm64-v8a` before including the NDK toolchain (else Unicorn's CMake passes x86-64 flags).
3. `build.rs` links `libclang_rt.builtins-aarch64-android.a` for `__clear_cache`; `android/libpthread.a` is an empty stub for Unicorn's hardcoded `-lpthread`.
`libelftrace.so` ≈ 11.2 MiB, 16 KB-page aligned.

## 2026-11-28 — Emulation in the app UI: two doors, one panel
Both render `ui/components/EmulationPanel.kt`:
- Disassembly sheet: full-width `Run Function` in NAVIGATE, in a dialog, emulating the viewed function (`currentAddr` = its start).
- Analysis tab: row `Strings | Emulate` (`analysisSubTab`); `ui/screens/EmulateScreen.kt` filters function symbols (name or hex) with `Recover Functions`, pick a row, same panel. Emulate stays second so the default view remains Strings.
- Panel keeps `x0..x7` (decimal or 0x) and an optional stack string, resets on address change. Flow: JNI `emulateFunction(handle, addr, argsJson)` → `emulator::emulate_function` on the native dispatcher. Result: return value, stop reason, strings, imports, writes, warnings.
- Never writes to the file; non-aarch64 gets the emulator's own message; empty states read as intentional.

## 2026-11-27 — MCP reaches files through the open binary, not a permission
Scoped storage (targetSdk 36) blocks `/storage/emulated/0/*.so` and Play rejects `MANAGE_EXTERNAL_STORAGE` for manual picking, so every tool's `path` is optional and defaults to the open file (`CURRENT_FILE`, set by `loadElf` via `setCurrentFile0`); `list_imports` lists app-storage binaries newest first; `file_arg` refuses `/storage/emulated`, `/sdcard`, `/mnt/media`, `/mnt/sdcard` with "open it in the app". The manual import picker was removed.

## 2026-11-27 — MCP write tools exposed at user request
The "no write tools" rule was reversed: `patch`, `undo`, `save` (`readOnlyHint: false`) plus read-only `assemble`, `binary_facts`, `resolve_jni`, `rename_function`; the two tests asserting "no write tools may exist" were rewritten. `save` refuses to overwrite its input.

## 2026-11-27 — In-app MCP toggle: token-gated HTTP on 8765, desktop CI job removed
- `mcp::start_server(addr, token)` / `stop_server()` / `running_url()`; the accept loop polls an `AtomicBool` on its own thread (non-blocking listener, 50 ms).
- `serve_listener` takes `Option<token>`: `Authorization: Bearer <token>` or `X-MCP-Token`, compared length-independently. The origin guard accepts RFC1918 LAN origins; the token is the gate once bound to Wi-Fi.
- JNI `startMcp0/stopMcp0/mcpStatus0`; Kotlin `McpServerService` (foreground, `dataSync`, Stop action), `McpServer` holds token/port/LAN URL. Default port **8765**; `Settings` sits left of `Close` (port 1024–65535, restart on save, token off by default and shown in full with COPY). `ThemedSwitch` is a custom 36×20dp pill (44×32dp tap target). The notification shows only the LAN URL.
- The GitHub Actions `mcp` job (desktop binaries) was removed: the product is the phone toggle.

## 2026-11-28 — MCP `save` exports to public Download/, through a JNI sink
- `output` is optional: a bare name, `Download/<name>`, `Downloads/<name>` or `/sdcard/Download/<name>` all mean public `Download/` (`export_name`); no name → `<stem>_patched.<ext>`. An absolute path is honoured only on desktop. Escapes, empty names and the input's own name are refused before any write.
- `publish_file` uses a sink from `set_publisher`; `jni_bridge.rs` caches the `JavaVM` and a global ref to `io.elftrace.app.core.McpExport` and registers `publish_to_downloads`. Kotlin `McpExport` + `BinaryExport` (MediaStore 29+, legacy below) are shared by the viewmodel and MCP so they can't drift.

## 2026-11-28 — Annotation colour is warm sand, not loud amber
`ELFTraceColors.annotation` = `#D4A72C` dark / `#92702A` light, the only annotation colour:
- Annotation text (in-line comments, sheet comment, XREF kind labels, JNI callee names) uses it at `FontWeight.Normal` — never bold, never `AmberAccent` (`#FFA000`), which only marks status (THUMB, exec segment, severity, findings).
- In the sheet `Patch All` and `Frida Hook` are the only warm actions; `Undo` takes a red-tinted border and `Export .so` closes the sheet last.
- Chip rows group by grey `SectionLabel`s (PATCH, NAVIGATE, EDIT, GLOBAL) at 10sp, `textSecondary`, letterSpacing 1.2.
