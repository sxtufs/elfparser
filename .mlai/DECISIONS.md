# Decisions

## 2026-11-29 — Ghidra decompiler is the engine; one output, no size ceiling
- Backend: Ghidra's decompiler core (`libdecomp`, Apache-2.0) under `tools/ghidra-decompiler/` — `elf2xml.py` (mirrored by `elftrace-core/src/ghidra.rs::build_xml`), C API `adapter.cc`, `driver.cc`, `build-host.sh`, `build-android.sh` (NDK r30, toolchain aarch64-linux-android24, PIC, links `--whole-archive`).
- Ships as the neutral `libnative_rt.so` plus `AARCH64.sla` (+ `.ldefs`, `.cspec`, `.pspec`) in `assets/sleigh/`; `MainActivity.installDecompilerBackend()` unpacks all four and `JNIBridge.setBackendDirs` sets `ELFTRACE_SLEIGH_HOME`/`ELFTRACE_CACHE_DIR`. It is `dlopen`ed, never linked, so `libelftrace.so` keeps its size.
- One chain: `decompiler::decompile_to_c` and `decompile_to_c_structured` both ask `ghidra::decompile` first; the in-house lifters are only the fallback for arm32/x86, a host without the `.so`, or an address the backend refuses. The app shows one decompile output (no Clean/Struct toggle).
- Image traps: separate `space`/`offset` attributes; relocations from `.rela.dyn` and `.rela.plt` (1027 addend, 257 symbol+addend, 1025/1026 PLT stub); names from `.dynsym` → `syms_map` → `plt_stubs()` → scan (`bti c; b plt` stubs, unnamed `bl` targets as `sub_XXXXXXXX`); the `Engine` is recreated per image or `halt_baddata` leaks across files.
- Signatures: the XML loader has no datatypes and `parse_protopieces` needs a type factory, so `ghidra_set_signature` builds `PrototypePieces` from base types (0 `void *`, 1 `int`, 2 `long`), applies them by name on arrival (so a callee resolved early keeps one) and again in `Engine::decompile` after `addFunction`, which rebuilds the `Funcdata`. `ghidra.rs` seeds `JNI_OnLoad`/`JNI_OnUnload` and a libc/bionic table over the PLT stubs (`signal`, `prctl`, `memcpy`, `mmap`, `pthread_*`). Variadic imports and `Java_*` are left to inference: their arity is not in the `.so`.
- libdecomp throws `LowlevelError`, not a `std::exception`: catch both or a refusal reports an empty message.
- `libelftrace.so` has no CI size ceiling any more (the 12 MiB gate blocked legitimate growth); the build prints `Bytes: N`. Strip and JNI-export checks stay fatal.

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
Scoped storage (targetSdk 36) blocks `/storage/emulated/0/*.so` and Play rejects `MANAGE_EXTERNAL_STORAGE` for manual picking, so every tool's `path` is optional and defaults to the open file (`CURRENT_FILE`, set by `loadElf` via `setCurrentFile0`); `list_imports` lists app-storage binaries newest first; `file_arg` refuses `/storage/emulated`, `/sdcard`, `/mnt/media`, `/mnt/sdcard` with "open it in the app". The manual import picker was removed (commit `8bddba6`) — do not reintroduce a second step there without asking.

## 2026-11-27 — MCP write tools exposed at user request
The "no write tools" rule was reversed: `patch`, `undo`, `save` (`readOnlyHint: false`) plus read-only `assemble`, `binary_facts`, `resolve_jni`, `rename_function`; the two tests asserting "no write tools may exist" were rewritten. `save` refuses to overwrite its input.

## 2026-11-27 — In-app MCP toggle: token-gated HTTP on 8765, desktop CI job removed
- `mcp::start_server(addr, token)` / `stop_server()` / `running_url()`; the accept loop polls an `AtomicBool` on its own thread (non-blocking listener, 50 ms).
- `serve_listener` takes `Option<token>`: `Authorization: Bearer <token>` or `X-MCP-Token`, compared length-independently. The origin guard accepts RFC1918 LAN origins; the token is the gate once bound to Wi-Fi. A custom header is simply unauthorised — that caused the phantom "OAuth required" flow.
- JNI `startMcp0/stopMcp0/mcpStatus0`; Kotlin `McpServerService` (foreground, `dataSync`, Stop action), `McpServer` holds token/port/LAN URL. Default port **8765**.
- The GitHub Actions `mcp` job (desktop binaries) was removed: the product is the phone toggle.

## 2026-11-28 — MCP settings pane: port and optional token live there
Main dialog: switch plus `Local address` / `LAN address`, no "ENDPOINT" heading. `Settings` sits left of `Close`:
- Port 1024–65535 (`McpServer.MIN_PORT`/`MAX_PORT`), restarting the server on save while running; the range hint is plain text, not `supportingText`.
- "Enable token" is off by default (`tokenRequired` defaults to `false`); when on, the token shows in full under `Token` with COPY and the description names the `Token` field and the `Authorization: Bearer <token>` header.
- No amber warning text; the "anyone on this Wi-Fi" paragraph was removed.
- `ThemedSwitch` is a custom 36×20dp outlined pill (44×32dp tap target), not a Material switch.
- Title `MCP Server` everywhere; the token is always visible (no Show/Hide); the notification shows only the LAN URL with `setShowWhen(false)`.

## 2026-11-28 — MCP `save` exports to public Download/, through a JNI sink
- `output` is optional: a bare name, `Download/<name>`, `Downloads/<name>` or `/sdcard/Download/<name>` all mean public `Download/` (`export_name`); no name → `<stem>_patched.<ext>`. An absolute path is honoured only on desktop. Escapes, empty names and the input's own name are refused before any write.
- `publish_file` uses a sink from `set_publisher`; without one it writes to the import/temp dir.
- `jni_bridge.rs` caches the `JavaVM` and a global ref to `io.elftrace.app.core.McpExport` (FindClass is invisible from the MCP thread) and registers `publish_to_downloads` → static `publish(String, byte[])`.
- Kotlin: `McpExport` (kept in `proguard-rules.pro`) and `BinaryExport` (MediaStore on 29+, legacy dir below), shared by the viewmodel and MCP so they cannot drift.

## 2026-11-28 — Annotation colour is warm sand, not loud amber
`ELFTraceColors.annotation` = `#D4A72C` dark / `#92702A` light, the only annotation colour:
- Annotation text (in-line comments, sheet comment, XREF kind labels, JNI callee names) uses it at `FontWeight.Normal` — never bold, never `AmberAccent` (`#FFA000`), which only marks status (THUMB, exec segment, severity, findings).
- In the sheet `Patch All` and `Frida Hook` are the only warm actions; `Undo` takes a red-tinted border (`changedReg` at 50% alpha) and `Export .so` closes the sheet last.
- Chip rows group by grey `SectionLabel`s (PATCH, NAVIGATE, EDIT, GLOBAL) at 10sp, `textSecondary`, letterSpacing 1.2.
