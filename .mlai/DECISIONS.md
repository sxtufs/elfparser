# Decisions

## 2026-12-05 — One instruction is edited per tap; whole-document HASM is capped
- `HermesPatchEditor` never mounts a document over `HASM_MAX_BYTES` (64 KB) or `HASM_MAX_LINES` (1,500): it shows `HASM TOO LARGE` with the function's real size and disables `Apply patch`. The decision is taken once from the untouched `HermesDisassembly.hasm`, so typing near the limit cannot make the editor vanish mid-edit.
- Tapping a Disasm row opens `HermesInstructionEditor` instead of the whole-document editor. `spliceHasmLine(hasm, offset, newLine)` replaces only the line whose leading token matches that offset (the same rule `parse_rows` in `hermes.rs` uses: first whitespace-separated token, parsed as hex) and hands the full text to `patchHermesFunction`, so the native side still assembles and re-parses the whole function. A comment, blank line or offset that is not there returns null and the dialog shows the error.
- The instruction sheet is a plain `Dialog` + `Surface(20.dp)` like the string sheet, not an `AlertDialog`: the `AlertDialog` variant never let the Compose test go idle (`AppNotIdleException`), and this one is the same shape as the rest of the app.
- `HermesDecompileSnapshotTest` pins it: the 12,000-line `global` case renders the refusal and no `EditText`, a small document still opens and wraps, `hasmEditorView` soft-wraps a 400-character line (a sideways-scrolling field reports one line at any width), and one splice + apply sends exactly the expected three-line document.

## 2026-12-05 — HASM editor is a platform EditText; dialogs resolve their own window
- `HermesPatchEditor`'s body is `AndroidView { EditText }` (monospace, multi-line, `NO_SUGGESTIONS`, **soft-wrapped**: `setHorizontallyScrolling(false)`), not a Compose `BasicTextField`: the field laid out all ~10k HASM lines of `global` through the Compose text stack and ANRed on open. Wrapping is still one `android.text.Layout`, so it keeps the offset of every row visible without reintroducing that cost. Only the text watcher writes `hasm`, so there is no `update` block re-pushing 500 KB per keystroke.
- A `Dialog` owns its window: `rememberDialogWindow()` must run **inside** the dialog content. Read above the `Dialog` call, `LocalView` is the activity's view and no `DialogWindowProvider` is above it, so the light-bar appearance silently went nowhere and day mode kept white icons.
- `HermesDecompileSnapshotTest` pins these cases: a document under the limit opens in one `EditText`, the content resolves the dialog's own window (an activity-side view resolves to none), and the day-mode dialog window reports `isAppearanceLightStatusBars`.

## 2026-12-05 — Code tab renders decompiled output lazily; HASM edits are full screen
- A 50 KB Hermes function (`global`) decompiles to hundreds of KB, and laying that out as one `Text` ANRed the tab: `DecompileScreen` now splits the text into `CODE_CHUNK_LINES` (120) line blocks in a `LazyColumn` and highlights each block on its own. Pseudo-C cleaning, chunking and the search index run in `produceState` on `Dispatchers.Default`; a search hit maps offset → line → block index instead of a pixel offset.
- `selectHermesFunction` clears `hermesDisasm`/`hermesJs` before the native work, so the previous (huge) document is never re-measured while the new one loads; every `HermesBridge` call stays on `nativeDispatcher` (`Dispatchers.IO.limitedParallelism(1)`).
- `Edit HASM` is a full-screen `Dialog` (Cancel | function name | Apply patch in the top bar, `imePadding()`), not a bottom sheet that the keyboard covered. The string-table filter is a 40 dp `BasicTextField` in the Files-search shape.
- `chunkCode`/`findMatches`/`lineOf` are `internal` and pinned by `HermesDecompileSnapshotTest` (which also renders the editor and asserts the filter is exactly 40 dp).

## 2026-12-05 — droidsaw engines removed; `link.rs` is the only DEX reader
- `droidsaw-dex` and `droidsaw-hermes` are gone from `Cargo.toml`/`Cargo.lock`; `src/dex.rs`, `dexrefs.rs`, `hermes.rs` are deleted with their JNI exports (`dexInfo0`, `dexClasses0`, `dexMethods0`, `dexDecompile0`, `apkStrings0`, `apkXref0`) and the ten MCP tools `dex_*`, `hermes_*`, `apk_strings`, `apk_xref` (38 remain, all listed in `docs/mcp-tools.md`).
- `link.rs` carries the only DEX reader: header tables, `Dex::string_literals` (re-exported as `link::dex_string_literals`) and `native_methods`. `apk_native_links` still reports all 637 declared native methods of the 30 MB sample.
- `cross.rs` is kept: `classify`, `native_strings` and `compare` never needed an engine, and `dex_strings` reads through `link::dex_string_literals`. `tests/cross_tests.rs` is kept and extended (12 tests, two of them `dex_strings` over a stored zip built from `tests/fixtures/sample.dex`).
- `apk::Summary.hermes_files` lists `.hbc`/`.bundle` members by name only; no bytecode is parsed.
- Cost: stripped arm64 `libelftrace.so` 15,417,656 → 13,264,104 bytes (−2.15 MB, −14%), and zero `droidsaw` strings left in the library. Rebuild with the CONVENTIONS recipe, copy into `app/src/main/jniLibs/arm64-v8a/`, and check that every Kotlin `external fun` resolves in the new `.so` (35 exports vs 29 declared).
- `apk_components` stays: it reads `AndroidManifest.xml` through `apk::manifest`, not DEX.
- `dex_tests.rs`, `hermes_tests.rs` and `dexrefs_tests.rs` were deleted with their modules; nothing they assert can be expressed without the engines.

## 2026-12-04 — APK is a package feeding the native engine
- Superseded 2026-12-05: `dex.rs`, droidsaw-dex and the `dex_*` MCP tools are gone; the DEX reader is `link.rs` and `Summary.hermes_files` names bundles without parsing them.
- `apk.rs` (zip) + `axml.rs` (binary manifest) + `manifest.rs` + `resources.rs`; each DEX header yields class/method/string counts without parsing bytecode.
- ~~`droidsaw-dex` 2.0.0 (BSD-3) is the only DEX engine.~~ `dex::summarize` had to report `roundtrip_identical: true` before any rewrite; that rule went with the crate.
- Decompiling averaged ~21 ms/class through `dex_decompile` (tool removed 2026-12-05).
- `resources.rs` resolves `android:label`/`android:icon` through `resources.arsc`; the manifest keeps the raw ids in `label_ref`/`icon_ref` and, without a table, the raw `@0x…` text. The all-zero configuration wins, references follow 8 hops at most, complex entries are skipped, every offset is bounds-checked.
- Cost: +211 KB stripped arm64 parse-only, +699 KB with the decompiler.
- 2026-12-04: the in-app Package tab was removed on request — `PackageScreen.kt`, `PackageModels.kt`, the ViewModel package state/actions, the `JNIBridge` apk/dex declarations and its two snapshot tests are gone (`ea037cd`). APK work stays reachable only through the MCP tools; `jni_bridge.rs` still exports the apk entry points that `apk.rs` / `apk::manifest` can serve without an engine.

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
