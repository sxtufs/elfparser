# Decisions

## 2026-11-28 — Unicorn emulation: three Android cross-build fixes (all required)
Unicorn (`unicorn-engine` 2.1.5, GPLv2 — the shipped APK becomes a GPLv2 work)
cross-compiles for arm64 only with all three; removing any one breaks
`cargo ndk -t arm64-v8a`:
1. bindgen needs the NDK sysroot with a *versioned* target:
   `BINDGEN_EXTRA_CLANG_ARGS_aarch64_linux_android="--target=aarch64-linux-android24 --sysroot=$NDK/sysroot -isystem $NDK/sysroot/usr/include/aarch64-linux-android"`
2. `elftrace-core/android/android.toolchain.cmake` sets `ANDROID_ABI=arm64-v8a`
   then includes the NDK toolchain (else Unicorn's CMake passes x86-64 flags).
3. `elftrace-core/build.rs` links `libclang_rt.builtins-aarch64-android.a`
   from the NDK for `__clear_cache`; `android/libpthread.a` (empty stub)
   stays for Unicorn's hardcoded `-lpthread`.
Size after: `libelftrace.so` ≈ 11.2 MiB (CI gate 12 MiB), 16 KB-page aligned.

## 2026-11-28 — Emulation in the app UI: two doors, one panel
Emulation is reachable from two places, and both render the same composable
(`ui/components/EmulationPanel.kt`) so there is one implementation to change:
- **Disassembly sheet** — the NAVIGATE group has a full-width `Run Function`
  button below Jump/XREF, in a dialog. It emulates the function being viewed
  (`currentAddr` = its start), so no picker is needed there.
- **Analysis tab** — the tab row is `Strings | Emulate` (`analysisSubTab`, 0 =
  Strings, 1 = Emulate; Strings stays first because it is the tab's default
  view). `ui/screens/EmulateScreen.kt` is a filter field over the binary's
  function symbols (name or hex address) with `Recover Functions` to refresh the
  list; pick a row, then the same panel. Emulate is second so the default view
  does not move. It does not reuse the Strings filter header.
- The panel keeps the full args form (`x0..x7`, decimal or 0x, optional stack
  string), not a bare quick-run, and resets its state when the address changes.
  Flow: JNI `emulateFunction(handle, address, argsJson)` →
  `emulator::emulate_function`; `ELFTraceViewModel.emulateFunction` runs it on
  the native dispatcher. Result card: return value, stop reason, strings built,
  imports called, memory writes, warnings.
- Nothing is ever written to the file, and non-aarch64 files get the emulator's
  own error message. Empty states ("pick a function to emulate") must read as
  intentional, not broken.

## 2026-11-27 — MCP reaches files through the open binary, not a permission
Reading `/storage/emulated/0/*.so` from MCP tools is blocked by scoped storage
(`targetSdk 36`; `READ_EXTERNAL_STORAGE` capped at API 32), and Play policy
lists "file selection where the user manually selects individual files" as an
invalid use of `MANAGE_EXTERNAL_STORAGE`. So:
- Every tool's `path` is optional and falls back to the file the app has open
  (`current_file`, `CURRENT_FILE` static, set by `loadElf` via JNI
  `setCurrentFile0`).
- `list_imports` (tool #22) lists binaries in app storage — the open file plus
  cached copies — newest first; JNI `setMcpImportDir0` registers cacheDir at
  service start.
- `file_arg` refuses shared-storage paths (`/storage/emulated`, `/sdcard`,
  `/mnt/media`, `/mnt/sdcard`) telling the user to open the file in the app,
  instead of returning EACCES.
- The manual "Import a file" picker was built and then removed (commit
  `8bddba6`) at the user's request: the open file already reaches the agent,
  and the extra step only cluttered the MCP dialog. Do not reintroduce a second
  user step in that dialog without asking.

## 2026-11-27 — MCP write tools exposed at user request
The earlier "patch/write tools are deliberately absent" rule was reversed when
the user asked to expose patch/assemble/undo/save: `patch`, `undo`, `save`
(`readOnlyHint: false`) plus read-only `assemble`, `binary_facts`,
`resolve_jni`, `rename_function`. The two tests that asserted "no write tools
may exist" were rewritten for that purpose. `save` refuses to overwrite its
input. Total tools: 22.

## 2026-11-27 — In-app MCP toggle: token-gated HTTP on 8765, desktop CI job removed
The MCP engine is switchable from the phone itself, MT-Manager style:
- `mcp::start_server(addr, token)` / `stop_server()` / `running_url()` in
  `elftrace-core/src/mcp.rs` run the accept loop on its own thread; the loop
  polls an `AtomicBool` (non-blocking listener, 50 ms) so Stop closes the socket.
- `serve_listener` takes `Option<token>`: every request must send
  `Authorization: Bearer <token>` or `X-MCP-Token`, compared length-independently.
  The origin guard also accepts RFC1918 LAN origins (10/8, 192.168/16,
  172.16/12) because the token, not the origin, is the gate once bound to Wi-Fi.
  A custom header name is not rejected — clients that invent one simply fail
  auth, which is what triggered the earlier phantom "OAuth required" flow.
  The header name stays `Authorization` (the standard); `Bearer` is the scheme
  prefix of its value, not a header name.
- JNI: `JNIBridge.startMcp0/stopMcp0/mcpStatus0`; Kotlin `McpServerService`
  (foreground, `dataSync`, Stop action) keeps it alive, `McpServer` object holds
  the persisted random token, port and LAN URL.
- Default port is **8765** (was 8989) for both the desktop `--http` default and
  the app, to avoid colliding with a local dev server on the same network.
- The GitHub Actions `mcp` job (ubuntu/macos/windows binary builds) was removed:
  the product shape is the phone toggle, not desktop side binaries.

## 2026-11-28 — MCP settings pane: port and optional token live there
The main MCP dialog shows only the switch and two address rows — `Local address`
(`127.0.0.1:<port>`) and `LAN address` — with no "ENDPOINT" heading. Port,
token and the token switch are behind a `Settings` button left of `Close`
(subtitle: "Port and access control for the MCP server."):
- Port is validated 1024–65535 (`McpServer.MIN_PORT`/`MAX_PORT`); saving while
  running restarts the server on the new port. The range hint is plain text
  flush under the field, not `supportingText`, so it is not indented.
- The switch is labelled "Enable token" and is **off by default**
  (`McpServer.tokenRequired` reads the preference with a `false` default), so a
  fresh install starts unauthenticated; turning it on makes the server require
  the token.
- While the token is required the pane shows it in full under a `Token` label
  with COPY; the description under the switch names the `Token` field and the
  `Authorization: Bearer <token>` header. There is no separate hint line.
- No amber warning text: the pane uses the normal `textSecondary` colour, and
  the "anyone on this Wi-Fi" paragraph was removed at the user's request.
- `ThemedSwitch` is a custom 36×20dp outlined pill (theme-coloured border and
  small thumb, 44×32dp tap target), not a Material switch: the filled 52×32dp
  accent track read louder than the rest of the panel. At user request it is
  smaller and border-only; keep it that way.
- The dialog title is `MCP Server`, and so is the foreground notification title
  (it read `ELFTrace MCP server`).
- The token is always visible in the pane; the Show/Hide link was removed at the
  user's request.
- The running-server notification shows only the LAN URL: no "token required" /
  "no token" suffix and `setShowWhen(false)` so no timestamp is rendered.

## 2026-11-28 — MCP `save` exports to public Download/, through a JNI sink
A client-chosen `output` path could only mean app-private storage on Android, so
a saved file was unreachable from a file manager. `save` now writes where the
app's own export goes:
- `output` is optional in `elftrace-core/src/mcp.rs`. A bare name,
  `Download/<name>`, `Downloads/<name>` or `/sdcard/Download/<name>` all mean
  public `Download/`; only the base name survives (`export_name`). No name →
  `<stem>_patched.<ext>` (`default_output_name`). An absolute path is written
  verbatim only on a desktop build. Path escapes, empty names and the input's
  own name are refused before any write.
- `publish_file` hands bytes to a sink installed with `set_publisher`; with no
  sink (desktop binary, tests) it writes into the import directory or the temp
  directory.
- `jni_bridge.rs` `JNI_OnLoad` caches the `JavaVM` and a global ref to
  `io.elftrace.app.core.McpExport` (cached there because `FindClass` on the MCP
  thread cannot see app classes) and registers `publish_to_downloads`, which
  attaches the thread and calls the static `publish(String, byte[])`.
- Kotlin: `McpExport` (JNI target, kept in `proguard-rules.pro` because release
  is minified) and `BinaryExport` (MediaStore on API 29+, legacy public dir
  below). `ELFTraceViewModel` and the MCP path share `BinaryExport` so the two
  cannot drift. `McpServerService` calls `McpExport.init(this)` before starting.

## 2026-11-28 — Annotation colour is warm sand, not loud amber
Orange was the loudest thing on the disassembly screen and competed with the
instruction payload. `ELFTraceColors.annotation` is the single annotation
colour: `#D4A72C` (warm sand) in dark, `#92702A` (bronze) in light so it stays
readable on the light card. Rules:
- Annotation text (in-line comments, the sheet's comment, XREF kind labels, JNI
  callee names) uses `colors.annotation` at `FontWeight.Normal` — never bold,
  never the legacy `AmberAccent` (`#FFA000`), which now only survives on status
  badges (THUMB, exec segment, severity, security findings).
- `AmberAccent` is a status colour, not an annotation colour; do not reuse it
  for commentary.
- In the instruction sheet the warm sand is the accent of the annotation layer:
  `Patch All` (bulk patch of xrefs) and `Frida Hook` are the only warm actions.
  Everything else is `colors.primary`; `Undo` takes a red-tinted border
  (`colors.changedReg` at 50% alpha) and `Export .so` closes the sheet as the
  last action.
- Chip rows stay grouped by small grey `SectionLabel`s (PATCH, NAVIGATE, EDIT,
  GLOBAL) at 10sp, `textSecondary`, letterSpacing 1.2.
