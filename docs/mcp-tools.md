# MCP tools

Served by the in-app server on `http://<ip>:8765/mcp` (port and token are
configurable in the dialog's Settings panel) and by the standalone
`elftrace-mcp` binary (stdio, or `--http 127.0.0.1:<port>`). Every tool takes an
optional `path` argument: with no `path`, the tool works on the file the app has
open (reported by `current_file`). The ELF is parsed once per path and cached,
so repeated calls on the same file are cheap.

Android note: the AI has read and write access to exactly one folder, the
**home folder** set in the dialog's Settings panel (default
`/storage/emulated/0/ELFTrace`). Every `path` is resolved against it: a relative
path is taken below it, an absolute path must already sit inside it, and anything
else is denied with a message naming the folder, `..` included. Reads and writes
both follow that rule, so `save` and every other output land in the home folder.
The one exception is the file the user opened: a pick from the system file picker
is copied into app storage, and that file stays readable as the current file
(`Files > Open`, then call a tool with no `path`). Shared storage needs the
all-files grant, which the Settings panel offers as **Grant**; without it every
path under `/storage` fails with a message asking for the grant rather than a
bare EACCES.

`tools/list` marks write tools with `"readOnlyHint": false`; everything else is
read-only. Nothing is written to disk unless you call a tool that produces a
file (`save`, `hbc_save`, `apk_extract`, `build_signatures`).

Auth: on by default, so every request needs `Authorization: Bearer <token>` or
`X-MCP-Token`. Turning the token switch off in Settings lets any device on the
network call `patch` and `save` without a header.

## Read-only

| Tool | Arguments | Returns |
| --- | --- | --- |
| `current_file` | — | The open file as `{name, path, kind, open}`; `name` is the file name the user sees and `kind` is `elf` or `hermes` (read from the HBC magic), so the caller knows which tool set applies |
| `list_imports` | — | `open` (the open binary under its real name) and the home folder `dir` with its files newest first |
| `elf_info` | `path`? | Header, machine, soname, `DT_NEEDED`, segments, sections, symbol count |
| `list_symbols` | `path`?, `filter`, `limit` | Function symbols with addresses |
| `disassemble` | `path`?, `address`, `count`, `symbol` | Instructions with symbol and string resolution |
| `decompile` | `path`?, `address` or `symbol`, `format` | `c` (default), `structured`, `linear`, `flowchart`, `disassembly` |
| `xrefs` | `path`?, `address` | Every instruction referencing the address |
| `call_hierarchy` | `path`?, `address` / `symbol` | Callers and callees |
| `trace_value` | `path`?, `address`, `target` | Origin and uses of a register or stack slot (AArch64, ARM32, x86-64, x86) |
| `security_scan` | `path`? | Protection and packer findings |
| `entropy` | `path`? | Section entropy |
| `strings` | `path`?, `limit`, `min_length` | Extracted strings |
| `discover_functions` | `path`? | Functions recovered from code, not symbols |
| `list_plugins` | — | Shipped JSON plugin manifests |
| `run_plugin` | `path`?, `plugin` | Findings from one plugin |
| `read_bytes` | `path`?, `address`, `length` | Hex dump (default 64, max 4096) |
| `binary_facts` | `path`? | `DT_RUNPATH`/`DT_RPATH`, constructor count |
| `resolve_jni` | `path`?, `offset` | JNIEnv method name and vtable index for a load displacement |
| `resolve_import` | `path`?, `address` | Import behind a PLT stub, GOT slot or pointer slot: `kind` plus `symbol` |
| `function_info` | `path`?, `address` | Start, end, size, thumb and the `.eh_frame` entry of the containing function |
| `find_pattern` | `path`?, `pattern`, `section` (default `.text`), `max` (default 16, max 128) | Addresses matching a hex pattern with `??` / `f?` wildcards |
| `list_patches` | `path`? | Patches applied this session, newest first in `undo` order, with original and current bytes |
| `rename_function` | `path`?, `address`, `name` | Renames in the session only, no bytes written |
| `assemble` | `path`?, `address`, `instruction` | Encoded bytes, nothing applied |
| `emulate_function` | `path`?, `address` or `symbol`, `args`, `string_args`, `object_args`, `java_env`, `stack_string`, `input_bytes`, `output_len`, `output_from`, `output_out`, `construct_this`?, `jni`?, `setup`?, `max_instructions`?, `timeout_ms`? | Sandboxed execution in the bundled Unicorn (AArch64, ARM32, x86-64, i386): `return_value`, `return_string`, `return_jstring`, `constructed`, `imports_called`, `written_strings`, `stop_reason`, `trace`. `jni` (`env`/`vm`) forces the dispatch table a `RegisterNatives` target needs, `setup` runs `{address, args}` first in the same image and reports it in `setup_note`. `trace` lists the control-flow targets the run reached in first-seen order — `address` (hex, image-relative), `symbol`, `kind` (`block` for a basic-block start, `call` for a call into an import stub) and `count`, so a loop is one row with a repeat count rather than one row per pass; it holds at most 200 rows and `trace_dropped` counts targets that found no room. `construct_this` runs the class's argument-less C++ constructor on a page of zeroed heap and passes that object as this/self; when the class has no constructor in the symbol table, a `_ZN` C++ method instead receives a 256-byte zeroed heap receiver (ignored when arguments are given). `input_bytes` (hex, or `text:...`) is copied into guest memory and passed as the first argument, and `output_len` reads that many bytes back afterwards, which is how an in-place routine such as `decrypt(buf)` is run. `output_from` (`{address, len}`) reads back from any guest address instead, which is how the result of a routine that decrypts into its own heap block or carved code page is read: the address may be guest-absolute (as `writes` reports it) or image-relative (as disassembly shows it), the absolute form is tried first, up to 16 MiB, and the report adds `output_address`; `output_out` writes those bytes to a file and reports `output_file`/`output_bytes`/`output_sha256` instead of hex. Give `output_len` or `output_from`, not both |
| `triage_constant` | `path`?, `address` or `symbol`, `samples`, `timeout_ms`? | Runs the function with 2–6 argument sets: `constant_return`, `same_writes`, `same_strings`, `is_constant`, `return_value`. A constant result usually marks a license/integrity gate or a stub |
| `build_signatures` | `reference`, `out`?, `limit`? | Fingerprints every named function of a binary that still has symbols (stock libc, bionic, libssl, libc++_shared) into a signature file. Link-dependent immediates are masked, so two builds of the same source match |
| `identify_functions` | `path`?, `signatures`, `apply`?, `limit`? | Matches a signature file against the `sub_*` functions of a stripped target: `considered`, `matched`, `renamed`, `matches:[{address, from, to}]`. With `apply`, the names go into the symbol table |
| `apk_list` | `path`, `kind`? | Members of an APK/XAPK/zip: native libraries under `lib/<abi>/`, `classes*.dex`, the ABI folders found (`arm64-v8a` first) |
| `apk_extract` | `path`, `entry` or `abi`, `out`? | Writes one member out (a `.so` by exact name, by ABI, or the best native library; or a `classes.dex`) into the home folder and returns where it landed |
| `apk_info` | `path`, `libraries`? | The APK as a package: manifest identity and SDK range, launcher, permissions, components, application flags (with `label`/`icon` resolved through `resources.arsc` when the manifest references them, plus the raw `label_ref`/`icon_ref` ids), `surface` (app-level reachability notes such as debuggable/allowBackup/cleartext) and `component_count` (full component detail is in `apk_components`), native libraries per ABI, `classes*.dex` with class/method/string counts, signing schemes (`v1`/`v2`/`v3`), the signer certificate SHA-256, and whether the signature still matches the file contents (`verified`, `verdict` = `verified`/`modified`/`bad-signature`/`v1-unverified`/`unsupported`, `verification_error`). v1 checks every entry against `MANIFEST.MF`, the manifest against the `.SF` file, and the `.SF` against the PKCS#7 signature |
| `apk_native_links` | `path`, `filter`?, `missing_only`?, `limit`? | Java `native` methods declared in the DEXes linked to their implementations: per method the ABI, library, address and `via` (`export` / `register_natives`), `missing_in` (ABI folders without an implementation), near-miss `candidates` with a different signature, and `undeclared_exports` — `Java_*` exports and `RegisterNatives` entries no DEX declares |
| `apk_resources` | `path`, `filter`?, `type`?, `id`?, `limit`? | The APK's `resources.arsc` by name: named resources with the resolved default value (tagged `kind`/`value`), per-type counts, `filter` a case-insensitive substring of `type/entry`, `type` one resource type, `id` one id (`0x7f010000` or decimal) |
| `apk_batch` | `directory`, `recursive`?, `filter`?, `limit`? | Triage a whole folder of APKs in one call: one row per package with file, size, package, label, version, min/target SDK, ABIs, DEX/class counts, native library count, signing verdict and schemes, app-level reachability notes and how many components carry concerns. A damaged file becomes a row with `error`; files above 512 MiB go to `skipped`. `scanned` counts matches, `truncated` says `limit` cut the rows |
| `apk_icon` | `path` | The launcher icon bytes: `path` (the zip member chosen), `mime`, `size`, `density` bucket, intrinsic `width`/`height`, `declared` (the manifest's own value), `adaptive` (true when the manifest points at an `<adaptive-icon>` XML, so `path` is the bitmap layer a pre-API-26 launcher uses), `candidates` (every raster sharing that name, highest density first) and `data_base64` — the image itself, omitted above 1 MiB |
| `apk_components` | `path`, `kind`?, `filter`?, `exported_only`?, `limit`? | Declared components with who can reach them: `kind` (`activity`, `activity-alias`, `service`, `receiver`, `provider`), `name`, `exported` (as declared, `null` when the manifest is silent), `effective_exported` (what Android applies: declared, else exported when the component has an intent filter), `permission`, `process`, provider `authorities`, `intent_filters` (actions, categories, `data` joined per scheme/host), `deep_links` and `concerns` — plain-language review leads (exported without a permission, reachable from a link, `android:exported` undeclared). `surface` lists app-level flags (`debuggable`, `allowBackup`, cleartext). Concerns are leads, not a vulnerability verdict |

| `hbc_info` | `path`? | A Hermes bytecode bundle (`.hbc`, `index.android.bundle`) as `{name, version, function_count, string_count, size_bytes, opened_bytes, patches, source_hash}` |
| `hbc_functions` | `path`?, `offset`?, `limit`?, `filter`? | The function table, paged: `{total, items:[{id, name, param_count, registers, offset, size}]}`; unnamed bodies are `func_<id>` |
| `hbc_strings` | `path`?, `offset`?, `limit`?, `filter`? | The string table, paged: `{total, items:[{id, value, utf16, identifier}]}` |
| `hbc_disasm` | `path`?, `id`, `hasm`? | One function's rows (`offset`, `size`, `mnemonic`, `operands`); with `hasm` also the whole body as HASM text |
| `hbc_decompile` | `path`?, `id` | One function as pseudo-C: `{id, name, code}` |
| `hbc_string_xrefs` | `path`?, `id` | Which functions load that string, from one static scan: `{value, total, xrefs:[{function_id, name, offset, function_offset, opcode}]}` |
| `hbc_function_calls` | `path`?, `id` | `{callers, closures}` off `CreateClosure` and the class forms, each entry a function ref |

Hermes tools take an id from `hbc_functions` / `hbc_strings`, not an address. An
unknown id is an error. The ELF tools refuse a bundle with a message naming
`hbc_info` instead of a parser error, and `hbc_*` refuses an ELF the same way.

`resolve_import` tries, in order: a PLT stub, a GOT slot, the pointer the slot
holds, then a plain symbol — so a `bl` target and a `ldr` slot both name their
import. `function_info` reports `source` as `symbol`, `eh_frame` or `scan` so the
caller knows how much the size can be trusted. `find_pattern` scans at most
16 MiB per call and stops at `max` matches, setting `truncated` when it does.
`list_patches` reads the same undo stack `undo` pops, which is what `save` would
write. Each row carries the bytes that patch wrote (`patched`) alongside its
`original`, read from the entry itself, so two patches of one address keep
separate timelines; a write of identical bytes records no row at all. Symbols
at `0x0` are undefined imports: `list_symbols` marks them `"defined": false`,
and `disassemble`, `decompile`, `emulate_function` and `trace_value` refuse
them instead of reading the ELF headers as code.

## Write

| Tool | Arguments | Effect |
| --- | --- | --- |
| `patch` | `path`?, `address` + `kind` (`nop`, `true`, `false`, `void`) or `bytes` (hex) | Writes into the loaded image, records an undo entry |
| `undo` | `count` (default 1) | Restores the most recent patches, returns the addresses |
| `save` | `path`?, `output`? | Writes the patched copy into the home folder (a bare name, a full path already inside the folder, or no name for `<real name>_patched.<ext>`). Anything outside the home folder is refused, and a desktop build with no home folder writes an absolute path as given. Refuses to overwrite the input |

| `hbc_patch_function` | `path`?, `id`, `hasm` | Replaces one function body with edited HASM in the session only. The whole body is re-assembled and the bundle re-parsed before the patch is accepted, so bad text changes nothing |
| `hbc_patch_string` | `path`?, `id`, `text` | Rewrites one string-table entry in the session only; the rewritten buffer is re-parsed before it is accepted. Shared string storage may be rebuilt unpacked — a one-time size growth (about +2% on a packed RN bundle) that does not compound |
| `hbc_save` | `path`?, `output`? | Writes the patched bundle to a new file under the same home-folder rules as `save` (default `<real name>_patched.hbc`); refuses to overwrite the input |

`patch` and `undo` change memory only. The client sees the result through later
`disassemble`/`read_bytes` calls; `save` is the only step that touches the disk.
The same holds for a bundle: `hbc_patch_*` edit the server's copy, and only
`hbc_save` writes bytes.

## Deliberately absent

`assemble` never applies its bytes, and no tool launches the analysed binary.
`emulate_function` is the only tool that executes analysed code, and it does so
inside the bundled Unicorn emulator (mapped image, imports stubbed with `ret`,
instruction and time budgets), never as a host process.

Two memory regions exist only so real code gets further than a null fault, and
both stay inside the emulator: a zeroed thread-local block behind `tpidr_el0`
(AArch64), `c13` (ARM32) and `fs_base` (x86-64), so a stack-protector canary
reads as 0 and every canary check compares equal — that is a convenience, not a
security claim. i386 has no thread pointer to set: Unicorn's 32-bit `GS_BASE`
write is a no-op, so a `%gs` canary read still faults at its offset and the
report says so in its warnings. The other region is a JNI
dispatch pair handed to `JNI_OnLoad`/`JNI_OnUnload` (a `JavaVM`) and to `Java_*`
natives (a `JNIEnv`), in the real JNI shape. `jni` forces one of those two
tables onto an entry point that has no `Java_*` name, which is how a
`RegisterNatives` target is called. That table answers only `GetVersion`,
`ExceptionOccurred`/`Describe`/`Clear`/`Check`, `GetJavaVM`, `GetEnv`,
`AttachCurrentThread`(+`AsDaemon`), `DetachCurrentThread`, the string calls
(`NewStringUTF`, `GetStringUTFChars`, `ReleaseStringUTFChars`, `GetStringLength`,
`GetStringUTFLength`), `GetObjectClass`/`FindClass`/`IsInstanceOf`, `GetMethodID`/`GetFieldID`,
`GetArrayLength` and the primitive array forms, `GetDirectBufferAddress`,
`GetStaticIntField` and `GetStaticObjectField`, with `NewStringUTF` handles the
run created so `GetStringUTFChars` can read them back. A static `String` field
read (`Build.MODEL` and its neighbours) is answered from the AOSP emulator's
API 34 build values, and every such answer is reported as assumed; a field with
no assumed value comes back null. A call that needs a real object stops the run with
`stop_reason: "jni_unsupported"` and names the interface entry. `setup` runs
`JNI_OnLoad` (or any entry point) first in the same image and keeps what it
leaves behind — its `RegisterNatives` output is reported in `setup_note` — so
the target runs after a packer's loader has initialised. Arguments the caller
takes from a JNI native's declared signature are the Java-visible ones after
the `JNIEnv*`, and an argument left out reads as 0. `string_args`
(`[{"index": 2, "value": "..."}]`) puts a real `jstring` handle in a slot, and
`object_args` (`[{"index": 1, "class": "android/content/Context"}]`) puts a
non-null object handle carrying that class, which `GetObjectClass` and
`IsInstanceOf` answer from — an `Application` counts as a `Context`, a `String`
as an `Object` and never as a `Context`, and `IsInstanceOf` on a handle the run
never made stops with `jni_unsupported` instead of answering. Only the class is
carried: no Android method is run on those handles.
`java_env` (`{"package_name": "...", "code_path": "..."}`, both read from the
APK under analysis) is what a `Context` answers: `getPackageName`,
`getPackageCodePath`, `getApplicationContext`, `getClass` and
`Class.getName` on a class receiver. A method outside that list, or
`getPackageName` without `java_env`, stops with `jni_unsupported` naming the
class and method — no package or path is ever invented. A branch into an import stub
slot that no relocation owns stops the run with `bad_branch` at that address
instead of executing padding. `abort`, `__stack_chk_fail`, `__assert2`,
`__android_log_assert`, `_exit` and `quick_exit` stop the run with
`stop_reason: "aborted"` and a note naming the call, because on a device the
process ends there and the code after it is unreachable. `brk`, `hlt`, `udf`,
`bkpt`, `int3` and `ud2` traps are classified the same way, naming the
instruction and its calling PC. The instruction budget is the deterministic
limit; `timeout_ms` is only a backstop for pathologically slow host work. A run
whose register state repeats for 256 block visits with no memory write or call
stops early with `stop_reason: "stuck_loop"` instead of burning the budget.
PAC/AUT address-authentication and MTE tag instructions run as no-ops because
they do not change computed values. Runs are serialised
inside one process (Unicorn
cannot execute two instances at once); a run that had to wait for another says
so in its warnings. On ARM32 a pointer to a Thumb import stub carries its low
bit, so the ARM PLT switches back to Thumb instead of running `bx lr` as ARM.
`synthetic_this` (off by default) passes a zeroed
4 KiB block as this/self when no arguments are given; the report marks the
object as synthetic and every field read returns 0. Bionic and libc platform
probes answer with fixed values: `__system_property_get` reports `34` for
`ro.build.version.sdk`, `Pixel 8` for `ro.product.model`, `user` for
`ro.build.type` and an empty string otherwise; `sysconf` returns 4096 for 39/40
and 8 for 96/97; `getpid`/`gettid`/`getuid`/`geteuid`/`getgid`/`getegid` return
10001; `prctl` and the pthread mutex, rwlock and `pthread_once` stubs return 0;
`clock_gettime` writes tv_sec 1700000000 and tv_nsec 500000, and `gettimeofday`
writes tv_sec 1700000000 and tv_usec 500000. The report says whether a
live JVM backs the process (`live_vm`: true in the app, false on the host), so
an answered `GetEnv` is never mistaken for a real VM.

The string slots (`NewStringUTF`, `GetStringLength`, `GetStringUTFLength`,
`GetStringUTFChars`, `ReleaseStringUTFChars`) work on the guest's own bytes:
`NewStringUTF` returns an opaque handle for a string the emulator checked is
readable, `GetStringUTFChars` hands back that same guest buffer and writes
`JNI_FALSE` to `isCopy`, and the release frees nothing. A handle the run did not
create (including a plain address) is refused by name — no character data is
ever copied or invented.

The class and member lookups are served as handles, not objects.
`FindClass` and `GetObjectClass` return a per-run class handle after checking the
name is readable, and record the name (`java/lang/String`). `GetMethodID`,
`GetStaticMethodID`, `GetFieldID` and `GetStaticFieldID` return a stable member
handle and record `class.name+signature` (`java/lang/String.length()I`).
`RegisterNatives` returns 0 and notes how many methods were registered. None of
these read through the handle: nothing is instantiated or called, so a later call
that needs the real object is still refused by name.

Array slots use a zeroed 1 MiB arena mapped beside the image. `New<Type>Array`
and `NewObjectArray` return a handle and reserve `len × element size` guest
bytes; `GetArrayLength` answers from the record; `Get<Type>ArrayElements`
returns the array's own memory and writes `JNI_FALSE` to `isCopy` (so a write
through it lands in the array, and the release has nothing to copy back); the
`Get/Set<Type>ArrayRegion` pair copies between that memory and a guest buffer,
refusing a range past the end, a null array or an unreadable buffer by name.
`GetObjectArrayElement`/`SetObjectArrayElement` store and return the caller's
own handles; a zeroed element reads as null.
References are the caller's own values: `NewGlobalRef`, `NewLocalRef`,
`DeleteGlobalRef`, `DeleteLocalRef` and `EnsureLocalCapacity` keep or drop
nothing, and `IsSameObject` compares the two handles.

The `printf` family (`printf`, `sprintf`, `snprintf`, `vsprintf`, `vsnprintf`
and the `__*_chk` forms) is served over guest memory rather than stubbed with
`ret`: `%d`/`%i`, `%u`, `%x`/`%X`, `%o`, `%p`, `%c`, `%s`, `%f`/`%e`/`%g` (and
the upper-case forms) with the `h`/`hh`/`l`/`ll`/`z`/`t`/`j` lengths, width
(including `*`), precision and the `-`, `0`, `+`, space and `#` flags. Doubles
are read from the vector bank on AArch64 and x86-64 and from a word pair on the
32-bit ABIs. `printf` output is reported as a
`printf: ...` warning because the emulator has no stdout; a conversion it cannot
honour is named in the same list and the output stops there instead of printing
something wrong. The 32-bit `va_list` forms are read as a pointer to the stack
words, AArch64 as the register-save structure, and x86-64 as the System V
structure.

On ARM32 the emulator sets `FPEXC.EN` when the guest loads: AArch32 gates every
VFP instruction on that bit and Unicorn resets it clear, so without it the first
`vmov`/`vldr` stopped the run with `error: INSN_INVALID`. With it set, VFP code
runs and `%f`/`%e`/`%g` produce the same text as the other architectures. The
engine's AArch32 decoder also executes verified NEON (`vadd.i32`, `vld1.32`);
an encoding it rejects is reported in a note.
