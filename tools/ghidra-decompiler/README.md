# Ghidra decompiler prototype (host, no Android wiring yet)

Proves that Ghidra's decompiler (`libdecomp` + Sleigh, Apache-2.0) can decompile
an AArch64 `.so` from a plain `<binaryimage>` XML, in-process, and cross-build
for Android arm64.

Status: the host path is verified end to end on **AArch64, ARM32 (ARM and
Thumb), x86-64 and i386**, `elftrace-core/src/ghidra.rs` routes decompilation
through the library when it is present, and the arm64 build ships in the APK
(`app/src/main/jniLibs/arm64-v8a/libnative_rt.so`) with the processor specs under
`app/src/main/assets/sleigh/`. It has not been run on a device yet.

ARM32 gets its instruction mode from the decompiler's context database, not from
the XML: `ghidra_set_context("TMode", 1, lo, hi)` is called for each Thumb range
right after `ghidra_open`. A Thumb function is marked by bit 0 of `st_value`; a
stripped image marks nothing, so the Rust side also walks direct calls from every
known entry — `bl` keeps the mode, `blx` switches it — and names whatever it
reaches `sub_<addr>`. A symbol's bit always wins over anything the walk infers.

## Layout

- `elf2xml.py` — ELF -> `<binaryimage>` XML (PT_LOAD segments as bytechunks,
  `.dynsym` functions as symbols).
- `adapter.cc` — C API over `libdecomp`: `ghidra_open(home, xml)`,
  `ghidra_set_signature(name, ret, kinds, n)`,
  `ghidra_set_context(name, value, lo, hi)`, `ghidra_decompile_addr(addr, name)`,
  `ghidra_close()`. Adapted from Ghidra's `consolemain.cc` / `ifacedecomp.cc`.
- `driver.cc` — host benchmark/CLI: load one XML, decompile `addr:name` pairs,
  with `--ctx name:value:lo:hi` for ARM32's `TMode`.
- `build-host.sh`, `build-android.sh` — reproducible builds.

## Prerequisites

- Ghidra 12.2 sources plus the `lifting-bits/sleigh` CMake wrapper tag `v12.2`.
  The pin must match the specs: `adapter.cc` uses `Architecture::max_baddata`
  and the no-argument `readLoaderSymbols()`, which 11.3.2 does not have. Only
  the C++ decompiler is built, so no JDK is involved.
- `SLEIGHHOME` pointing at a directory that holds the processor specs. The set
  is not optional per-file: `startDecompilerLibrary` scans every `.ldefs` and
  resolves the `.cspec`/`.pspec` they name, so a missing sibling makes the whole
  architecture fail to open. `app/src/main/assets/sleigh/` therefore carries the
  complete AArch64 set and the complete x86 set (specs taken from Ghidra 12.2,
  the same version the library is built from).
- Android: NDK r30, and `libdecomp.a` rebuilt with `CMAKE_POSITION_INDEPENDENT_CODE=ON`
  (a non-PIC archive fails to link with `R_AARCH64_ADR_PREL_PG_HI21`).
  It must also be configured with `-fsigned-char`:

  ```
  cmake -DCMAKE_C_FLAGS=-fsigned-char -DCMAKE_CXX_FLAGS=-fsigned-char \
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DCMAKE_BUILD_TYPE=Release ...
  ```

  Plain `char` is unsigned on the Android arm64 target, and `LoadImageXml`'s hex
  decoder ends with `while ((c1>0)&&(c2>0))` on `char`: at end of stream the -1
  becomes 255, so the loop keeps appending `0xff` and every image load spins
  until the process is killed. `build-android.sh` refuses an archive whose
  CMake cache does not record the flag.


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
- x86-64 `/usr/lib/x86_64-linux-gnu/libz.so.1::compress2`: 94 lines, 0
  `func_0x`, ~0.2 s cold including process start and XML build.
- i386 and x86-64 self-built fixtures (`tests/fixtures/x86_sample*.so`): the
  `helper` call comes through as `helper(...)`, not `func_0x…`.
- arm64 `libdecomp.a` PIC build ~12 MB; linked `libnative_rt.so` (neutral shipped
  name, no "ghidra" in the filename) 11.5 MB with static libc++, **5.7 MB
  stripped** — that stripped binary is what `jniLibs` holds.

## Shipping in the APK

- `libnative_rt.so` is linked with `-static-libstdc++`: the app ships only
  `libelftrace.so` and this library, so nothing would provide `libc++_shared.so`.
- Hiding the internal symbols is **opt-in**: `EXPORT_HIDING=1` compiles with
  `-fvisibility=hidden`, links with `exports.map` and fails the build unless the
  dynamic export list is six. The default build leaves the ~9,600 `ghidra::` and
  libc++ symbols exported, because that is the only build that ran: a
  hidden-export rebuild of the identical 12.2 sources made the decompiler hang
  on device (spinner never cleared, disassembly and flowchart queued behind it),
  while the same code decodes fine on x86-64. Rebuilds must stay on the default
  path until that difference is understood.
- The backend needs four files in its spec directory, not just the `.sla`:
  `AARCH64.sla`, `AARCH64.ldefs`, `AARCH64.cspec`, `AARCH64.pspec`. With only
  the `.sla` present, `ghidra_open` throws and the process aborts.
- `MainActivity.installDecompilerBackend()` unpacks the assets copy to
  `filesDir/sleigh` and calls `JNIBridge.setBackendDirs(...)`; the Rust side
  (`ghidra::set_paths`) prefers those paths over `ELFTRACE_SLEIGH_HOME` /
  `ELFTRACE_CACHE_DIR`, which stay in use for host builds and tests.
- CI cannot rebuild the library (it needs `libdecomp.a` from the cross-built
  sleigh tree), so the binary is committed with a `.gitignore` exception.
- The app unpacks the **whole** `assets/sleigh/` directory and only enables the
  backend when every file is present: a partial set made `startDecompilerLibrary`
  throw, and an escaping C++ exception aborted the app (SIGABRT in
  `JNI.decompileStructured`). The adapter now catches everything and reports
  `ghidra_open` failure, after which the Rust side falls back to the in-house
  engine.
- `assets/sleigh/` holds the 15 files opened for the four languages we request
  (`AARCH64:LE:64:v8A`, `ARM:LE:32:v7`, `x86:LE:64:default`,
  `x86:LE:32:default`): the three `.ldefs` indexes plus one `.sla`, one `.pspec`
  and one `.cspec` per architecture, 1.8 MB. The compilers loaded are
  `x86-64-win.cspec` and `x86win.cspec`, because neither x86 entry has a
  `default` compiler and Ghidra takes the first; `ARM:LE:32:v7` names
  `ARM.cspec`. A `.ldefs` may list compilers whose file is absent (`ARM_win.cspec`,
  `AARCH64BE.sla`): Ghidra resolves only the entry it is asked for, so the 11
  extra specs the set used to carry (16/32-bit x86 variants, golang, borland,
  delphi, `ARM_apcs`) were pruned — output stayed byte-identical on the four
  fixture architectures. The `.pspec` and `.cspec` are not documentation — the
  pspec declares context registers (`TMode`) and the cspec the calling
  convention; without them parameter recovery collapses to `unaff_*` and the
  body is wrong.
- `ghidra_open` builds a **fresh `Engine` per image**: `Engine::load` keeps the
  first image it was given, so opening a second file in the same process used to
  decompile its addresses against the first file's bytes ("WARNING: Control flow
  encountered bad instruction data"). Regress with a two-image driver:
  decompile file A, then file B, and check neither output contains
  `halt_baddata`.
- `ghidra.rs` keeps a listing that carries `halt_baddata` as long as it has a
  body; only a bare stub (`halt_baddata` and nothing else) counts as a backend
  refusal and falls back to the in-house text. Discarding every baddata listing
  was what made `libdiscord.so` decompile through the in-house engine on most
  calls, though Ghidra had returned the body.
- libdecomp aborts a function after four undecodable bytes (`max_baddata` in
  `Architecture`, default 4). Thumb literal pools and straddling data trip that
  on real Android binaries, and the whole listing is replaced by
  `error: Bad instruction count exceeded`. `Engine::load` sets `max_baddata` to
  2000, so the bad byte becomes an artificial halt and the decoded body
  survives. On `libdiscord.so`, 40 sampled exports went from 22 to 40 through
  the backend.
- The image XML names every direct call target (`ghidra.rs::build_xml`): the
  `bti c; b <plt>` import stubs LLD puts in `.text`, plus `sub_<addr>` for
  stripped locals. Without them Ghidra turns `bl` into a branch, prints
  "Possible PIC construction" and leaves `func_0x...` in the C. On
  `libadcore.so::nativeDisassemble` that took the warnings from 34 to 3 and
  `func_0x` from 33 to 0.
- x86 names calls the same way, with two extra rules: i386/x86-64 PLT stubs are
  found by matching the relocation's GOT slot against the stub's `jmp *...`
  (`ff 25 rel32`, or EBX-relative `ff a3 disp32` on classic i386), not by a
  fixed stride — CET images put the stubs in `.plt.sec` at `16 * i`, classic
  ones in `.plt` at `16 * (i + 1)` — and the stub's entry is 4 bytes before the
  `jmp` when an `endbr64`/`endbr32` prefixes it. `call rel32` (`e8`) targets get
  `sub_<addr>`.
- The XML is a flat image, so `build_image` applies the relocations a loader
  would: `.rela.dyn` / `.rela.plt` (64-bit) and `.rel.dyn` / `.rel.plt` (i386 and
  ARM32, addend read back from the image word) — `RELATIVE` and `ABS` pointers,
  plus `GLOB_DAT`/`JUMP_SLOT` slots pointed at the import's stub. Without them a
  switch table or string pointer in `.data.rel.ro` reads as a pointer to
  nothing.
- Prototypes cannot travel in the XML: the `binaryimage` format carries only
  `bytechunk` and `symbol`, and parsing a C declaration fails there too
  (`parse_protopieces` needs a populated `TypeFactory`, which an XML image does
  not have — it throws `Syntax error at line 1`). What does work is
  `ghidra_set_signature(name, ret, kinds[], n)`, which builds the
  `PrototypePieces` directly from base types: `0` = `void *`, `1` = `int`,
  `2` = `long`. `ghidra.rs::known_signature` uses it for `JNI_OnLoad` /
  `JNI_OnUnload`, turning `xunknown4 JNI_OnLoad(int8 *param_1)` into
  `int JNI_OnLoad(void *p1,void *p2)`. Signatures must be applied inside
  `Engine::decompile`, after `addFunction`: `Scope::addFunction` builds a fresh
  `Funcdata`, so a prototype set on an earlier one is discarded.
- Signatures whose shape a contract fixes are also seeded before any decompile:
  `ghidra.rs` sends the JNI entry points and a short libc/bionic table for the
  image's PLT stubs (`signal`, `prctl`, `memcpy`, `mmap`, `pthread_*`, …), so a
  caller's body stops inventing arguments (`signal(8,(void *)0x1)` instead of
  `signal(8,1)`). Variadic imports are left alone, and a `Java_*` method keeps
  its derived prototype: its arity lives in the dex, not the `.so`.
- libdecomp throws `LowlevelError`, which does **not** derive from
  `std::exception`: catching only `std::exception` turns every real refusal
  into an empty message ("error: decompiler threw"). Catch both.

- ARM32 has no language-level default mode. `TMode` is a context register, and
  `ghidra_set_context("TMode", 1, lo, hi)` sets it through
  `ContextDatabase::setVariableRegion` after the image is open; the XML cannot
  carry it. Ranges come from bit 0 of each function symbol's `st_value`, and for
  a stripped image from a walk that follows `bl` (same mode) and `blx` (other
  mode) out of every known entry. Setting a range costs one map insert, so the
  whole image is covered before the first decompile. A range runs to the next
  entry, never to `st_size`: the size cuts shared epilogues and tail branches
  into the other mode, and the listing then stops at `halt_baddata`.
- A Thumb pointer carries bit 0, so `ghidra::decompile` masks it and treats the
  bit as the mode. Without that, the address names the halfword after the
  function, ARM code that decodes to `halt_unimplemented`, and the caller fell
  back to the in-house engine instead of showing Thumb C. A Thumb pointer the
  image walk never visited gets a range on demand, up to the next symbol.
  The mask is **ARM32 only**: an odd i386 or x86-64 address is a real address,
  and masking it decompiled the byte before the function (`compute` at `0x1029`
  came back as `0x1028`, one byte of the previous instruction, and the listing
  was an empty `void compute(void) { return; }`).
- A Thumb symbol's `st_value` has bit 0 set. Emitting it raw names the halfword
  after the function, so the address is masked; the bit is what decides the
  mode. `R_ARM_ABS32` addends keep the bit, because that is how a Thumb function
  pointer is marked in a jump table.

## Comment style

Both engines print Ghidra-style block comments — `/* Function: name */`,
`/* Address: ... */`, `/* Note: ... */` and inline
`/* call to X() omitted: ... */` — never `//`. `codegen::c_comment` is the one
formatter: it wraps the text and defuses a nested `*/` as `* /`, so arbitrary
disassembly text in an `IrStmt::Comment` cannot terminate the comment early and
break the `-Werror` self-compile gate. The same formatter produces the flowchart
pane headers (`/* CONTROL FLOW GRAPH: name */`, `/* N blocks · ... */`) and its
`/* Error: ... */` lines, and the `decompile` MCP tool header
(`/* name @ 0x1122 (size 16) */`). `FlowchartScreen.kt` parses summary lines by
either prefix (`//` or `/* … */`), so older text still renders. Only the
`jni_bridge.rs` `// Error:` / `// panic` strings remain line comments, because
they replace the whole reply before any decompilation happened.

## C types

Ghidra's printer emits sleigh's own base-type names, which are not C: `int4`,
`uint8`, `xunknown4`, `undefined8`, and `(code *)` for a function pointer. The
adapter renames them on the way out (`int`, `unsigned long long`, …,
`(void (*)(void))`), so the pane shows compilable-looking pseudocode and a seeded
`JNI_OnLoad` prototype reads `int JNI_OnLoad(void *p1,void *p2)` rather than
`int4 …`. 8-byte types become `long long`, not `long`: `long` is 4 bytes on
i386 and ARM32, where the listing would then claim the wrong width.

## Not done

- Running the arm64 `.so` on a device/emulator (no GPU and no device here).
- `ARM:LE:32:v8` (32-bit armv8): only `ARM7_le.sla` ships, which is what
  `armeabi-v7a` binaries name. A v8 32-bit image would need `ARM8_le.sla`.
- Removing the in-house lifter/codegen once the on-device output is compared
  against it; it is still the fallback when the library is absent.
