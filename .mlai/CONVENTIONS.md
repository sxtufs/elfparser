# Conventions

## Guards (added after a mistake repeated)
- Before finishing, stop the servers and background commands you started; long-lived work goes in a job or the preview.
- A check that ran zero tests is not a passing check; make sure the runner collects the tests.
- `ladder_tests.rs` (Poweramp JNI_OnLoad gate) silently SKIPs when the gitignored fixture is missing: copy `libpowerampcore.so` into `elftrace-core/test_fixtures/accuracy/` first. It compiles the structured output with `aarch64-linux-gnu-gcc -std=c11 -Werror`, so generated C must declare all extern calls and cast pointer/int mixes through uintptr_t.
- Emulator hooks run inside a Unicorn callback: a Rust panic there aborts the process instead of failing a test. Add signed offsets in signed space (the AArch64 `va_list` `gr_offs` is negative) and never let a guest-supplied width or length size an allocation.
- 32-bit x86 return values go to `EAX`; `RAX` is a no-op in 32-bit mode, and `GS_BASE` is too, so i386 has no thread pointer to set.

## APK signing verification
- `apk::signing` checks the v2 block, it does not just read it: content digest = H(`0x5a` || chunkCount LE32 || all chunk digests), each chunk hash = H(`0xa5` || len LE32 || chunk) over head / central directory / EOCD (CD offset replaced by block start), 1 MiB chunks.
- Algorithm IDs follow apksig: `0x0101`/`0x0102` RSA-PSS SHA-256/512, `0x0103`/`0x0104` PKCS#1 v1.5 SHA-256/512, `0x0201`/`0x0202` ECDSA SHA-256/512. Anything else is reported `unsupported`, never `verified`.
- The digest sequence and each record in it, and the signature list and each signature record, are both length-prefixed. `first_signer` strips the field prefix, so walk its records directly.
- Do not add `.apk` fixtures: the root `.gitignore` ignores `*.apk`, so `apk_tests` builds and signs a synthetic APK in-process (`signed_apk` + `rand` dev-dependency) instead.
- v1 (JAR) is verified only when all three steps pass, in this order: every named `MANIFEST.MF` section digest matches the entry's uncompressed bytes (and every non-`META-INF/` entry is covered by a section), `SHA-256-Digest-Manifest`/`SHA-512-Digest-Manifest` in the `.SF` matches `MANIFEST.MF`, and the PKCS#7 `SignedData` verifies over the `.SF` bytes. A failure is `v1-unverified` with a reason, never `verified`; a v1-only APK that passes is `verified` and fills `signer_sha256` from the signer certificate.
- The `.RSA`/`.EC` block is a `ContentInfo { OID, [0] SignedData }`, so unwrap it before walking `SignedData` (INTEGER, digestAlgorithms SET, contentInfo SEQ, `[0]` certificates, signerInfos SET). A bare `SignedData` starts with an INTEGER and is used as is.
- Signed attributes, when present, are stored under an implicit `[0]` tag but signed as a `SET OF`: verify over `0x31` re-tagged content and require the `messageDigest` attribute to equal the digest of the `.SF` file. The signer public key comes from the certificate's `subjectPublicKeyInfo` (6th element of `tbsCertificate` after an optional `[0]` version).
- `tests/apk_tests.rs` (`mod v1_jar`) builds the v1 fixture in-process: it hand-encodes a certificate and PKCS#7 block, signs with `test_key()`, and pins three cases — a valid v1 APK is `verified`, a tampered entry is `v1-unverified` naming the entry, an altered signature is `v1-unverified`.

## Native library
- Adding a JNI entry point means rebuilding `app/src/main/jniLibs/arm64-v8a/libelftrace.so` (it is gitignored; the release APK build cannot rebuild it here) or the app aborts on the first call. Use the full CI env: `ANDROID_NDK_HOME=/opt/android-ndk-r30`, `LDFLAGS=-L<abs>/elftrace-core/android`, `CMAKE_TOOLCHAIN_FILE_aarch64_linux_android=<abs>/elftrace-core/android/android.toolchain.cmake`, bindgen args against `$NDK/toolchains/llvm/prebuilt/linux-x86_64/sysroot`, then `cargo ndk -t arm64-v8a -p 24 -o ../app/src/main/jniLibs build --release`. Toolchain paths must be absolute; a relative one fails with `CMAKE_C_COMPILER not set`. Needs `ninja-build`. A stale Unicorn cmake cache keeps `-mcx16` for the aarch64 compiler: delete `target/aarch64-linux-android/release/build/unicorn-engine-sys-*` first. Verify with `llvm-nm -D --defined-only`.
- Never mark a JNI `external fun` `internal`: Kotlin mangles the name (`hbcOpen0$app`) and JNI then wants `Java_..._hbcOpen0_00024app`, which the `.so` does not export — UnsatisfiedLinkError on the first call. Use `@JvmStatic private external fun` plus an `internal` wrapper, as the ELF natives do. `-keep class io.elftrace.app.core.JNIBridge { *; }` carries the names through R8; check with `dexdump` on the release APK's `classes*.dex`.

## Emulator imports
- Names are bound at load to one page of `ret` stubs; a code hook services allocator, print and linker imports and fills `imports_called`, and any other import answers 0.
- `dlsym` falls back to `StubTable::function_stub`, so a name the image never imported is serviced instead of null; the table is `Rc<RefCell<_>>` so mid-run names reach the report.
- `data_imports.so` / `dlsym_unimported` pins it.

## MCP file access
- The app holds no storage grant: `MANAGE_EXTERNAL_STORAGE` was removed, so `file_arg`/`dir_arg` refuse paths under `/storage`, `/sdcard` and `/mnt/media` unless they resolve lexically inside `import_dir()` (`in_inbox`) — the private inbox `Android/data/<pkg>/files/mcp` that `list_imports` reports. Do not reintroduce a home folder or a shared-access flag.

## DEX
- `droidsaw-dex` 2.0.0 (BSD-3-Clause) is the DEX engine; `src/dex.rs` wraps it. Before any DEX rewrite, `dex::summarize` must report `roundtrip_identical: true`. Preservation mode means `preserve_map_list_order`, `preserve_encoded_value_width`, `preserve_data_section_layout`, `preserve_input_checksums`; a DEX that cannot round-trip exactly is read-only.
- Fixture: `tests/fixtures/sample.dex` (6.6 KB, DEX 037, 3 classes / 37 methods / 124 strings). `tests/dex_tests.rs` pins the counts, the descriptor filter and the corrupted-input error.
- Measured on 14 real DEX files (our APK plus Amaze): exact class/method/string parity with androguard, 14/14 byte-identical round trips, 0 panics in 1,200 mutated inputs, +699 KB stripped arm64 with the decompiler (+211 KB parse-only). Decompiling averages ~21 ms/class, so never decompile a whole DEX inline; do it per class in the background.

## Resource table (`resources.arsc`)
- `src/resources.rs` resolves `android:label`/`android:icon`: `apk::manifest` keeps the raw ids in `label_ref`/`icon_ref` and replaces the text only when the table parses; without a table the raw `@0x…` text stays, so a package with no resources behaves as before.
- Lookup: the all-zero configuration wins over localized ones, a reference follows at most 8 hops (a self-reference returns `Ref`), complex entries (styles, bags) are skipped, and every offset, count and length is taken from the file and bounds-checked — truncating a good table at any byte must not panic.
- Type chunks appear with 32-bit offsets, `FLAG_OFFSET16` (u16, 0xFFFF absent) or `FLAG_SPARSE` (index/offset pairs ended by 0xFFFF). String pools come as UTF-16 (default) or UTF-8 (flag bit 8), both with one- or two-byte length prefixes.
- Tests build the table byte by byte in `tests/resources_tests.rs`; no `.arsc` fixture is committed (same reason as `.apk`).

## Annotation colour is warm sand, not loud amber
`ELFTraceColors.annotation` = `#D4A72C` dark / `#92702A` light, the only annotation colour:
- Annotation text (in-line comments, sheet comment, XREF kind labels, JNI callee names) uses it at `FontWeight.Normal` — never bold, never `AmberAccent` (`#FFA000`), which only marks status (THUMB, exec segment, severity, findings).
- In the sheet `Patch All` and `Frida Hook` are the only warm actions; `Undo` takes a red-tinted border and `Export .so` closes the sheet last. Chip rows group by grey `SectionLabel`s (PATCH, NAVIGATE, EDIT, GLOBAL) at 10sp, letterSpacing 1.2.
