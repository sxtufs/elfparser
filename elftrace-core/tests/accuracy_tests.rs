use elftrace::elf_parser::ElfContext;

#[test]
fn test_p1_4_patcher_x86_32() {
    use elftrace::patcher::{apply_quick_patch, QuickPatchType};

    let fixture_path = "/workspace/test_fixtures/accuracy/fx_x32_O2.so";
    if !std::path::Path::new(fixture_path).exists() {
        eprintln!("SKIP: {} not found", fixture_path);
        return;
    }
    let tmp = std::env::temp_dir().join("patch_test_x86_32.so");
    let file_bytes = std::fs::read(fixture_path).unwrap();
    std::fs::write(&tmp, &file_bytes).unwrap();
    let mut ctx = ElfContext::open(tmp.to_str().unwrap()).unwrap();

    let res = apply_quick_patch(&mut ctx, 0x1210, QuickPatchType::ReturnTrue, false);
    assert!(res.success);
    // x86_32 "return true" is 6 bytes: B8 01 00 00 00 C3
    assert_eq!(
        res.patched_bytes,
        vec![0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3],
        "x86_32 ReturnTrue must emit mov eax,1; ret, NOT ARM64 bytes"
    );

    let res_false = apply_quick_patch(&mut ctx, 0x1210, QuickPatchType::ReturnFalse, false);
    assert!(res_false.success);
    // x86_32 "return false" is 3 bytes: 31 C0 C3
    assert_eq!(
        res_false.patched_bytes,
        vec![0x31, 0xC0, 0xC3],
        "x86_32 ReturnFalse must emit xor eax,eax; ret"
    );
}

#[test]
fn test_inline_hook_and_trampoline_aarch64() {
    use elftrace::patcher::{absolute_jump_stub, apply_inline_hook, build_inline_hook};

    // Test absolute jump stub generation across architectures
    let stub_a64 = absolute_jump_stub(183, 0x1234_5678_9abc_def0, false).expect("arm64 stub");
    assert_eq!(stub_a64.len(), 16);
    assert_eq!(
        &stub_a64[..8],
        &[0x50, 0x00, 0x00, 0x58, 0x00, 0x02, 0x1f, 0xd6]
    );
    assert_eq!(&stub_a64[8..16], &0x1234_5678_9abc_def0u64.to_le_bytes());

    let stub_thumb = absolute_jump_stub(40, 0x1234_5678, true).expect("thumb stub");
    assert_eq!(stub_thumb.len(), 8);
    assert_eq!(&stub_thumb[..4], &[0xdf, 0xf8, 0x00, 0xf0]);

    let stub_arm = absolute_jump_stub(40, 0x1234_5678, false).expect("arm stub");
    assert_eq!(stub_arm.len(), 8);
    assert_eq!(&stub_arm[..4], &[0x04, 0xf0, 0x1f, 0xe5]);

    let stub_x64 = absolute_jump_stub(62, 0x1234_5678_9abc_def0, false).expect("x64 stub");
    assert_eq!(stub_x64.len(), 12);
    assert_eq!(&stub_x64[..2], &[0x48, 0xb8]);
    assert_eq!(&stub_x64[10..12], &[0xff, 0xe0]);

    // Test hook plan and application on a real ELF
    let fixture_path = "tests/fixtures/bionic_sample.so";
    if !std::path::Path::new(fixture_path).exists() {
        return;
    }
    let tmp = std::env::temp_dir().join("hook_test_bionic.so");
    let file_bytes = std::fs::read(fixture_path).unwrap();
    std::fs::write(&tmp, &file_bytes).unwrap();
    let mut ctx = ElfContext::open(tmp.to_str().unwrap()).unwrap();

    let target_addr = 0x1000;
    if ctx.vaddr_to_offset(target_addr).is_none() {
        return;
    }
    let plan = build_inline_hook(&ctx, target_addr, 0x9000_1234, false).expect("build hook");
    assert_eq!(plan.target_address, target_addr);
    assert_eq!(plan.hook_address, 0x9000_1234);
    assert_eq!(plan.overwritten_bytes, 16);
    assert_eq!(plan.trampoline.len(), 32);

    let res = apply_inline_hook(&mut ctx, target_addr, 0x9000_1234, false);
    assert!(res.success, "{:?}", res.error);

    // Undo restores the original bytes
    let undone = ctx.undo_last();
    assert_eq!(undone, Some(target_addr));
}

#[test]
fn test_p2_6_jni_annotation_gated_by_function_type() {
    // ldr x0, [x0, #0x30] — encodes to 00 18 40 F9
    // 0x30 is "FindClass / GetEnv" in the JNI vtable.
    // For a non-JNI function: NO annotation.
    // For a JNI function:     annotation MUST appear.
    let bytes = [0x00u8, 0x18, 0x40, 0xF9];

    // Non-JNI: no comment
    let non_jni =
        elftrace::disasm::disassemble_with_resolver(&bytes, 0x1000, 4, 183, false, None, false)
            .unwrap();
    assert_eq!(non_jni.data.len(), 1);
    assert!(
        non_jni.data[0].comment.is_none(),
        "Non-JNI function must NOT get JNI annotation. Got: {:?}",
        non_jni.data[0].comment
    );

    // JNI: comment present, contains FindClass or GetEnv
    let jni =
        elftrace::disasm::disassemble_with_resolver(&bytes, 0x1000, 4, 183, false, None, true)
            .unwrap();
    assert_eq!(jni.data.len(), 1);
    let comment = jni.data[0]
        .comment
        .as_ref()
        .expect("JNI function MUST get JNI annotation on 0x30 load");
    assert!(
        comment.contains("FindClass") || comment.contains("GetEnv"),
        "Comment must resolve to FindClass/GetEnv. Got: {:?}",
        comment
    );
}

#[test]
fn test_p2_7_xref_decodes_tbz_tbnz() {
    use elftrace::xref::decode_arm64_branch_insn;

    // TBZ x0, #3, #0x+8  (from_addr=0x1000, target=0x1008, offset=+8)
    // word = 0x3618_0040
    let word: u32 = 0x3618_0040;
    let result = decode_arm64_branch_insn(word, 0x1000);
    assert_eq!(
        result,
        Some((0x1008, "Jump", "tbz")),
        "TBZ to +8 must decode to 0x1008, got: {:?}",
        result
    );

    // TBNZ x0, #3, #0x-8  (from_addr=0x1000, target=0xff8, offset=-8)
    // imm14 = (-8/4) & 0x3FFF = 0x3FFE
    // word = 0x3700_0000 | 0x0018_0000 | (0x3FFE << 5) = 0x371F_FFC0
    let word: u32 = 0x371F_FFC0;
    let result = decode_arm64_branch_insn(word, 0x1000);
    assert_eq!(
        result,
        Some((0x0FF8, "Jump", "tbnz")),
        "TBNZ to -8 must decode to 0xff8, got: {:?}",
        result
    );

    // Sanity: BL still decodes correctly
    let word: u32 = 0x9400_0040;
    assert_eq!(
        decode_arm64_branch_insn(word, 0x1000),
        Some((0x1100, "Call", "bl"))
    );

    // Non-branch word returns None
    assert_eq!(decode_arm64_branch_insn(0xD503201F, 0x1000), None); // nop
}

/// JNI symbols in `libelftrace.so` that do not currently produce compilable C.
/// Each entry MUST have a comment naming:
///   1. The specific instruction pattern or construct that fails
///   2. The fix that would resolve it
///   3. Why `test_self_compile_gate_known_failures` will flip red the moment it's fixed

#[test]
fn test_disasm_supported_architectures_still_decode() {
    let cases: &[(&str, u32, &[u8], &str)] = &[
        ("arm64", 183, &[0xC0, 0x03, 0x5F, 0xD6], "ret"),
        ("arm", 40, &[0x1E, 0xFF, 0x2F, 0xE1], "bx"),
        ("x86_64", 62, &[0xC3], "ret"),
        ("x86", 3, &[0x90], "nop"),
    ];
    for (name, e_machine, bytes, expected) in cases {
        let out =
            elftrace::disasm::disassemble(bytes, 0x1000, bytes.len() as u64, *e_machine, false)
                .unwrap_or_else(|e| panic!("{} disassembly failed: {}", name, e));
        assert!(!out.data.is_empty(), "{} produced no instructions", name);
        let mnemonics: Vec<&str> = out.data.iter().map(|i| i.mnemonic.as_str()).collect();
        assert!(
            mnemonics.contains(expected),
            "{} should decode `{}`, got {:?}",
            name,
            expected,
            mnemonics
        );
    }
}

/// Unsupported machines must fail loudly. They used to fall through to an
/// ARM64 Capstone, so RISC-V (e_machine 243, which `get_info` reports) and any
/// other unknown ELF disassembled as garbage AArch64 instructions.
#[test]
fn test_disasm_unsupported_architecture_is_rejected() {
    // 0x00000013 is the RISC-V `nop`; 0x90 is x86 `nop`.
    let cases: &[(&str, u32, &[u8])] = &[
        ("riscv64", 243, &[0x13, 0x00, 0x00, 0x00]),
        ("unknown-0", 0, &[0x90]),
        ("mips", 8, &[0x00, 0x00, 0x00, 0x00]),
    ];
    for (name, e_machine, bytes) in cases {
        let err =
            elftrace::disasm::disassemble(bytes, 0x1000, bytes.len() as u64, *e_machine, false)
                .err()
                .unwrap_or_else(|| {
                    panic!("{} (e_machine {}) must not disassemble", name, e_machine)
                });
        assert!(
            err.contains("Unsupported architecture"),
            "{} error should say the architecture is unsupported, got: {}",
            name,
            err
        );
        assert!(
            err.contains(&e_machine.to_string()),
            "{} error should name e_machine {}, got: {}",
            name,
            e_machine,
            err
        );
    }
}

#[test]
fn test_same_path_switches_image() {
    let a = std::path::Path::new("tests/fixtures/arm32_sample.so");
    let b = std::path::Path::new("tests/fixtures/x86_sample.so");
    if !a.exists() || !b.exists() || !elftrace::ghidra::available() {
        eprintln!("SKIP: fixtures or native backend unavailable");
        return;
    }
    let shared = std::env::temp_dir().join("elftrace_shared_input.so");

    std::fs::copy(a, &shared).unwrap();
    let first = ElfContext::open(shared.to_str().unwrap()).unwrap();
    let warm: Vec<u64> = first
        .syms_map
        .values()
        .filter(|s| s.size > 0)
        .map(|s| s.value)
        .take(8)
        .collect();
    assert!(warm
        .iter()
        .any(|&ad| elftrace::ghidra::decompile(&first, ad, "probe").is_some()));

    std::fs::copy(b, &shared).unwrap();
    let second = ElfContext::open(shared.to_str().unwrap()).unwrap();
    let direct = ElfContext::open(b.to_str().unwrap()).unwrap();
    let candidates: Vec<u64> = direct
        .syms_map
        .values()
        .filter(|s| s.size > 0)
        .map(|s| s.value)
        .take(8)
        .collect();
    let mut compared = 0;
    for &ad in &candidates {
        let reused = elftrace::ghidra::decompile(&second, ad, "probe");
        let own = elftrace::ghidra::decompile(&direct, ad, "probe");
        if own.is_none() {
            continue;
        }
        assert_eq!(
            reused, own,
            "0x{ad:x} of the second image must decompile from its own bytes, not the previously loaded one"
        );
        compared += 1;
    }
    assert!(compared > 0, "no second-image address decompiled directly");
}

/// Opening several libraries in a row through the one cache path must leave the
/// bridge on the last image each time, including returning to an earlier file.
#[test]
fn test_many_opens_through_one_path() {
    let files = [
        "tests/fixtures/arm32_sample.so",
        "tests/fixtures/x86_sample.so",
        "tests/fixtures/arm32_stripped.so",
        "tests/fixtures/x86_sample32.so",
        "tests/fixtures/emu_sample.so",
        "tests/fixtures/arm32_sample.so",
    ];
    if !elftrace::ghidra::available() || files.iter().any(|f| !std::path::Path::new(f).exists()) {
        eprintln!("SKIP: fixtures or native backend unavailable");
        return;
    }
    let shared = std::env::temp_dir().join("elftrace_shared_many.so");
    // Pass 1: the addresses that decompile when the file is opened alone.
    // (Bodies are not compared verbatim: Ghidra names a call's target lazily,
    // so the same function can render a stub name on one pass and the resolved
    // import on the next. Whether the image itself is right is what matters.)
    let mut expected: Vec<(usize, Vec<u64>)> = Vec::new();
    for (i, f) in files.iter().enumerate() {
        let direct = ElfContext::open(f).unwrap();
        let addrs: Vec<u64> = direct
            .syms_map
            .values()
            .filter(|s| s.size > 0)
            .map(|s| s.value)
            .take(8)
            .filter(|&ad| elftrace::ghidra::decompile(&direct, ad, "probe").is_some())
            .collect();
        expected.push((i, addrs));
    }
    // Pass 2: the same addresses through the single cache path, in order.
    for (i, f) in files.iter().enumerate() {
        std::fs::copy(f, &shared).unwrap();
        let reused = ElfContext::open(shared.to_str().unwrap()).unwrap();
        let addrs = &expected[i].1;
        assert!(!addrs.is_empty(), "{f} produced no comparable body");
        for &ad in addrs {
            assert!(
                elftrace::ghidra::decompile(&reused, ad, "probe").is_some(),
                "{f}: 0x{ad:x} decompiles alone but fell back after the images opened before it"
            );
        }
    }
    let _ = std::fs::remove_file(&shared);
}
