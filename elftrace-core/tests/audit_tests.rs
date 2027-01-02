use elftrace::disasm::resolve_aarch64_syscall;
use elftrace::elf_parser::ElfContext;
use elftrace::patcher::{assemble_instruction, assemble_instruction_for};
use std::fs;
use std::sync::Arc;
use std::thread;

fn fixture(rel: &str) -> Option<String> {
    if let Ok(dir) = std::env::var("ELFTRACE_FIXTURES_DIR") {
        let p = format!("{}/{}", dir.trim_end_matches('/'), rel);
        if std::path::Path::new(&p).exists() {
            return Some(p);
        }
    }
    let candidates = [
        format!("../{}", rel),
        format!("./{}", rel),
        format!("../../{}", rel),
    ];
    for p in &candidates {
        if std::path::Path::new(p).exists() {
            return Some(p.clone());
        }
    }
    eprintln!("SKIP: fixture not found: {}", rel);
    None
}

fn get_sample_elf() -> Option<String> {
    if let Ok(path) = std::env::var("ELFTRACE_TEST_ELF") {
        if std::path::Path::new(&path).exists() {
            return Some(path);
        }
    }
    for rel in [
        "../app/src/main/jniLibs/arm64-v8a/libelftrace.so",
        "app/src/main/jniLibs/arm64-v8a/libelftrace.so",
        "test_fixtures/accuracy/fx_a64_O2.so",
        "test_fixtures/test_arm64.so",
    ] {
        if let Some(p) = fixture(rel) {
            return Some(p);
        }
    }
    None
}

#[test]
fn test_valid_elf_parsing() {
    let elf_path = match get_sample_elf() {
        Some(p) => p,
        None => {
            eprintln!("SKIP: sample ELF not found");
            return;
        }
    };
    let ctx = ElfContext::open(&elf_path).expect("Should open valid ELF");
    assert!(!ctx.raw.is_empty());
    let info = ctx.get_info().expect("Should parse ELF info");
    assert_eq!(info.e_machine, 183); // AArch64
    assert!(info.is_64);
    assert!(!info.libraries.is_empty());
}

#[test]
fn test_malformed_and_truncated_elf() {
    // Empty buffer
    let tmp_empty = "/tmp/test_empty.so";
    fs::write(tmp_empty, b"").unwrap();
    assert!(ElfContext::open(tmp_empty).is_err());

    // Truncated magic (3 bytes)
    let tmp_trunc = "/tmp/test_trunc.so";
    fs::write(tmp_trunc, b"\x7fEL").unwrap();
    assert!(ElfContext::open(tmp_trunc).is_err());

    // Invalid magic
    let tmp_bad = "/tmp/test_bad_magic.so";
    fs::write(tmp_bad, b"MZ\x90\x00not an elf file").unwrap();
    assert!(ElfContext::open(tmp_bad).is_err());

    // Cleanup
    let _ = fs::remove_file(tmp_empty);
    let _ = fs::remove_file(tmp_trunc);
    let _ = fs::remove_file(tmp_bad);
}

#[test]
fn test_address_translation_safety() {
    let elf_path = match get_sample_elf() {
        Some(p) => p,
        None => {
            eprintln!("SKIP: sample ELF not found");
            return;
        }
    };
    let ctx = ElfContext::open(&elf_path).expect("Should open valid ELF");

    // Invalid virtual address should safely return None, never panic
    assert_eq!(ctx.vaddr_to_offset(0xFFFF_FFFF_FFFF_FFFF), None);
    assert_eq!(ctx.vaddr_to_offset(0x0), None);

    // String at invalid vaddr
    assert_eq!(ctx.get_string_at_vaddr(0xDEAD_BEEF), None);
}

#[test]
fn test_aarch64_branch_assembly_accuracy() {
    let addr = 0x2E248u64;

    // b instruction
    let b_bytes = assemble_instruction("b #0x37d58", addr, 183).expect("Should assemble b");
    assert_eq!(b_bytes, vec![0xC4, 0x26, 0x00, 0x14]);

    // bl instruction
    let bl_bytes = assemble_instruction("bl #0x37d58", addr, 183).expect("Should assemble bl");
    assert_eq!(bl_bytes, vec![0xC4, 0x26, 0x00, 0x94]);

    // nop
    let nop_bytes = assemble_instruction("nop", addr, 183).expect("Should assemble nop");
    assert_eq!(nop_bytes, vec![0x1F, 0x20, 0x03, 0xD5]);

    // ret
    let ret_bytes = assemble_instruction("ret", addr, 183).expect("Should assemble ret");
    assert_eq!(ret_bytes, vec![0xC0, 0x03, 0x5F, 0xD6]);

    // Out-of-range branch target (> 128 MB)
    let too_far = addr + 200 * 1024 * 1024;
    let err = assemble_instruction(&format!("b #0x{:x}", too_far), addr, 183);
    assert!(err.is_err(), "Should reject branch target exceeding 128 MB");
}

#[test]
fn mnemonics_encode_for_the_images_own_architecture() {
    // A mnemonic is assembled for the machine that will run it, not guessed.
    assert_eq!(
        assemble_instruction("nop", 0x1000, 183).expect("AArch64 nop"),
        vec![0x1f, 0x20, 0x03, 0xd5]
    );
    assert_eq!(
        assemble_instruction("nop", 0x1000, 40).expect("ARM32 nop"),
        vec![0x00, 0x00, 0xa0, 0xe1]
    );
    assert_eq!(
        assemble_instruction("nop", 0x1000, 62).expect("x86-64 nop"),
        vec![0x90]
    );
    assert_eq!(
        assemble_instruction("nop", 0x1000, 3).expect("i386 nop"),
        vec![0x90]
    );

    // Thumb is a separate encoding of the same machine.
    assert_eq!(
        assemble_instruction_for("movs r7, #4", 0x1000, 40, true).expect("Thumb"),
        vec![0x04, 0x27]
    );
    assert_eq!(
        assemble_instruction_for("mov r7, #4", 0x1000, 40, false).expect("ARM"),
        vec![0x04, 0x70, 0xa0, 0xe3]
    );

    // Raw hex bytes are architecture-free, so they stay accepted everywhere.
    assert_eq!(
        assemble_instruction("90 90", 0x1000, 62).expect("hex bytes assemble on any machine"),
        vec![0x90, 0x90]
    );
}

#[test]
fn aarch64_instructions_beyond_the_old_table_are_assembled() {
    // stp x29, x30, [sp, #-16]! — a prologue, which the old table refused.
    assert_eq!(
        assemble_instruction("stp x29, x30, [sp, #-16]!", 0x1000, 183).expect("stp"),
        vec![0xfd, 0x7b, 0xbf, 0xa9]
    );
    assert_eq!(
        assemble_instruction("mov w0, #1", 0x1000, 183).expect("mov w0, #1"),
        vec![0x20, 0x00, 0x80, 0x52]
    );

    // A branch target is still an absolute address: at 0x2000, `b.eq #0x1000`
    // is -0x1000 bytes away.
    let cond = assemble_instruction("b.eq #0x1000", 0x2000, 183).expect("b.eq");
    assert_eq!(
        u32::from_le_bytes(cond.try_into().expect("4 bytes")),
        0x54ff_8000
    );
    let direct = assemble_instruction("b #0x1000", 0x0, 183).expect("b");
    assert_eq!(
        u32::from_le_bytes(direct.try_into().expect("4 bytes")),
        0x1400_0400
    );
}

#[test]
fn test_syscall_resolver() {
    assert_eq!(resolve_aarch64_syscall(56), Some("openat"));
    assert_eq!(resolve_aarch64_syscall(63), Some("read"));
    assert_eq!(resolve_aarch64_syscall(64), Some("write"));
    assert_eq!(resolve_aarch64_syscall(117), Some("ptrace [Anti-Debug]"));
    assert_eq!(
        resolve_aarch64_syscall(226),
        Some("mprotect [Memory Hook/Unpack]")
    );
    assert_eq!(resolve_aarch64_syscall(9999), None);
}

#[test]
fn test_jni_offset_resolver() {
    use elftrace::resolve_jni_offset;
    // JNIEnv table: index 4 = GetVersion (0x20 in 64-bit, 0x10 in 32-bit)
    assert_eq!(resolve_jni_offset(0x020, true), Some("GetVersion"));
    assert_eq!(resolve_jni_offset(0x010, false), Some("GetVersion"));
    // index 5 = DefineClass
    assert_eq!(resolve_jni_offset(0x028, true), Some("DefineClass"));
    // index 6 = FindClass
    assert_eq!(resolve_jni_offset(0x030, true), Some("FindClass"));
    // index 33 = GetMethodID
    assert_eq!(resolve_jni_offset(0x108, true), Some("GetMethodID"));
    // index 215 = RegisterNatives
    assert_eq!(resolve_jni_offset(0x6b8, true), Some("RegisterNatives"));
    // index 219 = GetJavaVM
    assert_eq!(resolve_jni_offset(0x6d8, true), Some("GetJavaVM"));
    // reserved slots
    assert_eq!(resolve_jni_offset(0x000, true), None);
    assert_eq!(resolve_jni_offset(0x018, true), None); // reserved3, NOT DestroyJavaVM
    assert_eq!(resolve_jni_offset(0x99999, true), None);
}

#[test]
fn test_concurrent_analysis_thread_safety() {
    let elf_path = match get_sample_elf() {
        Some(p) => p,
        None => {
            eprintln!("SKIP: sample ELF not found");
            return;
        }
    };
    let ctx = Arc::new(ElfContext::open(&elf_path).expect("Should open valid ELF"));
    let mut handles = Vec::new();

    for _ in 0..4 {
        let ctx_clone = Arc::clone(&ctx);
        let handle = thread::spawn(move || {
            let info = ctx_clone.get_info().unwrap();
            assert!(!info.libraries.is_empty());
            let strings = ctx_clone.extract_strings().unwrap();
            assert!(!strings.data.is_empty());
        });
        handles.push(handle);
    }

    for h in handles {
        h.join().expect("Thread should not panic");
    }
}

#[test]
fn test_callers_and_hierarchy_accuracy() {
    let elf_path = match get_sample_elf() {
        Some(p) => p,
        None => {
            eprintln!("SKIP: sample ELF not found");
            return;
        }
    };
    let ctx = ElfContext::open(&elf_path).expect("Should open valid ELF");
    let info = ctx.get_info().unwrap();
    if let Some(first_sym) = info.syms.first() {
        let hierarchy = elftrace::get_hierarchy(&ctx, first_sym.value);
        assert_eq!(hierarchy.function_address, first_sym.value);
    }
}

#[test]
fn test_il2cpp_metadata_honest_return() {
    use elftrace::elf_parser::ElfContext;
    use elftrace::il2cpp::load_global_metadata;

    let elf_path = match get_sample_elf() {
        Some(p) => p,
        None => {
            eprintln!("SKIP: sample ELF not found");
            return;
        }
    };
    let mut ctx = ElfContext::open(&elf_path).unwrap();

    // Invalid magic → Err
    let tmp_bad = std::env::temp_dir().join("test_metadata_bad.dat");
    let mut bad = vec![0u8; 64];
    bad[0..4].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
    std::fs::write(&tmp_bad, &bad).unwrap();
    assert!(load_global_metadata(&mut ctx, tmp_bad.to_str().unwrap()).is_err());
    let _ = std::fs::remove_file(&tmp_bad);

    // Valid magic → Ok(0), not Ok(N)
    let tmp_ok = std::env::temp_dir().join("test_metadata_ok.dat");
    let mut ok = vec![0u8; 64];
    ok[0..4].copy_from_slice(&0xFAB11BAFu32.to_le_bytes());
    std::fs::write(&tmp_ok, &ok).unwrap();
    assert_eq!(
        load_global_metadata(&mut ctx, tmp_ok.to_str().unwrap()),
        Ok(0)
    );
    let _ = std::fs::remove_file(&tmp_ok);
}
