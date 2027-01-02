//! FLIRT matching: a `.pat` signature built from a fixture function names that
//! function again, wildcards are honoured, a CRC16 mismatch is rejected, and
//! two names on the same bytes are never applied.

use elftrace::elf_parser::ElfContext;
use elftrace::flirt::{FlirtDatabase, FlirtReport};
use elftrace::signatures;

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{}", env!("CARGO_MANIFEST_DIR"), name)
}

/// The first named function of `emu_sample.so` with at least 64 bytes of body
/// (32 for the pattern plus room for a CRC16 block), as `(address, name, bytes)`.
fn sample_function(ctx: &ElfContext) -> (u64, String, Vec<u8>) {
    let file = signatures::build(ctx, 20_000).expect("signatures build");
    for sig in &file.functions {
        if sig.size < 64 || sig.name.starts_with("sub_") {
            continue;
        }
        let offset = ctx
            .vaddr_to_offset(sig.address)
            .expect("address maps to a file offset") as usize;
        let bytes = ctx.raw[offset..offset + sig.size as usize].to_vec();
        return (sig.address, sig.name.clone(), bytes);
    }
    panic!("no fixture function with 32 bytes of body");
}

/// One `.pat` line: `<hex pattern> <crc16 length> <crc16> <function size>
/// :0000 <name>`, with the file closed by `---`.
fn pat_file(pattern: &str, crc_len: u8, crc16: u16, size: usize, name: &str) -> String {
    format!("{pattern} {crc_len:02X} {crc16:04X} {size:X} :0000 {name}\n---")
}

fn hex_pattern(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// IDA's CRC16 over the bytes that follow the byte signature.
fn crc16(bytes: &[u8]) -> u16 {
    let mut crc: u32 = 0xFFFF;
    for &byte in bytes {
        let mut b = byte as u32;
        for _ in 0..8 {
            if ((crc ^ b) & 1) > 0 {
                crc = (crc >> 1) ^ 0x8408;
            } else {
                crc >>= 1;
            }
            b >>= 1;
        }
    }
    crc = !crc;
    let low = (crc & 0xFF) as u16;
    let high = ((crc >> 8) & 0xFF) as u16;
    (low << 8) | high
}

fn renamed_to_sub(ctx: &mut ElfContext, address: u64) {
    ctx.rename_function(address, &format!("sub_{address:x}"));
}

fn current_name(ctx: &ElfContext, address: u64) -> String {
    ctx.syms_map
        .get(&(address & !1))
        .map(|sym| sym.sym.clone())
        .unwrap_or_default()
}

#[test]
fn pat_signature_names_a_stripped_function() {
    let mut ctx = ElfContext::open(&fixture("emu_sample.so")).expect("fixture opens");
    let (address, name, bytes) = sample_function(&ctx);
    let text = pat_file(&hex_pattern(&bytes[..32]), 0, 0, bytes.len(), &name);
    let db = FlirtDatabase::load(text.as_bytes(), "test.pat").expect("pat parses");
    assert_eq!(db.len(), 1);

    renamed_to_sub(&mut ctx, address);
    let report = elftrace::flirt::identify(&mut ctx, &db, true);
    assert_eq!(
        report.considered, 1,
        "only the renamed function is a candidate"
    );
    assert_eq!(report.matched, 1, "the signature must name it: {report:?}");
    assert_eq!(report.renamed, 1);
    assert_eq!(report.matches[0].address, address);
    assert_eq!(report.matches[0].to, name);
    assert_eq!(current_name(&ctx, address), name);
}

#[test]
fn report_only_leaves_the_image_alone() {
    let mut ctx = ElfContext::open(&fixture("emu_sample.so")).expect("fixture opens");
    let (address, name, bytes) = sample_function(&ctx);
    let text = pat_file(&hex_pattern(&bytes[..32]), 0, 0, bytes.len(), &name);
    let db = FlirtDatabase::load(text.as_bytes(), "test.pat").expect("pat parses");
    renamed_to_sub(&mut ctx, address);

    let report = elftrace::flirt::identify(&mut ctx, &db, false);
    assert_eq!(report.matched, 1);
    assert_eq!(report.renamed, 0, "apply=false must not rename");
    assert_ne!(current_name(&ctx, address), name);
}

#[test]
fn wildcards_match_any_byte() {
    let mut ctx = ElfContext::open(&fixture("emu_sample.so")).expect("fixture opens");
    let (address, name, bytes) = sample_function(&ctx);
    // Replace 8 bytes in the middle of the pattern with wildcards: the
    // signature must still match, because a wildcard stands for a byte the
    // linker filled in.
    let pattern = hex_pattern(&bytes[..32]);
    // Bytes 8..12 become four wildcards: 16 hex chars before them, 40 after.
    let wild = format!("{}{}{}", &pattern[..16], "........", &pattern[24..]);
    let text = pat_file(&wild, 0, 0, bytes.len(), &name);
    let db = FlirtDatabase::load(text.as_bytes(), "test.pat").expect("pat parses");
    renamed_to_sub(&mut ctx, address);

    let report = elftrace::flirt::identify(&mut ctx, &db, false);
    assert_eq!(report.matched, 1, "a wildcarded pattern must still match");
}

#[test]
fn crc16_must_agree() {
    let mut ctx = ElfContext::open(&fixture("emu_sample.so")).expect("fixture opens");
    let (address, name, bytes) = sample_function(&ctx);
    let pattern = hex_pattern(&bytes[..32]);
    let crc_block = &bytes[32..48];
    let good = crc16(crc_block);

    // Wrong CRC: no match.
    let bad_text = pat_file(&pattern, 16, good ^ 0xFFFF, bytes.len(), &name);
    let bad = FlirtDatabase::load(bad_text.as_bytes(), "bad.pat").expect("pat parses");
    renamed_to_sub(&mut ctx, address);
    let report = elftrace::flirt::identify(&mut ctx, &bad, false);
    assert_eq!(report.matched, 0, "a CRC16 mismatch must not match");

    // Right CRC: match.
    let good_text = pat_file(&pattern, 16, good, bytes.len(), &name);
    let db = FlirtDatabase::load(good_text.as_bytes(), "good.pat").expect("pat parses");
    let report = elftrace::flirt::identify(&mut ctx, &db, false);
    assert_eq!(
        report.matched, 1,
        "the matching CRC16 must match: {report:?}"
    );
}

#[test]
fn two_names_on_the_same_bytes_are_not_applied() {
    let mut ctx = ElfContext::open(&fixture("emu_sample.so")).expect("fixture opens");
    let (address, name, bytes) = sample_function(&ctx);
    let pattern = hex_pattern(&bytes[..32]);
    let text = format!(
        "{pattern} 00 0000 {size:X} :0000 {name}\n{pattern} 00 0000 {size:X} :0000 other_name\n---",
        size = bytes.len()
    );
    let db = FlirtDatabase::load(text.as_bytes(), "ambiguous.pat").expect("pat parses");
    renamed_to_sub(&mut ctx, address);

    let report = elftrace::flirt::identify(&mut ctx, &db, true);
    assert!(
        !report.matches.iter().any(|m| m.address == address),
        "{name} was renamed despite two names matching the same bytes"
    );
    assert_eq!(report.renamed, 0);
}

#[test]
fn a_directory_loads_every_signature_file() {
    let mut ctx = ElfContext::open(&fixture("emu_sample.so")).expect("fixture opens");
    let (address, name, bytes) = sample_function(&ctx);
    let dir = std::env::temp_dir().join(format!("elftrace_flirt_{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let pattern = hex_pattern(&bytes[..32]);
    std::fs::write(
        dir.join("one.sig.pat"),
        pat_file(&pattern, 0, 0, bytes.len(), &name),
    )
    .expect("write one");
    std::fs::write(
        dir.join("two.pat"),
        pat_file(&hex_pattern(&bytes[..32]), 0, 0, bytes.len(), &name),
    )
    .expect("write two");

    let db = FlirtDatabase::load_path(dir.to_str().expect("utf-8 path")).expect("directory loads");
    assert_eq!(db.len(), 2, "both files must be loaded");
    assert_eq!(db.files().len(), 2);
    renamed_to_sub(&mut ctx, address);
    let report = elftrace::flirt::identify(&mut ctx, &db, true);
    assert_eq!(report.matched, 1, "the merged set must still name it");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn nothing_to_match_says_so() {
    let mut ctx = ElfContext::open(&fixture("emu_sample.so")).expect("fixture opens");
    // A named fixture with no `sub_*` functions has no candidates.
    let db = FlirtDatabase::load(
        pat_file("00", 0, 0, 1, "never_matches").as_bytes(),
        "empty.pat",
    )
    .expect("pat parses");
    let report: FlirtReport = elftrace::flirt::identify(&mut ctx, &db, false);
    assert_eq!(report.considered, 0);
    assert_eq!(report.matched, 0);
    assert!(
        report
            .note
            .as_deref()
            .unwrap_or("")
            .contains("discover_functions"),
        "an empty candidate set must explain itself, got {:?}",
        report.note
    );
}

#[test]
fn all_re_examines_named_functions() {
    let mut ctx = ElfContext::open(&fixture("emu_sample.so")).expect("fixture opens");
    let (address, name, bytes) = sample_function(&ctx);
    let text = pat_file(&hex_pattern(&bytes[..32]), 0, 0, bytes.len(), &name);
    let db = FlirtDatabase::load(text.as_bytes(), "test.pat").expect("pat parses");

    // The function still carries its real name, so the default candidate set
    // (unnamed functions only) is empty.
    let report = elftrace::flirt::identify(&mut ctx, &db, false);
    assert_eq!(report.considered, 0);

    let report = elftrace::flirt::identify_with(&mut ctx, &db, false, true);
    assert!(
        report
            .matches
            .iter()
            .any(|m| m.address == address && m.to == name),
        "all=true must consider named functions too"
    );
}

#[test]
fn the_default_database_is_picked_by_the_images_architecture() {
    let root = std::env::temp_dir().join(format!("elftrace_flirt_default_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let arm64 = root.join("arm64");
    std::fs::create_dir_all(&arm64).expect("temp dir");
    // The shipped layout is one directory per architecture; a flat directory is
    // the fallback for an architecture it does not name.
    std::fs::write(
        arm64.join("android-ndk.pat"),
        pat_file("0011223344556677", 0, 0, 8, "arm64_only"),
    )
    .expect("write arm64");
    std::fs::write(
        root.join("flat.pat"),
        pat_file("8899AABBCCDDEEFF", 0, 0, 8, "flat_only"),
    )
    .expect("write flat");

    elftrace::flirt::set_default_dir(Some(root.to_string_lossy().into_owned()));

    let db = elftrace::flirt::load_default(183).expect("arm64 database loads");
    assert_eq!(db.len(), 1, "only the AArch64 directory is read");
    assert!(db.files()[0].ends_with("android-ndk.pat"));

    // MIPS has no directory of its own, so the root is used.
    let db = elftrace::flirt::load_default(8).expect("root database loads");
    assert_eq!(db.len(), 1);
    assert!(db.files()[0].ends_with("flat.pat"));

    elftrace::flirt::set_default_dir(None);
    assert!(
        elftrace::flirt::load_default(183).is_err(),
        "without a configured directory there is nothing to load"
    );
    let _ = std::fs::remove_dir_all(&root);
}
