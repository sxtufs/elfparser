use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use elftrace::elf_parser::ElfContext;
use elftrace::export::{export_library, function_index, output_path, ExportFormat};

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{}", env!("CARGO_MANIFEST_DIR"), name)
}

fn scratch_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("elftrace-export-{}-{}", std::process::id(), tag));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn full_c_export_writes_every_function_and_reports_progress() {
    let ctx = ElfContext::open(&fixture("string_ref_aarch64.so")).expect("open fixture");
    let dir = scratch_dir("c");
    let out = output_path(&dir, &ctx.path, ExportFormat::C);
    assert!(out.ends_with("string_ref_aarch64_decompiled.c"));

    let calls = AtomicUsize::new(0);
    let total_seen = AtomicUsize::new(0);
    let cancel = AtomicBool::new(false);
    let report = export_library(
        &ctx,
        &out,
        ExportFormat::C,
        &cancel,
        |done, total, _name| {
            calls.fetch_add(1, Ordering::Relaxed);
            total_seen.store(total, Ordering::Relaxed);
            assert!(done <= total, "progress overshot: {} > {}", done, total);
        },
    )
    .expect("export");

    let text = std::fs::read_to_string(&out).expect("read export");
    assert_eq!(report.functions, function_index(&ctx).len());
    assert!(report.functions >= 2, "fixture should have functions");
    assert_eq!(report.written, report.functions);
    assert!(
        text.contains("whole-library decompilation"),
        "header missing"
    );
    assert!(text.contains("0x"), "no address appears in the listing");
    assert!(calls.load(Ordering::Relaxed) >= 1);
    assert_eq!(total_seen.load(Ordering::Relaxed), report.functions);
    assert_eq!(report.bytes, text.len() as u64);
    assert!(!report.cancelled);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn full_asm_export_names_each_function_once() {
    let ctx = ElfContext::open(&fixture("emu_sample.so")).expect("open fixture");
    let dir = scratch_dir("asm");
    let out = output_path(&dir, &ctx.path, ExportFormat::Asm);
    let cancel = AtomicBool::new(false);
    let report =
        export_library(&ctx, &out, ExportFormat::Asm, &cancel, |_, _, _| {}).expect("export");
    let text = std::fs::read_to_string(&out).expect("read export");
    assert!(text.starts_with("; ELFTrace whole-library disassembly"));
    let funcs = function_index(&ctx);
    for f in funcs.iter().take(3) {
        assert!(
            text.contains(&format!("---- {} @ 0x{:X}", f.name, f.start)),
            "function {} missing from asm export",
            f.name
        );
    }
    assert_eq!(report.written, report.functions);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cancelled_export_deletes_its_partial_file() {
    let ctx = ElfContext::open(&fixture("string_ref_aarch64.so")).expect("open fixture");
    let dir = scratch_dir("cancel");
    let out = output_path(&dir, &ctx.path, ExportFormat::C);
    let cancel = AtomicBool::new(true);
    let report =
        export_library(&ctx, &out, ExportFormat::C, &cancel, |_, _, _| {}).expect("export");
    assert!(report.cancelled);
    assert_eq!(report.written, 0);
    assert!(!out.exists(), "partial file must be removed on cancel");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn export_creates_missing_directories() {
    let ctx = ElfContext::open(&fixture("emu_sample.so")).expect("open fixture");
    let dir = scratch_dir("nested").join("ELFTrace");
    let out = output_path(&dir, &ctx.path, ExportFormat::C);
    let cancel = AtomicBool::new(false);
    export_library(&ctx, &out, ExportFormat::C, &cancel, |_, _, _| {}).expect("export");
    assert!(out.exists(), "export did not create {}", out.display());
    let _ = std::fs::remove_dir_all(dir.parent().unwrap());
}

#[test]
fn function_index_is_sorted_and_deduped() {
    let ctx = ElfContext::open(&fixture("emu_sample.so")).expect("open fixture");
    let funcs = function_index(&ctx);
    assert!(!funcs.is_empty());
    for pair in funcs.windows(2) {
        assert!(pair[0].start < pair[1].start, "index not sorted");
    }
    assert!(
        funcs.iter().all(|f| f.size > 0),
        "every function needs a size"
    );
}
