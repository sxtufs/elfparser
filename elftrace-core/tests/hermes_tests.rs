//! Hermes through droidsaw-hermes: bundle identity, the round trip that must
//! be byte-identical, and per-function disassembly.
//!
//! `sample.hbc` is hermesc 0.11 output for a six-line script (two closures
//! called from the global function), so the counts below are fixed.

use elftrace::hermes;

fn fixture() -> Vec<u8> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/sample.hbc");
    std::fs::read(path).expect("fixture is committed")
}

#[test]
fn counts_match_the_hbc_header() {
    let summary = hermes::summarize(&fixture()).expect("parses");
    assert_eq!(summary.version, 84);
    assert_eq!(summary.functions, 3);
    assert_eq!(summary.strings, 6);
    assert_eq!(summary.unrecognized_functions, 0);
    assert_eq!(summary.size, 515);
    assert!(summary.emit_error.is_none(), "{:?}", summary.emit_error);
    assert!(
        summary.roundtrip_identical,
        "preservation emit must be lossless"
    );
    assert!(summary.differing_bytes.is_none());
}

#[test]
fn detects_the_hbc_magic() {
    assert!(hermes::is_hermes(&fixture()));
    assert!(!hermes::is_hermes(b"\x7fELF\x02\x01\x01\x00"));
    assert!(!hermes::is_hermes(b""));
}

#[test]
fn lists_functions_with_bodies() {
    let functions = hermes::functions(&fixture(), None, 100).expect("parses");
    let names: Vec<&str> = functions.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["global", "add", "greet"]);
    for function in &functions {
        assert!(function.size > 0, "{function:?}");
        assert!(!function.unrecognized, "{function:?}");
    }
    let add = &functions[1];
    assert_eq!(add.params, 3, "two parameters plus the function itself");
    assert_eq!(add.size, 12);
}

#[test]
fn filters_by_name_case_insensitively() {
    let filtered = hermes::functions(&fixture(), Some("GRE"), 100).expect("parses");
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].name, "greet");

    let limited = hermes::functions(&fixture(), None, 2).expect("parses");
    assert_eq!(limited.len(), 2);
}

#[test]
fn disassembles_a_function() {
    let listing = hermes::disassemble(&fixture(), 0).expect("decodes");
    assert!(listing.starts_with("// function 0 global"), "{listing}");
    assert!(listing.contains("CreateClosure"), "{listing}");
    assert!(listing.contains("  Ret r0"), "{listing}");
}

#[test]
fn refuses_what_it_cannot_read() {
    assert!(hermes::summarize(b"not a bundle").is_err());
    assert!(hermes::disassemble(&fixture(), 99).is_err());
    assert!(hermes::functions(&fixture(), None, 1).is_ok());
}
