//! Hermes through droidsaw-hermes: bundle identity, the round trip that must
//! be byte-identical, and per-function disassembly.
//!
//! `sample.hbc` is hermesc 0.11 output for a six-line script (two closures
//! called from the global function), so the counts below are fixed.

use elftrace::hermes;

fn fixture() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/sample.hbc"
    ))
    .expect("sample.hbc fixture")
}

#[test]
fn decompiles_javascript_from_bytecode() {
    let bytes = fixture();
    let summary = hermes::summarize(&bytes).expect("summarize");
    // The fixture is hermesc output, so every function has a trustworthy body
    // and the decompiler has to produce real JavaScript for all of them.
    let all = hermes::decompile_many(&bytes, None, summary.functions as usize, 0, true)
        .expect("decompile every function");
    assert_eq!(all.functions.len(), summary.functions as usize);
    assert_eq!(all.trustworthy, summary.functions);
    assert_eq!(all.total_functions, summary.functions);
    assert_eq!(all.matched, summary.functions as usize);
    for entry in &all.functions {
        let source = entry.source.as_deref().unwrap_or_else(|| {
            panic!(
                "function {} {} failed: {:?}",
                entry.index, entry.name, entry.error
            )
        });
        assert!(
            !source.trim().is_empty(),
            "function {} was empty",
            entry.index
        );
        assert!(
            source.contains('{') && source.contains('}'),
            "function {} is not a body: {source}",
            entry.index
        );
    }
    let joined = all
        .functions
        .iter()
        .filter_map(|entry| entry.source.as_deref())
        .collect::<Vec<_>>()
        .join("\n");
    // The fixture's global function calls add(2, 3); the call must survive as a
    // call expression rather than being flattened into something else.
    assert!(
        joined.contains("add(2, 3)"),
        "the add(2, 3) call did not survive: {joined}"
    );
}

#[test]
fn decompile_names_functions_and_rejects_out_of_range() {
    let bytes = fixture();
    let summary = hermes::summarize(&bytes).expect("summarize");
    let single = hermes::decompile(&bytes, 0, true).expect("decompile function 0");
    assert!(!single.trim().is_empty());
    assert_eq!(
        hermes::name_of(&bytes, 0).expect("name"),
        hermes::functions(&bytes, None, 1).expect("functions")[0].name
    );
    let error = hermes::decompile(&bytes, summary.functions as u32 + 7, true)
        .expect_err("out of range must fail");
    assert!(error.contains("out of range"), "{error}");
}

#[test]
fn decompile_filter_selects_by_name() {
    let bytes = fixture();
    let named = hermes::functions(&bytes, None, 10).expect("functions");
    let target = &named[1];
    let filtered =
        hermes::decompile_many(&bytes, Some(&target.name), 5, 0, true).expect("filtered");
    assert!(
        filtered
            .functions
            .iter()
            .any(|entry| entry.index == target.index),
        "filter '{}' missed function {}: {:?}",
        target.name,
        target.index,
        filtered
            .functions
            .iter()
            .map(|e| e.index)
            .collect::<Vec<_>>()
    );
    assert!(filtered.functions.len() <= 5);
    let none =
        hermes::decompile_many(&bytes, Some("no-such-symbol-xyz"), 5, 0, true).expect("no match");
    assert!(none.functions.is_empty());
}

#[test]
fn decompile_pages_without_repeating_or_dropping() {
    let bytes = fixture();
    let summary = hermes::summarize(&bytes).expect("summarize");
    let total = summary.functions as usize;
    let mut seen = Vec::new();
    let mut offset = 0;
    loop {
        let page = hermes::decompile_many(&bytes, None, 1, offset, true).expect("page");
        assert_eq!(page.matched, total, "every fixture function is reachable");
        assert_eq!(page.offset, offset);
        if page.functions.is_empty() {
            break;
        }
        seen.extend(page.functions.iter().map(|entry| entry.index));
        offset += page.functions.len();
    }
    assert_eq!(seen.len(), total, "paging lost functions: {seen:?}");
    let mut unique = seen.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), total, "paging repeated functions: {seen:?}");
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
