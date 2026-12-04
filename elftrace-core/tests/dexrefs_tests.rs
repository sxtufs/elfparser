//! Whole-package DEX cross-references: callers, callees, literal loads, type
//! references and field access, over the real fixture DEX.

use elftrace::apk;
use elftrace::dex;
use elftrace::dexrefs::{self, Index};
use std::path::Path;

fn fixture() -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sample.dex");
    std::fs::read(path).expect("sample.dex fixture")
}

fn index() -> (droidsaw_dex::parser::DexFile, Vec<u8>) {
    let bytes = fixture();
    let parsed = dex::parse(&bytes).expect("fixture parses");
    (parsed, bytes)
}

/// A minimal stored-only zip, enough for `apk::open` to accept it.
fn zip_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = body.len() as u32;
        let mut local = Vec::new();
        local.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        local.extend_from_slice(&20u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&0u32.to_le_bytes());
        local.extend_from_slice(&0u32.to_le_bytes());
        local.extend_from_slice(&(data.len() as u32).to_le_bytes());
        local.extend_from_slice(&(data.len() as u32).to_le_bytes());
        local.extend_from_slice(&(name.len() as u16).to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(name.as_bytes());
        local.extend_from_slice(data);
        body.extend(local);

        central.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let start = body.len() as u32;
    let mut out = body;
    let count = entries.len() as u16;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn callers_are_found_by_method_name_and_a_dotted_class() {
    let (dex, bytes) = index();
    let index = Index::from_dexes(&[(&dex, bytes.as_slice())]);
    let report = index
        .query(
            "method",
            "<init>",
            "io.elftrace.app.ui.WindowLayout",
            "callers",
            100,
        )
        .expect("query");

    assert!(
        report
            .matched_keys
            .contains(&"Lio/elftrace/app/ui/WindowLayout;-><init>(IIZ)V".to_string()),
        "dotted class names resolve to descriptors: {:?}",
        report.matched_keys
    );
    assert_eq!(report.total, 3, "three constructors call the real one");
    assert_eq!(report.returned, 3);
    assert!(!report.truncated);
    assert!(report.hits.iter().all(|hit| hit.calls.is_none()));
}

#[test]
fn callees_carry_how_often_each_is_called() {
    let (dex, bytes) = index();
    let index = Index::from_dexes(&[(&dex, bytes.as_slice())]);
    let report = index
        .query(
            "method",
            "<init>",
            "Lio/elftrace/app/ui/WindowLayout;",
            "callees",
            100,
        )
        .expect("query");

    assert!(report.total > 0, "the constructor calls something");
    assert!(
        report.hits.iter().all(|hit| hit.calls.is_some()),
        "every callee reports its call count"
    );
    assert!(
        report
            .hits
            .iter()
            .all(|hit| hit.class != "Lio/elftrace/app/ui/WindowLayout;" || hit.method != "<init>"),
        "a callee list never contains the caller itself"
    );
}

#[test]
fn a_literal_is_found_exactly_then_by_prefix() {
    let (dex, bytes) = index();
    let index = Index::from_dexes(&[(&dex, bytes.as_slice())]);

    let exact = index
        .query("string", "WindowLayout(widthDp=", "", "loads", 100)
        .expect("query");
    assert_eq!(
        exact.matched_keys,
        vec!["WindowLayout(widthDp=".to_string()]
    );
    assert_eq!(exact.total, 1);

    let prefix = index
        .query("string", "WindowLayout(", "", "loads", 100)
        .expect("query");
    assert!(
        prefix
            .matched_keys
            .contains(&"WindowLayout(widthDp=".to_string()),
        "prefix matching finds the longer literal: {:?}",
        prefix.matched_keys
    );
    assert!(prefix.total >= 1);

    let missing = index
        .query("string", "no-such-literal", "", "loads", 100)
        .expect("query");
    assert_eq!(missing.matched, 0);
    assert!(
        missing.note.is_some(),
        "a miss says so instead of looking empty"
    );
}

#[test]
fn type_references_accept_a_dotted_name() {
    let (dex, bytes) = index();
    let index = Index::from_dexes(&[(&dex, bytes.as_slice())]);
    let report = index
        .query("type", "io.elftrace.app.ui.WindowLayout", "", "refs", 100)
        .expect("query");
    assert_eq!(
        report.matched_keys,
        vec!["Lio/elftrace/app/ui/WindowLayout;".to_string()]
    );
    assert_eq!(report.total, 4);
}

#[test]
fn field_readers_and_writers_are_separate() {
    let (dex, bytes) = index();
    let index = Index::from_dexes(&[(&dex, bytes.as_slice())]);

    let readers = index
        .query(
            "field",
            "heightDp",
            "Lio/elftrace/app/ui/WindowLayout;",
            "readers",
            100,
        )
        .expect("query");
    assert_eq!(readers.total, 7);

    let writers = index
        .query(
            "field",
            "heightDp",
            "Lio/elftrace/app/ui/WindowLayout;",
            "writers",
            100,
        )
        .expect("query");
    assert_eq!(writers.total, 1, "the constructor is the only writer");
    assert_ne!(
        writers.hits, readers.hits,
        "readers and writers are different relation maps"
    );
}

#[test]
fn a_missing_method_is_a_note_not_an_error() {
    let (dex, bytes) = index();
    let index = Index::from_dexes(&[(&dex, bytes.as_slice())]);
    let report = index
        .query("method", "definitelyNotHere", "", "", 100)
        .expect("a miss is not an error");
    assert_eq!(report.matched, 0);
    assert!(report.hits.is_empty());
    assert!(report.note.expect("note").contains("definitelyNotHere"));
}

#[test]
fn a_bad_kind_mode_or_empty_target_is_an_error() {
    let (dex, bytes) = index();
    let index = Index::from_dexes(&[(&dex, bytes.as_slice())]);
    assert!(index.query("banana", "x", "", "", 10).is_err());
    assert!(index.query("method", "x", "", "loads", 10).is_err());
    assert!(index.query("string", "x", "", "callers", 10).is_err());
    assert!(index.query("method", "  ", "", "", 10).is_err());
}

#[test]
fn a_limit_truncates_and_says_so() {
    let (dex, bytes) = index();
    let index = Index::from_dexes(&[(&dex, bytes.as_slice())]);
    let report = index
        .query("method", "<init>", "", "callers", 1)
        .expect("query");
    assert!(report.total > 1);
    assert_eq!(report.returned, 1);
    assert!(report.truncated);
}

#[test]
fn a_package_indexes_its_dex_files_and_reports_skips() {
    let bytes = fixture();
    let apk_bytes = zip_with(&[
        ("classes.dex", bytes.as_slice()),
        ("classes2.dex", b"not a dex at all"),
    ]);
    let package = apk::open("fixture.apk", &apk_bytes).expect("opens the zip");
    let index = Index::build(&package, &apk_bytes);

    assert_eq!(index_query_dex_files(&index), 1);
    let report = dexrefs::query(
        &package,
        &apk_bytes,
        "type",
        "Lio/elftrace/app/ui/WindowLayout;",
        "",
        "refs",
        10,
    )
    .expect("query");
    assert_eq!(report.methods_indexed, 37);
    assert_eq!(report.dex_files, 1);
    assert!(
        report
            .skipped
            .iter()
            .any(|skip| skip.contains("classes2.dex")),
        "the damaged dex is named: {:?}",
        report.skipped
    );
    assert_eq!(report.total, 4);
}

fn index_query_dex_files(index: &Index) -> usize {
    index
        .query("method", "<init>", "", "", 1)
        .expect("query")
        .dex_files
}
