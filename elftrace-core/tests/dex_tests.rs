//! DEX through droidsaw-dex: identity counts, class index and the
//! preservation-mode round trip that must be byte-identical.

use elftrace::dex;

fn fixture() -> Vec<u8> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/sample.dex");
    std::fs::read(path).expect("fixture is committed")
}

#[test]
fn counts_match_the_dex_header() {
    let summary = dex::summarize(&fixture()).expect("parses");
    assert_eq!(summary.version.as_deref(), Some("037"));
    assert_eq!(summary.classes, 3);
    assert_eq!(summary.methods, 37);
    assert_eq!(summary.strings, 124);
    assert!(summary.emit_error.is_none(), "{:?}", summary.emit_error);
    assert!(
        summary.roundtrip_identical,
        "preservation emit must be lossless"
    );
    assert!(summary.differing_bytes.is_none());
}

#[test]
fn lists_classes_with_method_counts() {
    let classes = dex::classes(&fixture(), None, 100).expect("parses");
    assert_eq!(classes.len(), 3);
    for class in &classes {
        assert!(class.descriptor.starts_with('L'), "{class:?}");
    }
    let methods: usize = classes.iter().map(|c| c.methods).sum();
    assert!(
        methods > 0 && methods <= 37,
        "unexpected method total {methods}"
    );

    let filtered = dex::classes(&fixture(), Some("windowlayout"), 100).expect("parses");
    assert!(!filtered.is_empty(), "expected a WindowLayout class");
    assert!(filtered
        .iter()
        .all(|c| c.descriptor.to_lowercase().contains("windowlayout")));
}

#[test]
fn lists_methods_of_a_class() {
    let methods = dex::methods(&fixture(), "Lio/elftrace/app/ui/WindowLayout;").expect("parses");
    assert_eq!(methods.len(), 14);
    assert!(methods.iter().any(|m| m.name == "<init>"));
    assert!(methods.iter().all(|m| !m.return_type.is_empty()));
    assert!(dex::methods(&fixture(), "Lcom/example/Missing;").is_err());
}

#[test]
fn decompiles_one_class() {
    let source = dex::decompile(&fixture(), "Lio/elftrace/app/ui/WindowLayout;").expect("parses");
    assert!(
        source.contains("WindowLayout"),
        "unexpected output: {source}"
    );
    assert!(source.contains("data class"), "unexpected output: {source}");

    let companion =
        dex::decompile(&fixture(), "Lio/elftrace/app/ui/WindowLayout$Companion;").expect("parses");
    assert!(companion.contains("Companion"));
    assert!(companion.contains("class"));
    assert!(dex::decompile(&fixture(), "Lcom/example/Missing;").is_err());
}

#[test]
fn a_corrupted_dex_is_an_error_not_a_panic() {
    let mut bytes = fixture();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0xff;
    assert!(dex::summarize(&bytes).is_err());
    assert!(dex::classes(&bytes, None, 10).is_err());
}
