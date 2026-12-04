//! Cross-layer link over a real zip: DEX native declarations against the
//! `Java_*` exports and `RegisterNatives` tables in a shipped `.so`.

use elftrace::link;

/// Minimal zip writer: stored entries only, which is all `apk::open` needs.
fn zip_of(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut body = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = body.len() as u32;
        let name_len = name.len() as u16;
        body.extend_from_slice(&0x04034b50u32.to_le_bytes());
        body.extend_from_slice(&20u16.to_le_bytes()); // version needed
        body.extend_from_slice(&0u16.to_le_bytes()); // flags
        body.extend_from_slice(&0u16.to_le_bytes()); // stored
        body.extend_from_slice(&0u16.to_le_bytes()); // mod time
        body.extend_from_slice(&0u16.to_le_bytes()); // mod date
        body.extend_from_slice(&0u32.to_le_bytes()); // crc32 (unchecked)
        body.extend_from_slice(&(data.len() as u32).to_le_bytes());
        body.extend_from_slice(&(data.len() as u32).to_le_bytes());
        body.extend_from_slice(&name_len.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes()); // extra len
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(data);

        central.extend_from_slice(&0x02014b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = body.len() as u32;
    let cd_size = central.len() as u32;
    body.extend_from_slice(&central);
    body.extend_from_slice(&0x06054b50u32.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    body.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    body.extend_from_slice(&cd_size.to_le_bytes());
    body.extend_from_slice(&cd_offset.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body
}

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("tests/fixtures/{name}");
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn sample_apk() -> Vec<u8> {
    zip_of(&[
        ("classes.dex", fixture("sample.dex")),
        ("lib/arm64-v8a/libjni_sample.so", fixture("jni_sample.so")),
    ])
}

#[test]
fn links_reports_the_abi_and_the_exports_it_found() {
    let report = link::links(&sample_apk()).expect("apk links");
    assert_eq!(report.abis, vec!["arm64-v8a".to_string()]);
    assert_eq!(report.dex_files, 1);
    assert!(report.errors.is_empty(), "errors: {:?}", report.errors);
    assert_eq!(report.resolved + report.unresolved, report.declared);
}

#[test]
fn an_export_the_dex_does_not_declare_is_reported() {
    let report = link::links(&sample_apk()).expect("apk links");
    // jni_sample.so exports Java_elftrace_probe_* and sample.dex declares no
    // native methods, so every export is undeclared.
    assert!(!report.undeclared_exports.is_empty());
    assert!(report
        .undeclared_exports
        .iter()
        .any(|e| e.symbol == "Java_elftrace_probe_abort" && e.abi == "arm64-v8a"));
    assert!(report
        .undeclared_exports
        .iter()
        .all(|e| e.address != 0));
}

#[test]
fn native_methods_of_the_dex_fixture_are_reported_honestly() {
    let declared = link::native_methods(&fixture("sample.dex")).expect("dex parses");
    // sample.dex carries no native methods; the count must not be invented.
    assert!(declared.is_empty(), "declared: {declared:?}");
}

#[test]
fn a_non_zip_buffer_is_an_error_not_a_panic() {
    assert!(link::links(b"not an apk").is_err());
}
