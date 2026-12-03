//! APK/zip reader: central-directory listing, stored and deflated entries,
//! ABI selection and hostile-input limits.

use elftrace::apk;
use std::io::Write;

struct ZipBuilder {
    body: Vec<u8>,
    central: Vec<u8>,
    count: u16,
}

impl ZipBuilder {
    fn new() -> Self {
        Self {
            body: Vec::new(),
            central: Vec::new(),
            count: 0,
        }
    }

    fn add(&mut self, name: &str, data: &[u8], deflate: bool) {
        let offset = self.body.len() as u32;
        let stored = if deflate {
            let mut encoder =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(data).unwrap();
            encoder.finish().unwrap()
        } else {
            data.to_vec()
        };
        let method: u16 = if deflate { 8 } else { 0 };
        let mut local = Vec::new();
        local.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        local.extend_from_slice(&20u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&method.to_le_bytes());
        local.extend_from_slice(&0u32.to_le_bytes());
        local.extend_from_slice(&0u32.to_le_bytes());
        local.extend_from_slice(&(stored.len() as u32).to_le_bytes());
        local.extend_from_slice(&(data.len() as u32).to_le_bytes());
        local.extend_from_slice(&(name.len() as u16).to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(name.as_bytes());
        local.extend_from_slice(&stored);
        self.body.extend(local);

        self.central
            .extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        self.central.extend_from_slice(&20u16.to_le_bytes());
        self.central.extend_from_slice(&20u16.to_le_bytes());
        self.central.extend_from_slice(&0u16.to_le_bytes());
        self.central.extend_from_slice(&method.to_le_bytes());
        self.central.extend_from_slice(&0u32.to_le_bytes());
        self.central.extend_from_slice(&0u32.to_le_bytes());
        self.central
            .extend_from_slice(&(stored.len() as u32).to_le_bytes());
        self.central
            .extend_from_slice(&(data.len() as u32).to_le_bytes());
        self.central
            .extend_from_slice(&(name.len() as u16).to_le_bytes());
        self.central.extend_from_slice(&0u16.to_le_bytes());
        self.central.extend_from_slice(&0u16.to_le_bytes());
        self.central.extend_from_slice(&0u16.to_le_bytes());
        self.central.extend_from_slice(&0u16.to_le_bytes());
        self.central.extend_from_slice(&0u32.to_le_bytes());
        self.central.extend_from_slice(&offset.to_le_bytes());
        self.central.extend_from_slice(name.as_bytes());
        self.count += 1;
    }

    fn finish(self) -> Vec<u8> {
        let start = self.body.len() as u32;
        let mut out = self.body;
        out.extend_from_slice(&self.central);
        out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(&(self.central.len() as u32).to_le_bytes());
        out.extend_from_slice(&start.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }
}

fn sample() -> Vec<u8> {
    let mut zip = ZipBuilder::new();
    zip.add("lib/arm64-v8a/libnative.so", b"\x7fELF arm64 payload", true);
    zip.add("lib/armeabi-v7a/libnative.so", b"\x7fELF arm32", true);
    zip.add("classes.dex", b"dex\n035\0", false);
    zip.add("res/layout/main.xml", b"<xml/>", false);
    zip.finish()
}

#[test]
fn lists_native_libraries_and_dex_entries() {
    let bytes = sample();
    let package = apk::open("app.apk", &bytes).expect("zip parses");
    assert_eq!(package.libraries, 2);
    assert_eq!(package.dex_files, 1);
    assert_eq!(package.abis, vec!["arm64-v8a", "armeabi-v7a"]);
    assert_eq!(package.entries.len(), 4);
}

#[test]
fn extracts_stored_and_deflated_entries() {
    let bytes = sample();
    let package = apk::open("app.apk", &bytes).expect("zip parses");
    let native = apk::pick_library(&package, Some("armeabi-v7a"), None).expect("arm32 library");
    assert_eq!(native.name, "lib/armeabi-v7a/libnative.so");
    assert_eq!(apk::extract(&bytes, native).unwrap(), b"\x7fELF arm32");

    let dex = package
        .entries
        .iter()
        .find(|entry| entry.kind == "dex")
        .expect("dex entry");
    assert_eq!(apk::extract(&bytes, dex).unwrap(), b"dex\n035\0");
}

#[test]
fn picks_the_64_bit_library_by_default() {
    let bytes = sample();
    let package = apk::open("app.apk", &bytes).expect("zip parses");
    assert_eq!(package.abis[0], "arm64-v8a");
    let picked = apk::pick_library(&package, None, None).expect("a library");
    assert_eq!(picked.name, "lib/arm64-v8a/libnative.so");
}

#[test]
fn a_truncated_buffer_is_rejected_not_panicked() {
    let bytes = sample();
    assert!(apk::open("half.apk", &bytes[..bytes.len() / 2]).is_err());
    assert!(apk::open("empty.apk", &[]).is_err());
    assert!(apk::open("text.apk", b"not a zip at all, just some words").is_err());
}

#[test]
fn a_hostile_size_is_refused() {
    let bytes = sample();
    let package = apk::open("app.apk", &bytes).expect("zip parses");
    let mut entry = package.entries[0].clone();
    entry.size = apk::MAX_ENTRY + 1;
    let err = apk::extract(&bytes, &entry).expect_err("oversized entry must be refused");
    assert!(err.contains("limit"), "unexpected error: {err}");
}
