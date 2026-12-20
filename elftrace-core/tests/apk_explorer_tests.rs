//! APK explorer Phase 1: central-directory listing with CRC/sizes, member
//! extraction, and binary AXML rendering with `resources.arsc` resolution.

use elftrace::apk;

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        crc ^= *byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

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

    fn add(&mut self, name: &str, data: &[u8]) {
        let offset = self.body.len() as u32;
        let crc = crc32(data);
        let mut local = Vec::new();
        local.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        local.extend_from_slice(&20u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&0u32.to_le_bytes());
        local.extend_from_slice(&crc.to_le_bytes());
        local.extend_from_slice(&(data.len() as u32).to_le_bytes());
        local.extend_from_slice(&(data.len() as u32).to_le_bytes());
        local.extend_from_slice(&(name.len() as u16).to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(name.as_bytes());
        local.extend_from_slice(data);
        self.body.extend(local);

        self.central
            .extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        self.central.extend_from_slice(&20u16.to_le_bytes());
        self.central.extend_from_slice(&20u16.to_le_bytes());
        self.central.extend_from_slice(&0u16.to_le_bytes());
        self.central.extend_from_slice(&0u16.to_le_bytes());
        self.central.extend_from_slice(&0u32.to_le_bytes());
        self.central.extend_from_slice(&crc.to_le_bytes());
        self.central
            .extend_from_slice(&(data.len() as u32).to_le_bytes());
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
        let cd_size = out.len() as u32 - start;
        out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&start.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }
}

const STR: u8 = 0x03;
const REF: u8 = 0x01;
const INT: u8 = 0x10;
const BOOL: u8 = 0x12;

struct AxmlBuilder {
    values: Vec<String>,
}

impl AxmlBuilder {
    fn new() -> Self {
        Self { values: Vec::new() }
    }

    fn index(&mut self, value: &str) -> u32 {
        if let Some(pos) = self.values.iter().position(|v| v == value) {
            return pos as u32;
        }
        self.values.push(value.to_string());
        (self.values.len() - 1) as u32
    }

    fn attr_ns(&mut self, ns: Option<&str>, name: &str, ty: u8, data: u32) -> Vec<u8> {
        let name = self.index(name);
        let ns = ns.map(|uri| self.index(uri)).unwrap_or(u32::MAX);
        let mut out = Vec::new();
        out.extend_from_slice(&ns.to_le_bytes());
        out.extend_from_slice(&name.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.push(0);
        out.push(ty);
        out.extend_from_slice(&data.to_le_bytes());
        out
    }

    fn start(&mut self, name: &str, attributes: Vec<Vec<u8>>) -> Vec<u8> {
        let name = self.index(name);
        let mut out = Vec::new();
        out.extend_from_slice(&0x0102u16.to_le_bytes());
        out.extend_from_slice(&16u16.to_le_bytes());
        out.extend_from_slice(&((36 + attributes.len() * 20) as u32).to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&name.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&(attributes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        for attribute in attributes {
            out.extend_from_slice(&attribute);
        }
        out
    }

    fn end(&mut self, name: &str) -> Vec<u8> {
        let name = self.index(name);
        let mut out = Vec::new();
        out.extend_from_slice(&0x0103u16.to_le_bytes());
        out.extend_from_slice(&16u16.to_le_bytes());
        out.extend_from_slice(&24u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&name.to_le_bytes());
        out
    }

    fn finish(self, body: Vec<u8>) -> Vec<u8> {
        let mut data = Vec::new();
        let mut offsets = Vec::new();
        for value in &self.values {
            offsets.push(data.len() as u32);
            let bytes = value.as_bytes();
            data.push(bytes.len() as u8);
            data.push(bytes.len() as u8);
            data.extend_from_slice(bytes);
            data.push(0);
        }
        let header = 28usize;
        let strings_start = header + offsets.len() * 4;
        let mut pool = Vec::new();
        pool.extend_from_slice(&0x0001u16.to_le_bytes());
        pool.extend_from_slice(&(header as u16).to_le_bytes());
        pool.extend_from_slice(&((strings_start + data.len()) as u32).to_le_bytes());
        pool.extend_from_slice(&(offsets.len() as u32).to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes());
        pool.extend_from_slice(&0x100u32.to_le_bytes());
        pool.extend_from_slice(&(strings_start as u32).to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes());
        for offset in offsets {
            pool.extend_from_slice(&offset.to_le_bytes());
        }
        pool.extend_from_slice(&data);
        let size = (8 + pool.len() + body.len()) as u32;
        let mut out = Vec::new();
        out.extend_from_slice(&0x0003u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&pool);
        out.extend_from_slice(&body);
        out
    }
}

fn manifest_bytes() -> Vec<u8> {
    let android_ns = "http://schemas.android.com/apk/res/android";
    let mut b = AxmlBuilder::new();
    let mut body = Vec::new();
    let package = b.index("com.example.app");
    let package_attr = b.attr_ns(None, "package", STR, package);
    body.extend(b.start("manifest", vec![package_attr]));
    let label_ref = b.attr_ns(Some(android_ns), "label", REF, 0x7f01_0000);
    let debuggable = b.attr_ns(Some(android_ns), "debuggable", BOOL, 1);
    let version = b.attr_ns(Some(android_ns), "versionCode", INT, 7);
    body.extend(b.start("application", vec![label_ref, debuggable, version]));
    body.extend(b.end("application"));
    body.extend(b.end("manifest"));
    b.finish(body)
}

fn string_pool(strings: &[&str]) -> Vec<u8> {
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    for text in strings {
        offsets.push(data.len() as u32);
        let units: Vec<u16> = text.encode_utf16().collect();
        data.extend_from_slice(&(units.len() as u16).to_le_bytes());
        for unit in units {
            data.extend_from_slice(&unit.to_le_bytes());
        }
        while data.len() % 4 != 0 {
            data.push(0);
        }
    }
    let header = 28usize;
    let strings_start = header + offsets.len() * 4;
    let mut out = Vec::new();
    out.extend_from_slice(&0x0001u16.to_le_bytes());
    out.extend_from_slice(&(header as u16).to_le_bytes());
    out.extend_from_slice(&((strings_start + data.len()) as u32).to_le_bytes());
    out.extend_from_slice(&(offsets.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(strings_start as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    for offset in offsets {
        out.extend_from_slice(&offset.to_le_bytes());
    }
    out.extend_from_slice(&data);
    out
}

fn resources_arsc(label: &str) -> Vec<u8> {
    let pool = string_pool(&[label]);
    let entry = {
        let mut out = Vec::new();
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.push(0);
        out.push(STR);
        out.extend_from_slice(&0u32.to_le_bytes());
        out
    };
    let mut type_chunk = Vec::new();
    let header = 20 + 28;
    let entries_start = header + 4;
    type_chunk.extend_from_slice(&0x0201u16.to_le_bytes());
    type_chunk.extend_from_slice(&(header as u16).to_le_bytes());
    type_chunk.extend_from_slice(&((entries_start + entry.len()) as u32).to_le_bytes());
    type_chunk.push(0x01);
    type_chunk.push(0);
    type_chunk.extend_from_slice(&0u16.to_le_bytes());
    type_chunk.extend_from_slice(&1u32.to_le_bytes());
    type_chunk.extend_from_slice(&(entries_start as u32).to_le_bytes());
    type_chunk.extend_from_slice(&28u32.to_le_bytes());
    type_chunk.extend_from_slice(&[0u8; 24]);
    type_chunk.extend_from_slice(&0u32.to_le_bytes());
    type_chunk.extend_from_slice(&entry);

    let header = 288usize;
    let mut pkg = Vec::new();
    pkg.extend_from_slice(&0x0200u16.to_le_bytes());
    pkg.extend_from_slice(&(header as u16).to_le_bytes());
    pkg.extend_from_slice(&((header + type_chunk.len()) as u32).to_le_bytes());
    pkg.extend_from_slice(&0x7fu32.to_le_bytes());
    let mut name = [0u8; 256];
    for (i, byte) in b"app".iter().enumerate() {
        name[i * 2] = *byte;
    }
    pkg.extend_from_slice(&name);
    pkg.extend_from_slice(&0u32.to_le_bytes());
    pkg.extend_from_slice(&0u32.to_le_bytes());
    pkg.extend_from_slice(&0u32.to_le_bytes());
    pkg.extend_from_slice(&0u32.to_le_bytes());
    pkg.extend_from_slice(&0u32.to_le_bytes());
    pkg.extend_from_slice(&type_chunk);

    let mut out = Vec::new();
    out.extend_from_slice(&0x0002u16.to_le_bytes());
    out.extend_from_slice(&12u16.to_le_bytes());
    out.extend_from_slice(&((12 + pool.len() + pkg.len()) as u32).to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&pool);
    out.extend_from_slice(&pkg);
    out
}

fn sample_apk() -> Vec<u8> {
    let mut zip = ZipBuilder::new();
    zip.add("AndroidManifest.xml", &manifest_bytes());
    zip.add("resources.arsc", &resources_arsc("Example"));
    zip.add("lib/arm64-v8a/libfoo.so", b"\x7fELFfake");
    zip.add("assets/index.android.bundle", b"fake-bundle");
    zip.add("assets/readme.txt", b"hello");
    zip.finish()
}

#[test]
fn lists_tree_and_extracts_entries() {
    let apk = sample_apk();
    let entries = apk::list_entries(&apk).expect("archive lists");
    let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "AndroidManifest.xml",
            "resources.arsc",
            "lib/arm64-v8a/libfoo.so",
            "assets/index.android.bundle",
            "assets/readme.txt",
        ]
    );
    let readme = entries
        .iter()
        .find(|e| e.path == "assets/readme.txt")
        .expect("readme listed");
    assert_eq!(readme.uncompressed_size, 5);
    assert_eq!(readme.compressed_size, 5);
    assert_eq!(readme.crc, crc32(b"hello"));

    assert_eq!(
        apk::extract_entry(&apk, "assets/readme.txt").expect("extract"),
        b"hello"
    );
    assert_eq!(
        apk::extract_entry(&apk, "lib/arm64-v8a/libfoo.so").expect("extract so"),
        b"\x7fELFfake"
    );
    assert!(apk::extract_entry(&apk, "missing.bin").is_err());
}

#[test]
fn decodes_binary_manifest_with_resolved_resources() {
    let apk = sample_apk();
    let xml = apk::decode_xml(&apk, "AndroidManifest.xml").expect("manifest decodes");
    assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"));
    assert!(xml.contains("xmlns:android=\"http://schemas.android.com/apk/res/android\""));
    assert!(xml.contains("<manifest "));
    assert!(xml.contains("package=\"com.example.app\""));
    assert!(xml.contains("<application"));
    assert!(xml.contains("android:label=\"Example\""));
    assert!(xml.contains("android:debuggable=\"true\""));
    assert!(xml.contains("android:versionCode=\"7\""));
    assert!(xml.contains("</manifest>"));

    let unresolved = elftrace::axml::to_xml(&manifest_bytes()).expect("raw axml decodes");
    assert!(unresolved.contains("android:label=\"@0x7f010000\""));

    let plain = apk::decode_xml(&apk, "assets/readme.txt").expect("text passes through");
    assert_eq!(plain, "hello");
}
