//! Binary AndroidManifest.xml: string pools, typed attributes, the manifest
//! facts built from them, and hostile counts that must not be trusted.

use elftrace::{axml, manifest};

const STR: u8 = 0x03;
const INT: u8 = 0x10;
const BOOL: u8 = 0x12;

struct Builder {
    values: Vec<String>,
    utf16: bool,
}

impl Builder {
    fn new() -> Self {
        Builder {
            values: Vec::new(),
            utf16: false,
        }
    }

    fn index(&mut self, value: &str) -> u32 {
        if let Some(position) = self.values.iter().position(|v| v == value) {
            return position as u32;
        }
        self.values.push(value.to_string());
        (self.values.len() - 1) as u32
    }

    fn text(&mut self, value: &str) -> u32 {
        self.index(value)
    }

    fn attr(&mut self, name: &str, ty: u8, data: u32) -> Vec<u8> {
        let name = self.index(name);
        let mut out = Vec::new();
        out.extend_from_slice(&u32::MAX.to_le_bytes());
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
        let size = 36 + attributes.len() * 20;
        out.extend_from_slice(&(size as u32).to_le_bytes());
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

    fn pool(&self) -> Vec<u8> {
        let mut data = Vec::new();
        let mut offsets = Vec::new();
        for value in &self.values {
            offsets.push(data.len() as u32);
            if self.utf16 {
                let units: Vec<u16> = value.encode_utf16().collect();
                data.extend_from_slice(&(units.len() as u16).to_le_bytes());
                for unit in units {
                    data.extend_from_slice(&unit.to_le_bytes());
                }
                data.extend_from_slice(&0u16.to_le_bytes());
            } else {
                let bytes = value.as_bytes();
                data.push(bytes.len() as u8);
                data.push(bytes.len() as u8);
                data.extend_from_slice(bytes);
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
        out.extend_from_slice(&(if self.utf16 { 0u32 } else { 0x100u32 }).to_le_bytes());
        out.extend_from_slice(&(strings_start as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        for offset in offsets {
            out.extend_from_slice(&offset.to_le_bytes());
        }
        out.extend_from_slice(&data);
        out
    }

    fn finish(self, body: Vec<u8>) -> Vec<u8> {
        let pool = self.pool();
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

fn sample_manifest() -> Vec<u8> {
    let mut builder = Builder::new();
    let mut body = Vec::new();

    let package = builder.text("com.example.app");
    let version_name = builder.text("1.2.3");
    let label = builder.text("Example");
    let manifest_attrs = vec![
        builder.attr("package", STR, package),
        builder.attr("versionCode", INT, 7),
        builder.attr("versionName", STR, version_name),
    ];
    body.extend(builder.start("manifest", manifest_attrs));

    let sdk_attrs = vec![
        builder.attr("minSdkVersion", INT, 21),
        builder.attr("targetSdkVersion", INT, 33),
    ];
    body.extend(builder.start("uses-sdk", sdk_attrs));
    body.extend(builder.end("uses-sdk"));

    for permission in ["android.permission.INTERNET", "android.permission.CAMERA"] {
        let name = builder.text(permission);
        let attrs = vec![builder.attr("name", STR, name)];
        body.extend(builder.start("uses-permission", attrs));
        body.extend(builder.end("uses-permission"));
    }

    let application_attrs = vec![
        builder.attr("label", STR, label),
        builder.attr("extractNativeLibs", BOOL, 1),
        builder.attr("debuggable", BOOL, 0),
    ];
    body.extend(builder.start("application", application_attrs));

    let activity = builder.text(".MainActivity");
    let activity_attrs = vec![
        builder.attr("name", STR, activity),
        builder.attr("exported", BOOL, 1),
    ];
    body.extend(builder.start("activity", activity_attrs));
    body.extend(builder.start("intent-filter", Vec::new()));
    let action = builder.text("android.intent.action.MAIN");
    let action_attrs = vec![builder.attr("name", STR, action)];
    body.extend(builder.start("action", action_attrs));
    body.extend(builder.end("action"));
    let category = builder.text("android.intent.category.LAUNCHER");
    let category_attrs = vec![builder.attr("name", STR, category)];
    body.extend(builder.start("category", category_attrs));
    body.extend(builder.end("category"));
    body.extend(builder.end("intent-filter"));
    body.extend(builder.end("activity"));

    let library = builder.text("libfoo.so");
    let library_attrs = vec![builder.attr("name", STR, library)];
    body.extend(builder.start("uses-native-library", library_attrs));
    body.extend(builder.end("uses-native-library"));

    body.extend(builder.end("application"));
    body.extend(builder.end("manifest"));
    builder.finish(body)
}

#[test]
fn reads_the_manifest_facts() {
    let bytes = sample_manifest();
    let facts = manifest::parse(&bytes).expect("manifest parses");
    assert_eq!(facts.package.as_deref(), Some("com.example.app"));
    assert_eq!(facts.version_name.as_deref(), Some("1.2.3"));
    assert_eq!(facts.version_code, Some(7));
    assert_eq!(facts.min_sdk, Some(21));
    assert_eq!(facts.target_sdk, Some(33));
    assert_eq!(facts.label.as_deref(), Some("Example"));
    assert_eq!(facts.debuggable, Some(false));
    assert_eq!(facts.extract_native_libs, Some(true));
    assert_eq!(
        facts.permissions,
        vec!["android.permission.CAMERA", "android.permission.INTERNET"]
    );
    assert_eq!(facts.activities, vec!["com.example.app.MainActivity"]);
    assert_eq!(
        facts.launcher.as_deref(),
        Some("com.example.app.MainActivity")
    );
    assert_eq!(facts.shared_libraries, vec!["libfoo.so"]);
    assert!(facts.services.is_empty());
}

#[test]
fn reads_a_utf16_string_pool() {
    let mut builder = Builder::new();
    builder.utf16 = true;
    let package = builder.text("com.example.utf16");
    let attrs = vec![builder.attr("package", STR, package)];
    let mut body = builder.start("manifest", attrs);
    body.extend(builder.end("manifest"));
    let bytes = builder.finish(body);
    let root = axml::parse(&bytes).expect("binary XML parses");
    assert_eq!(root.name, "manifest");
    assert_eq!(root.text("package").as_deref(), Some("com.example.utf16"));
}

#[test]
fn hostile_counts_stay_inside_the_buffer() {
    assert!(axml::parse(&[]).is_err());
    assert!(axml::parse(b"\x03\x00\x08\x00").is_err());
    assert!(axml::parse(b"not binary xml at all").is_err());

    let mut bytes = sample_manifest();
    // String pool count (doc header 8 + pool header 8) claims 4 billion strings.
    bytes[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(manifest::parse(&bytes).is_ok());

    // A truncated document must error or stop, never panic.
    let mut bytes = sample_manifest();
    bytes.truncate(bytes.len() / 2);
    let _ = manifest::parse(&bytes);
}

#[test]
fn typed_values_decode_to_text() {
    let mut builder = Builder::new();
    let attrs = vec![
        builder.attr("versionCode", INT, 42),
        builder.attr("debuggable", BOOL, 1),
    ];
    let mut body = builder.start("manifest", attrs);
    body.extend(builder.end("manifest"));
    let root = axml::parse(&builder.finish(body)).unwrap();
    assert_eq!(root.text("versionCode").as_deref(), Some("42"));
    assert_eq!(root.boolean("debuggable"), Some(true));
}
