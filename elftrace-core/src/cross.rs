//! Cross-layer string reference: the literal constants a package's DEX files
//! carry, classified, and which of them the same package's native libraries
//! also hold.
//!
//! The match is exact whole-string equality against a library's own printable
//! string data — not a substring hit — so a reported shared string is one the
//! native code literally carries, not one that happens to share a prefix.

use std::collections::{BTreeMap, BTreeSet};

/// Shortest DEX string considered; below this nearly everything matches.
pub const MIN_STRING: usize = 6;

/// Native libraries read from one package, and how many string literals each
/// was scanned for.
const MAX_LIBRARIES: usize = 16;
/// Largest native library scanned in full; bigger ones are skipped.
const MAX_LIBRARY_BYTES: usize = 64 << 20;
/// Upper bound on DEX strings looked at, so a huge APK cannot stall the call.
const MAX_DEX_STRINGS: usize = 200_000;

/// A DEX string literal and the native libraries that also carry it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Shared {
    pub text: String,
    pub kind: String,
    pub native: Vec<String>,
}

/// The result of one cross-layer scan.
///
/// `shared` counts every matching literal in the whole package, so it stays
/// accurate when `limit` caps the returned rows; `truncated` says that it did.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Report {
    pub dex_strings: usize,
    pub native_strings: usize,
    pub shared: usize,
    pub returned: usize,
    pub truncated: bool,
    pub strings: Vec<Shared>,
}

/// What a literal looks like. This is a shape test on the text alone, so it
/// says nothing about whether the string is used.
pub fn classify(text: &str) -> &'static str {
    if text.starts_with("http://") || text.starts_with("https://") {
        "url"
    } else if text.parse::<std::net::Ipv4Addr>().is_ok() {
        "ipv4"
    } else if text.starts_with('L') && text.ends_with(';') && text.contains('/') {
        "class"
    } else if text.starts_with('/') && text.len() > 1 && !text.contains(char::is_whitespace) {
        "path"
    } else if looks_like_key(text) {
        "key"
    } else {
        "other"
    }
}

/// A hex or base64 blob long enough to be a key, a hash or a token.
fn looks_like_key(text: &str) -> bool {
    const BASE64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
    text.len() >= 20
        && text.is_ascii()
        && !text.contains(char::is_whitespace)
        && text.chars().all(|c| BASE64.contains(c))
}

/// The printable string literals of an ELF image, taken from its allocated
/// non-executable sections. A malformed image yields an empty set.
pub fn native_strings(elf: &[u8]) -> BTreeSet<String> {
    use object::{Object, ObjectSection};

    let mut out = BTreeSet::new();
    let Ok(file) = object::File::parse(elf) else {
        return out;
    };
    for section in file.sections() {
        let executable = match section.flags() {
            object::SectionFlags::Elf { sh_flags, .. } => sh_flags.0 & 0x4 != 0,
            _ => false,
        };
        if executable {
            continue;
        }
        let Ok(data) = section.data() else {
            continue;
        };
        scan(data, MIN_STRING, &mut out);
    }
    out
}

fn scan(data: &[u8], min: usize, out: &mut BTreeSet<String>) {
    let mut start = 0usize;
    for (index, byte) in data.iter().enumerate() {
        let printable = (0x20..0x7f).contains(byte) || *byte == b'\t';
        if printable {
            continue;
        }
        if index.saturating_sub(start) >= min {
            if let Ok(text) = std::str::from_utf8(&data[start..index]) {
                out.insert(text.to_string());
            }
        }
        start = index + 1;
    }
}

/// Compare DEX literals with the native libraries' own strings.
///
/// `dex` holds every literal across the package's DEX files; `native` maps a
/// library entry name to its string set. `search` is a case-insensitive
/// substring of the literal, `kinds` keeps only those shapes, and `limit` caps
/// the returned rows.
pub fn compare(
    dex: &BTreeSet<String>,
    native: &BTreeMap<String, BTreeSet<String>>,
    search: Option<&str>,
    kinds: Option<&[String]>,
    limit: usize,
) -> Report {
    let union: BTreeSet<&str> = native
        .values()
        .flat_map(|strings| strings.iter().map(String::as_str))
        .collect();
    let needle = search.map(|text| text.to_lowercase());
    let mut rows = Vec::new();
    let mut shared = 0usize;
    for text in dex {
        if text.len() < MIN_STRING {
            continue;
        }
        let kind = classify(text);
        if let Some(kinds) = kinds {
            if !kinds.iter().any(|wanted| wanted == kind) {
                continue;
            }
        }
        if let Some(needle) = &needle {
            if !text.to_lowercase().contains(needle.as_str()) {
                continue;
            }
        }
        let holders: Vec<String> = if union.contains(text.as_str()) {
            shared += 1;
            native
                .iter()
                .filter(|(_, strings)| strings.contains(text))
                .map(|(name, _)| name.clone())
                .collect()
        } else {
            Vec::new()
        };
        rows.push(Shared {
            text: text.clone(),
            kind: kind.to_string(),
            native: holders,
        });
    }
    rows.sort_by(|a, b| {
        b.native
            .len()
            .cmp(&a.native.len())
            .then_with(|| a.text.cmp(&b.text))
    });
    let matched = rows.len();
    rows.truncate(limit);
    Report {
        dex_strings: dex.len(),
        native_strings: union.len(),
        shared,
        returned: rows.len(),
        truncated: matched > rows.len(),
        strings: rows,
    }
}

/// Read every DEX string literal in a package buffer, capped so a hostile
/// package cannot make the call unbounded.
pub fn dex_strings(package: &crate::apk::Package, bytes: &[u8]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for entry in &package.entries {
        if entry.kind != "dex" {
            continue;
        }
        if out.len() >= MAX_DEX_STRINGS {
            break;
        }
        let Ok(data) = crate::apk::extract(bytes, entry) else {
            continue;
        };
        let Ok(dex) = crate::dex::parse(&data) else {
            continue;
        };
        for string in &dex.strings {
            out.insert(string.as_str_lossy().to_string());
            if out.len() >= MAX_DEX_STRINGS {
                break;
            }
        }
    }
    out
}

/// Native libraries of a package that could be read, keyed by member name.
pub fn native_sets(
    package: &crate::apk::Package,
    bytes: &[u8],
) -> BTreeMap<String, BTreeSet<String>> {
    let mut out = BTreeMap::new();
    for entry in &package.entries {
        if entry.kind != "native" {
            continue;
        }
        if out.len() >= MAX_LIBRARIES {
            break;
        }
        if entry.size as usize > MAX_LIBRARY_BYTES {
            continue;
        }
        let Ok(data) = crate::apk::extract(bytes, entry) else {
            continue;
        };
        out.insert(entry.name.clone(), native_strings(&data));
    }
    out
}
