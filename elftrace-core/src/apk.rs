//! Read the entries of an APK (or any zip) without unpacking the whole file.
//!
//! An APK is a zip whose interesting members are the native libraries under
//! `lib/<abi>/` and the `classes*.dex` bytecode. The app already streams the
//! zip on the device; this module is the same door for an MCP client, plus
//! the entry extraction it needs.
//!
//! Only the central directory is trusted, and every offset and size is
//! checked against the buffer, because a hostile package can claim anything.

use std::io::Read;

/// Refuse a single entry bigger than this: an APK that inflates to gigabytes
/// from a few kilobytes is a decompression bomb, not a library.
pub const MAX_ENTRY: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, serde::Serialize)]
pub struct Entry {
    pub name: String,
    pub size: u64,
    pub compressed_size: u64,
    /// `stored` or `deflate`.
    pub method: &'static str,
    /// What the entry is for: `native`, `dex` or `other`.
    pub kind: &'static str,
    #[serde(skip)]
    local_offset: usize,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Package {
    pub path: String,
    pub entries: Vec<Entry>,
    pub libraries: usize,
    pub dex_files: usize,
    /// ABI folders present, most specific first (`arm64-v8a`, `armeabi-v7a`, ...).
    pub abis: Vec<String>,
}

fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    let slice = bytes.get(at..at + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Find the end-of-central-directory record by scanning backwards for its
/// signature; a comment of up to 64 KiB may follow it.
fn eocd(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 22 {
        return None;
    }
    let start = bytes.len().saturating_sub(22 + 0xFFFF);
    (start..=bytes.len() - 22)
        .rev()
        .find(|&pos| bytes[pos..pos + 4] == [0x50, 0x4B, 0x05, 0x06])
}

fn kind_of(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("lib/") && lower.ends_with(".so") {
        "native"
    } else if lower.starts_with("classes") && lower.ends_with(".dex") {
        "dex"
    } else {
        "other"
    }
}

fn abi_of(name: &str) -> Option<String> {
    let rest = name.strip_prefix("lib/")?;
    let abi = rest.split('/').next()?;
    if abi.is_empty() {
        None
    } else {
        Some(abi.to_string())
    }
}

/// Parse the central directory. Returns an error only for a buffer that is
/// not a zip at all; a single broken entry is skipped.
pub fn open(path: &str, bytes: &[u8]) -> Result<Package, String> {
    let end = eocd(bytes).ok_or("not a zip archive (no end-of-central-directory record)")?;
    let count = read_u16(bytes, end + 10).ok_or("truncated central directory")? as usize;
    let start = read_u32(bytes, end + 16).ok_or("truncated central directory")? as usize;
    if start > bytes.len() {
        return Err("central directory points past the end of the file".to_string());
    }
    let mut entries = Vec::with_capacity(count.min(8192));
    let mut cursor = start;
    for _ in 0..count {
        if read_u32(bytes, cursor) != Some(0x0201_4B50) {
            break;
        }
        let (
            Some(method),
            Some(compressed),
            Some(size),
            Some(name_len),
            Some(extra_len),
            Some(comment_len),
            Some(local),
        ) = (
            read_u16(bytes, cursor + 10),
            read_u32(bytes, cursor + 20),
            read_u32(bytes, cursor + 24),
            read_u16(bytes, cursor + 28),
            read_u16(bytes, cursor + 30),
            read_u16(bytes, cursor + 32),
            read_u32(bytes, cursor + 42),
        )
        else {
            break;
        };
        let name_at = cursor + 46;
        let Some(name_bytes) = bytes.get(name_at..name_at + name_len as usize) else {
            break;
        };
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        if !name.ends_with('/') {
            entries.push(Entry {
                kind: kind_of(&name),
                name,
                size: size as u64,
                compressed_size: compressed as u64,
                method: if method == 0 { "stored" } else { "deflate" },
                local_offset: local as usize,
            });
        }
        cursor = name_at + name_len as usize + extra_len as usize + comment_len as usize;
        if cursor > bytes.len() {
            break;
        }
    }
    let libraries = entries.iter().filter(|e| e.kind == "native").count();
    let dex_files = entries.iter().filter(|e| e.kind == "dex").count();
    let mut abis: Vec<String> = entries
        .iter()
        .filter(|e| e.kind == "native")
        .filter_map(|e| abi_of(&e.name))
        .collect();
    abis.sort();
    abis.dedup_by(|a, b| a == b);
    // 64-bit ABIs first: they are what a modern device actually runs.
    abis.sort_by_key(|abi| std::cmp::Reverse(abi.contains("64")));
    Ok(Package {
        path: path.to_string(),
        entries,
        libraries,
        dex_files,
        abis,
    })
}

/// The uncompressed bytes of one entry.
pub fn extract(bytes: &[u8], entry: &Entry) -> Result<Vec<u8>, String> {
    let header = entry.local_offset;
    if read_u32(bytes, header) != Some(0x0403_4B50) {
        return Err(format!("'{}' has no local header at {header}", entry.name));
    }
    let Some(name_len) = read_u16(bytes, header + 26) else {
        return Err(format!("'{}' has a truncated local header", entry.name));
    };
    let Some(extra_len) = read_u16(bytes, header + 28) else {
        return Err(format!("'{}' has a truncated local header", entry.name));
    };
    let data_at = header + 30 + name_len as usize + extra_len as usize;
    if entry.size > MAX_ENTRY {
        return Err(format!(
            "'{}' claims {} bytes; over the {} byte limit",
            entry.name, entry.size, MAX_ENTRY
        ));
    }
    if entry.method == "stored" {
        let end = data_at
            .checked_add(entry.size as usize)
            .ok_or("entry offset overflow")?;
        let slice = bytes
            .get(data_at..end)
            .ok_or_else(|| format!("'{}' runs past the end of the file", entry.name))?;
        return Ok(slice.to_vec());
    }
    let compressed = entry.compressed_size as usize;
    let end = data_at
        .checked_add(compressed)
        .ok_or("entry offset overflow")?;
    let slice = bytes
        .get(data_at..end)
        .ok_or_else(|| format!("'{}' runs past the end of the file", entry.name))?;
    let mut out = Vec::with_capacity(entry.size as usize);
    flate2::read::DeflateDecoder::new(slice)
        .take(MAX_ENTRY)
        .read_to_end(&mut out)
        .map_err(|e| format!("cannot inflate '{}': {e}", entry.name))?;
    Ok(out)
}

/// Pick a library entry for an ABI (`arm64-v8a` etc.); with no ABI, prefer
/// arm64, then arm, then anything native.
pub fn pick_library<'a>(
    package: &'a Package,
    abi: Option<&str>,
    name: Option<&str>,
) -> Option<&'a Entry> {
    let natives = || package.entries.iter().filter(|e| e.kind == "native");
    if let Some(name) = name {
        return natives().find(|e| e.name == name || e.name.ends_with(&format!("/{name}")));
    }
    if let Some(abi) = abi {
        let needle = format!("lib/{abi}/");
        if let Some(hit) = natives().find(|e| e.name.starts_with(&needle)) {
            return Some(hit);
        }
    }
    for preferred in [
        "lib/arm64-v8a/",
        "lib/armeabi-v7a/",
        "lib/x86_64/",
        "lib/x86/",
    ] {
        if let Some(hit) = natives().find(|e| e.name.starts_with(preferred)) {
            return Some(hit);
        }
    }
    natives().next()
}
