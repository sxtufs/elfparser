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

/// One native library member with the ABI folder it lives in.
#[derive(Debug, Clone, serde::Serialize)]
pub struct NativeLibrary {
    pub name: String,
    pub abi: String,
    pub size: u64,
}

/// Header-level facts about one `classes*.dex`. No bytecode is parsed, so
/// this stays cheap even for a 17k-class DEX.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DexInfo {
    pub name: String,
    pub size: u64,
    pub version: Option<String>,
    pub classes: u32,
    pub methods: u32,
    pub strings: u32,
}

/// Read the ID counts out of a DEX header; `None` for anything that is not
/// a DEX (version 035–041 store the magic as `dex\n0NN\0`).
pub fn dex_header(bytes: &[u8]) -> Option<DexInfo> {
    if bytes.len() < 0x70 || bytes.get(..4)? != b"dex\n" || bytes.get(7) != Some(&0) {
        return None;
    }
    let version = std::str::from_utf8(bytes.get(4..7)?)
        .ok()
        .map(|v| v.to_string());
    Some(DexInfo {
        name: String::new(),
        size: bytes.len() as u64,
        version,
        classes: read_u32(bytes, 0x60)?,
        methods: read_u32(bytes, 0x58)?,
        strings: read_u32(bytes, 0x38)?,
    })
}

/// An entry by exact member name.
pub fn find<'a>(package: &'a Package, name: &str) -> Option<&'a Entry> {
    package.entries.iter().find(|e| e.name == name)
}

/// The APK signing schemes present and the SHA-256 of the signer certificate.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Signing {
    /// `v2`, `v3`, `v3.1` (APK Signing Block) and/or `v1` (JAR signature).
    pub schemes: Vec<String>,
    /// Lowercase hex SHA-256 over the first signer certificate's DER encoding.
    pub signer_sha256: Option<String>,
    pub error: Option<String>,
}

const APK_SIG_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const SIG_V2: u32 = 0x7109_871a;
const SIG_V3: u32 = 0xf053_68c0;
const SIG_V3_1: u32 = 0x1b93_ad61;

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    let slice = bytes.get(at..at.checked_add(8)?)?;
    let mut raw = [0u8; 8];
    raw.copy_from_slice(slice);
    Some(u64::from_le_bytes(raw))
}

/// The pairs region of the APK Signing Block, which sits immediately before
/// the central directory and ends with its size and magic.
fn signing_block(bytes: &[u8]) -> Option<&[u8]> {
    let end = eocd(bytes)?;
    let cd = read_u32(bytes, end + 16)? as usize;
    let magic_at = cd.checked_sub(16)?;
    if bytes.get(magic_at..cd)? != APK_SIG_MAGIC {
        return None;
    }
    let size = usize::try_from(u64_at(bytes, cd - 24)?).ok()?;
    let start = cd.checked_sub(size.checked_add(8)?)?;
    let declared = usize::try_from(u64_at(bytes, start)?).ok()?;
    if declared != size {
        return None;
    }
    bytes.get(start + 8..cd - 24)
}

/// A length-prefixed byte range: `(content, offset after it)`.
fn lp(bytes: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let len = read_u32(bytes, at)? as usize;
    let start = at + 4;
    let end = start.checked_add(len)?;
    Some((bytes.get(start..end)?, end))
}

/// Walk v2/v3 scheme block → signers → signer → signed data → certificates
/// and return the first certificate's DER bytes.
fn first_certificate(value: &[u8]) -> Option<&[u8]> {
    let (signers, _) = lp(value, 0)?;
    let (signer, _) = lp(signers, 0)?;
    let (signed_data, _) = lp(signer, 0)?;
    let (_, after_digests) = lp(signed_data, 0)?;
    let (certificates, _) = lp(signed_data, after_digests)?;
    let (certificate, _) = lp(certificates, 0)?;
    (!certificate.is_empty()).then_some(certificate)
}

/// Read the signing schemes and the signer certificate digest. Never fails:
/// an unsigned or malformed block is reported in the struct.
pub fn signing(bytes: &[u8], package: &Package) -> Signing {
    let mut signing = Signing::default();
    let has_v1 = package.entries.iter().any(|entry| {
        let name = entry.name.to_ascii_uppercase();
        name.starts_with("META-INF/")
            && (name.ends_with(".RSA") || name.ends_with(".DSA") || name.ends_with(".EC"))
    });

    let mut certificate: Option<&[u8]> = None;
    if let Some(pairs) = signing_block(bytes) {
        let mut offset = 0;
        while offset + 12 <= pairs.len() {
            let Some(len) = u64_at(pairs, offset) else {
                break;
            };
            let len = match usize::try_from(len) {
                Ok(len) if len >= 4 => len,
                _ => break,
            };
            let Some(id) = read_u32(pairs, offset + 8) else {
                break;
            };
            let Some(end) = (offset + 8).checked_add(len) else {
                break;
            };
            let Some(value) = pairs.get(offset + 12..end) else {
                break;
            };
            let scheme = match id {
                SIG_V2 => Some("v2"),
                SIG_V3 => Some("v3"),
                SIG_V3_1 => Some("v3.1"),
                _ => None,
            };
            if let Some(scheme) = scheme {
                if !signing.schemes.iter().any(|s| s == scheme) {
                    signing.schemes.push(scheme.to_string());
                }
                if certificate.is_none() {
                    certificate = first_certificate(value);
                }
            }
            offset = end;
        }
    }
    if has_v1 {
        signing.schemes.push("v1".to_string());
    }
    if certificate.is_none()
        && signing
            .schemes
            .iter()
            .any(|s| s == "v2" || s == "v3" || s == "v3.1")
    {
        signing.error = Some("signing block has no readable signer certificate".to_string());
    }
    signing.signer_sha256 = certificate.map(|der| {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(der);
        digest.iter().map(|b| format!("{b:02x}")).collect()
    });
    signing
}

/// Everything phase one of APK support reports about a package.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Summary {
    pub path: String,
    pub package: Option<String>,
    pub version_name: Option<String>,
    pub version_code: Option<i64>,
    pub min_sdk: Option<i64>,
    pub target_sdk: Option<i64>,
    pub abis: Vec<String>,
    pub dex_files: Vec<String>,
    /// Per-DEX identity counts, read from each header.
    pub dex: Vec<DexInfo>,
    pub libraries: Vec<NativeLibrary>,
    pub signing: Signing,
    pub manifest: Option<crate::manifest::Manifest>,
    /// Why the manifest could not be read, when it could not.
    pub manifest_error: Option<String>,
}

/// Read the manifest facts out of an APK buffer.
pub fn manifest(package: &Package, bytes: &[u8]) -> Result<crate::manifest::Manifest, String> {
    let entry = find(package, "AndroidManifest.xml")
        .ok_or("the package has no AndroidManifest.xml at its root")?;
    let data = extract(bytes, entry)?;
    crate::manifest::parse(&data)
}

/// Summarise an APK: identity and SDK range, native libraries, DEX list and
/// signing. A missing or unreadable manifest is reported, not fatal.
pub fn summarize(path: &str, bytes: &[u8]) -> Result<Summary, String> {
    let package = open(path, bytes)?;
    let (manifest, manifest_error) = match manifest(&package, bytes) {
        Ok(manifest) => (Some(manifest), None),
        Err(error) => (None, Some(error)),
    };
    let mut dex_files: Vec<String> = package
        .entries
        .iter()
        .filter(|e| e.kind == "dex")
        .map(|e| e.name.clone())
        .collect();
    dex_files.sort();
    let mut dex = Vec::new();
    for name in &dex_files {
        let Some(entry) = find(&package, name) else {
            continue;
        };
        let Ok(data) = extract(bytes, entry) else {
            continue;
        };
        let Some(mut info) = dex_header(&data) else {
            continue;
        };
        info.name = name.clone();
        dex.push(info);
    }
    let mut libraries: Vec<NativeLibrary> = package
        .entries
        .iter()
        .filter(|e| e.kind == "native")
        .map(|e| NativeLibrary {
            name: e.name.clone(),
            abi: abi_of(&e.name).unwrap_or_default(),
            size: e.size,
        })
        .collect();
    libraries.sort_by(|a, b| a.name.cmp(&b.name));
    let signing = signing(bytes, &package);
    let detail = manifest.as_ref();
    Ok(Summary {
        path: package.path.clone(),
        package: detail.and_then(|m| m.package.clone()),
        version_name: detail.and_then(|m| m.version_name.clone()),
        version_code: detail.and_then(|m| m.version_code),
        min_sdk: detail.and_then(|m| m.min_sdk),
        target_sdk: detail.and_then(|m| m.target_sdk),
        abis: package.abis.clone(),
        dex_files,
        dex,
        libraries,
        signing,
        manifest,
        manifest_error,
    })
}
