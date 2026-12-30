//! Dart / Flutter AOT snapshot analyzer.
//!
//! Flutter compiles Dart source into native AOT shared libraries (`libapp.so`).
//! The binary holds two main components:
//! - VM Snapshot (`_kDartVmSnapshotData`, `_kDartVmSnapshotInstructions`): core VM objects and stubs.
//! - Isolate Snapshot (`_kDartIsolateSnapshotData`, `_kDartIsolateSnapshotInstructions`): application code, libraries, and strings.
//!
//! This module analyzes the snapshot sections, extracts metadata (features, VM hash),
//! and recovers Dart string literals, package URIs, and code boundaries.

use crate::elf_parser::ElfContext;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const DART_SNAPSHOT_MAGIC_LE: u32 = 0xdcdc_f5f5;
const DART_SNAPSHOT_MAGIC_BE: u32 = 0xf5f5_dcdc;

const KNOWN_DART_SYMBOLS: [&str; 4] = [
    "_kDartVmSnapshotData",
    "_kDartVmSnapshotInstructions",
    "_kDartIsolateSnapshotData",
    "_kDartIsolateSnapshotInstructions",
];

const MAX_STRING_SAMPLES: usize = 200;
const MAX_SCAN_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DartSnapshotSection {
    pub symbol: String,
    pub address: u64,
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DartPoolRef {
    pub address: u64,
    pub function: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DartPoolEntry {
    pub offset: String,
    pub value: String,
    pub refs: Vec<DartPoolRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DartInfo {
    pub is_flutter: bool,
    pub magic: Option<String>,
    pub vm_hash: Option<String>,
    pub features: Option<String>,
    pub sections: Vec<DartSnapshotSection>,
    pub package_uris: Vec<String>,
    pub sample_strings: Vec<String>,
    pub total_strings: usize,
    #[serde(default)]
    pub pool_entries: Vec<DartPoolEntry>,
}

pub struct DartSnapshotRecovery {
    pub functions: Vec<(u64, u64, String)>,
    pub pool: std::collections::HashMap<u64, String>,
    pub thread_fields: std::collections::HashMap<u64, String>,
}

fn parse_dart_thread_fields(header: &str) -> std::collections::HashMap<u64, String> {
    let mut fields = std::collections::HashMap::new();
    let Some(start) = header.find("typedef struct DartThread {") else {
        return fields;
    };
    let rest = &header[start..];
    let Some(end) = rest.find("} DartThread;") else {
        return fields;
    };
    let body = &rest[..end];
    let mut offset: u64 = 0;
    for line in body.lines().skip(1) {
        let trimmed = line.trim().trim_end_matches(';').trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with("/*") {
            continue;
        }
        if let Some(name) = trimmed.split_whitespace().last() {
            if !name.starts_with("pad") {
                fields.insert(offset, name.to_string());
            }
            offset += 8;
        }
    }
    fields
}

/// Recover real Dart class/method names, code sizes, and Object Pool (`PP`)
/// entries from `libapp.so` using `dae`.
pub fn recover_dart_snapshot(ctx: &ElfContext) -> DartSnapshotRecovery {
    let empty = || DartSnapshotRecovery {
        functions: Vec::new(),
        pool: std::collections::HashMap::new(),
        thread_fields: std::collections::HashMap::new(),
    };
    let raw = &*ctx.raw;
    let s = dae::locale::messages(dae::locale::Lang::En);
    let Ok(platform) = dae::cli::resolve_platform(raw, None, &s) else {
        return empty();
    };
    let Ok((offs, used_fallback)) = dae::platform::locate_snapshots(raw, &platform) else {
        return empty();
    };
    let sdk = dae::profile::detect::detect_or_default(raw, offs, &s);
    let Ok(analyzer) = dae::Analyzer::new_located(raw, sdk, &platform, offs, used_fallback) else {
        return empty();
    };

    let mut size_by_ep: std::collections::HashMap<u64, u64> = std::collections::HashMap::new();
    for &(ep, idx) in analyzer.func_eps.values() {
        let sz = analyzer.code_size(idx);
        if sz > 0 {
            size_by_ep.entry(ep).or_insert(sz);
        }
    }

    let mut funcs = Vec::with_capacity(analyzer.name_by_ep.len());
    for (&ep, name) in &analyzer.name_by_ep {
        if ep == 0 || name.is_empty() {
            continue;
        }
        let vaddr = ctx.offset_to_vaddr(ep).unwrap_or(ep);
        let size = size_by_ep.get(&ep).copied().unwrap_or(0);
        funcs.push((vaddr, size, name.clone()));
    }

    let mut pool = std::collections::HashMap::new();
    if let Some(entries) = analyzer.iso.objectpool_entries.as_ref() {
        for (i, ent) in entries.iter().enumerate() {
            let mut label = String::new();
            dae::export::ppobjs::pp_describe(&analyzer, &mut label, ent);
            if !label.is_empty() {
                pool.insert(dae::export::ppobjs::pp_offset(i), label);
            }
        }
    }

    let mut thread_fields = std::collections::HashMap::new();
    let base_tmp = std::path::Path::new(&ctx.path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(std::env::temp_dir);
    let tmp_dir = base_tmp.join(format!("elftrace_dae_{}", std::process::id()));
    if std::fs::create_dir_all(&tmp_dir).is_ok()
        && dae::export::r2::write(&analyzer, &Vec::new(), &tmp_dir).is_ok()
    {
        if let Ok(hdr) = std::fs::read_to_string(tmp_dir.join("r2_dart_struct.h")) {
            thread_fields = parse_dart_thread_fields(&hdr);
        }
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);

    DartSnapshotRecovery {
        functions: funcs,
        pool,
        thread_fields,
    }
}

/// Decompile a single Dart AOT function containing `address` (ELF virtual address)
/// into structured pseudo-Dart using `dae::decompiler::render`.
pub fn decompile_dart_function(ctx: &ElfContext, address: u64) -> Option<String> {
    let is_dart = ctx
        .syms_map
        .values()
        .any(|s| s.sym.contains("DartVmSnapshot") || s.sym.contains("DartIsolateSnapshot"));
    if !is_dart {
        return None;
    }
    let raw = &*ctx.raw;
    let s = dae::locale::messages(dae::locale::Lang::En);
    let platform = dae::cli::resolve_platform(raw, None, &s).ok()?;
    let (offs, used_fallback) = dae::platform::locate_snapshots(raw, &platform).ok()?;
    let sdk = dae::profile::detect::detect_or_default(raw, offs, &s);
    let analyzer = dae::Analyzer::new_located(raw, sdk, &platform, offs, used_fallback).ok()?;

    let all = analyzer.build_functions(true);
    let mut matched: Option<(String, String, dae::analyzer::FuncEntry)> = None;
    'outer: for (lib, classes) in all {
        for (cls, funcs) in classes {
            for f in funcs {
                let vaddr = ctx.offset_to_vaddr(f.ep).unwrap_or(f.ep);
                let sz = analyzer.code_size(f.idx).max(4);
                if address == vaddr || address == f.ep || (address >= vaddr && address < vaddr + sz)
                {
                    matched = Some((lib, cls, f));
                    break 'outer;
                }
            }
        }
    }

    let (lib, cls, entry) = matched?;
    let picked: dae::analyzer::LibGroups = vec![(lib, vec![(cls, vec![entry])])];
    let (files, _) = dae::decompiler::render(&analyzer, &picked).ok()?;
    let (_, text) = files.into_iter().next()?;
    let body = match dae::decompiler::split_rendered(&text) {
        Some((_, b)) => b.trim_start().to_string(),
        None => text,
    };
    // Strip the verbose `// raw disassembly:` block since ELFTrace has a dedicated Disasm tab.
    let cleaned = if let Some(raw_pos) = body.find("// raw disassembly:") {
        let header = body[..raw_pos].trim_end();
        let rest = &body[raw_pos..];
        if let Some(fn_pos) = rest.find("\ndynamic ") {
            format!("{header}\n\n{}", rest[fn_pos + 1..].trim_start())
        } else {
            body
        }
    } else {
        body
    };
    if cleaned.trim().is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Recover real Dart class/method names and code sizes from `libapp.so` using `dae`.
/// Returns `(vaddr, size, name)` tuples in ELF virtual-address space.
pub fn recover_dart_functions(ctx: &ElfContext) -> Vec<(u64, u64, String)> {
    recover_dart_snapshot(ctx).functions
}

/// Analyze an open ELF binary for embedded Dart AOT snapshots.
pub fn analyze_dart(ctx: &ElfContext) -> DartInfo {
    let mut info = DartInfo::default();
    let mut sections = Vec::new();

    // 1. Check symbols in syms_map for Dart snapshot markers.
    for (&address, sym) in &ctx.syms_map {
        let name = sym.sym.as_str();
        for &target in &KNOWN_DART_SYMBOLS {
            if name == target || name.strip_prefix('_') == Some(target.strip_prefix('_').unwrap()) {
                let offset = ctx.vaddr_to_offset(address).unwrap_or(0);
                sections.push(DartSnapshotSection {
                    symbol: name.to_string(),
                    address,
                    offset,
                    size: sym.size,
                });
            }
        }
    }

    // 2. Also check ELF section names in case symbols were stripped.
    if let Ok(obj) = object::File::parse(&*ctx.raw) {
        use object::{Object, ObjectSection};
        for sec in obj.sections() {
            let name = sec.name().unwrap_or("");
            if name == ".dart_snapshot_data"
                || name == ".dart_snapshot_instr"
                || name.contains("dart_snapshot")
            {
                let address = sec.address();
                let offset = sec.file_range().map(|(o, _)| o).unwrap_or(0);
                if !sections.iter().any(|s| s.address == address) {
                    sections.push(DartSnapshotSection {
                        symbol: name.to_string(),
                        address,
                        offset,
                        size: sec.size(),
                    });
                }
            }
        }
    }

    if sections.is_empty() {
        return info;
    }

    info.is_flutter = true;
    sections.sort_by_key(|s| s.address);
    info.sections = sections;

    // 3. Inspect the data snapshot headers for magic, VM hash, and features.
    let mut package_uris = BTreeSet::new();
    let mut sample_strings = Vec::new();
    let mut total_strings = 0usize;

    for sec in &info.sections {
        if !sec.symbol.contains("SnapshotData") && !sec.symbol.contains("snapshot_data") {
            continue;
        }

        let start = sec.offset as usize;
        if start >= ctx.raw.len() {
            continue;
        }

        let len = if sec.size > 0 {
            (sec.size as usize).min(ctx.raw.len() - start)
        } else {
            (ctx.raw.len() - start).min(MAX_SCAN_BYTES)
        };
        let data = &ctx.raw[start..start + len];

        // Check 4-byte magic at the section start or within the first 64 bytes.
        if info.magic.is_none() && data.len() >= 4 {
            for win in data.windows(4).take(64) {
                let magic = u32::from_le_bytes([win[0], win[1], win[2], win[3]]);
                if magic == DART_SNAPSHOT_MAGIC_LE || magic == DART_SNAPSHOT_MAGIC_BE {
                    info.magic = Some(format!("0x{:08x}", DART_SNAPSHOT_MAGIC_LE));
                    break;
                }
            }
        }

        // Scan the snapshot payload for strings, package URIs, and features.
        let mut i = 0usize;
        while i < data.len() {
            let b = data[i];
            if (0x20..=0x7e).contains(&b) {
                let str_start = i;
                while i < data.len() && (0x20..=0x7e).contains(&data[i]) {
                    i += 1;
                }
                let str_len = i - str_start;
                if str_len >= 4 {
                    if let Ok(text) = std::str::from_utf8(&data[str_start..i]) {
                        total_strings += 1;

                        // Check for Dart feature flags string (e.g. "null-safety arm64-sysv...")
                        if info.features.is_none()
                            && (text.contains("null-safety")
                                || text.contains("arm64-sysv")
                                || text.contains("no-type-checks")
                                || text.contains("compressed-pointers"))
                        {
                            info.features = Some(text.to_string());
                        }

                        // Check for 32-character hex VM version hash
                        if info.vm_hash.is_none()
                            && str_len == 32
                            && text.chars().all(|c| c.is_ascii_hexdigit())
                        {
                            info.vm_hash = Some(text.to_string());
                        }

                        // Check for package or dart library URIs
                        if text.starts_with("package:") || text.starts_with("dart:") {
                            package_uris.insert(text.to_string());
                        } else if sample_strings.len() < MAX_STRING_SAMPLES
                            && (text.starts_with("http://")
                                || text.starts_with("https://")
                                || text.starts_with('/')
                                || text.contains("Flutter")
                                || str_len >= 6)
                        {
                            sample_strings.push(text.to_string());
                        }
                    }
                }
            } else {
                i += 1;
            }
        }
    }

    info.package_uris = package_uris.into_iter().collect();
    info.sample_strings = sample_strings;
    info.total_strings = total_strings;

    // Populate Object Pool (`PP`) entries + XREFs via `dae::decompiler::PoolRefs`.
    let raw = &*ctx.raw;
    let s = dae::locale::messages(dae::locale::Lang::En);
    if let Ok(platform) = dae::cli::resolve_platform(raw, None, &s) {
        if let Ok((offs, used_fallback)) = dae::platform::locate_snapshots(raw, &platform) {
            let sdk = dae::profile::detect::detect_or_default(raw, offs, &s);
            if let Ok(analyzer) =
                dae::Analyzer::new_located(raw, sdk, &platform, offs, used_fallback)
            {
                let pr = dae::decompiler::PoolRefs::new(&analyzer);
                let mut targets = std::collections::BTreeMap::new();
                for (off, val, is_str) in pr.values_containing("") {
                    if targets.len() >= 200 {
                        break;
                    }
                    if is_str
                        || val.contains("package:")
                        || val.contains("http")
                        || val.contains("::")
                    {
                        targets.insert(off, val);
                    }
                }
                if !targets.is_empty() {
                    info.pool_entries = targets
                        .into_iter()
                        .map(|(off, value)| DartPoolEntry {
                            offset: format!("0x{off:x}"),
                            value,
                            refs: Vec::new(),
                        })
                        .collect();
                }
            }
        }
    }

    info
}

/// Try to read a Dart `OneByteString` or C-string at a file offset inside the snapshot.
fn read_dart_string_at_offset(raw: &[u8], off: usize) -> Option<String> {
    if off >= raw.len() {
        return None;
    }
    // Check for a Dart OneByteString header: [tags: u32/u64][hash: u32][len_smi: u32]
    // or compressed-pointer layout where length Smi sits at +8 or +16.
    for hdr in [8usize, 12, 16] {
        if off + hdr + 2 <= raw.len() {
            let len_smi = u32::from_le_bytes(raw[off + hdr - 4..off + hdr].try_into().ok()?);
            if len_smi.is_multiple_of(2) {
                let len = (len_smi >> 1) as usize;
                if (2..=256).contains(&len) && off + hdr + len <= raw.len() {
                    let slice = &raw[off + hdr..off + hdr + len];
                    if slice
                        .iter()
                        .all(|&b| (0x20..=0x7e).contains(&b) || b == b'\n' || b == b'\t')
                    {
                        if let Ok(s) = std::str::from_utf8(slice) {
                            return Some(s.to_string());
                        }
                    }
                }
            }
        }
    }
    // Fallback: null-terminated printable ASCII string.
    let max_end = (off + 128).min(raw.len());
    let slice = &raw[off..max_end];
    let nul = slice.iter().position(|&b| b == 0)?;
    if nul >= 3 && slice[..nul].iter().all(|&b| (0x20..=0x7e).contains(&b)) {
        return std::str::from_utf8(&slice[..nul])
            .ok()
            .map(|s| s.to_string());
    }
    None
}

pub fn resolve_dart_thread_offset(ctx: &ElfContext, thread_offset: u64) -> Option<String> {
    ctx.dart_thread
        .read()
        .ok()
        .and_then(|guard| guard.get(&thread_offset).cloned())
}

/// Try to resolve a Dart Pool Pointer offset (e.g. from `ldr x0, [x27, #0x120]`)
/// into a known symbol, package URI, string literal, or Smi.
/// Supports both 64-bit pointers and 32-bit compressed pointers used on Android ARM64.
pub fn resolve_dart_pool_offset(ctx: &ElfContext, pool_offset: u64) -> Option<String> {
    if let Some(hit) = ctx
        .dart_pool
        .read()
        .ok()
        .and_then(|guard| guard.get(&pool_offset).cloned())
    {
        return Some(hit);
    }

    let sec = ctx
        .syms_map
        .values()
        .find(|s| s.sym == "_kDartIsolateSnapshotData" || s.sym == "kDartIsolateSnapshotData")?;

    let base_offset = ctx.vaddr_to_offset(sec.value)?;
    let target_offset = base_offset.checked_add(pool_offset)? as usize;
    if target_offset + 8 > ctx.raw.len() {
        return None;
    }

    let val = u64::from_le_bytes(ctx.raw[target_offset..target_offset + 8].try_into().ok()?);

    if let Some(sym) = ctx.syms_map.get(&val) {
        return Some(format!("sym:{}", sym.sym));
    }

    let untagged = if val & 1 == 1 {
        val.wrapping_sub(1)
    } else {
        val
    };
    if let Some(sym) = ctx.syms_map.get(&untagged) {
        return Some(format!("sym:{}", sym.sym));
    }

    if let Some(s) = ctx.get_string_at_vaddr(untagged) {
        return Some(format!("\"{}\"", s));
    }

    // Compressed-pointer / snapshot-relative resolution:
    // On ARM64 Flutter builds, pool slots often hold 32-bit offsets relative to
    // `_kDartIsolateSnapshotData`, `_kDartVmSnapshotData`, or `_kDartIsolateSnapshotInstructions`.
    let lo32 = val & 0xFFFF_FFFF;
    let lo32_untagged = if lo32 & 1 == 1 { lo32 - 1 } else { lo32 };
    if (0x10..64 * 1024 * 1024).contains(&lo32_untagged) {
        if let Some(s) =
            read_dart_string_at_offset(&ctx.raw, base_offset as usize + lo32_untagged as usize)
        {
            return Some(format!("\"{}\"", s));
        }
        if let Some(vm_sec) = ctx
            .syms_map
            .values()
            .find(|s| s.sym == "_kDartVmSnapshotData" || s.sym == "kDartVmSnapshotData")
        {
            if let Some(vm_off) = ctx.vaddr_to_offset(vm_sec.value) {
                if let Some(s) =
                    read_dart_string_at_offset(&ctx.raw, vm_off as usize + lo32_untagged as usize)
                {
                    return Some(format!("\"{}\"", s));
                }
            }
        }
        if let Some(instr_sec) = ctx.syms_map.values().find(|s| {
            s.sym == "_kDartIsolateSnapshotInstructions"
                || s.sym == "kDartIsolateSnapshotInstructions"
        }) {
            let code_va = instr_sec.value.wrapping_add(lo32_untagged);
            if let Some(sym) = ctx.syms_map.get(&code_va) {
                return Some(format!("fn:{}", sym.sym));
            }
        }
    }

    // Tagged Smi (even integer) when non-zero and small.
    if val.is_multiple_of(2) && val != 0 && (val >> 1) <= 0x10_0000 {
        return Some(format!("smi:{}", val >> 1));
    }
    None
}

/// Find all Dart Object Pool (`PP`) offsets whose resolved value matches the
/// string at `target_vaddr` (or whose label contains the exact string literal).
pub fn find_dart_pool_offsets_for_vaddr(ctx: &ElfContext, target_vaddr: u64) -> Vec<(u64, String)> {
    let Ok(pool) = ctx.dart_pool.read() else {
        return Vec::new();
    };
    if pool.is_empty() {
        return Vec::new();
    }
    let Some(needle) = ctx.get_string_at_vaddr(target_vaddr) else {
        return Vec::new();
    };
    if needle.is_empty() {
        return Vec::new();
    }
    let quoted = format!("\"{needle}\"");
    let mut matches: Vec<(u64, String)> = pool
        .iter()
        .filter(|(_, label)| {
            *label == &needle
                || *label == &quoted
                || label.ends_with(&format!(": {quoted}"))
                || label.contains(&quoted)
        })
        .map(|(&off, label)| (off, label.clone()))
        .collect();
    matches.sort_by_key(|(off, _)| *off);
    matches
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DartFuncSummary {
    pub name: String,
    pub address: String,
    pub size: u64,
    pub is_closure: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DartClassSummary {
    pub name: String,
    pub functions: Vec<DartFuncSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DartLibraryInfo {
    pub uri: String,
    pub classes: Vec<DartClassSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DartClassDetail {
    pub name: String,
    pub library: String,
    pub method_count: usize,
    pub methods: Vec<DartFuncSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DartFunctionDetail {
    pub name: Option<String>,
    pub library: Option<String>,
    pub class_name: Option<String>,
    pub start: String,
    pub end: String,
    pub size: u64,
    pub is_closure: bool,
    pub calls: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contains_pc: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DartPrefixGroup {
    pub prefix: String,
    pub count: usize,
    pub sample_functions: Vec<DartFuncSummary>,
}

fn with_dae_analyzer<T>(raw: &[u8], f: impl FnOnce(&dae::Analyzer<'_>) -> T) -> Option<T> {
    let s = dae::locale::messages(dae::locale::Lang::En);
    let platform = dae::cli::resolve_platform(raw, None, &s).ok()?;
    let (offs, used_fallback) = dae::platform::locate_snapshots(raw, &platform).ok()?;
    let sdk = dae::profile::detect::detect_or_default(raw, offs, &s);
    let analyzer = dae::Analyzer::new_located(raw, sdk, &platform, offs, used_fallback).ok()?;
    Some(f(&analyzer))
}

pub fn list_dart_libraries(ctx: &ElfContext, include_stdlib: bool) -> Vec<DartLibraryInfo> {
    with_dae_analyzer(&ctx.raw, |analyzer| {
        let groups = analyzer.build_functions(include_stdlib);
        groups
            .into_iter()
            .map(|(uri, classes)| DartLibraryInfo {
                uri,
                classes: classes
                    .into_iter()
                    .map(|(cname, funcs)| DartClassSummary {
                        name: cname,
                        functions: funcs
                            .into_iter()
                            .map(|f| DartFuncSummary {
                                name: f.mangled.clone(),
                                address: format!("0x{:x}", f.ep),
                                size: analyzer.code_size(f.idx),
                                is_closure: f.mangled.contains("closure"),
                            })
                            .collect(),
                    })
                    .collect(),
            })
            .collect()
    })
    .unwrap_or_default()
}

pub fn inspect_dart_class(ctx: &ElfContext, query: &str) -> Option<DartClassDetail> {
    let q = query.to_lowercase();
    with_dae_analyzer(&ctx.raw, |analyzer| {
        let groups = analyzer.build_functions(true);
        for (lib, classes) in groups {
            for (cname, funcs) in classes {
                if cname.to_lowercase() == q || cname.to_lowercase().contains(&q) {
                    let methods: Vec<DartFuncSummary> = funcs
                        .into_iter()
                        .map(|f| DartFuncSummary {
                            name: f.mangled.clone(),
                            address: format!("0x{:x}", f.ep),
                            size: analyzer.code_size(f.idx),
                            is_closure: f.mangled.contains("closure"),
                        })
                        .collect();
                    return Some(DartClassDetail {
                        name: cname,
                        library: lib,
                        method_count: methods.len(),
                        methods,
                    });
                }
            }
        }
        None
    })
    .flatten()
}

fn smallest_code_range_containing(
    ranges: impl IntoIterator<Item = (u64, u64)>,
    address: u64,
) -> Option<(u64, u64)> {
    ranges
        .into_iter()
        .filter(|(start, size)| address >= *start && address < start.saturating_add(*size))
        .min_by_key(|(_, size)| *size)
}

pub fn inspect_dart_function(ctx: &ElfContext, address: u64) -> Option<DartFunctionDetail> {
    with_dae_analyzer(&ctx.raw, |analyzer| {
        let groups = analyzer.build_functions(true);
        let mut found: Option<(String, String, dae::analyzer::FuncEntry, u64, u64)> = None;
        for (lib, classes) in &groups {
            for (cname, funcs) in classes {
                for f in funcs {
                    let Some((start_off, size)) = analyzer.code_range(f.idx) else {
                        continue;
                    };
                    let start = ctx.offset_to_vaddr(start_off).unwrap_or(start_off);
                    if address >= start && address < start.saturating_add(size) {
                        found = Some((lib.clone(), cname.clone(), f.clone(), start, size));
                        break;
                    }
                }
                if found.is_some() {
                    break;
                }
            }
            if found.is_some() {
                break;
            }
        }

        if let Some((library, class_name, func, start, size)) = found {
            let edges = dae::export::callgraph::collect_edges(analyzer, &groups);
            let calls: Vec<String> = edges
                .into_iter()
                .filter(|e| e.from == func.ep)
                .map(|e| e.to_text)
                .collect();
            return Some(DartFunctionDetail {
                name: Some(func.mangled.clone()),
                library: Some(library),
                class_name: Some(class_name),
                start: format!("0x{start:x}"),
                end: format!("0x{:x}", start.saturating_add(size)),
                size,
                is_closure: func.mangled.contains("closure"),
                calls,
                note: None,
                contains_pc: None,
            });
        }

        // `build_functions` only includes Code objects associated with a Dart
        // Function. Search the complete Code cluster so anonymous/otherwise
        // unassociated code still has an address range in the function index.
        smallest_code_range_containing(
            (0..analyzer.pc_offsets.len())
                .filter_map(|idx| analyzer.code_range(idx))
                .map(|(start_off, size)| {
                    let start = ctx.offset_to_vaddr(start_off).unwrap_or(start_off);
                    (start, size)
                }),
            address,
        )
        .map(|(start, size)| DartFunctionDetail {
            name: None,
            library: None,
            class_name: None,
            start: format!("0x{start:x}"),
            end: format!("0x{:x}", start.saturating_add(size)),
            size,
            is_closure: false,
            calls: Vec::new(),
            note: Some("code object with no named Function in library table".to_string()),
            contains_pc: Some(format!("0x{address:x}")),
        })
    })
    .flatten()
}

pub fn group_dart_by_prefix(ctx: &ElfContext, min_count: usize) -> Vec<DartPrefixGroup> {
    let mut map: std::collections::BTreeMap<String, Vec<DartFuncSummary>> =
        std::collections::BTreeMap::new();
    for sym in ctx.syms_map.values() {
        if sym.sym.starts_with("_kDart") {
            continue;
        }
        let prefix = sym
            .sym
            .split("::")
            .next()
            .unwrap_or(&sym.sym)
            .split('_')
            .next()
            .unwrap_or(&sym.sym)
            .to_string();
        if prefix.is_empty() {
            continue;
        }
        map.entry(prefix).or_default().push(DartFuncSummary {
            name: sym.sym.clone(),
            address: format!("0x{:x}", sym.value),
            size: sym.size,
            is_closure: sym.sym.contains("closure"),
        });
    }
    let mut groups: Vec<DartPrefixGroup> = map
        .into_iter()
        .filter(|(_, v)| v.len() >= min_count.max(1))
        .map(|(prefix, mut funcs)| {
            funcs.sort_by(|a, b| a.address.cmp(&b.address));
            let count = funcs.len();
            funcs.truncate(10);
            DartPrefixGroup {
                prefix,
                count,
                sample_functions: funcs,
            }
        })
        .collect();
    groups.sort_by_key(|g| std::cmp::Reverse(g.count));
    groups.truncate(100);
    groups
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DartRenameResult {
    pub old_prefix: String,
    pub new_prefix: String,
    pub renamed_count: usize,
    pub samples: Vec<String>,
}

pub fn rename_dart_prefix(
    ctx: &mut ElfContext,
    old_prefix: &str,
    new_prefix: &str,
) -> DartRenameResult {
    let mut to_rename: Vec<(u64, String)> = Vec::new();
    for (&addr, sym) in &ctx.syms_map {
        let current = sym.demangled.as_deref().unwrap_or(sym.sym.as_str());
        if let Some(rest) = current.strip_prefix(old_prefix) {
            to_rename.push((addr, format!("{new_prefix}{rest}")));
        }
    }
    let mut renamed_count = 0usize;
    let mut samples = Vec::new();
    for (addr, updated) in to_rename {
        if ctx.rename_function(addr, &updated) {
            renamed_count += 1;
            if samples.len() < 15 {
                samples.push(updated);
            }
        }
    }
    DartRenameResult {
        old_prefix: old_prefix.to_string(),
        new_prefix: new_prefix.to_string(),
        renamed_count,
        samples,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DartPoolCodeRef {
    pub address: String,
    pub function: Option<String>,
    pub instruction: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DartPoolLookupResult {
    pub pool_offset: String,
    pub value: String,
    pub code_refs: Vec<DartPoolCodeRef>,
}

pub fn lookup_dart_pool(ctx: &ElfContext, query: u64) -> Vec<DartPoolLookupResult> {
    let mut targets: Vec<(u64, String)> = Vec::new();
    if let Ok(pool) = ctx.dart_pool.read() {
        if let Some(val) = pool.get(&query) {
            targets.push((query, val.clone()));
        }
    }
    if targets.is_empty() {
        targets = find_dart_pool_offsets_for_vaddr(ctx, query);
    }
    resolve_pool_targets(ctx, targets)
}

pub fn lookup_dart_pool_by_string(
    ctx: &ElfContext,
    query: &str,
    limit: usize,
) -> Vec<DartPoolLookupResult> {
    let q = query.to_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let Ok(pool) = ctx.dart_pool.read() else {
        return Vec::new();
    };
    let mut targets: Vec<(u64, String)> = pool
        .iter()
        .filter(|(_, v)| v.to_lowercase().contains(&q))
        .map(|(&off, v)| (off, v.clone()))
        .collect();
    targets.sort_by_key(|(off, _)| *off);
    targets.truncate(limit.clamp(1, 100));
    drop(pool);
    resolve_pool_targets(ctx, targets)
}

fn resolve_pool_targets(
    ctx: &ElfContext,
    targets: Vec<(u64, String)>,
) -> Vec<DartPoolLookupResult> {
    if targets.is_empty() {
        return Vec::new();
    }

    let Ok(obj_file) = object::File::parse(&*ctx.raw) else {
        return Vec::new();
    };
    use object::{Object, ObjectSegment};
    let mut exec_regions: Vec<(u64, &[u8])> = Vec::new();
    for segment in obj_file.segments() {
        if let object::SegmentFlags::Elf { p_flags, .. } = segment.flags() {
            if (p_flags.0 & 1) != 0 {
                if let Ok(data) = segment.data() {
                    if !data.is_empty() {
                        exec_regions.push((segment.address(), data));
                    }
                }
            }
        }
    }

    let mut sym_table: Vec<(u64, u64, String)> = ctx
        .syms_map
        .values()
        .filter(|s| !s.sym.is_empty() && s.size > 0)
        .map(|s| {
            let name = s.demangled.as_deref().unwrap_or(s.sym.as_str());
            (s.value, s.value + s.size, name.to_string())
        })
        .collect();
    sym_table.sort_by_key(|s| s.0);
    let find_caller = |addr: u64| -> Option<String> {
        sym_table
            .binary_search_by(|(start, end, _)| {
                if addr < *start {
                    std::cmp::Ordering::Greater
                } else if addr >= *end {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .ok()
            .map(|idx| sym_table[idx].2.clone())
    };

    let target_map: std::collections::HashMap<u64, String> = targets.iter().cloned().collect();
    let mut refs_by_off: std::collections::HashMap<u64, Vec<DartPoolCodeRef>> =
        std::collections::HashMap::new();

    for &(sec_vaddr, data) in &exec_regions {
        let mut pp_hi: [Option<(u64, u8)>; 32] = [None; 32];
        let mut i = 0usize;
        while i + 4 <= data.len() {
            let word = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
            let from_addr = sec_vaddr + i as u64;
            for slot in &mut pp_hi {
                if let Some((_, ttl)) = slot {
                    if *ttl == 0 {
                        *slot = None;
                    } else {
                        *ttl -= 1;
                    }
                }
            }
            if (word & 0xFFC0_03E0) == 0xF940_0360 {
                let rt = (word & 0x1F) as usize;
                let imm = (((word >> 10) & 0xFFF) as u64) * 8;
                if target_map.contains_key(&imm) {
                    refs_by_off.entry(imm).or_default().push(DartPoolCodeRef {
                        address: format!("0x{from_addr:x}"),
                        function: find_caller(from_addr),
                        instruction: format!("ldr x{rt}, [PP, #0x{imm:x}]"),
                    });
                }
                pp_hi[rt] = None;
            } else if (word & 0xFFC0_03E0) == 0x9140_0360 {
                let rd = (word & 0x1F) as usize;
                let hi = (((word >> 10) & 0xFFF) as u64) << 12;
                if rd < 31 {
                    pp_hi[rd] = Some((hi, 6));
                }
            } else if (word & 0xFFC0_0000) == 0xF940_0000 {
                let rn = ((word >> 5) & 0x1F) as usize;
                let rt = (word & 0x1F) as usize;
                if let Some((hi, _)) = pp_hi[rn] {
                    let lo = (((word >> 10) & 0xFFF) as u64) * 8;
                    let total = hi + lo;
                    if target_map.contains_key(&total) {
                        refs_by_off.entry(total).or_default().push(DartPoolCodeRef {
                            address: format!("0x{from_addr:x}"),
                            function: find_caller(from_addr),
                            instruction: format!("ldr x{rt}, [PP, #0x{total:x}]"),
                        });
                    }
                }
                pp_hi[rt] = None;
            }
            i += 4;
        }
    }

    targets
        .into_iter()
        .map(|(off, value)| DartPoolLookupResult {
            pool_offset: format!("0x{off:x}"),
            value,
            code_refs: refs_by_off.remove(&off).unwrap_or_default(),
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DartFfiEntry {
    pub pool_offset: String,
    pub symbol_or_lib: String,
    pub callers: Vec<DartPoolCodeRef>,
}

pub fn map_dart_ffi(ctx: &ElfContext) -> Vec<DartFfiEntry> {
    let Ok(pool) = ctx.dart_pool.read() else {
        return Vec::new();
    };
    let mut ffi_offsets: Vec<u64> = pool
        .iter()
        .filter(|(_, v)| {
            v.contains(".so")
                || v.contains("DynamicLibrary")
                || v.contains("Ffi")
                || v.contains("lookupFunction")
        })
        .map(|(&off, _)| off)
        .collect();
    ffi_offsets.sort_unstable();
    ffi_offsets.truncate(100);

    let mut out = Vec::new();
    for off in ffi_offsets {
        for res in lookup_dart_pool(ctx, off) {
            out.push(DartFfiEntry {
                pool_offset: res.pool_offset,
                symbol_or_lib: res.value,
                callers: res.code_refs,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_non_flutter_binary_reports_false() {
        let ctx = ElfContext::stub();
        let info = analyze_dart(&ctx);
        assert!(!info.is_flutter);
        assert!(info.sections.is_empty());
    }

    #[test]
    fn test_dart_magic_detection() {
        let magic_bytes = DART_SNAPSHOT_MAGIC_LE.to_le_bytes();
        assert_eq!(magic_bytes, [0xf5, 0xf5, 0xdc, 0xdc]);
    }

    #[test]
    fn test_recover_dart_functions_non_flutter_returns_empty() {
        let ctx = ElfContext::stub();
        assert!(recover_dart_functions(&ctx).is_empty());
    }

    #[test]
    fn anonymous_code_lookup_chooses_smallest_containing_range() {
        assert_eq!(
            smallest_code_range_containing([(0x1000, 0x100), (0x1040, 0x20)], 0x1050),
            Some((0x1040, 0x20))
        );
        assert_eq!(
            smallest_code_range_containing([(0x1000, 0x10)], 0x1010),
            None
        );
    }

    #[test]
    fn test_resolve_dart_pool_offset_smi_and_one_byte_string() {
        use crate::model::SymsDTO;

        let mut ctx = ElfContext::stub();
        // Minimal valid 64-bit little-endian ELF with one PT_LOAD segment (vaddr 0 -> offset 0).
        let mut raw = vec![0u8; 512];
        raw[0..4].copy_from_slice(b"\x7fELF");
        raw[4] = 2; // ELFCLASS64
        raw[5] = 1; // ELFDATA2LSB
        raw[6] = 1; // EV_CURRENT
        raw[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        raw[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        raw[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        raw[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
        raw[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize = 64
        raw[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize = 56
        raw[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1
                                                          // Elf64_Phdr at offset 64: PT_LOAD (1), flags R (4), offset 0, vaddr 0, filesz/memsz 512
        raw[64..68].copy_from_slice(&1u32.to_le_bytes());
        raw[68..72].copy_from_slice(&4u32.to_le_bytes());
        raw[96..104].copy_from_slice(&512u64.to_le_bytes());
        raw[104..112].copy_from_slice(&512u64.to_le_bytes());

        // Place `_kDartIsolateSnapshotData` at offset 0x100.
        ctx.syms_map.insert(
            0x100,
            SymsDTO {
                sym: "_kDartIsolateSnapshotData".to_string(),
                value: 0x100,
                size: 256,
                thumb: false,
                demangled: None,
                jni_class: None,
                jni_method: None,
                json: None,
            },
        );

        // Slot at pool_offset 0x08 (file offset 0x108): tagged Smi 42 -> (42 << 1) = 84.
        raw[0x108..0x110].copy_from_slice(&84u64.to_le_bytes());

        // Slot at pool_offset 0x10 (file offset 0x110): compressed offset 0x40 (tagged +1 -> 0x41)
        // pointing to a Dart OneByteString at snapshot offset 0x40 (file offset 0x140).
        raw[0x110..0x118].copy_from_slice(&0x41u64.to_le_bytes());
        // OneByteString header (8 bytes): [tags: u32][len_smi: u32 = 5 << 1 = 10] + "hello"
        raw[0x144..0x148].copy_from_slice(&10u32.to_le_bytes());
        raw[0x148..0x14D].copy_from_slice(b"hello");

        ctx.raw = crate::elf_parser::RawImage::Owned(raw);

        assert_eq!(
            resolve_dart_pool_offset(&ctx, 0x08),
            Some("smi:42".to_string())
        );
        assert_eq!(
            resolve_dart_pool_offset(&ctx, 0x10),
            Some("\"hello\"".to_string())
        );
        assert_eq!(resolve_dart_pool_offset(&ctx, 0x1000), None);
    }
}
