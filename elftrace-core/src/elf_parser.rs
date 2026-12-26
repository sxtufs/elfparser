use crate::model::{ElfInfo, ElfSectionDTO, ElfSegmentDTO, SData, SDataItem, SymsDTO};
use object::{Object, ObjectSection, ObjectSegment, ObjectSymbol};
use std::collections::HashMap;
use std::fs;
use std::ops::{Deref, DerefMut};
use std::path::Path;

/// View of the relocation data used for PLT/import scanning:
/// (relocations, is_rela, plt_start, plt_regions).
type PltRelView<'a> = (&'a [u8], bool, u64, Vec<(u64, &'a [u8])>);

/// File image of the open ELF.
///
/// A private (`MAP_PRIVATE`, copy-on-write) memory map keeps the resident cost
/// to the pages actually touched, so an 80 MB `.so` no longer needs 80 MB of
/// heap before the first byte is inspected. Patches are written into the
/// mapping, which copies only those pages in memory and never reaches the file
/// on disk. An empty file falls back to an in-heap [`RawImage::Owned`] buffer.
///
/// Pinned by `tests/mapped_image_tests.rs`
/// (`elf_context_maps_and_keeps_patches_in_memory`).
pub enum RawImage {
    Owned(Vec<u8>),
    Mapped(memmap2::MmapMut),
}

impl RawImage {
    pub fn open(path: &str) -> Result<Self, String> {
        let file =
            fs::File::open(Path::new(path)).map_err(|e| format!("Failed to read file: {}", e))?;
        if file.metadata().map(|m| m.len() > 0).unwrap_or(false) {
            // SAFETY: the mapping is private (MAP_PRIVATE); all access goes through
            // this type and patched pages are overlays that are never flushed.
            if let Ok(map) = unsafe { memmap2::MmapOptions::new().map_copy(&file) } {
                return Ok(RawImage::Mapped(map));
            }
        }
        let bytes = fs::read(Path::new(path)).map_err(|e| format!("Failed to read file: {}", e))?;
        Ok(RawImage::Owned(bytes))
    }
}

impl PartialEq for RawImage {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

impl std::fmt::Debug for RawImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self {
            RawImage::Owned(_) => "Owned",
            RawImage::Mapped(_) => "Mapped",
        };
        write!(f, "RawImage::{}({} bytes)", kind, self.len())
    }
}

impl Clone for RawImage {
    /// Detached heap copy. Only tests clone a context; the live app never does,
    /// so this does not reintroduce the whole-file read on the hot path.
    fn clone(&self) -> Self {
        RawImage::Owned(self.to_vec())
    }
}

impl Deref for RawImage {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            RawImage::Owned(v) => v,
            RawImage::Mapped(m) => m,
        }
    }
}

impl DerefMut for RawImage {
    fn deref_mut(&mut self) -> &mut [u8] {
        match self {
            RawImage::Owned(v) => v,
            RawImage::Mapped(m) => m,
        }
    }
}

/// One reversible in-place write: what the bytes were, what they became.
/// `patched` keeps each row's own timeline, so `list_patches` shows the bytes
/// that write produced rather than whatever sits in the buffer now.
#[derive(Clone)]
pub struct UndoEntry {
    pub address: u64,
    pub original: Vec<u8>,
    pub patched: Vec<u8>,
}

struct DynamicTables<'a> {
    dynamic: &'a [u8],
    dynstr: &'a [u8],
    dynsym: &'a [u8],
    jmprel: &'a [u8],
    rela_dyn: &'a [u8],
    init_array: &'a [u8],
    init_array_va: u64,
    pltgot_va: u64,
    is_rela: bool,
    exec_segments: Vec<(u64, &'a [u8])>,
}

/// Human-readable name for an ELF `e_machine` value.
///
/// This reports what the file *is*, not what the app can decode — the
/// disassembler and decompiler say that separately when they refuse an
/// architecture.
/// The ELF `e_machine` of a parsed image, as the number the DTOs report.
pub fn machine_of(obj: &object::File<'_>) -> u32 {
    match obj.architecture() {
        object::Architecture::Arm => 40,
        object::Architecture::Aarch64 => 183,
        object::Architecture::X86_64 => 62,
        object::Architecture::I386 => 3,
        object::Architecture::Mips => 8,
        object::Architecture::PowerPc => 20,
        object::Architecture::PowerPc64 => 21,
        object::Architecture::Riscv64 | object::Architecture::Riscv32 => 243,
        _ => 0,
    }
}

pub fn arch_name(e_machine: u32) -> &'static str {
    match e_machine {
        40 => "arm",
        183 => "aarch64",
        3 => "x86",
        62 => "x86_64",
        8 => "mips",
        20 => "ppc",
        21 => "ppc64",
        243 => "riscv",
        _ => "unknown",
    }
}

fn extract_dynamic_tables<'a>(raw: &'a [u8], is_64: bool) -> DynamicTables<'a> {
    let mut out = DynamicTables {
        dynamic: &[],
        dynstr: &[],
        dynsym: &[],
        jmprel: &[],
        rela_dyn: &[],
        init_array: &[],
        init_array_va: 0,
        pltgot_va: 0,
        is_rela: is_64,
        exec_segments: Vec::new(),
    };

    let (phoff, phentsize, phnum) = if is_64 {
        if raw.len() < 64 {
            return out;
        }
        (
            u64::from_le_bytes(raw[32..40].try_into().unwrap()) as usize,
            u16::from_le_bytes(raw[54..56].try_into().unwrap()) as usize,
            u16::from_le_bytes(raw[56..58].try_into().unwrap()) as usize,
        )
    } else {
        if raw.len() < 52 {
            return out;
        }
        (
            u32::from_le_bytes(raw[28..32].try_into().unwrap()) as usize,
            u16::from_le_bytes(raw[42..44].try_into().unwrap()) as usize,
            u16::from_le_bytes(raw[44..46].try_into().unwrap()) as usize,
        )
    };

    let mut loads: Vec<(u64, usize, usize)> = Vec::new();
    for i in 0..phnum {
        let off = phoff.saturating_add(i.saturating_mul(phentsize));
        if off + phentsize > raw.len() {
            break;
        }
        let ph = &raw[off..off + phentsize];
        let (p_type, p_flags, p_offset, p_vaddr, p_filesz) = if is_64 && phentsize >= 56 {
            (
                u32::from_le_bytes(ph[0..4].try_into().unwrap()),
                u32::from_le_bytes(ph[4..8].try_into().unwrap()),
                u64::from_le_bytes(ph[8..16].try_into().unwrap()) as usize,
                u64::from_le_bytes(ph[16..24].try_into().unwrap()),
                u64::from_le_bytes(ph[32..40].try_into().unwrap()) as usize,
            )
        } else if !is_64 && phentsize >= 32 {
            (
                u32::from_le_bytes(ph[0..4].try_into().unwrap()),
                u32::from_le_bytes(ph[24..28].try_into().unwrap()),
                u32::from_le_bytes(ph[4..8].try_into().unwrap()) as usize,
                u32::from_le_bytes(ph[8..12].try_into().unwrap()) as u64,
                u32::from_le_bytes(ph[16..20].try_into().unwrap()) as usize,
            )
        } else {
            continue;
        };

        if p_type == 1 && p_filesz > 0 && p_offset < raw.len() {
            let avail = p_filesz.min(raw.len() - p_offset);
            loads.push((p_vaddr, p_offset, avail));
            if (p_flags & 1) != 0 {
                out.exec_segments
                    .push((p_vaddr, &raw[p_offset..p_offset + avail]));
            }
        } else if p_type == 2 && p_filesz > 0 && p_offset < raw.len() {
            let avail = p_filesz.min(raw.len() - p_offset);
            out.dynamic = &raw[p_offset..p_offset + avail];
        }
    }

    let va_to_off = |va: u64| -> Option<(usize, usize)> {
        for &(seg_va, seg_off, seg_sz) in &loads {
            if va >= seg_va && va < seg_va.saturating_add(seg_sz as u64) {
                let delta = (va - seg_va) as usize;
                return Some((seg_off + delta, seg_sz - delta));
            }
        }
        None
    };

    let mut dt_strtab = 0u64;
    let mut dt_strsz = 0usize;
    let mut dt_symtab = 0u64;
    let mut dt_jmprel = 0u64;
    let mut dt_pltrelsz = 0usize;
    let mut dt_pltrel = if is_64 { 7u64 } else { 17u64 };
    let mut dt_rela = 0u64;
    let mut dt_relasz = 0usize;
    let mut dt_init_array = 0u64;
    let mut dt_init_arraysz = 0usize;

    let dyn_entry_sz = if is_64 { 16 } else { 8 };
    let mut pos = 0usize;
    while pos + dyn_entry_sz <= out.dynamic.len() {
        let (tag, val) = if is_64 {
            (
                u64::from_le_bytes(out.dynamic[pos..pos + 8].try_into().unwrap()),
                u64::from_le_bytes(out.dynamic[pos + 8..pos + 16].try_into().unwrap()),
            )
        } else {
            (
                u32::from_le_bytes(out.dynamic[pos..pos + 4].try_into().unwrap()) as u64,
                u32::from_le_bytes(out.dynamic[pos + 4..pos + 8].try_into().unwrap()) as u64,
            )
        };
        pos += dyn_entry_sz;
        if tag == 0 {
            break;
        }
        match tag {
            2 => dt_pltrelsz = val as usize,
            3 => out.pltgot_va = val,
            5 => dt_strtab = val,
            6 => dt_symtab = val,
            7 => dt_rela = val,
            8 => dt_relasz = val as usize,
            10 => dt_strsz = val as usize,
            20 => dt_pltrel = val,
            23 => dt_jmprel = val,
            25 => dt_init_array = val,
            27 => dt_init_arraysz = val as usize,
            _ => {}
        }
    }

    out.is_rela = dt_pltrel == 7;
    if dt_strtab != 0 {
        if let Some((off, max_sz)) = va_to_off(dt_strtab) {
            let sz = if dt_strsz > 0 {
                dt_strsz.min(max_sz)
            } else {
                max_sz
            };
            out.dynstr = &raw[off..off + sz];
        }
    }
    if dt_symtab != 0 {
        if let Some((off, max_sz)) = va_to_off(dt_symtab) {
            let end_off = if dt_strtab > dt_symtab {
                ((dt_strtab - dt_symtab) as usize).min(max_sz)
            } else {
                max_sz
            };
            out.dynsym = &raw[off..off + end_off];
        }
    }
    if dt_jmprel != 0 && dt_pltrelsz > 0 {
        if let Some((off, max_sz)) = va_to_off(dt_jmprel) {
            let sz = dt_pltrelsz.min(max_sz);
            out.jmprel = &raw[off..off + sz];
        }
    }
    if dt_rela != 0 && dt_relasz > 0 {
        if let Some((off, max_sz)) = va_to_off(dt_rela) {
            let sz = dt_relasz.min(max_sz);
            out.rela_dyn = &raw[off..off + sz];
        }
    }
    if dt_init_array != 0 && dt_init_arraysz > 0 {
        out.init_array_va = dt_init_array;
        if let Some((off, max_sz)) = va_to_off(dt_init_array) {
            let sz = dt_init_arraysz.min(max_sz);
            out.init_array = &raw[off..off + sz];
        }
    }

    out
}

fn extract_elf_segments(raw: &[u8], is_64: bool) -> Vec<ElfSegmentDTO> {
    let mut out = Vec::new();
    let (phoff, phentsize, phnum) = if is_64 {
        if raw.len() < 64 {
            return out;
        }
        (
            u64::from_le_bytes(raw[32..40].try_into().unwrap()) as usize,
            u16::from_le_bytes(raw[54..56].try_into().unwrap()) as usize,
            u16::from_le_bytes(raw[56..58].try_into().unwrap()) as usize,
        )
    } else {
        if raw.len() < 52 {
            return out;
        }
        (
            u32::from_le_bytes(raw[28..32].try_into().unwrap()) as usize,
            u16::from_le_bytes(raw[42..44].try_into().unwrap()) as usize,
            u16::from_le_bytes(raw[44..46].try_into().unwrap()) as usize,
        )
    };

    for i in 0..phnum {
        let off = phoff.saturating_add(i.saturating_mul(phentsize));
        let end = match off.checked_add(phentsize) {
            Some(e) if e <= raw.len() => e,
            _ => break,
        };
        let ph = &raw[off..end];
        let (p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz) = if is_64 && phentsize >= 56 {
            (
                u32::from_le_bytes(ph[0..4].try_into().unwrap()),
                u32::from_le_bytes(ph[4..8].try_into().unwrap()),
                u64::from_le_bytes(ph[8..16].try_into().unwrap()),
                u64::from_le_bytes(ph[16..24].try_into().unwrap()),
                u64::from_le_bytes(ph[32..40].try_into().unwrap()),
                u64::from_le_bytes(ph[40..48].try_into().unwrap()),
            )
        } else if !is_64 && phentsize >= 32 {
            (
                u32::from_le_bytes(ph[0..4].try_into().unwrap()),
                u32::from_le_bytes(ph[24..28].try_into().unwrap()),
                u32::from_le_bytes(ph[4..8].try_into().unwrap()) as u64,
                u32::from_le_bytes(ph[8..12].try_into().unwrap()) as u64,
                u32::from_le_bytes(ph[16..20].try_into().unwrap()) as u64,
                u32::from_le_bytes(ph[20..24].try_into().unwrap()) as u64,
            )
        } else {
            continue;
        };

        let type_name = match p_type {
            0 => "PT_NULL".to_string(),
            1 => "PT_LOAD".to_string(),
            2 => "PT_DYNAMIC".to_string(),
            3 => "PT_INTERP".to_string(),
            4 => "PT_NOTE".to_string(),
            6 => "PT_PHDR".to_string(),
            7 => "PT_TLS".to_string(),
            0x6474_e550 => "GNU_EH_FRAME".to_string(),
            0x6474_e551 => "GNU_STACK".to_string(),
            0x6474_e552 => "GNU_RELRO".to_string(),
            0x7000_0001 => "ARM_EXIDX".to_string(),
            other => format!("0x{:x}", other),
        };
        let flags = format!(
            "{}{}{}",
            if (p_flags & 4) != 0 { "R" } else { "-" },
            if (p_flags & 2) != 0 { "W" } else { "-" },
            if (p_flags & 1) != 0 { "X" } else { "-" }
        );
        out.push(ElfSegmentDTO {
            p_type: type_name,
            flags,
            vaddr: p_vaddr,
            offset: p_offset,
            filesz: p_filesz,
            memsz: p_memsz,
        });
    }
    out
}

pub struct ElfContext {
    pub path: String,
    pub raw: RawImage,
    pub syms_map: HashMap<u64, SymsDTO>,
    /// Dynamically unpacked/carved memory regions (e.g. heap code written by unpackers)
    pub dynamic_memory: std::sync::RwLock<std::collections::BTreeMap<u64, Vec<u8>>>,
    /// Memoized result of `get_info()`. `get_info` re-parses the whole ELF and
    /// rebuilds the symbol/section/segment tables on every call; the UI used to
    /// trigger 4+ of these per function selection. A RwLock-backed Option makes it
    /// a one-time cost while still allowing invalidation when `syms_map` mutates
    /// (rename_function, Il2Cpp symbol injection). A OnceLock could not be reset,
    /// which previously left the UI showing stale symbol names after a rename.
    info_cache: std::sync::RwLock<Option<ElfInfo>>,
    /// Sorted (start, end, name) symbol bounds for O(log n) enclosing-symbol
    /// lookups. Built lazily on first use; invalidated together with info_cache.
    symbol_index: std::sync::RwLock<Option<Vec<(u64, u64, String)>>>,
    /// Memoized `extract_strings()` result. Rhai `find_strings` and repeated
    /// plugin string rules used to walk every section and segment per call;
    /// cleared whenever the in-memory image changes.
    strings_cache: std::sync::RwLock<Option<SData>>,
    /// LIFO undo log pushed before every in-place patch. `undo_last` restores
    /// the original bytes. Shared by every patch path (quick, assemble,
    /// plugin, propagation, hex) so a single Undo covers all.
    undo_stack: Vec<UndoEntry>,
    /// Imported symbol name per GOT slot (relocation `r_offset`), with the PLT
    /// stub that jumps through it when the stub was decoded. Filled while the
    /// relocation tables are parsed, so a slot address can be named later
    /// without re-reading the ELF.
    got_imports: HashMap<u64, (String, Option<u64>)>,
    /// Monotonic counter bumped by every patch and undo. The Ghidra bridge
    /// caches its loaded image per revision, so patched bytes are never read
    /// from a stale snapshot.
    revision: u64,
    /// Content fingerprint of the image at open time. The picker's copy is
    /// content-addressed, but a file opened straight from the home folder can
    /// be rewritten between opens, so the bridge keys its image on the bytes
    /// rather than on the path.
    image_id: u64,
}

/// FNV-1a over the image bytes: a cheap identity for the loaded snapshot.
fn content_id(raw: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in raw {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

impl ElfContext {
    /// A minimal `ElfContext` with no file backing. Use this for tests that only
    /// exercise lifter and codegen logic where the context is passed but never
    /// actually read for ELF data. Avoids requiring committed fixture binaries
    /// in CI environments that can't ship .so files alongside the source.
    ///
    /// Reads of `raw` and `syms_map` succeed but return empty data, so any
    /// test that decompiles or disassembles real code gets empty output and a
    /// vacuous pass. Do NOT use this for tests that need a real image.
    pub fn stub() -> Self {
        Self {
            path: String::from("<stub>"),
            raw: RawImage::Owned(Vec::new()),
            syms_map: HashMap::new(),
            info_cache: std::sync::RwLock::new(None),
            symbol_index: std::sync::RwLock::new(None),
            strings_cache: std::sync::RwLock::new(None),
            undo_stack: Vec::new(),
            got_imports: HashMap::new(),
            dynamic_memory: std::sync::RwLock::new(std::collections::BTreeMap::new()),
            revision: 0,
            image_id: 0,
        }
    }

    pub fn get_dynamic_bytes(&self, vaddr: u64) -> Option<Vec<u8>> {
        if let Ok(guard) = self.dynamic_memory.read() {
            for (&base, bytes) in guard.iter().rev() {
                if vaddr >= base && vaddr < base + bytes.len() as u64 {
                    let offset = (vaddr - base) as usize;
                    return Some(bytes[offset..].to_vec());
                }
            }
        }
        None
    }

    pub fn insert_dynamic_bytes(&self, vaddr: u64, bytes: Vec<u8>) {
        if let Ok(mut guard) = self.dynamic_memory.write() {
            guard.insert(vaddr, bytes);
        }
    }

    pub fn open(path: &str) -> Result<Self, String> {
        Self::build(path, RawImage::open(path)?)
    }

    /// The same context over bytes that are already in memory (an APK member
    /// that was never written to disk).
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, String> {
        Self::build("<memory>", RawImage::Owned(bytes))
    }

    fn build(path: &str, raw: RawImage) -> Result<Self, String> {
        if raw.len() < 4 || &raw[0..4] != b"\x7fELF" {
            return Err("Not a valid ELF file".to_string());
        }

        let mut syms_map = HashMap::new();
        let mut got_imports: HashMap<u64, (String, Option<u64>)> = HashMap::new();
        if let Ok(obj_file) = object::File::parse(&*raw) {
            let e_machine = match obj_file.architecture() {
                object::Architecture::Arm => 40,
                object::Architecture::Aarch64 => 183,
                object::Architecture::X86_64 => 62,
                object::Architecture::I386 => 3,
                _ => 0,
            };

            for sym in obj_file.dynamic_symbols() {
                if let Ok(name) = sym.name() {
                    if !name.is_empty() && !name.starts_with('$') {
                        let addr = sym.address();
                        let size = sym.size();
                        let is_thumb = if e_machine == 40 {
                            (addr & 1) != 0
                        } else {
                            false
                        };
                        let clean_addr = if e_machine == 40 { addr & !1 } else { addr };
                        let demangled = demangle_name(name);
                        let (jni_class, jni_method) = parse_jni_name(name);
                        syms_map.insert(
                            clean_addr,
                            SymsDTO {
                                sym: name.to_string(),
                                value: clean_addr,
                                size,
                                thumb: is_thumb,
                                demangled,
                                jni_class,
                                jni_method,
                                json: None,
                            },
                        );
                    }
                }
            }
            for sym in obj_file.symbols() {
                if let Ok(name) = sym.name() {
                    if !name.is_empty() && !name.starts_with('$') {
                        let addr = sym.address();
                        let size = sym.size();
                        let is_thumb = if e_machine == 40 {
                            (addr & 1) != 0
                        } else {
                            false
                        };
                        let clean_addr = if e_machine == 40 { addr & !1 } else { addr };
                        let demangled = demangle_name(name);
                        let (jni_class, jni_method) = parse_jni_name(name);
                        syms_map.entry(clean_addr).or_insert(SymsDTO {
                            sym: name.to_string(),
                            value: clean_addr,
                            size,
                            thumb: is_thumb,
                            demangled,
                            jni_class,
                            jni_method,
                            json: None,
                        });
                    }
                }
            }

            // Resolve PLT stub names so imported functions (malloc, free, strlen, __android_log_print)
            // appear with real names in Disassembly, Decompiler, and Call Hierarchy!
            // Falls back to PT_DYNAMIC + PT_LOAD when section headers are stripped/corrupted (e.g. LIAPP).
            let is_64 = matches!(
                obj_file.architecture(),
                object::Architecture::Aarch64
                    | object::Architecture::X86_64
                    | object::Architecture::Riscv64
            );
            let dyn_tables = extract_dynamic_tables(&raw, is_64);

            let plt_section = obj_file
                .section_by_name(".plt")
                .or_else(|| obj_file.section_by_name(".plt.sec"))
                .or_else(|| obj_file.section_by_name(".plt.got"));
            let rela_plt_section = obj_file
                .section_by_name(".rela.plt")
                .or_else(|| obj_file.section_by_name(".rel.plt"));

            let sec_dynstr = obj_file
                .section_by_name(".dynstr")
                .and_then(|s| s.data().ok())
                .unwrap_or(&[]);
            let sec_dynsym = obj_file
                .section_by_name(".dynsym")
                .and_then(|s| s.data().ok())
                .unwrap_or(&[]);

            let dynstr_data = if sec_dynstr.len() > 1 {
                sec_dynstr
            } else {
                dyn_tables.dynstr
            };
            let dynsym_data =
                if sec_dynsym.len() > dyn_tables.dynsym.len() && sec_dynsym.len() > 256 {
                    sec_dynsym
                } else if !dyn_tables.dynsym.is_empty() {
                    dyn_tables.dynsym
                } else {
                    sec_dynsym
                };

            let (rel_data, is_rela, plt_start, plt_regions): PltRelView<'_> =
                if let (Some(plt), Some(rela_plt)) = (plt_section, rela_plt_section) {
                    let p_bytes = plt.data().unwrap_or(&[]);
                    let r_bytes = rela_plt.data().unwrap_or(&[]);
                    if p_bytes.len() > 16 && r_bytes.len() > 8 {
                        (
                            r_bytes,
                            rela_plt.name().unwrap_or("").contains("rela"),
                            plt.address(),
                            vec![(plt.address(), p_bytes)],
                        )
                    } else {
                        (
                            dyn_tables.jmprel,
                            dyn_tables.is_rela,
                            0,
                            dyn_tables.exec_segments.clone(),
                        )
                    }
                } else {
                    (
                        dyn_tables.jmprel,
                        dyn_tables.is_rela,
                        0,
                        dyn_tables.exec_segments.clone(),
                    )
                };

            if !rel_data.is_empty() && !dynstr_data.is_empty() && !dynsym_data.is_empty() {
                let (header_size, stub_size) = match e_machine {
                    183 => (32u64, 16u64), // AArch64: 32B header, 16B per stub
                    62 => (16u64, 16u64),  // x86_64: 16B header, 16B per stub
                    3 => (16u64, 16u64),   // i386: 16B header, 16B per stub
                    40 => (20u64, 12u64),  // ARM32: 20B header, 12B per stub
                    _ => (16u64, 16u64),
                };

                let get_dynsym_name = |sym_idx: usize| -> Option<String> {
                    let sym_entry_size = if is_64 { 24 } else { 16 };
                    let off = sym_idx * sym_entry_size;
                    if off + 4 <= dynsym_data.len() {
                        let st_name =
                            u32::from_le_bytes(dynsym_data[off..off + 4].try_into().ok()?) as usize;
                        if st_name < dynstr_data.len() {
                            let slice = &dynstr_data[st_name..];
                            if let Some(nul) = slice.iter().position(|&b| b == 0) {
                                return std::str::from_utf8(&slice[..nul])
                                    .ok()
                                    .map(|s| s.to_string());
                            }
                        }
                    }
                    None
                };

                // Decode .plt stubs for AArch64 and ARM32 to map each GOT slot (r_offset)
                // to its exact PLT stub address.
                let mut got_to_stub: HashMap<u64, u64> = HashMap::new();
                // Thumb veneers that branch to an ARM PLT stub; named after the
                // stub once the relocations give the stubs their import names.
                let mut thumb_thunks: Vec<(u64, u64)> = Vec::new();
                if e_machine == 183 {
                    for &(region_va, plt_bytes) in &plt_regions {
                        let mut off = 0usize;
                        while off + 12 <= plt_bytes.len() {
                            let w0 =
                                u32::from_le_bytes(plt_bytes[off..off + 4].try_into().unwrap());
                            let w1 =
                                u32::from_le_bytes(plt_bytes[off + 4..off + 8].try_into().unwrap());
                            let w2 = u32::from_le_bytes(
                                plt_bytes[off + 8..off + 12].try_into().unwrap(),
                            );
                            let w3 = if off + 16 <= plt_bytes.len() {
                                u32::from_le_bytes(
                                    plt_bytes[off + 12..off + 16].try_into().unwrap(),
                                )
                            } else {
                                0
                            };
                            let is_adrp_ldr_br = (w0 & 0x9F00_001F) == 0x9000_0010
                                && (w1 & 0xFFC0_03FF) == 0xF940_0211
                                && (w2 == 0xD61F_0220 || w3 == 0xD61F_0220);
                            let is_adrp_add_ldr_br = (w0 & 0x9F00_001F) == 0x9000_0010
                                && (w1 & 0xFFC0_03FF) == 0x9100_0210
                                && w2 == 0xF940_0211
                                && w3 == 0xD61F_0220;
                            if is_adrp_ldr_br || is_adrp_add_ldr_br {
                                let pc = region_va + off as u64;
                                let immlo = ((w0 >> 29) & 0x3) as i64;
                                let immhi = ((w0 >> 5) & 0x7_FFFF) as i64;
                                let mut imm21 = (immhi << 2) | immlo;
                                if (imm21 & (1 << 20)) != 0 {
                                    imm21 |= !0x1F_FFFF;
                                }
                                let page = ((pc & !0xFFF) as i64).wrapping_add(imm21 << 12) as u64;
                                let byte_off = if is_adrp_add_ldr_br {
                                    ((w1 >> 10) & 0xFFF) as u64
                                } else {
                                    (((w1 >> 10) & 0xFFF) as u64) * 8
                                };
                                let got_addr = page.wrapping_add(byte_off);
                                let stub_start = if off >= 4 {
                                    let prev = u32::from_le_bytes(
                                        plt_bytes[off - 4..off].try_into().unwrap(),
                                    );
                                    if prev == 0xD503_245F {
                                        pc - 4
                                    } else {
                                        pc
                                    }
                                } else {
                                    pc
                                };
                                got_to_stub.entry(got_addr).or_insert(stub_start);
                            }
                            off += 4;
                        }
                    }
                } else if e_machine == 40 {
                    // Thumb veneers live in .text, not .plt, so scan both.
                    let text_section = obj_file.section_by_name(".text");
                    let mut scan: Vec<(u64, &[u8])> =
                        plt_regions.iter().map(|&(a, b)| (a, b)).collect();
                    if let Some(text) = text_section {
                        if let Ok(bytes) = text.data() {
                            scan.push((text.address(), bytes));
                        }
                    }
                    for &(region_va, plt_bytes) in &scan {
                        let mut off = 0usize;
                        while off + 12 <= plt_bytes.len() {
                            let w0 =
                                u32::from_le_bytes(plt_bytes[off..off + 4].try_into().unwrap());
                            let w1 =
                                u32::from_le_bytes(plt_bytes[off + 4..off + 8].try_into().unwrap());
                            let w2 = u32::from_le_bytes(
                                plt_bytes[off + 8..off + 12].try_into().unwrap(),
                            );
                            if (w0 & 0xFFFF_F000) == 0xE28F_C000
                                && (w1 & 0xFFFF_F000) == 0xE28C_C000
                                && (w2 & 0xFFFF_F000) == 0xE5BC_F000
                            {
                                let pc = region_va + off as u64;
                                let imm0 = (w0 & 0xFF).rotate_right(((w0 >> 8) & 0xF) * 2) as u64;
                                let imm1 = (w1 & 0xFF).rotate_right(((w1 >> 8) & 0xF) * 2) as u64;
                                let imm2 = (w2 & 0xFFF) as u64;
                                let got_addr = (pc + 8)
                                    .wrapping_add(imm0)
                                    .wrapping_add(imm1)
                                    .wrapping_add(imm2);
                                got_to_stub.entry(got_addr).or_insert(pc);
                            } else if (w0 & 0x0000_FFF0) == 0x0000_F240
                                && (w0 >> 24) & 0xF == 0xC
                                && (w1 >> 24) & 0xF == 0xC
                                && (w2 & 0xFFFF) == 0x44FC
                                && (w2 >> 16) == 0x4760
                            {
                                // Thumb long thunk: movw r12,#lo; movt r12,#hi;
                                // add r12,pc; bx r12 — the veneer LLVM emits for
                                // a Thumb call to an import. It branches to the
                                // ARM PLT stub named for the import.
                                let pc = region_va + off as u64;
                                let h1 = (w0 & 0xFFFF) as u64;
                                let h2 = (w0 >> 16) as u64;
                                let h3 = (w1 & 0xFFFF) as u64;
                                let h4 = (w1 >> 16) as u64;
                                let lo = ((h1 & 0xF) << 12)
                                    | (((h1 >> 10) & 1) << 11)
                                    | (((h2 >> 12) & 0x7) << 8)
                                    | (h2 & 0xFF);
                                let hi = ((h3 & 0xF) << 12)
                                    | (((h3 >> 10) & 1) << 11)
                                    | (((h4 >> 12) & 0x7) << 8)
                                    | (h4 & 0xFF);
                                let add_pc = (pc + 12) & !3;
                                let target = add_pc.wrapping_add(lo).wrapping_add(hi << 16);
                                thumb_thunks.push((pc, target));
                            }
                            off += 2;
                        }
                    }
                } else if e_machine == 62 {
                    for &(region_va, plt_bytes) in &plt_regions {
                        let mut off = 0usize;
                        while off + 12 <= plt_bytes.len() {
                            if plt_bytes[off] == 0xFF
                                && plt_bytes[off + 1] == 0x25
                                && plt_bytes[off + 6] == 0x68
                                && plt_bytes[off + 11] == 0xE9
                            {
                                let pc = region_va + off as u64;
                                let disp = i32::from_le_bytes(
                                    plt_bytes[off + 2..off + 6].try_into().unwrap(),
                                ) as i64;
                                let got_addr = (pc + 6).wrapping_add(disp as u64);
                                let stub_start = if off >= 4
                                    && plt_bytes[off - 4..off] == [0xF3, 0x0F, 0x1E, 0xFA]
                                {
                                    pc - 4
                                } else {
                                    pc
                                };
                                got_to_stub.entry(got_addr).or_insert(stub_start);
                                off += 16;
                                continue;
                            }
                            off += 1;
                        }
                    }
                } else if e_machine == 3 {
                    for &(region_va, plt_bytes) in &plt_regions {
                        let mut off = 0usize;
                        while off + 12 <= plt_bytes.len() {
                            if plt_bytes[off] == 0xFF
                                && (plt_bytes[off + 1] == 0xA3 || plt_bytes[off + 1] == 0x25)
                                && plt_bytes[off + 6] == 0x68
                                && plt_bytes[off + 11] == 0xE9
                            {
                                let pc = region_va + off as u64;
                                let disp = u32::from_le_bytes(
                                    plt_bytes[off + 2..off + 6].try_into().unwrap(),
                                ) as u64;
                                let got_addr = if plt_bytes[off + 1] == 0xA3 {
                                    dyn_tables.pltgot_va.wrapping_add(disp)
                                } else {
                                    disp
                                };
                                got_to_stub.entry(got_addr).or_insert(pc);
                                off += 16;
                                continue;
                            }
                            off += 1;
                        }
                    }
                }

                let entry_size = if is_64 {
                    if is_rela {
                        24
                    } else {
                        16
                    }
                } else if is_rela {
                    12
                } else {
                    8
                };

                let count = rel_data.len() / entry_size;
                for idx in 0..count {
                    let entry = &rel_data[idx * entry_size..(idx + 1) * entry_size];
                    let r_offset = if is_64 {
                        u64::from_le_bytes(entry[0..8].try_into().unwrap_or([0; 8]))
                    } else {
                        u32::from_le_bytes(entry[0..4].try_into().unwrap_or([0; 4])) as u64
                    };
                    let sym_idx = if is_64 {
                        let r_info = u64::from_le_bytes(entry[8..16].try_into().unwrap_or([0; 8]));
                        (r_info >> 32) as usize
                    } else {
                        let r_info = u32::from_le_bytes(entry[4..8].try_into().unwrap_or([0; 4]));
                        (r_info >> 8) as usize
                    };

                    if let Some(raw_name) = get_dynsym_name(sym_idx) {
                        let clean_name = raw_name.split('@').next().unwrap_or(&raw_name);
                        if !clean_name.is_empty() {
                            let stub_addr = got_to_stub.get(&r_offset).copied().or_else(|| {
                                if plt_start > 0 {
                                    Some(plt_start + header_size + (idx as u64 * stub_size))
                                } else {
                                    None
                                }
                            });
                            got_imports
                                .entry(r_offset)
                                .or_insert_with(|| (clean_name.to_string(), stub_addr));
                            if let Some(stub_addr) = stub_addr {
                                let demangled = demangle_name(clean_name);
                                syms_map.entry(stub_addr).or_insert(SymsDTO {
                                    sym: clean_name.to_string(),
                                    value: stub_addr,
                                    size: stub_size,
                                    thumb: false,
                                    demangled,
                                    jni_class: None,
                                    jni_method: None,
                                    json: None,
                                });
                                for &(thunk, target) in &thumb_thunks {
                                    if target != stub_addr {
                                        continue;
                                    }
                                    if let Some(base) = syms_map.get(&stub_addr).cloned() {
                                        syms_map.entry(thunk).or_insert(SymsDTO {
                                            value: thunk,
                                            thumb: true,
                                            ..base
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Inject .init_array constructors from PT_DYNAMIC only when section headers are
            // stripped/corrupted (e.g. LIAPP), so normal ELFs with hundreds of C++ ctors stay clean.
            let sections_corrupted = obj_file.section_by_name(".text").is_none()
                || obj_file
                    .section_by_name(".init_array")
                    .map(|s| s.size() <= 16)
                    .unwrap_or(true);
            let ptr_sz = if is_64 { 8 } else { 4 };
            if sections_corrupted && !dyn_tables.init_array.is_empty() {
                let mut rela_addends: HashMap<u64, u64> = HashMap::new();
                if is_64 && !dyn_tables.rela_dyn.is_empty() {
                    for chunk in dyn_tables.rela_dyn.as_chunks::<24>().0 {
                        let r_off = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                        let r_add = i64::from_le_bytes(chunk[16..24].try_into().unwrap());
                        if r_add > 0 {
                            rela_addends.insert(r_off, r_add as u64);
                        }
                    }
                }
                let n_init = dyn_tables.init_array.len() / ptr_sz;
                for idx in 0..n_init {
                    let slot_va = dyn_tables.init_array_va + (idx * ptr_sz) as u64;
                    let slot = &dyn_tables.init_array[idx * ptr_sz..(idx + 1) * ptr_sz];
                    let mut raw_ptr = if is_64 {
                        u64::from_le_bytes(slot.try_into().unwrap_or([0; 8]))
                    } else {
                        u32::from_le_bytes(slot.try_into().unwrap_or([0; 4])) as u64
                    };
                    if raw_ptr == 0 {
                        if let Some(&addend) = rela_addends.get(&slot_va) {
                            raw_ptr = addend;
                        }
                    }
                    if raw_ptr != 0 && raw_ptr != u64::MAX {
                        let is_thumb = !is_64 && (raw_ptr & 1) != 0;
                        let clean_ptr = if is_64 { raw_ptr } else { raw_ptr & !1 };
                        syms_map.entry(clean_ptr).or_insert(SymsDTO {
                            sym: format!("init_array_{}", idx),
                            value: clean_ptr,
                            size: 0,
                            thumb: is_thumb,
                            demangled: None,
                            jni_class: None,
                            jni_method: None,
                            json: None,
                        });
                    }
                }
            }
        }

        let image_id = content_id(&raw);
        let mut ctx = Self {
            path: path.to_string(),
            raw,
            syms_map,
            dynamic_memory: std::sync::RwLock::new(std::collections::BTreeMap::new()),
            info_cache: std::sync::RwLock::new(None),
            symbol_index: std::sync::RwLock::new(None),
            strings_cache: std::sync::RwLock::new(None),
            undo_stack: Vec::new(),
            got_imports,
            revision: 1,
            image_id,
        };
        ctx.auto_label_jni();
        ctx.discover_itanium_vtables();
        ctx.discover_go_pclntab();
        Ok(ctx)
    }

    /// `RegisterNatives` entries found in `JNI_OnLoad`, as
    /// `(address, method name, signature)`. The table carries no class name, so
    /// this is a native-side registration, not proof of which Java class owns it.
    pub fn register_natives(&self) -> Vec<(u64, String, String)> {
        match self.get_info() {
            Ok(info) => register_native_rows(&info.syms),
            Err(_) => Vec::new(),
        }
    }

    pub fn get_info(&self) -> Result<ElfInfo, String> {
        // Fast path: return the memoized result instead of re-parsing the ELF.
        if let Ok(guard) = self.info_cache.read() {
            if let Some(cached) = guard.as_ref() {
                return Ok(cached.clone());
            }
        }
        let obj_file =
            object::File::parse(&*self.raw).map_err(|e| format!("Failed to parse ELF: {}", e))?;

        let is_64 = obj_file.is_64();
        let entry = obj_file.entry();

        let e_machine = match obj_file.architecture() {
            object::Architecture::Aarch64 => 183, // EM_AARCH64
            object::Architecture::Arm => 40,      // EM_ARM
            object::Architecture::X86_64 => 62,   // EM_X86_64
            object::Architecture::I386 => 3,      // EM_386
            object::Architecture::Riscv64 => 243, // EM_RISCV
            _ => 0,
        };

        let mut soname = String::new();
        let mut libraries = Vec::new();
        let interpreter = None;

        // Extract soname and DT_NEEDED from dynamic section
        let mut dynstr_data = Vec::new();
        let mut dynamic_data = Vec::new();

        for section in obj_file.sections() {
            if let Ok(name) = section.name() {
                if name == ".dynstr" {
                    if let Ok(data) = section.data() {
                        dynstr_data = data.to_vec();
                    }
                } else if name == ".dynamic" {
                    if let Ok(data) = section.data() {
                        dynamic_data = data.to_vec();
                    }
                }
            }
        }

        if dynstr_data.len() <= 1 || dynamic_data.len() <= 1 {
            let dyn_tables = extract_dynamic_tables(&self.raw, is_64);
            if dynstr_data.len() <= 1 && !dyn_tables.dynstr.is_empty() {
                dynstr_data = dyn_tables.dynstr.to_vec();
            }
            if dynamic_data.len() <= 1 && !dyn_tables.dynamic.is_empty() {
                dynamic_data = dyn_tables.dynamic.to_vec();
            }
        }

        if !dynstr_data.is_empty() && !dynamic_data.is_empty() {
            let read_dyn_str = |off: usize| -> Option<String> {
                if off < dynstr_data.len() {
                    let slice = &dynstr_data[off..];
                    if let Some(nul) = slice.iter().position(|&b| b == 0) {
                        return Some(String::from_utf8_lossy(&slice[..nul]).to_string());
                    }
                }
                None
            };

            if is_64 {
                for chunk in dynamic_data.as_chunks::<16>().0 {
                    let tag = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                    let val = u64::from_le_bytes(chunk[8..16].try_into().unwrap()) as usize;
                    if tag == 1 {
                        // DT_NEEDED
                        if let Some(lib_name) = read_dyn_str(val) {
                            libraries.push(lib_name);
                        }
                    } else if tag == 14 {
                        // DT_SONAME
                        if let Some(s) = read_dyn_str(val) {
                            soname = s;
                        }
                    }
                }
            } else {
                for chunk in dynamic_data.as_chunks::<8>().0 {
                    let tag = u32::from_le_bytes(chunk[0..4].try_into().unwrap()) as u64;
                    let val = u32::from_le_bytes(chunk[4..8].try_into().unwrap()) as usize;
                    if tag == 1 {
                        // DT_NEEDED
                        if let Some(lib_name) = read_dyn_str(val) {
                            libraries.push(lib_name);
                        }
                    } else if tag == 14 {
                        // DT_SONAME
                        if let Some(s) = read_dyn_str(val) {
                            soname = s;
                        }
                    }
                }
            }
        }

        let mut syms: Vec<SymsDTO> = self.syms_map.values().cloned().collect();
        syms.sort_by_key(|s| s.value);

        let segments = extract_elf_segments(&self.raw, is_64);
        let mut sections = Vec::new();
        for sec in obj_file.sections() {
            let name = sec.name().unwrap_or("").to_string();
            let (offset, _) = sec.file_range().unwrap_or((0, 0));
            let flags = if let object::SectionFlags::Elf { sh_flags, .. } = sec.flags() {
                let sh_flags = sh_flags.0;
                format!(
                    "{}{}{}",
                    if (sh_flags & 0x2) != 0 { "A" } else { "-" },
                    if (sh_flags & 0x1) != 0 { "W" } else { "-" },
                    if (sh_flags & 0x4) != 0 { "X" } else { "-" }
                )
            } else {
                "---".to_string()
            };
            let sh_type = format!("{:?}", sec.kind());
            sections.push(ElfSectionDTO {
                name,
                sh_type,
                flags,
                vaddr: sec.address(),
                offset,
                size: sec.size(),
            });
        }

        let telfhash = compute_telfhash(&self.got_imports);
        let info = ElfInfo {
            e_machine,
            entry,
            is_64,
            soname,
            interpreter,
            libraries,
            syms,
            segments,
            sections,
            telfhash,
        };
        // Cache the successful build. If another thread raced us, keep whichever
        // value landed first; both are identical in content.
        if let Ok(mut guard) = self.info_cache.write() {
            if guard.is_none() {
                *guard = Some(info.clone());
            }
        }
        Ok(info)
    }

    /// Return the name of the symbol whose address range encloses `vaddr`.
    /// Uses an exact-match fast path, then a binary search over a lazily-built
    /// sorted (start, end, name) table. This replaces the previous O(n) linear
    /// scan that `plugins::find_enclosing_symbol` did for every finding.
    pub fn enclosing_symbol(&self, vaddr: u64) -> Option<String> {
        if let Some(sym) = self.syms_map.get(&vaddr) {
            return Some(sym.demangled.clone().unwrap_or_else(|| sym.sym.clone()));
        }
        // Lazily build the sorted symbol index under a write lock, then read it
        // back under a read lock for the binary search. The index is invalidated
        // (reset to None) whenever syms_map mutates, so it is rebuilt on demand.
        if let Ok(mut guard) = self.symbol_index.write() {
            if guard.is_none() {
                let mut v: Vec<(u64, u64, String)> = self
                    .syms_map
                    .iter()
                    .filter(|(addr, _)| **addr != 0)
                    .map(|(&addr, sym)| {
                        let end = if sym.size > 0 {
                            addr.saturating_add(sym.size)
                        } else {
                            addr.saturating_add(0x1000)
                        };
                        (
                            addr,
                            end,
                            sym.demangled.clone().unwrap_or_else(|| sym.sym.clone()),
                        )
                    })
                    .collect();
                v.sort_by_key(|e| e.0);
                *guard = Some(v);
            }
        }
        let index_guard = match self.symbol_index.read() {
            Ok(g) => g,
            Err(_) => return None,
        };
        let index = index_guard.as_ref()?;
        // Find the greatest start <= vaddr, then verify vaddr < its end.
        match index.binary_search_by(|e| {
            if e.0 <= vaddr {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Greater
            }
        }) {
            Ok(_) => None, // exact start handled above; should not reach here
            Err(0) => None,
            Err(pos) => {
                let (_, end, name) = &index[pos - 1];
                if vaddr < *end {
                    Some(name.clone())
                } else {
                    None
                }
            }
        }
    }

    /// Return the smallest symbol start address strictly greater than `vaddr`.
    /// Used to bound a function's extent so a size-0 / unknown symbol cannot
    /// decode into the following function before hitting a terminator.
    /// Reuses the same lazily-built sorted symbol index as `enclosing_symbol`.
    pub fn next_symbol_start(&self, vaddr: u64) -> Option<u64> {
        if let Ok(mut guard) = self.symbol_index.write() {
            if guard.is_none() {
                let mut v: Vec<(u64, u64, String)> = self
                    .syms_map
                    .iter()
                    .filter(|(addr, _)| **addr != 0)
                    .map(|(&addr, sym)| {
                        let end = if sym.size > 0 {
                            addr.saturating_add(sym.size)
                        } else {
                            addr.saturating_add(0x1000)
                        };
                        (
                            addr,
                            end,
                            sym.demangled.clone().unwrap_or_else(|| sym.sym.clone()),
                        )
                    })
                    .collect();
                v.sort_by_key(|e| e.0);
                *guard = Some(v);
            }
        }
        let index_guard = self.symbol_index.read().ok()?;
        let index = index_guard.as_ref()?;
        // First entry whose start is strictly greater than vaddr.
        let pos = index.partition_point(|e| e.0 <= vaddr);
        index.get(pos).map(|e| e.0)
    }

    /// Invalidate the memoized `get_info()` result and the sorted symbol index.
    /// MUST be called after any mutation of `syms_map` (rename_function, Il2Cpp
    /// symbol injection) so the next `get_info()` / `enclosing_symbol()` rebuild
    /// from the current symbol table instead of returning stale data.
    pub fn invalidate_symbol_caches(&self) {
        if let Ok(mut g) = self.info_cache.write() {
            *g = None;
        }
        if let Ok(mut g) = self.symbol_index.write() {
            *g = None;
        }
    }

    pub fn vaddr_to_offset(&self, vaddr: u64) -> Option<u64> {
        if vaddr == 0 {
            return None;
        }
        let obj_file = object::File::parse(&*self.raw).ok()?;

        // Try the section headers first.
        for section in obj_file.sections() {
            let sec_addr = section.address();
            let sec_size = section.size();
            // In ELF, sections not loaded into memory have VMA 0; only allocated sections have valid VMA
            if sec_addr == 0 || sec_size == 0 {
                continue;
            }
            if let Some(sec_end) = sec_addr.checked_add(sec_size) {
                if vaddr >= sec_addr && vaddr < sec_end {
                    let delta = vaddr - sec_addr;
                    // `size()` can exceed the bytes actually present in the file
                    // (SHT_NOBITS/compressed or a crafted header), so the file
                    // range, not the section range, bounds the result.
                    if let Some((file_off, file_size)) = section.file_range() {
                        if delta < file_size {
                            if let Some(offset) = file_off.checked_add(delta) {
                                return Some(offset);
                            }
                        }
                    }
                }
            }
        }

        // Program headers (PT_LOAD segments), a fallback for stripped / packed binaries.
        for segment in obj_file.segments() {
            let seg_addr = segment.address();
            let seg_size = segment.size();
            if seg_size == 0 {
                continue;
            }
            if let Some(seg_end) = seg_addr.checked_add(seg_size) {
                if vaddr >= seg_addr && vaddr < seg_end {
                    let (file_off, file_size) = segment.file_range();
                    let delta = vaddr - seg_addr;
                    if delta < file_size {
                        return Some(file_off + delta);
                    }
                }
            }
        }

        None
    }

    pub fn offset_to_vaddr(&self, offset: u64) -> Option<u64> {
        let obj_file = object::File::parse(&*self.raw).ok()?;

        for section in obj_file.sections() {
            if let Some((file_off, file_size)) = section.file_range() {
                if offset >= file_off && offset < file_off + file_size {
                    return Some(section.address() + (offset - file_off));
                }
            }
        }

        for segment in obj_file.segments() {
            let (file_off, file_size) = segment.file_range();
            if offset >= file_off && offset < file_off + file_size {
                return Some(segment.address() + (offset - file_off));
            }
        }

        None
    }

    pub fn get_string_at_vaddr(&self, vaddr: u64) -> Option<String> {
        let offset = self.vaddr_to_offset(vaddr)? as usize;
        if offset >= self.raw.len() {
            return None;
        }
        let slice = &self.raw[offset..];
        let end = slice.iter().position(|&b| b == 0)?;
        if (2..=80).contains(&end) {
            if let Ok(s) = std::str::from_utf8(&slice[..end]) {
                if s.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
                    return Some(s.to_string());
                }
            }
        }
        None
    }

    pub fn is_executable_address(&self, address: u64) -> bool {
        // Correctness: an address only counts as executable if it provably falls
        // inside an executable section OR an executable PT_LOAD segment. The
        // previous fallback returned `true` for ANY address that matched no
        // region (and for any unparseable file), which let `validate_patch_target`
        // accept writes into .rodata/.data or into a completely bogus vaddr.
        //
        // Section-stripped/packed ELFs (e.g. LIAPP) are still handled: their
        // PT_LOAD segments carry the real PF_X flag, and the segment loop below
        // is authoritative when no section claims the address.
        let obj = match object::File::parse(&*self.raw) {
            Ok(o) => o,
            // Cannot prove executability without a parseable object; refuse.
            Err(_) => return false,
        };
        use object::{Object, ObjectSection};
        for section in obj.sections() {
            let start = section.address();
            let size = section.size();
            if size > 0 && address >= start && address < start.saturating_add(size) {
                let name = section.name().unwrap_or("");
                if name.contains("text")
                    || name.contains("plt")
                    || name.contains("init")
                    || name.contains("fini")
                {
                    return true;
                }
                if let object::SectionFlags::Elf { sh_flags, .. } = section.flags() {
                    let shf_execinstr = 0x4u64;
                    if (sh_flags.0 & shf_execinstr) != 0 {
                        return true;
                    }
                }
                // Address is inside a *known* non-executable section: definitively false.
                return false;
            }
        }
        use object::ObjectSegment;
        for segment in obj.segments() {
            let start = segment.address();
            let size = segment.size();
            if size > 0 && address >= start && address < start.saturating_add(size) {
                if let object::SegmentFlags::Elf { p_flags, .. } = segment.flags() {
                    return (p_flags.0 & 1) != 0; // PF_X = 1
                }
                // Segment found but flags are non-ELF: cannot prove executable.
                return false;
            }
        }
        // Not inside any section or segment: not executable.
        false
    }

    pub fn get_section_name_for_vaddr(&self, address: u64) -> Option<String> {
        if let Ok(obj) = object::File::parse(&*self.raw) {
            use object::{Object, ObjectSection};
            for section in obj.sections() {
                let start = section.address();
                let size = section.size();
                if address >= start && address < start + size {
                    return section.name().ok().map(|s| s.to_string());
                }
            }
        }
        None
    }

    pub fn scan_dynamic_jni(&mut self) -> usize {
        let is_64 = match object::File::parse(&*self.raw) {
            Ok(f) => f.is_64(),
            Err(_) => true,
        };

        let mut data_slices: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut text_range: Option<(u64, u64)> = None;

        if let Ok(obj_file) = object::File::parse(&*self.raw) {
            for sec in obj_file.sections() {
                let name = sec.name().unwrap_or("");
                if name == ".text" {
                    text_range = Some((sec.address(), sec.address() + sec.size()));
                } else if name == ".data" || name == ".rodata" || name == ".data.rel.ro" {
                    if let Ok(bytes) = sec.data() {
                        data_slices.push((sec.address(), bytes.to_vec()));
                    }
                }
            }
        }

        let (text_start, text_end) = match text_range {
            Some(r) => r,
            None => return 0,
        };

        let mut discovered = Vec::new();

        for (_sec_vaddr, sec_data) in data_slices {
            if is_64 {
                // 64-bit JNINativeMethod: 24 bytes (name: 8B, sig: 8B, fnPtr: 8B)
                for chunk in sec_data.as_chunks::<24>().0 {
                    let name_ptr = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                    let sig_ptr = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
                    let fn_ptr = u64::from_le_bytes(chunk[16..24].try_into().unwrap());

                    if fn_ptr >= text_start && fn_ptr < text_end {
                        if let Some(sig) = self.get_string_at_vaddr(sig_ptr) {
                            if sig.starts_with('(') && sig.contains(')') {
                                if let Some(name) = self.get_string_at_vaddr(name_ptr) {
                                    if !name.is_empty()
                                        && name.len() < 64
                                        && name
                                            .chars()
                                            .all(|c| c.is_ascii_alphanumeric() || c == '_')
                                    {
                                        discovered.push((fn_ptr, name, sig));
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                // 32-bit ARM (armeabi-v7a) JNINativeMethod: 12 bytes (name: 4B, sig: 4B, fnPtr: 4B)
                for chunk in sec_data.as_chunks::<12>().0 {
                    let name_ptr = u32::from_le_bytes(chunk[0..4].try_into().unwrap()) as u64;
                    let sig_ptr = u32::from_le_bytes(chunk[4..8].try_into().unwrap()) as u64;
                    let fn_ptr = u32::from_le_bytes(chunk[8..12].try_into().unwrap()) as u64;

                    let clean_fn = fn_ptr & !1;
                    if clean_fn >= text_start && clean_fn < text_end {
                        if let Some(sig) = self.get_string_at_vaddr(sig_ptr) {
                            if sig.starts_with('(') && sig.contains(')') {
                                if let Some(name) = self.get_string_at_vaddr(name_ptr) {
                                    if !name.is_empty()
                                        && name.len() < 64
                                        && name
                                            .chars()
                                            .all(|c| c.is_ascii_alphanumeric() || c == '_')
                                    {
                                        discovered.push((fn_ptr, name, sig));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let count = discovered.len();
        for (fn_ptr, name, sig) in discovered {
            let clean_addr = fn_ptr & !1;
            let raw_sym = format!("{} [Dynamic JNI]", name);
            let display = name.clone();
            self.syms_map.insert(
                clean_addr,
                SymsDTO {
                    sym: raw_sym,
                    value: clean_addr,
                    size: 0,
                    thumb: false,
                    demangled: Some(display),
                    jni_class: None,
                    jni_method: Some(name),
                    json: Some(sig),
                },
            );
        }

        count
    }

    /// Recover Go function names from `.gopclntab` / `.data.rel.ro.gopclntab`
    /// (Go 1.18–1.26+ `0xFFFFFFF0` / `0xFFFFFFF1` `pcHeader` layouts).
    pub fn discover_go_pclntab(&mut self) -> usize {
        use object::{Object, ObjectSection};
        let Ok(obj) = object::File::parse(&*self.raw) else {
            return 0;
        };
        let Some(sec) = obj
            .sections()
            .find(|s| matches!(s.name().ok(), Some(".gopclntab" | ".data.rel.ro.gopclntab")))
        else {
            return 0;
        };
        let Ok(data) = sec.data() else {
            return 0;
        };
        if data.len() < 72 {
            return 0;
        }
        let magic = u32::from_le_bytes(data[0..4].try_into().unwrap());
        if magic != 0xFFFF_FFF0 && magic != 0xFFFF_FFF1 {
            return 0;
        }
        let ptr_sz = data[7] as usize;
        if ptr_sz != 4 && ptr_sz != 8 {
            return 0;
        }
        let read_word = |off: usize| -> Option<u64> {
            if ptr_sz == 8 {
                data.get(off..off + 8)
                    .and_then(|b| <[u8; 8]>::try_from(b).ok())
                    .map(u64::from_le_bytes)
            } else {
                data.get(off..off + 4)
                    .and_then(|b| <[u8; 4]>::try_from(b).ok())
                    .map(|b| u32::from_le_bytes(b) as u64)
            }
        };
        let nfunc = read_word(8).unwrap_or(0).min(200_000) as usize;
        let text_start = read_word(8 + ptr_sz * 2).unwrap_or(0);
        let funcname_off = read_word(8 + ptr_sz * 3).unwrap_or(0) as usize;
        let pcln_off = read_word(8 + ptr_sz * 7).unwrap_or(0) as usize;
        if nfunc == 0 || funcname_off >= data.len() || pcln_off >= data.len() {
            return 0;
        }
        let mut discovered = 0usize;
        for i in 0..nfunc {
            let entry_off = pcln_off + i * 8;
            let Some(entry_bytes) = data.get(entry_off..entry_off + 8) else {
                break;
            };
            let entry_rel = u32::from_le_bytes(entry_bytes[0..4].try_into().unwrap()) as u64;
            let func_off = u32::from_le_bytes(entry_bytes[4..8].try_into().unwrap()) as usize;
            let fn_va = text_start.wrapping_add(entry_rel);
            let Some(name_off_bytes) = data.get(pcln_off + func_off + 4..pcln_off + func_off + 8)
            else {
                continue;
            };
            let name_off = u32::from_le_bytes(name_off_bytes.try_into().unwrap()) as usize;
            let abs_name = funcname_off + name_off;
            let Some(tail) = data.get(abs_name..abs_name.saturating_add(256).min(data.len()))
            else {
                continue;
            };
            let Some(nul) = tail.iter().position(|&b| b == 0) else {
                continue;
            };
            let Ok(name) = std::str::from_utf8(&tail[..nul]) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            if let std::collections::hash_map::Entry::Vacant(e) = self.syms_map.entry(fn_va) {
                e.insert(SymsDTO {
                    sym: name.to_string(),
                    value: fn_va,
                    size: 0,
                    thumb: false,
                    demangled: Some(name.to_string()),
                    jni_class: None,
                    jni_method: None,
                    json: None,
                });
                discovered += 1;
            }
        }
        discovered
    }

    /// Recover C++ virtual function names from Itanium ABI RTTI & vtables
    /// (`[offset_to_top][typeinfo_ptr][vfn_0][vfn_1]...`) in `.data.rel.ro` / `.data`.
    pub fn discover_itanium_vtables(&mut self) -> usize {
        use object::{Object, ObjectSection, ObjectSegment};
        let Ok(obj) = object::File::parse(&*self.raw) else {
            return 0;
        };
        let is_64 = self.raw.get(4) == Some(&2);
        let ptr_sz = if is_64 { 8usize } else { 4usize };
        let read_ptr = |off: usize| -> Option<u64> {
            if is_64 {
                self.raw
                    .get(off..off + 8)
                    .and_then(|b| <[u8; 8]>::try_from(b).ok())
                    .map(u64::from_le_bytes)
            } else {
                self.raw
                    .get(off..off + 4)
                    .and_then(|b| <[u8; 4]>::try_from(b).ok())
                    .map(|b| u32::from_le_bytes(b) as u64)
            }
        };
        let segs: Vec<(u64, u64, usize, bool)> = obj
            .segments()
            .map(|seg| {
                let (off, sz) = seg.file_range();
                let is_exec = matches!(
                    seg.flags(),
                    object::SegmentFlags::Elf { p_flags, .. } if (p_flags.0 & 1) != 0
                );
                (seg.address(), sz, off as usize, is_exec)
            })
            .collect();
        let va_to_off = |va: u64| -> Option<usize> {
            segs.iter()
                .find(|&&(start, sz, _, _)| va >= start && va < start.saturating_add(sz))
                .map(|&(start, _, off, _)| off + (va - start) as usize)
                .filter(|&o| o < self.raw.len())
        };
        let is_exec = |va: u64| -> bool {
            let clean = va & !1;
            clean != 0
                && segs.iter().any(|&(start, sz, _, exec)| {
                    exec && clean >= start && clean < start.saturating_add(sz)
                })
        };

        let mut discovered = 0usize;
        let data_secs: Vec<(usize, usize)> = obj
            .sections()
            .filter(|s| matches!(s.name().ok(), Some(".data.rel.ro" | ".data")))
            .filter_map(|s| s.file_range().map(|(o, sz)| (o as usize, sz as usize)))
            .collect();

        for (start, sec_sz) in data_secs {
            let end = start.saturating_add(sec_sz).min(self.raw.len());
            let mut off = start;
            while off + ptr_sz * 3 <= end {
                let Some(offset_to_top) = read_ptr(off) else {
                    break;
                };
                let signed_top = if is_64 {
                    offset_to_top as i64
                } else {
                    (offset_to_top as i32) as i64
                };
                if !(-0x1000..=0).contains(&signed_top) {
                    off += ptr_sz;
                    continue;
                }
                let Some(ti_va) = read_ptr(off + ptr_sz) else {
                    break;
                };
                let Some(ti_off) = va_to_off(ti_va) else {
                    off += ptr_sz;
                    continue;
                };
                let Some(name_va) = read_ptr(ti_off + ptr_sz) else {
                    off += ptr_sz;
                    continue;
                };
                let Some(name_off) = va_to_off(name_va) else {
                    off += ptr_sz;
                    continue;
                };
                let Some(raw_tail) = self
                    .raw
                    .get(name_off..name_off.saturating_add(256).min(self.raw.len()))
                else {
                    off += ptr_sz;
                    continue;
                };
                let Some(nul) = raw_tail.iter().position(|&b| b == 0) else {
                    off += ptr_sz;
                    continue;
                };
                if nul < 2 || !raw_tail[..nul].iter().all(|b| b.is_ascii_graphic()) {
                    off += ptr_sz;
                    continue;
                }
                let Ok(zts_body) = std::str::from_utf8(&raw_tail[..nul]) else {
                    off += ptr_sz;
                    continue;
                };
                let mangled = format!("_ZTS{}", zts_body);
                let Ok(sym) = cpp_demangle::Symbol::new(mangled.as_str()) else {
                    off += ptr_sz;
                    continue;
                };
                let Ok(class_name) = sym.demangle() else {
                    off += ptr_sz;
                    continue;
                };
                let class_name = simplify_cpp_symbol(&class_name);
                let class_name = class_name
                    .strip_prefix("typeinfo name for ")
                    .unwrap_or(&class_name)
                    .to_string();

                let mut slot_idx = 0usize;
                let mut fn_off = off + ptr_sz * 2;
                while fn_off + ptr_sz <= end && slot_idx < 256 {
                    let Some(fn_va) = read_ptr(fn_off) else {
                        break;
                    };
                    if !is_exec(fn_va) {
                        break;
                    }
                    let clean_va = fn_va & !1;
                    if let std::collections::hash_map::Entry::Vacant(e) =
                        self.syms_map.entry(clean_va)
                    {
                        let vname = format!("{}::vfunc_{}", class_name, slot_idx);
                        e.insert(SymsDTO {
                            sym: vname.clone(),
                            value: clean_va,
                            size: 0,
                            thumb: !is_64 && (fn_va & 1) != 0,
                            demangled: Some(vname),
                            jni_class: None,
                            jni_method: None,
                            json: None,
                        });
                        discovered += 1;
                    }
                    slot_idx += 1;
                    fn_off += ptr_sz;
                }
                off = fn_off.max(off + ptr_sz);
            }
        }
        discovered
    }

    /// Automatically discover and label dynamic JNI `RegisterNatives` registrations.
    ///
    /// Combines static table detection in data sections (`scan_dynamic_jni`) with
    /// bounded emulation of `JNI_OnLoad` (if present) to resolve runtime method bindings
    /// and their containing Java class names. Labeled functions are inserted directly
    /// into `self.syms_map` so the rest of the application can immediately see
    /// their true Java class and method names.
    pub fn auto_label_jni(&mut self) -> usize {
        let mut count = self.scan_dynamic_jni();

        let jni_onload_addr = self.syms_map.iter().find_map(|(&addr, sym)| {
            if sym.sym == "JNI_OnLoad" || sym.demangled.as_deref() == Some("JNI_OnLoad") {
                Some(addr)
            } else {
                None
            }
        });

        if let Some(addr) = jni_onload_addr {
            let opts = crate::emulator::EmulationOptions {
                args: Vec::new(),
                stack_string: None,
                input_buffer: None,
                output_len: None,
                output_from: None,
                max_instructions: 40_000,
                timeout_ms: 500,
                capture_writes: true,
                construct_this: false,
                synthetic_this: false,
                string_args: Vec::new(),
                object_args: Vec::new(),
                java_env: None,
                stop_at: None,
                setup: None,
                jni: Some("vm".to_string()),
            };

            if let Ok(emu) = crate::emulator::emulate_function(&self.raw, addr, &opts) {
                for (carved_addr, bytes) in &emu.carved_code {
                    self.insert_dynamic_bytes(*carved_addr, bytes.clone());
                }
                for reg in emu.registered_natives {
                    let clean_addr = reg.address & !1;
                    let display = if let Some(ref cls) = reg.class {
                        let clean_cls = cls.replace('/', ".");
                        format!("{}.{}{}", clean_cls, reg.name, reg.signature)
                    } else {
                        format!("{}{}", reg.name, reg.signature)
                    };
                    self.syms_map.insert(
                        clean_addr,
                        SymsDTO {
                            sym: display.clone(),
                            value: clean_addr,
                            size: 0,
                            thumb: (reg.address & 1) != 0,
                            demangled: Some(display),
                            jni_class: reg.class.clone(),
                            jni_method: Some(reg.name.clone()),
                            json: Some(reg.signature.clone()),
                        },
                    );
                    count += 1;
                }
            }
        }

        if count > 0 {
            if let Ok(mut guard) = self.info_cache.write() {
                *guard = None;
            }
        }

        count
    }

    /// Addresses of symbols that are code: `STT_FUNC` (or a symbol with no
    /// explicit type) in `.dynsym` or `.symtab`. `syms_map` also carries data
    /// symbols such as vtables and jump tables, and a coverage pass that
    /// emulates every entry must not count those as failed functions.
    pub fn function_addresses(&self) -> std::collections::HashSet<u64> {
        let mut out = std::collections::HashSet::new();
        let Ok(obj) = object::File::parse(&self.raw[..]) else {
            return out;
        };
        for sym in obj.dynamic_symbols().chain(obj.symbols()) {
            if sym.address() == 0 || sym.is_undefined() {
                continue;
            }
            match sym.kind() {
                object::SymbolKind::Text => {
                    out.insert(sym.address() & !1);
                }
                object::SymbolKind::Unknown => {
                    // Compilers that emit no type at all (stripped `.symtab`
                    // or old linkers) still mark real entries through
                    // `syms_map`; mapping symbols like `$d`/`$x` do not.
                    let name = sym.name().unwrap_or("");
                    if self
                        .syms_map
                        .get(&(sym.address() & !1))
                        .map(|s| s.sym == name)
                        .unwrap_or(false)
                    {
                        out.insert(sym.address() & !1);
                    }
                }
                _ => {}
            }
        }
        out
    }

    pub fn rename_function(&mut self, address: u64, new_name: &str) -> bool {
        let clean_addr = address & !1;
        if let Some(sym) = self.syms_map.get_mut(&clean_addr) {
            sym.sym = new_name.to_string();
            sym.demangled = Some(new_name.to_string());
        } else {
            self.syms_map.insert(
                clean_addr,
                SymsDTO {
                    sym: new_name.to_string(),
                    value: clean_addr,
                    size: 0,
                    thumb: false,
                    demangled: Some(new_name.to_string()),
                    jni_class: None,
                    jni_method: Some(new_name.to_string()),
                    json: None,
                },
            );
        }
        // The memoized ElfInfo (get_info) and the enclosing-symbol index both
        // derive from syms_map; drop them so the next query reflects the rename.
        self.invalidate_symbol_caches();
        true
    }

    pub fn extract_strings(&self) -> Result<SData, String> {
        if let Ok(guard) = self.strings_cache.read() {
            if let Some(cached) = guard.as_ref() {
                return Ok(cached.clone());
            }
        }
        let sdata = self.compute_strings()?;
        self.store_strings(&sdata);
        Ok(sdata)
    }

    /// Run `f` over the cached string table without cloning the whole `SData`
    /// (a large library can hold tens of thousands of strings).
    pub fn with_strings<R>(&self, f: impl FnOnce(&[SDataItem]) -> R) -> Result<R, String> {
        let cached = match self.strings_cache.read() {
            Ok(guard) => guard.is_some(),
            Err(_) => false,
        };
        if !cached {
            let sdata = self.compute_strings()?;
            self.store_strings(&sdata);
        }
        let guard = self
            .strings_cache
            .read()
            .map_err(|_| "string cache poisoned".to_string())?;
        let sdata = guard
            .as_ref()
            .ok_or_else(|| "string cache empty".to_string())?;
        Ok(f(&sdata.data))
    }

    fn store_strings(&self, sdata: &SData) {
        if let Ok(mut guard) = self.strings_cache.write() {
            if guard.is_none() {
                *guard = Some(sdata.clone());
            }
        }
    }

    fn compute_strings(&self) -> Result<SData, String> {
        let obj_file =
            object::File::parse(&*self.raw).map_err(|e| format!("Failed to parse ELF: {}", e))?;

        let mut items = Vec::new();

        for section in obj_file.sections() {
            let name = section.name().unwrap_or("");
            // Scan data / string sections
            if name == ".rodata" || name == ".data" || name == ".data.rel.ro" || name == ".dynstr" {
                if let Ok(data) = section.data() {
                    let sec_vaddr = section.address();
                    let (sec_paddr, _) = section.file_range().unwrap_or((0, 0));

                    let mut i = 0;
                    while i < data.len() {
                        if data[i].is_ascii_graphic() {
                            let start = i;
                            while i < data.len() && data[i] >= 0x20 && data[i] <= 0x7e {
                                i += 1;
                            }
                            let len = i - start;
                            if len >= 4 {
                                // Minimum string length threshold
                                if let Ok(s) = std::str::from_utf8(&data[start..i]) {
                                    items.push(SDataItem {
                                        paddr: sec_paddr + start as u64,
                                        vaddr: sec_vaddr + start as u64,
                                        size: len,
                                        string: s.to_string(),
                                    });
                                }
                            }
                        }
                        i += 1;
                    }
                }
            }
        }

        // Fallback for section-stripped / section-corrupted ELFs (e.g. LIAPP):
        // scan PT_LOAD segments for NUL-terminated or >= 5-char printable ASCII strings.
        if items.is_empty() {
            for segment in obj_file.segments() {
                if let Ok(data) = segment.data() {
                    let seg_vaddr = segment.address();
                    let (seg_paddr, _) = segment.file_range();
                    let is_exec = matches!(
                        segment.flags(),
                        object::SegmentFlags::Elf { p_flags, .. } if (p_flags.0 & 1) != 0
                    );
                    let mut i = 0usize;
                    while i < data.len() {
                        if data[i].is_ascii_graphic() {
                            let start = i;
                            while i < data.len() && data[i] >= 0x20 && data[i] <= 0x7e {
                                i += 1;
                            }
                            let len = i - start;
                            let nul_term = data.get(i) == Some(&0);
                            let min_len = if is_exec && !nul_term { 6 } else { 4 };
                            if len >= min_len && (!is_exec || nul_term || len >= 6) {
                                if let Ok(s) = std::str::from_utf8(&data[start..i]) {
                                    items.push(SDataItem {
                                        paddr: seg_paddr + start as u64,
                                        vaddr: seg_vaddr + start as u64,
                                        size: len,
                                        string: s.to_string(),
                                    });
                                }
                            }
                        }
                        i += 1;
                    }
                }
            }
        }

        Ok(SData { data: items })
    }

    fn invalidate_image_caches(&mut self) {
        if let Ok(mut guard) = self.strings_cache.write() {
            *guard = None;
        }
    }

    /// Snapshot of the undo log, oldest first. Used by `list_patches` to
    /// report what the next `save` would write, with each row's own before
    /// and after bytes so two patches of one address keep separate timelines.
    pub fn undo_entries(&self) -> Vec<UndoEntry> {
        self.undo_stack.clone()
    }

    /// Imported symbol behind a GOT slot (a relocation `r_offset`), with the PLT
    /// stub that jumps through it when the stub was decoded.
    pub fn got_import(&self, slot: u64) -> Option<(&str, Option<u64>)> {
        self.got_imports
            .get(&slot)
            .map(|(name, stub)| (name.as_str(), *stub))
    }

    /// Imported symbol whose PLT stub is `stub`, when the stub was decoded.
    pub fn stub_import(&self, stub: u64) -> Option<&str> {
        self.got_imports
            .values()
            .find(|(_, slot_stub)| *slot_stub == Some(stub))
            .map(|(name, _)| name.as_str())
    }

    /// `(PLT stub address, import name)` for every stub the relocation scan
    /// decoded. The Ghidra bridge names these so `bl <plt>` is a call to an
    /// import instead of a jump into unnamed data.
    pub fn plt_stubs(&self) -> impl Iterator<Item = (u64, &str)> {
        self.got_imports
            .values()
            .filter_map(|(name, stub)| stub.map(|addr| (addr, name.as_str())))
    }

    pub fn read_string_at(&self, address: u64, max_len: u64) -> String {
        if let Some(off) = self.vaddr_to_offset(address) {
            let off = off as usize;
            if off < self.raw.len() {
                let limit = std::cmp::min(self.raw.len(), off + max_len as usize);
                let slice = &self.raw[off..limit];
                if let Some(nul) = slice.iter().position(|&b| b == 0) {
                    return String::from_utf8_lossy(&slice[..nul]).to_string();
                } else {
                    return String::from_utf8_lossy(slice).to_string();
                }
            }
        }
        String::new()
    }

    pub fn patch_bytes(&mut self, address: u64, patch: &[u8]) -> Result<(), String> {
        let offset = self.vaddr_to_offset(address).ok_or_else(|| {
            format!(
                "Could not map virtual address 0x{:x} to file offset",
                address
            )
        })? as usize;

        if offset + patch.len() > self.raw.len() {
            return Err("Patch exceeds file boundary".to_string());
        }

        // Record undo before mutating, so this path is reversible too.
        // A write of identical bytes is a no-op: nothing to undo, no row.
        let original = self.raw[offset..offset + patch.len()].to_vec();
        if original != patch {
            self.undo_stack.push(UndoEntry {
                address,
                original,
                patched: patch.to_vec(),
            });
            self.revision = self.revision.wrapping_add(1);
            self.invalidate_image_caches();
        }
        self.raw[offset..offset + patch.len()].copy_from_slice(patch);
        Ok(())
    }

    /// Record an undo entry for an in-place write that bypasses `patch_bytes`
    /// (quick/assemble/plugin/propagation write `raw` directly after their own
    /// validation). Call this immediately before such a write. Identical bytes
    /// are a no-op and record nothing.
    pub fn push_undo(&mut self, address: u64, original: Vec<u8>, patched: Vec<u8>) {
        if original == patched {
            return;
        }
        self.undo_stack.push(UndoEntry {
            address,
            original,
            patched,
        });
        self.revision = self.revision.wrapping_add(1);
        self.invalidate_image_caches();
    }

    /// Changes whenever the in-memory image changes (patch or undo).
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Fingerprint of the image bytes at open time, independent of its path.
    pub fn image_id(&self) -> u64 {
        self.image_id
    }

    /// Number of reversible patches currently recorded.
    pub fn undo_len(&self) -> usize {
        self.undo_stack.len()
    }

    /// Revert the most recent patch. Returns Some(address) on success, None if
    /// the stack is empty or the address no longer maps.
    pub fn undo_last(&mut self) -> Option<u64> {
        let entry = self.undo_stack.pop()?;
        self.revision = self.revision.wrapping_add(1);
        self.invalidate_image_caches();
        let address = entry.address;
        let original = entry.original;
        let offset = self.vaddr_to_offset(address)? as usize;
        if offset + original.len() > self.raw.len() {
            return None;
        }
        self.raw[offset..offset + original.len()].copy_from_slice(&original);
        Some(address)
    }
}

fn parse_jni_name(sym: &str) -> (Option<String>, Option<String>) {
    if !sym.starts_with("Java_") {
        return (None, None);
    }
    let rest = &sym[5..];
    let parts: Vec<&str> = rest.split('_').collect();
    if parts.len() >= 2 {
        let method = parts.last().unwrap().to_string();
        let class = parts[..parts.len() - 1].join(".");
        (Some(class), Some(method))
    } else {
        (None, None)
    }
}

/// The `JNI_OnLoad` registration rows in [syms]: `(address, name, signature)`.
/// Rows are the entries `scan_dynamic_jni` added, marked by the display suffix;
/// a `Java_*` export or an ordinary symbol is not a registration.
pub fn register_native_rows(syms: &[SymsDTO]) -> Vec<(u64, String, String)> {
    syms.iter()
        .filter(|s| s.sym.ends_with(" [Dynamic JNI]"))
        .filter_map(|s| {
            let name = s.jni_method.clone()?;
            let signature = s.json.clone()?;
            Some((s.value, name, signature))
        })
        .collect()
}

fn demangle_name(sym: &str) -> Option<String> {
    if sym.starts_with("_Z") {
        if let Ok(sym_obj) = cpp_demangle::Symbol::new(sym) {
            let demangled = sym_obj.demangle().unwrap_or_else(|_| sym.to_string());
            return Some(simplify_cpp_symbol(&demangled));
        }
    }
    None
}

/// Simplifies verbose C++ demangled signatures (similar to IDA Pro and Ghidra):
/// - Strips internal NDK/libc++ inline ABI namespaces (`std::__ndk1::`, `std::__1::`)
/// - Collapses verbose `basic_string<char, ...>` to `std::string`
/// - Collapses `basic_string_view<char, ...>` to `std::string_view`
/// - Strips default template allocators (`, std::allocator<...>`)
/// - Normalizes verbose RTTI and vtable prefixes
pub fn simplify_cpp_symbol(s: &str) -> String {
    let mut out = s.to_string();

    // 1. Strip internal ABI namespaces:
    if out.contains("std::__ndk1::") {
        out = out.replace("std::__ndk1::", "std::");
    }
    if out.contains("std::__1::") {
        out = out.replace("std::__1::", "std::");
    }
    if out.contains("std::__cxx11::") {
        out = out.replace("std::__cxx11::", "std::");
    }

    // 2. Collapse verbose basic_string / basic_string_view:
    let str_prefix = "std::basic_string<";
    while let Some(start) = out.find(str_prefix) {
        let after_angle = start + str_prefix.len();
        if let Some(end_offset) = find_matching_bracket(&out[after_angle..]) {
            let full_end = after_angle + end_offset + 1;
            let inside = &out[after_angle..after_angle + end_offset];
            if inside.starts_with("char") {
                out.replace_range(start..full_end, "std::string");
                continue;
            }
        }
        break;
    }

    let view_prefix = "std::basic_string_view<";
    while let Some(start) = out.find(view_prefix) {
        let after_angle = start + view_prefix.len();
        if let Some(end_offset) = find_matching_bracket(&out[after_angle..]) {
            let full_end = after_angle + end_offset + 1;
            let inside = &out[after_angle..after_angle + end_offset];
            if inside.starts_with("char") {
                out.replace_range(start..full_end, "std::string_view");
                continue;
            }
        }
        break;
    }

    // 3. Strip verbose default allocators: ", std::allocator<...>"
    let alloc_prefix = ", std::allocator<";
    while let Some(start) = out.find(alloc_prefix) {
        let after_angle = start + alloc_prefix.len();
        if let Some(end_offset) = find_matching_bracket(&out[after_angle..]) {
            let full_end = after_angle + end_offset + 1;
            out.replace_range(start..full_end, "");
            continue;
        }
        break;
    }

    // 4. Shorten verbose RTTI prefix:
    if let Some(rest) = out.strip_prefix("typeinfo name for ") {
        out = format!("typeinfo:{}", rest);
    } else if let Some(rest) = out.strip_prefix("typeinfo for ") {
        out = format!("typeinfo:{}", rest);
    } else if let Some(rest) = out.strip_prefix("vtable for ") {
        out = format!("vtable:{}", rest);
    }

    out
}

fn find_matching_bracket(s: &str) -> Option<usize> {
    let mut depth = 1;
    for (i, c) in s.char_indices() {
        if c == '<' {
            depth += 1;
        } else if c == '>' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

/// Decode ELF `RELR` (`DT_RELR` / `SHT_RELR`) compact relative relocation entries
/// into a list of virtual addresses (`r_offset`) that require `+= load_bias`.
pub fn decode_relr_entries(relr_bytes: &[u8], is_64: bool) -> Vec<u64> {
    let mut offsets = Vec::new();
    let word_sz = if is_64 { 8usize } else { 4usize };
    let word_bits = word_sz * 8;
    let mut next_where: u64 = 0;
    let mut pos = 0usize;
    while pos + word_sz <= relr_bytes.len() {
        let entry = if is_64 {
            u64::from_le_bytes(relr_bytes[pos..pos + 8].try_into().unwrap())
        } else {
            u32::from_le_bytes(relr_bytes[pos..pos + 4].try_into().unwrap()) as u64
        };
        pos += word_sz;
        if (entry & 1) == 0 {
            offsets.push(entry);
            next_where = entry.wrapping_add(word_sz as u64);
        } else {
            let mut bitmap = entry >> 1;
            for i in 0..(word_bits - 1) {
                if (bitmap & 1) != 0 {
                    offsets.push(next_where.wrapping_add((i * word_sz) as u64));
                }
                bitmap >>= 1;
            }
            next_where = next_where.wrapping_add(((word_bits - 1) * word_sz) as u64);
        }
    }
    offsets
}

/// Compute a Trend Micro `telfhash`-style TLSH similarity digest over the ELF's
/// sorted, lowercased dynamic import symbols (excluding compiler boilerplate).
pub fn compute_telfhash(got_imports: &HashMap<u64, String>) -> Option<String> {
    let mut syms: Vec<String> = got_imports
        .values()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| {
            !s.is_empty()
                && !matches!(
                    s.as_str(),
                    "__cxa_finalize"
                        | "__cxa_atexit"
                        | "__stack_chk_fail"
                        | "__gmon_start__"
                        | "_itm_deregistertmclone_table"
                        | "_itm_registertmclone_table"
                )
        })
        .collect();
    syms.sort();
    syms.dedup();
    if syms.is_empty() {
        return None;
    }
    let joined = syms.join(",");
    tlsh_digest(joined.as_bytes())
}

#[rustfmt::skip]
const TLSH_PEARSON: [u8; 256] = [
    1, 87, 49, 12, 176, 178, 102, 166, 121, 193, 6, 84, 249, 230, 44, 163,
    14, 197, 213, 181, 161, 85, 218, 80, 64, 239, 24, 226, 236, 142, 38, 200,
    110, 177, 104, 103, 141, 253, 255, 50, 77, 101, 81, 18, 45, 96, 31, 222,
    25, 107, 190, 70, 86, 237, 240, 34, 72, 242, 20, 214, 244, 227, 149, 235,
    97, 234, 57, 22, 60, 250, 82, 175, 208, 5, 127, 199, 111, 62, 135, 248,
    174, 169, 211, 58, 66, 154, 106, 195, 245, 171, 17, 187, 182, 179, 0, 243,
    132, 56, 148, 75, 128, 133, 158, 100, 130, 126, 91, 13, 153, 246, 216, 219,
    119, 68, 223, 78, 83, 88, 201, 99, 122, 11, 92, 32, 136, 114, 52, 10,
    138, 30, 48, 183, 156, 35, 61, 26, 143, 74, 251, 94, 129, 162, 63, 152,
    170, 7, 115, 167, 241, 206, 3, 150, 55, 59, 151, 220, 90, 53, 23, 131,
    125, 173, 15, 238, 79, 95, 89, 16, 105, 137, 225, 224, 217, 160, 37, 123,
    118, 73, 2, 157, 46, 116, 9, 145, 134, 228, 207, 212, 202, 215, 69, 229,
    27, 188, 67, 124, 168, 252, 42, 4, 29, 108, 21, 247, 19, 205, 39, 203,
    233, 40, 186, 147, 198, 192, 155, 33, 164, 191, 98, 204, 165, 180, 117, 76,
    140, 36, 210, 172, 41, 54, 159, 8, 185, 232, 113, 196, 231, 47, 146, 120,
    51, 65, 28, 144, 254, 221, 93, 189, 194, 139, 112, 43, 71, 109, 184, 209,
];

fn pearson_b(salt: u8, i: u8, j: u8, k: u8) -> u8 {
    let mut h = TLSH_PEARSON[salt as usize];
    h = TLSH_PEARSON[(h ^ i) as usize];
    h = TLSH_PEARSON[(h ^ j) as usize];
    TLSH_PEARSON[(h ^ k) as usize]
}

fn tlsh_digest(data: &[u8]) -> Option<String> {
    if data.len() < 50 {
        return None;
    }
    let mut buckets = [0u32; 128];
    let mut checksum = 0u8;
    for w in data.windows(5) {
        checksum = pearson_b(0, w[4], w[3], checksum);
        let b1 = pearson_b(2, w[4], w[3], w[2]) & 0x7F;
        let b2 = pearson_b(3, w[4], w[3], w[1]) & 0x7F;
        let b3 = pearson_b(5, w[4], w[2], w[1]) & 0x7F;
        let b4 = pearson_b(7, w[4], w[2], w[0]) & 0x7F;
        let b5 = pearson_b(11, w[4], w[3], w[0]) & 0x7F;
        let b6 = pearson_b(13, w[4], w[1], w[0]) & 0x7F;
        for b in [b1, b2, b3, b4, b5, b6] {
            buckets[b as usize] = buckets[b as usize].saturating_add(1);
        }
    }
    let mut sorted = buckets;
    sorted.sort_unstable();
    let q1 = sorted[31];
    let q2 = sorted[63];
    let q3 = sorted[95];
    if q3 == 0 {
        return None;
    }
    let l_val = ((data.len() as f64).ln() / 1.5f64.ln())
        .floor()
        .clamp(0.0, 255.0) as u8;
    let q1_ratio = (((q1 as f64 * 100.0) / q3 as f64) as u8) & 0x0F;
    let q2_ratio = (((q2 as f64 * 100.0) / q3 as f64) as u8) & 0x0F;
    let q_byte = (q1_ratio << 4) | q2_ratio;

    let mut out = String::with_capacity(72);
    out.push_str("T1");
    out.push_str(&format!("{:02X}{:02X}{:02X}", checksum, l_val, q_byte));
    for chunk in buckets.chunks_exact(4).rev() {
        let mut byte = 0u8;
        for (idx, &cnt) in chunk.iter().enumerate() {
            let code = if cnt <= q1 {
                0u8
            } else if cnt <= q2 {
                1u8
            } else if cnt <= q3 {
                2u8
            } else {
                3u8
            };
            byte |= code << (idx * 2);
        }
        out.push_str(&format!("{:02X}", byte));
    }
    Some(out)
}

/// Compute a Trend Micro `telfhash`-style TLSH similarity digest over the ELF's
/// sorted, lowercased dynamic import symbols (excluding compiler boilerplate).
pub fn compute_telfhash(got_imports: &HashMap<u64, String>) -> Option<String> {
    let mut syms: Vec<String> = got_imports
        .values()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| {
            !s.is_empty()
                && !matches!(
                    s.as_str(),
                    "__cxa_finalize"
                        | "__cxa_atexit"
                        | "__stack_chk_fail"
                        | "__gmon_start__"
                        | "_itm_deregistertmclone_table"
                        | "_itm_registertmclone_table"
                )
        })
        .collect();
    syms.sort();
    syms.dedup();
    if syms.is_empty() {
        return None;
    }
    let joined = syms.join(",");
    tlsh_digest(joined.as_bytes())
}

#[rustfmt::skip]
const TLSH_PEARSON: [u8; 256] = [
    1, 87, 49, 12, 176, 178, 102, 166, 121, 193, 6, 84, 249, 230, 44, 163,
    14, 197, 213, 181, 161, 85, 218, 80, 64, 239, 24, 226, 236, 142, 38, 200,
    110, 177, 104, 103, 141, 253, 255, 50, 77, 101, 81, 18, 45, 96, 31, 222,
    25, 107, 190, 70, 86, 237, 240, 34, 72, 242, 20, 214, 244, 227, 149, 235,
    97, 234, 57, 22, 60, 250, 82, 175, 208, 5, 127, 199, 111, 62, 135, 248,
    174, 169, 211, 58, 66, 154, 106, 195, 245, 171, 17, 187, 182, 179, 0, 243,
    132, 56, 148, 75, 128, 133, 158, 100, 130, 126, 91, 13, 153, 246, 216, 219,
    119, 68, 223, 78, 83, 88, 201, 99, 122, 11, 92, 32, 136, 114, 52, 10,
    138, 30, 48, 183, 156, 35, 61, 26, 143, 74, 251, 94, 129, 162, 63, 152,
    170, 7, 115, 167, 241, 206, 3, 150, 55, 59, 151, 220, 90, 53, 23, 131,
    125, 173, 15, 238, 79, 95, 89, 16, 105, 137, 225, 224, 217, 160, 37, 123,
    118, 73, 2, 157, 46, 116, 9, 145, 134, 228, 207, 212, 202, 215, 69, 229,
    27, 188, 67, 124, 168, 252, 42, 4, 29, 108, 21, 247, 19, 205, 39, 203,
    233, 40, 186, 147, 198, 192, 155, 33, 164, 191, 98, 204, 165, 180, 117, 76,
    140, 36, 210, 172, 41, 54, 159, 8, 185, 232, 113, 196, 231, 47, 146, 120,
    51, 65, 28, 144, 254, 221, 93, 189, 194, 139, 112, 43, 71, 109, 184, 209,
];

fn pearson_b(salt: u8, i: u8, j: u8, k: u8) -> u8 {
    let mut h = TLSH_PEARSON[salt as usize];
    h = TLSH_PEARSON[(h ^ i) as usize];
    h = TLSH_PEARSON[(h ^ j) as usize];
    TLSH_PEARSON[(h ^ k) as usize]
}

fn tlsh_digest(data: &[u8]) -> Option<String> {
    if data.len() < 50 {
        return None;
    }
    let mut buckets = [0u32; 128];
    let mut checksum = 0u8;
    for w in data.windows(5) {
        checksum = pearson_b(0, w[4], w[3], checksum);
        let b1 = pearson_b(2, w[4], w[3], w[2]) & 0x7F;
        let b2 = pearson_b(3, w[4], w[3], w[1]) & 0x7F;
        let b3 = pearson_b(5, w[4], w[2], w[1]) & 0x7F;
        let b4 = pearson_b(7, w[4], w[2], w[0]) & 0x7F;
        let b5 = pearson_b(11, w[4], w[3], w[0]) & 0x7F;
        let b6 = pearson_b(13, w[4], w[1], w[0]) & 0x7F;
        for b in [b1, b2, b3, b4, b5, b6] {
            buckets[b as usize] = buckets[b as usize].saturating_add(1);
        }
    }
    let mut sorted = buckets;
    sorted.sort_unstable();
    let q1 = sorted[31];
    let q2 = sorted[63];
    let q3 = sorted[95];
    if q3 == 0 {
        return None;
    }
    let l_val = ((data.len() as f64).ln() / 1.5f64.ln())
        .floor()
        .clamp(0.0, 255.0) as u8;
    let q1_ratio = (((q1 as f64 * 100.0) / q3 as f64) as u8) & 0x0F;
    let q2_ratio = (((q2 as f64 * 100.0) / q3 as f64) as u8) & 0x0F;
    let q_byte = (q1_ratio << 4) | q2_ratio;

    let mut out = String::with_capacity(72);
    out.push_str("T1");
    out.push_str(&format!("{:02X}{:02X}{:02X}", checksum, l_val, q_byte));
    for chunk in buckets.chunks_exact(4).rev() {
        let mut byte = 0u8;
        for (idx, &cnt) in chunk.iter().enumerate() {
            let code = if cnt <= q1 {
                0u8
            } else if cnt <= q2 {
                1u8
            } else if cnt <= q3 {
                2u8
            } else {
                3u8
            };
            byte |= code << (idx * 2);
        }
        out.push_str(&format!("{:02X}", byte));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_simplify_cpp_symbol() {
        assert_eq!(
            simplify_cpp_symbol("std::__ndk1::vector<int, std::__ndk1::allocator<int>>"),
            "std::vector<int>"
        );
        assert_eq!(
            simplify_cpp_symbol("std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char>>"),
            "std::string"
        );
        assert_eq!(
            simplify_cpp_symbol(
                "typeinfo name for std::__ndk1::codecvt<char16_t, char, __mbstate_t>"
            ),
            "typeinfo:std::codecvt<char16_t, char, __mbstate_t>"
        );
        assert_eq!(
            simplify_cpp_symbol("com::camerasideas::instashot::videoengine::MediaMuxer::writeSampleData(int, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char>> const&)"),
            "com::camerasideas::instashot::videoengine::MediaMuxer::writeSampleData(int, std::string const&)"
        );
    }

    #[test]
    fn test_decode_relr_entries_64bit_and_32bit() {
        // 64-bit: base 0x1000, then bitmap 0b101 (bits 0 and 2 -> 0x1008, 0x1018)
        let mut bytes64 = Vec::new();
        bytes64.extend_from_slice(&0x1000u64.to_le_bytes());
        bytes64.extend_from_slice(&((0b101u64 << 1) | 1).to_le_bytes());
        assert_eq!(
            decode_relr_entries(&bytes64, true),
            vec![0x1000, 0x1008, 0x1018]
        );

        // 32-bit: base 0x2000, then bitmap 0b11 (bits 0 and 1 -> 0x2004, 0x2008)
        let mut bytes32 = Vec::new();
        bytes32.extend_from_slice(&0x2000u32.to_le_bytes());
        bytes32.extend_from_slice(&((0b11u32 << 1) | 1).to_le_bytes());
        assert_eq!(
            decode_relr_entries(&bytes32, false),
            vec![0x2000, 0x2004, 0x2008]
        );
    }

    #[test]
    fn test_compute_telfhash_deterministic_and_valid_prefix() {
        let mut imports = HashMap::new();
        for (i, name) in [
            "__android_log_print",
            "calloc",
            "dlopen",
            "dlsym",
            "free",
            "malloc",
            "memcpy",
            "memset",
            "mmap",
            "mprotect",
            "open",
            "pthread_create",
            "read",
            "strcmp",
            "strlen",
        ]
        .iter()
        .enumerate()
        {
            imports.insert(0x1000 + (i as u64) * 8, (*name).to_string());
        }
        let h1 = compute_telfhash(&imports).expect("should produce telfhash");
        let h2 = compute_telfhash(&imports).expect("should be deterministic");
        assert_eq!(h1, h2);
        assert!(h1.starts_with("T1"));
        assert_eq!(h1.len(), 72);
    }
}
