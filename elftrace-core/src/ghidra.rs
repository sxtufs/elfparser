//! Bridge to the optional native decompiler backend (`libnative_rt.so`).
//!
//! The backend is Ghidra's decompiler built as a standalone shared object. It
//! is loaded lazily with `dlopen`, so neither the Rust build nor the process
//! start depends on it: without the library, the app keeps using the in-house
//! engine. The image is handed over as a `<binaryimage>` XML written once per
//! `(path, revision)`, so a patch or undo forces a reload instead of a stale
//! decompilation.
//!
//! Environment:
//! - `ELFTRACE_SLEIGH_HOME` — directory holding `AARCH64.sla` (required).
//! - `ELFTRACE_CACHE_DIR` — writable directory for the generated XML
//!   (defaults to the process temp dir).
//!
//! Android cannot set either variable before the process starts, so the app
//! hands the same two directories in through [`set_paths`]; those win over the
//! environment, which stays in use for host builds and tests.

use crate::elf_parser::ElfContext;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

/// Shipped under a neutral name; nothing in the release names the backend.
const LIB_NAME: &str = "libnative_rt.so";

type OpenFn = unsafe extern "C" fn(*const c_char, *const c_char) -> c_int;
type DecompileFn = unsafe extern "C" fn(u64, *const c_char) -> *mut c_char;
type SignatureFn = unsafe extern "C" fn(*const c_char, c_int, *const c_int, c_int) -> c_int;

struct Backend {
    open: OpenFn,
    decompile: DecompileFn,
    signature: Option<SignatureFn>,
}

/// Signatures the file itself cannot carry, keyed by exact symbol name. Kinds
/// are the adapter's: 0 = `void *`, 1 = `int`, 2 = `long`, and the return value
/// uses the same numbering. Only shapes that are fixed by a contract belong
/// here — a JNI entry point always takes `(JavaVM *, void *)`, while
/// `Java_*` methods take whatever their Java signature says, so they are left
/// to the decompiler's own inference.
fn known_signature(name: &str) -> Option<(c_int, &'static [c_int])> {
    const ON_LOAD: &[c_int] = &[0, 0];
    match name {
        "JNI_OnLoad" => Some((1, ON_LOAD)),
        "JNI_OnUnload" => Some((0, ON_LOAD)),
        _ => libc_signature(name),
    }
}

/// Imported libc / bionic calls whose argument counts are fixed by their
/// contract. Without these a caller's listing invents arguments — `signal(8,1)`
/// instead of `signal(8,(void *)0x1)` — because the image carries no prototypes
/// for the PLT stubs. Variadic functions (`__android_log_print`, `snprintf`,
/// `execl`) are deliberately absent: locking them to a fixed arity hides real
/// arguments.
fn libc_signature(name: &str) -> Option<(c_int, &'static [c_int])> {
    const NONE: &[c_int] = &[];
    const PTR1: &[c_int] = &[0];
    const PTR2: &[c_int] = &[0, 0];
    const PTR_INT: &[c_int] = &[0, 1];
    const PTR_LEN: &[c_int] = &[0, 2];
    const PTR_PTR_LEN: &[c_int] = &[0, 0, 2];
    const PTR_LEN_INT: &[c_int] = &[0, 2, 1];
    const BUF_LEN: &[c_int] = &[1, 0, 2];
    const PRCTL: &[c_int] = &[1, 2, 2, 2, 2];
    const MMAP: &[c_int] = &[0, 2, 1, 1, 1, 2];
    const QSORT: &[c_int] = &[0, 2, 2, 0];
    match name {
        "signal" => Some((0, &[1, 0])),
        "prctl" => Some((1, PRCTL)),
        "malloc" => Some((0, &[2])),
        "calloc" => Some((0, &[2, 2])),
        "realloc" => Some((0, PTR_LEN)),
        "free" | "__cxa_finalize" => Some((0, PTR1)),
        "__stack_chk_fail" | "abort" => Some((0, NONE)),
        "memcpy" | "memmove" => Some((0, PTR_PTR_LEN)),
        "memset" => Some((0, &[0, 1, 2])),
        "memcmp" => Some((1, PTR_PTR_LEN)),
        "strlen" => Some((2, PTR1)),
        "strcmp" => Some((1, PTR2)),
        "strncmp" => Some((1, PTR_PTR_LEN)),
        "strdup" => Some((0, PTR1)),
        "mmap" => Some((0, MMAP)),
        "munmap" => Some((1, PTR_LEN)),
        "mprotect" => Some((1, PTR_LEN_INT)),
        "open" => Some((1, &[0, 1, 1])),
        "close" => Some((1, &[1])),
        "read" | "write" => Some((2, BUF_LEN)),
        "lseek" => Some((2, &[1, 2, 1])),
        "pthread_create" => Some((1, &[0, 0, 0, 0])),
        "pthread_join" => Some((1, &[2, 0])),
        "pthread_mutex_lock" | "pthread_mutex_unlock" => Some((1, PTR1)),
        "pthread_mutex_init" => Some((1, PTR2)),
        "dlopen" => Some((0, PTR_INT)),
        "dlsym" => Some((0, PTR2)),
        "dlclose" => Some((1, PTR1)),
        "dlerror" => Some((0, NONE)),
        "getenv" => Some((0, PTR1)),
        "atoi" | "usleep" | "sleep" => Some((1, PTR1)),
        "nanosleep" => Some((1, PTR2)),
        "clock_gettime" => Some((1, PTR_INT)),
        "qsort" => Some((0, QSORT)),
        _ => None,
    }
}

// SAFETY: the backend is stateless apart from the engine it owns internally;
// `decompile` calls are serialized by `LOADED`.
unsafe impl Send for Backend {}
unsafe impl Sync for Backend {}

static BACKEND: OnceLock<Option<Backend>> = OnceLock::new();
static LOADED: Mutex<Option<String>> = Mutex::new(None);

/// `(sleigh home, cache dir)` supplied by the app over JNI.
static PATHS: Mutex<(Option<String>, Option<String>)> = Mutex::new((None, None));

/// Point the backend at the directories the app owns. Called once at startup on
/// Android, where neither environment variable can be set beforehand.
pub fn set_paths(sleigh_home: Option<String>, cache_dir: Option<String>) {
    if let Ok(mut paths) = PATHS.lock() {
        *paths = (sleigh_home, cache_dir);
    }
}

fn sleigh_home() -> Option<String> {
    if let Ok(paths) = PATHS.lock() {
        if let Some(home) = paths.0.clone() {
            return Some(home);
        }
    }
    std::env::var("ELFTRACE_SLEIGH_HOME").ok()
}

fn path_cache_dir() -> Option<String> {
    PATHS.lock().ok().and_then(|p| p.1.clone())
}

fn backend() -> Option<&'static Backend> {
    BACKEND
        .get_or_init(|| unsafe {
            let name = CString::new(LIB_NAME).ok()?;
            let handle = libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            if handle.is_null() {
                return None;
            }
            let open_sym = libc::dlsym(handle, c"ghidra_open".as_ptr());
            let decomp_sym = libc::dlsym(handle, c"ghidra_decompile_addr".as_ptr());
            let sig_sym = libc::dlsym(handle, c"ghidra_set_signature".as_ptr());
            if open_sym.is_null() || decomp_sym.is_null() {
                return None;
            }
            Some(Backend {
                open: std::mem::transmute::<*mut std::ffi::c_void, OpenFn>(open_sym),
                decompile: std::mem::transmute::<*mut std::ffi::c_void, DecompileFn>(decomp_sym),
                // Optional so an older shared object still loads.
                signature: if sig_sym.is_null() {
                    None
                } else {
                    Some(std::mem::transmute::<*mut std::ffi::c_void, SignatureFn>(
                        sig_sym,
                    ))
                },
            })
        })
        .as_ref()
}

/// True when the shared object is present and loadable in this process.
pub fn available() -> bool {
    backend().is_some()
}

/// Decompile one function through the backend. `None` means "not available or
/// the backend refused" and the caller should fall back to the in-house engine.
pub fn decompile(ctx: &ElfContext, address: u64, name: &str) -> Option<String> {
    let be = backend()?;
    let home = sleigh_home()?;
    ensure_loaded(ctx, be, &home)?;
    let c_name = CString::new(name).ok()?;
    if let (Some(sig), Some((ret, kinds))) = (be.signature, known_signature(name)) {
        unsafe {
            sig(c_name.as_ptr(), ret, kinds.as_ptr(), kinds.len() as c_int);
        }
    }
    let text = unsafe {
        let ptr = (be.decompile)(address, c_name.as_ptr());
        if ptr.is_null() {
            return None;
        }
        let s = CStr::from_ptr(ptr).to_string_lossy().into_owned();
        libc::free(ptr as *mut libc::c_void);
        s
    };
    if text.trim_start().starts_with("/* error") || text.trim_start().starts_with("/* load failed")
    {
        return None;
    }
    // The backend answered, but with an address it could not decode (an address
    // outside the image, or a stub). That is not better than the in-house text.
    if text.contains("halt_baddata") {
        return None;
    }
    Some(text)
}

fn ensure_loaded(ctx: &ElfContext, be: &Backend, home: &str) -> Option<()> {
    let key = format!("{}#{}", ctx.path, ctx.revision());
    let mut loaded = LOADED.lock().ok()?;
    if loaded.as_deref() == Some(key.as_str()) {
        return Some(());
    }
    let xml = build_xml(ctx)?;
    let dir = cache_dir()?;
    let file = dir.join("decomp_image.xml");
    std::fs::write(&file, xml).ok()?;
    let c_home = CString::new(home).ok()?;
    let c_xml = CString::new(file.to_string_lossy().as_bytes()).ok()?;
    let rc = unsafe { (be.open)(c_home.as_ptr(), c_xml.as_ptr()) };
    if rc != 0 {
        return None;
    }
    *loaded = Some(key);
    seed_import_signatures(ctx, be);
    Some(())
}

/// Lock the known libc prototypes onto the image's import stubs, so a caller's
/// body is decompiled against the real arity instead of a derived one.
fn seed_import_signatures(ctx: &ElfContext, be: &Backend) {
    let Some(sig) = be.signature else { return };
    for (_, name) in ctx.plt_stubs() {
        let Some((ret, kinds)) = libc_signature(name) else {
            continue;
        };
        let Ok(c_name) = CString::new(name) else {
            continue;
        };
        unsafe {
            sig(c_name.as_ptr(), ret, kinds.as_ptr(), kinds.len() as c_int);
        }
    }
}

fn cache_dir() -> Option<PathBuf> {
    let dir = match path_cache_dir().or_else(|| std::env::var("ELFTRACE_CACHE_DIR").ok()) {
        Some(d) if !d.is_empty() => PathBuf::from(d),
        _ => std::env::temp_dir(),
    };
    std::fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

/// Pointer values from `.rela.dyn`, keyed by the address they are stored at.
/// Only the forms an image can express are applied: `R_AARCH64_RELATIVE`
/// (rebased internal pointer), `R_AARCH64_ABS64` (symbol + addend), and
/// `GLOB_DAT`/`JUMP_SLOT` for imports, which point at the import's PLT stub so
/// a call through the GOT reads as a call to the import.
fn relocation_patches(
    obj: &object::File,
    stub_by_name: &std::collections::HashMap<&str, u64>,
) -> std::collections::BTreeMap<u64, u64> {
    use object::{Object, ObjectSection, ObjectSymbol};
    let mut out = std::collections::BTreeMap::new();
    // Import slots (GLOB_DAT/JUMP_SLOT) are in .rela.plt; the rest in .rela.dyn.
    let sections: Vec<_> = [".rela.dyn", ".rela.plt"]
        .iter()
        .filter_map(|name| obj.section_by_name(name))
        .filter_map(|section| section.data().ok().map(|data| (section, data)))
        .collect();
    for (section, data) in sections {
        let _ = section;
        for rela in data.chunks_exact(24) {
            let word = |at: usize| u64::from_le_bytes(rela[at..at + 8].try_into().unwrap());
            let (offset, info, addend) = (word(0), word(8), word(16) as i64);
            let sym_index = (info >> 32) as usize;
            let symbol = || obj.dynamic_symbols().nth(sym_index);
            let value = match (info & 0xffff_ffff) as u32 {
                1027 => Some(addend as u64), // R_AARCH64_RELATIVE
                257 => symbol().map(|sym| sym.address().wrapping_add(addend as u64)), // ABS64
                1025 | 1026 => symbol() // GLOB_DAT | JUMP_SLOT
                    .and_then(|sym| sym.name().ok())
                    .and_then(|name| stub_by_name.get(name).copied()),
                _ => None,
            };
            if let Some(value) = value {
                out.insert(offset, value);
            }
        }
    }
    out
}

/// Build the `<binaryimage>` XML the backend's loader reads. Only AArch64 is
/// supported; anything else returns `None` so the caller falls back.
fn build_xml(ctx: &ElfContext) -> Option<String> {
    use object::{Object, ObjectSegment, ObjectSymbol};

    let obj = object::File::parse(&*ctx.raw).ok()?;
    if !matches!(obj.architecture(), object::Architecture::Aarch64) {
        return None;
    }
    let mut xml = String::with_capacity(ctx.raw.len() * 2 + 4096);
    xml.push_str("<binaryimage arch=\"AARCH64:LE:64:v8A\" space=\"ram\">\n");
    // A linked .so keeps its pointers (jump tables, string and vtable slots) as
    // relocations applied at load time. The XML is a flat image, so apply the
    // ones we can read ourselves: without them a switch table entry is a pointer
    // to nothing and Ghidra treats the switch as an indirect jump.
    let stub_by_name: std::collections::HashMap<&str, u64> =
        ctx.plt_stubs().map(|(addr, name)| (name, addr)).collect();
    let patches = relocation_patches(&obj, &stub_by_name);
    for seg in obj.segments() {
        let Ok(data) = seg.data() else { continue };
        if data.is_empty() {
            continue;
        }
        let mut bytes = data.to_vec();
        let base = seg.address();
        let end = base + bytes.len() as u64;
        for (addr, value) in patches.range(base..end) {
            let at = (*addr - base) as usize;
            if at + 8 <= bytes.len() {
                bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
            }
        }
        xml.push_str(&format!(
            "  <bytechunk space=\"ram\" offset=\"0x{:x}\">",
            seg.address()
        ));
        for b in &bytes {
            xml.push_str(&format!("{:02x}", b));
        }
        xml.push_str("</bytechunk>\n");
    }
    let mut named = std::collections::HashSet::new();
    for sym in obj.dynamic_symbols() {
        if !sym.is_definition() || sym.address() == 0 {
            continue;
        }
        let Ok(name) = sym.name() else { continue };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
            continue;
        }
        named.insert(sym.address());
        xml.push_str(&format!(
            "  <symbol space=\"ram\" offset=\"0x{:x}\" name=\"{}\"/>\n",
            sym.address(),
            escape(name)
        ));
    }
    // The context's own table carries what .dynsym does not: PLT stubs named
    // after the import they jump to, local symbols, and anything the app
    // renamed. Without them every PLT call is an indirect jump to unnamed data,
    // which Ghidra reports as "Possible PIC construction" and leaves as
    // `func_0x...`.
    let mut seen: std::collections::HashSet<u64> = named.clone();
    let mut extra: Vec<(u64, String)> = Vec::new();
    for (addr, sym) in ctx.syms_map.iter() {
        if *addr == 0
            || sym.sym.is_empty()
            || !sym.sym.bytes().all(|b| b.is_ascii_graphic())
            || !seen.insert(*addr)
        {
            continue;
        }
        extra.push((*addr, sym.sym.clone()));
    }
    for (stub, name) in ctx.plt_stubs() {
        if stub != 0 && name.bytes().all(|b| b.is_ascii_graphic()) && seen.insert(stub) {
            extra.push((stub, name.to_string()));
        }
    }
    // Ghidra only turns `bl` into a call when the target is a known function, and
    // the XML loader creates none by itself. So name every direct call target:
    // the BTI stubs LLD puts in .text for imports (call sites branch to the
    // `bti c`, not to the .plt entry), and stripped local functions, which
    // otherwise show up as "Possible PIC construction" plus `func_0x...`.
    let plt_names: std::collections::HashMap<u64, &str> = ctx.plt_stubs().collect();
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for seg in obj.segments() {
        if let Ok(data) = seg.data() {
            ranges.push((seg.address(), seg.address() + data.len() as u64));
        }
    }
    let in_image = |a: u64| ranges.iter().any(|(lo, hi)| a >= *lo && a < *hi);
    for seg in obj.segments() {
        let Ok(data) = seg.data() else { continue };
        let base = seg.address();
        for (i, word) in data.chunks_exact(4).enumerate() {
            let w = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
            let is_branch = w & 0xfc00_0000 == 0x1400_0000;
            let is_call = w & 0xfc00_0000 == 0x9400_0000;
            if !is_branch && !is_call {
                continue;
            }
            let off = ((w & 0x03ff_ffff) << 6) as i32 >> 6;
            let addr = base + (i as u64) * 4;
            let target = addr.wrapping_add_signed((off as i64) * 4);
            if is_call {
                if target != 0 && in_image(target) && seen.insert(target) {
                    // Same spelling the disassembly sheet, flowchart and XREFs
                    // use for an unnamed function.
                    extra.push((target, format!("sub_{:08X}", target)));
                }
                continue;
            }
            if let Some(name) = plt_names.get(&target) {
                // Call sites branch to the stub's first word, which is the
                // `bti c` ahead of this `b`; name the entry, not the branch.
                let mut entry = addr;
                if i > 0 {
                    let prev = u32::from_le_bytes([
                        data[(i - 1) * 4],
                        data[(i - 1) * 4 + 1],
                        data[(i - 1) * 4 + 2],
                        data[(i - 1) * 4 + 3],
                    ]);
                    if prev == 0xd503_245f || (prev & 0xffff_fc1f) == 0xd503_241f {
                        entry = addr - 4;
                    }
                }
                if seen.insert(entry) {
                    extra.push((entry, name.to_string()));
                }
            }
        }
    }
    extra.sort_unstable_by_key(|(addr, _)| *addr);
    for (addr, name) in extra {
        xml.push_str(&format!(
            "  <symbol space=\"ram\" offset=\"0x{:x}\" name=\"{}\"/>\n",
            addr,
            escape(&name)
        ));
    }
    xml.push_str("</binaryimage>\n");
    Some(xml)
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Both assertions live in one test: the paths are process-global, so two
    // tests would race each other's `set_paths`.
    #[test]
    fn app_paths_win_and_unset_paths_fall_back_to_the_temp_dir() {
        set_paths(
            Some("/data/app/sleigh".to_string()),
            Some("/data/app/cache".to_string()),
        );
        assert_eq!(sleigh_home().as_deref(), Some("/data/app/sleigh"));
        assert_eq!(path_cache_dir().as_deref(), Some("/data/app/cache"));

        set_paths(None, None);
        assert_eq!(cache_dir(), Some(std::env::temp_dir()));
    }
}
