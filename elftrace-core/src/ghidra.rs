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

struct Backend {
    open: OpenFn,
    decompile: DecompileFn,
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
            if open_sym.is_null() || decomp_sym.is_null() {
                return None;
            }
            Some(Backend {
                open: std::mem::transmute::<*mut std::ffi::c_void, OpenFn>(open_sym),
                decompile: std::mem::transmute::<*mut std::ffi::c_void, DecompileFn>(decomp_sym),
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
    Some(())
}

fn cache_dir() -> Option<PathBuf> {
    let dir = match path_cache_dir().or_else(|| std::env::var("ELFTRACE_CACHE_DIR").ok()) {
        Some(d) if !d.is_empty() => PathBuf::from(d),
        _ => std::env::temp_dir(),
    };
    std::fs::create_dir_all(&dir).ok()?;
    Some(dir)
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
    for seg in obj.segments() {
        let Ok(data) = seg.data() else { continue };
        if data.is_empty() {
            continue;
        }
        xml.push_str(&format!(
            "  <bytechunk space=\"ram\" offset=\"0x{:x}\">",
            seg.address()
        ));
        for b in data {
            xml.push_str(&format!("{:02x}", b));
        }
        xml.push_str("</bytechunk>\n");
    }
    for sym in obj.dynamic_symbols() {
        if !sym.is_definition() || sym.address() == 0 {
            continue;
        }
        let Ok(name) = sym.name() else { continue };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
            continue;
        }
        xml.push_str(&format!(
            "  <symbol space=\"ram\" offset=\"0x{:x}\" name=\"{}\"/>\n",
            sym.address(),
            escape(name)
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
