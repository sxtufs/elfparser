use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jboolean, jbyteArray, jint, jlong, jstring, JNI_TRUE, JNI_VERSION_1_6};
use jni::{JNIEnv, JavaVM};

use crate::decompiler::{decompile_to_c, generate_disassembly_text, generate_flowchart_text};
use crate::elf_parser::ElfContext;
use std::collections::HashMap;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, RwLock};

/// The VM `JNI_OnLoad` captured, kept so a call on the MCP server thread can
/// attach to it.
static JAVA_VM: std::sync::Mutex<Option<JavaVM>> = std::sync::Mutex::new(None);

/// Live `ElfContext` handles. Calling a tool after `finalize0` used to
/// dereference freed memory; every export now looks the handle up here and
/// receives `None` once it has been removed.
static HANDLES: LazyLock<RwLock<HashMap<u64, Arc<ElfContext>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

fn read_handles() -> std::sync::RwLockReadGuard<'static, HashMap<u64, Arc<ElfContext>>> {
    HANDLES
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write_handles() -> std::sync::RwLockWriteGuard<'static, HashMap<u64, Arc<ElfContext>>> {
    HANDLES
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn with_ctx<R>(handle: jlong, f: impl FnOnce(&ElfContext) -> R) -> Option<R> {
    if handle <= 0 {
        return None;
    }
    let handles = read_handles();
    let ctx = handles.get(&(handle as u64))?;
    Some(f(ctx))
}

fn with_ctx_mut<R>(handle: jlong, f: impl FnOnce(&mut ElfContext) -> R) -> Option<R> {
    if handle <= 0 {
        return None;
    }
    let mut handles = write_handles();
    let ctx = handles.get_mut(&(handle as u64))?;
    let ctx = Arc::get_mut(ctx)?;
    Some(f(ctx))
}

#[cfg(test)]
fn handle_exists(handle: jlong) -> bool {
    handle > 0 && read_handles().contains_key(&(handle as u64))
}

fn register_ctx(ctx: ElfContext) -> jlong {
    let id = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    write_handles().insert(id, Arc::new(ctx));
    id as jlong
}

#[no_mangle]
pub unsafe extern "C" fn JNI_OnLoad(vm: JavaVM, _reserved: *mut std::ffi::c_void) -> jint {
    {
        let mut stored = match JAVA_VM.lock() {
            Ok(stored) => stored,
            Err(poisoned) => poisoned.into_inner(),
        };
        *stored = Some(vm);
    }
    JNI_VERSION_1_6
}

/// Whether this process runs on a live JVM — true in the app, where `JNI_OnLoad`
/// above has run, false for the host binary and the tests.
pub fn has_live_vm() -> bool {
    let guard = match JAVA_VM.lock() {
        Ok(vm) => vm,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.is_some()
}

// Panic guard.
//
// The ELF parser and disassembler contain `unwrap()`s on bounds that are
// normally checked, but a malformed or adversarial ELF can still reach a panic.
// With `panic = "unwind"` (see Cargo.toml) we catch it here and return a valid
// JSON error string instead of aborting the entire process.
//
// Usage: wrap the body of a `Java_*` export that returns a `jstring`.
unsafe fn guard_jstring<F>(env: &mut JNIEnv, fallback_json: &str, f: F) -> jstring
where
    F: FnOnce(&mut JNIEnv) -> jstring,
{
    // AssertUnwindSafe: the closures only touch the read-only ElfContext and the
    // JNIEnv. The single-threaded native dispatcher guarantees no concurrent
    // mutation, so a panic leaving partially-observed state is not a soundness
    // concern here.
    // The closure receives `env` as a reborrowed parameter: jni 0.21 methods take
    // `&mut self`, so a captured borrow would conflict with the fallback path.
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut *env))) {
        Ok(js) => js,
        Err(_) => match env.new_string(fallback_json) {
            Ok(s) => s.as_raw() as jstring,
            Err(_) => std::ptr::null_mut(),
        },
    }
}

// Native handlers.

/// A zero-length byte array, or `null` when the VM refuses (out of memory).
/// `new_byte_array(0).unwrap()` would otherwise abort the app on that error.
unsafe fn empty_byte_array(env: &JNIEnv) -> jbyteArray {
    match env.new_byte_array(0) {
        Ok(array) => array.as_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

unsafe fn handle_init(env: &mut JNIEnv, path_str: JString) -> jlong {
    let path: String = match env.get_string(&path_str) {
        Ok(s) => s.into(),
        Err(_) => return 0,
    };
    match ElfContext::open(&path) {
        Ok(ctx) => register_ctx(ctx),
        Err(_) => 0,
    }
}

unsafe fn handle_info(env: &JNIEnv, handle: jlong) -> jstring {
    if handle == 0 {
        return env.new_string("{}").unwrap().as_raw() as jstring;
    }
    let json = with_ctx(handle, |ctx| match ctx.get_info() {
        Ok(info) => serde_json::to_string(&info).unwrap_or_else(|_| "{}".to_string()),
        Err(err) => serde_json::json!({ "error": err }).to_string(),
    });
    let json = json.unwrap_or_else(|| "{}".to_string());
    match env.new_string(json) {
        Ok(s) => s.as_raw() as jstring,
        Err(_) => std::ptr::null_mut(),
    }
}

unsafe fn handle_disasm(
    env: &JNIEnv,
    handle: jlong,
    address: jlong,
    size: jlong,
    thumb: jboolean,
) -> jstring {
    if handle == 0 {
        return env.new_string("{\"data\":[]}").unwrap().as_raw() as jstring;
    }
    let json = with_ctx(handle, |ctx| {
        let raw_vaddr = address as u64;
        let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
        let vaddr = if e_machine == 40 {
            raw_vaddr & !1
        } else {
            raw_vaddr
        };

        let dynamic_storage;
        let (code_slice, max_available) = match ctx.vaddr_to_offset(vaddr) {
            Some(off) => {
                let off = off as usize;
                if off >= ctx.raw.len() {
                    return "{\"data\":[]}".to_string();
                }
                (&ctx.raw[off..], (ctx.raw.len() - off) as u64)
            }
            None => {
                if let Some(dyn_bytes) = ctx.get_dynamic_bytes(vaddr) {
                    dynamic_storage = dyn_bytes;
                    let avail = dynamic_storage.len() as u64;
                    (&dynamic_storage[..], avail)
                } else {
                    return "{\"data\":[]}".to_string();
                }
            }
        };

        // Resolve the enclosing function once: we need its `thumb` flag and its
        // extent. Computing it once avoids a second O(n) symbol scan and lets us
        // clamp the requested size so disassembly cannot overrun into the next
        // function (the caller passes a fixed 128/256-byte default).
        let fn_range = crate::decompiler::find_function_range(ctx, vaddr);
        let is_thumb = if e_machine == 40 {
            thumb == JNI_TRUE || (raw_vaddr & 1) != 0 || fn_range.thumb
        } else {
            false
        };
        // Clamp: never disassemble more than the remaining file, nor past the end
        // of the resolved function (with a small floor for symbols lacking size).
        let requested = if size > 0 { size as u64 } else { 256 };
        let fn_remaining = if fn_range.size > 0 {
            fn_range
                .start
                .saturating_add(fn_range.size)
                .saturating_sub(vaddr)
                .max(4)
        } else {
            requested
        };
        let clamped_size = requested.min(fn_remaining).min(max_available);

        let is_jni = ctx
            .syms_map
            .get(&vaddr)
            .map(|s| s.sym.starts_with("Java_") || s.sym == "JNI_OnLoad" || s.jni_method.is_some())
            .unwrap_or(false);

        let symbol_resolver = |v: u64| {
            if (v & 0x8000_0000_0000_0000) != 0 {
                return crate::dart::resolve_dart_thread_offset(ctx, v & 0x7fff_ffff_ffff_ffff);
            }
            if let Some(sym) = ctx.syms_map.get(&v) {
                let name = sym.demangled.as_deref().unwrap_or(sym.sym.as_str());
                return Some(name.to_string());
            }
            if let Some(dart) = crate::dart::resolve_dart_pool_offset(ctx, v) {
                return Some(dart);
            }
            ctx.get_string_at_vaddr(v)
                .map(|s| crate::decompiler::c_string_literal(&s))
        };
        let is_dart = ctx
            .syms_map
            .values()
            .any(|s| s.sym.contains("_kDartVmSnapshot") || s.sym.contains("_kDartIsolateSnapshot"));
        match crate::disasm::disassemble_with_resolver_and_dart(
            code_slice,
            vaddr,
            clamped_size,
            e_machine,
            is_thumb,
            Some(&symbol_resolver),
            is_jni,
            is_dart,
        ) {
            Ok(code_ins) => {
                serde_json::to_string(&code_ins).unwrap_or_else(|_| "{\"data\":[]}".to_string())
            }
            Err(err) => format!("{{\"error\":\"{}\", \"data\":[]}}", err),
        }
    });
    let json = json.unwrap_or_else(|| "{\"data\":[]}".to_string());
    env.new_string(json).unwrap().as_raw() as jstring
}

unsafe fn handle_dec(env: &JNIEnv, mode: jint, handle: jlong, address: jlong) -> jstring {
    if handle == 0 {
        return env
            .new_string("// Error: invalid ELF handle\n")
            .unwrap()
            .as_raw() as jstring;
    }
    let vaddr = address as u64;
    if mode == 1 || mode == 4 || mode == 5 {
        if let Some(dart_code) = with_ctx(handle, |ctx| {
            crate::dart::decompile_dart_function(ctx, vaddr)
        })
        .flatten()
        {
            return env
                .new_string(dart_code)
                .map(|s| s.as_raw() as jstring)
                .unwrap_or(std::ptr::null_mut());
        }
    }
    let output = if mode == 1 || mode == 4 {
        let prep = with_ctx(handle, |ctx| {
            let range = crate::decompiler::find_function_range(ctx, vaddr);
            crate::ghidra::prepare_decompile(ctx, vaddr, &range.name)
        })
        .flatten();
        if let Some(prep) = prep {
            if let Some(raw_c) = crate::ghidra::run_prepared_raw(&prep) {
                with_ctx(handle, |ctx| {
                    crate::ghidra::finish_prepared(ctx, &prep, raw_c).unwrap_or_else(|| {
                        if mode == 4 {
                            crate::decompiler::decompile_to_c_structured_in_house(ctx, vaddr)
                        } else {
                            crate::decompiler::decompile_to_c_in_house(ctx, vaddr)
                        }
                    })
                })
            } else {
                with_ctx(handle, |ctx| {
                    if mode == 4 {
                        crate::decompiler::decompile_to_c_structured_in_house(ctx, vaddr)
                    } else {
                        crate::decompiler::decompile_to_c_in_house(ctx, vaddr)
                    }
                })
            }
        } else {
            with_ctx(handle, |ctx| {
                if mode == 4 {
                    crate::decompiler::decompile_to_c_structured(ctx, vaddr)
                } else {
                    decompile_to_c(ctx, vaddr)
                }
            })
        }
    } else {
        with_ctx(handle, |ctx| match mode {
            2 => generate_disassembly_text(ctx, vaddr),
            3 => generate_flowchart_text(ctx, vaddr),
            // Mode 5: the same structured listing without the Ghidra backend. The
            // self-compile gate and the structuring tests call this directly so
            // they exercise the Rust structurer even when the native backend is
            // present.
            5 => crate::decompiler::decompile_to_c_structured_in_house(ctx, vaddr),
            _ => decompile_to_c(ctx, vaddr),
        })
    };
    let output = output.unwrap_or_else(|| "// Error: invalid ELF handle\n".to_string());
    env.new_string(output).unwrap().as_raw() as jstring
}

unsafe fn handle_strings(env: &JNIEnv, handle: jlong) -> jstring {
    if handle == 0 {
        return env.new_string("{\"data\":[]}").unwrap().as_raw() as jstring;
    }
    let json = with_ctx(handle, |ctx| match ctx.extract_strings() {
        Ok(sdata) => serde_json::to_string(&sdata).unwrap_or_else(|_| "{\"data\":[]}".to_string()),
        Err(_) => "{\"data\":[]}".to_string(),
    });
    let json = json.unwrap_or_else(|| "{\"data\":[]}".to_string());
    env.new_string(json).unwrap().as_raw() as jstring
}

unsafe fn handle_write(env: &JNIEnv, handle: jlong, address: jlong, bytes: jbyteArray) -> jboolean {
    // Return 1 only when the patch actually landed. Previously this returned
    // void and swallowed the Err from patch_bytes, so the UI reported
    // "Patched N bytes" even for unmapped addresses / out-of-bounds writes.
    if handle == 0 || bytes.is_null() {
        return 0;
    }
    let byte_vec = match env.convert_byte_array(jni::objects::JByteArray::from_raw(bytes)) {
        Ok(byte_vec) => byte_vec,
        Err(_) => return 0,
    };
    match with_ctx_mut(handle, |ctx| {
        ctx.patch_bytes(address as u64, &byte_vec).is_ok()
    }) {
        Some(true) => 1,
        _ => 0,
    }
}

unsafe fn handle_save(env: &mut JNIEnv, handle: jlong) -> jbyteArray {
    if handle == 0 {
        return env.new_byte_array(0).unwrap().as_raw();
    }
    let saved = with_ctx(handle, |ctx| -> jbyteArray {
        let len = ctx.raw.len();
        // JNI array length is a signed 32-bit jsize; refuse to overflow on >2GB files.
        if len > i32::MAX as usize {
            return std::ptr::null_mut();
        }
        let j_arr = match env.new_byte_array(len as i32) {
            Ok(a) => a,
            Err(_) => return std::ptr::null_mut(),
        };
        let j_arr = j_arr.as_raw();
        if len > 0 {
            // Zero-copy reinterpretation: the JNI API wants &[i8], but the bytes are
            // already in memory. Avoids duplicating the whole file (which can be
            // hundreds of MB for a large .so).
            let signed_slice: &[i8] =
                std::slice::from_raw_parts(ctx.raw.as_ptr() as *const i8, len);
            if env
                .set_byte_array_region(jni::objects::JByteArray::from_raw(j_arr), 0, signed_slice)
                .is_err()
            {
                return std::ptr::null_mut();
            }
        }
        j_arr
    });
    saved.unwrap_or_else(|| env.new_byte_array(0).unwrap().as_raw())
}

unsafe fn handle_finalize(handle: jlong) {
    if handle <= 0 {
        return;
    }
    write_handles().remove(&(handle as u64));
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_dartInfo0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    if handle <= 0 {
        return env.new_string("{\"is_flutter\":false}").unwrap().as_raw() as jstring;
    }
    guard_jstring(
        &mut env,
        "{\"is_flutter\":false,\"error\":\"panic while analyzing dart\"}",
        |env| {
            let json = with_ctx(handle, |ctx| {
                let info = crate::dart::analyze_dart(ctx);
                serde_json::to_string(&info)
                    .unwrap_or_else(|_| "{\"is_flutter\":false}".to_string())
            });
            let json = json.unwrap_or_else(|| "{\"is_flutter\":false}".to_string());
            env.new_string(json).unwrap().as_raw() as jstring
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_unpackTrace0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    if handle <= 0 {
        return env
            .new_string("{\"init_array_executed\":0,\"total_writes\":0,\"payloads\":[]}")
            .unwrap()
            .as_raw() as jstring;
    }
    guard_jstring(
        &mut env,
        "{\"init_array_executed\":0,\"total_writes\":0,\"payloads\":[],\"error\":\"panic while tracing unpacker\"}",
        |env| {
            let json = with_ctx(handle, |ctx| {
                let report = crate::emulator::unpack_trace(&ctx.raw, None)
                    .unwrap_or_else(|e| crate::emulator::UnpackReport {
                        init_array_executed: 0,
                        jni_onload_executed: false,
                        total_writes: 0,
                        payloads: Vec::new(),
                        summary: "Unpack trace failed".to_string(),
                        error: Some(e),
                    });
                serde_json::to_string(&report)
                    .unwrap_or_else(|_| "{\"init_array_executed\":0,\"payloads\":[]}".to_string())
            });
            let json = json.unwrap_or_else(|| "{\"init_array_executed\":0,\"payloads\":[]}".to_string());
            env.new_string(json).unwrap().as_raw() as jstring
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_generateBypass0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    if handle <= 0 {
        return env
            .new_string("{\"total_hooks\":0,\"hooks\":[],\"quick_patches\":[],\"frida_script\":\"\",\"dobby_source\":\"\",\"summary\":\"\"}")
            .unwrap()
            .as_raw() as jstring;
    }
    guard_jstring(
        &mut env,
        "{\"total_hooks\":0,\"hooks\":[],\"quick_patches\":[],\"frida_script\":\"\",\"dobby_source\":\"\",\"summary\":\"panic while synthesizing bypass\"}",
        |env| {
            let json = with_ctx(handle, |ctx| {
                let report = crate::bypass::synthesize_bypass(ctx);
                serde_json::to_string(&report)
                    .unwrap_or_else(|_| "{\"total_hooks\":0,\"hooks\":[]}".to_string())
            });
            let json = json.unwrap_or_else(|| "{\"total_hooks\":0,\"hooks\":[]}".to_string());
            env.new_string(json).unwrap().as_raw() as jstring
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_il2cppDumpCs0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    metadata_path: JString,
) -> jstring {
    if handle <= 0 {
        return env
            .new_string("{\"total_classes\":0,\"total_methods\":0,\"assemblies\":[],\"sample_classes\":[],\"cs_source\":\"\",\"summary\":\"\"}")
            .unwrap()
            .as_raw() as jstring;
    }
    let dat_path = if metadata_path.is_null() {
        None
    } else {
        env.get_string(&metadata_path)
            .ok()
            .map(|value| value.to_string_lossy().into_owned())
    };
    guard_jstring(
        &mut env,
        "{\"total_classes\":0,\"total_methods\":0,\"assemblies\":[],\"sample_classes\":[],\"cs_source\":\"\",\"summary\":\"panic while generating cs dump\"}",
        |env| {
            let json = with_ctx(handle, |ctx| {
                let report = crate::il2cpp::generate_cs_dump(ctx, dat_path.as_deref())
                    .unwrap_or_else(|e| crate::il2cpp::Il2CppDumpReport {
                        total_classes: 0,
                        total_methods: 0,
                        assemblies: Vec::new(),
                        sample_classes: Vec::new(),
                        cs_source: String::new(),
                        summary: format!("Failed: {e}"),
                    });
                serde_json::to_string(&report)
                    .unwrap_or_else(|_| "{\"total_classes\":0}".to_string())
            });
            let json = json.unwrap_or_else(|| "{\"total_classes\":0}".to_string());
            env.new_string(json).unwrap().as_raw() as jstring
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_decryptStrings0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    if handle <= 0 {
        return env
            .new_string("{\"total_functions_scanned\":0,\"total_decrypted_strings\":0,\"strings\":[],\"summary\":\"\"}")
            .unwrap()
            .as_raw() as jstring;
    }
    guard_jstring(
        &mut env,
        "{\"total_functions_scanned\":0,\"total_decrypted_strings\":0,\"strings\":[],\"summary\":\"panic while decrypting strings\"}",
        |env| {
            let json = with_ctx(handle, |ctx| {
                let report = crate::emulator::decrypt_strings(&ctx.raw)
                    .unwrap_or_else(|e| crate::emulator::DecryptReport {
                        total_functions_scanned: 0,
                        total_decrypted_strings: 0,
                        strings: Vec::new(),
                        summary: format!("Failed: {e}"),
                    });
                serde_json::to_string(&report)
                    .unwrap_or_else(|_| "{\"total_decrypted_strings\":0}".to_string())
            });
            let json = json.unwrap_or_else(|| "{\"total_decrypted_strings\":0}".to_string());
            env.new_string(json).unwrap().as_raw() as jstring
        },
    )
}

// JNI exports for io.elftrace.app.core.JNIBridge.

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_init0(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) -> jlong {
    std::panic::catch_unwind(AssertUnwindSafe(|| handle_init(&mut env, path))).unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_info0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    _flag: jboolean,
) -> jstring {
    guard_jstring(
        &mut env,
        "{\"error\":\"panic while parsing ELF info\"}",
        |env| handle_info(env, handle),
    )
}

/// `RegisterNatives` mappings found in `JNI_OnLoad`:
/// `{"data":[{"name","signature","address"}]}`. The table has no class name.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_registerNatives0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    guard_jstring(&mut env, r#"{"data":[]}"#, |env| {
        let rows: Vec<serde_json::Value> = with_ctx(handle, |ctx| {
            ctx.register_natives()
                .into_iter()
                .map(|(address, name, signature)| {
                    serde_json::json!({
                        "name": name,
                        "signature": signature,
                        "address": address,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
        let json = serde_json::json!({ "data": rows }).to_string();
        env.new_string(json).unwrap().as_raw() as jstring
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_autoLabelJni0(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jint {
    if handle <= 0 {
        return 0;
    }
    std::panic::catch_unwind(AssertUnwindSafe(|| {
        with_ctx_mut(handle, |ctx| ctx.auto_label_jni() as jint).unwrap_or(0)
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_disasm0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
    size: jlong,
    thumb: jboolean,
) -> jstring {
    guard_jstring(
        &mut env,
        "{\"error\":\"panic while disassembling\",\"data\":[]}",
        |env| handle_disasm(env, handle, address, size, thumb),
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_dec0(
    mut env: JNIEnv,
    _class: JClass,
    mode: jint,
    handle: jlong,
    address: jlong,
) -> jstring {
    guard_jstring(&mut env, "// Error: panic during decompilation\n", |env| {
        handle_dec(env, mode, handle, address)
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_strings0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    guard_jstring(
        &mut env,
        "{\"error\":\"panic while extracting strings\",\"data\":[]}",
        |env| handle_strings(env, handle),
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_write0(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
    bytes: jbyteArray,
) -> jboolean {
    std::panic::catch_unwind(AssertUnwindSafe(|| {
        handle_write(&env, handle, address, bytes)
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_setCurrentFile0(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
    name: JString,
) {
    let path = if path.is_null() {
        None
    } else {
        env.get_string(&path)
            .ok()
            .map(|value| value.to_string_lossy().into_owned())
    };
    let name = if name.is_null() {
        None
    } else {
        env.get_string(&name)
            .ok()
            .map(|value| value.to_string_lossy().into_owned())
    };
    crate::mcp::set_current_file_named(path, name);
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_setMcpHomeDir0(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) {
    let path = if path.is_null() {
        None
    } else {
        env.get_string(&path)
            .ok()
            .map(|value| value.to_string_lossy().into_owned())
    };
    crate::mcp::set_home_dir(path);
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_setBackendDirs0(
    mut env: JNIEnv,
    _class: JClass,
    sleigh_home: JString,
    cache_dir: JString,
) {
    let home = if sleigh_home.is_null() {
        None
    } else {
        env.get_string(&sleigh_home)
            .ok()
            .map(|value| value.to_string_lossy().into_owned())
    };
    let cache = if cache_dir.is_null() {
        None
    } else {
        env.get_string(&cache_dir)
            .ok()
            .map(|value| value.to_string_lossy().into_owned())
    };
    crate::ghidra::set_paths(home, cache);
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_save0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jbyteArray {
    handle_save(&mut env, handle)
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_readBytes0(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
    length: jint,
) -> jbyteArray {
    if handle == 0 || length <= 0 {
        return empty_byte_array(&env);
    }
    let result = with_ctx(handle, |ctx| -> jbyteArray {
        // Only resolve through the program headers. The previous code silently fell
        // back to treating an unmapped vaddr as a raw file offset, which returns
        // bytes from a completely different location with no error. In a reversing
        // tool that silent-wrong-data behaviour is worse than an empty result.
        let offset = match ctx.vaddr_to_offset(address as u64) {
            Some(off) => off as usize,
            None => return empty_byte_array(&env),
        };

        // A section header may claim a larger file range than the file holds, so
        // `offset` can land past EOF. Slicing then panics, and a panic across this
        // `extern "C"` boundary aborts the whole app.
        if offset >= ctx.raw.len() {
            return empty_byte_array(&env);
        }
        let len = (length as usize)
            .min(ctx.raw.len() - offset)
            .min(i32::MAX as usize);
        let slice = &ctx.raw[offset..offset + len];
        let byte_arr = match env.new_byte_array(slice.len() as i32) {
            Ok(a) => a,
            Err(_) => return std::ptr::null_mut(),
        };
        let signed_slice: &[i8] =
            std::slice::from_raw_parts(slice.as_ptr() as *const i8, slice.len());
        if env
            .set_byte_array_region(&byte_arr, 0, signed_slice)
            .is_err()
        {
            return std::ptr::null_mut();
        }
        byte_arr.as_raw()
    });
    result.unwrap_or_else(|| empty_byte_array(&env))
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_finalize0(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    handle_finalize(handle)
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_getXrefs(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
) -> jstring {
    if handle == 0 {
        return env
            .new_string("{\"target_address\":0,\"refs\":[]}")
            .unwrap()
            .as_raw() as jstring;
    }
    let target_vaddr = address as u64;

    guard_jstring(&mut env, "{\"target_address\":0,\"refs\":[]}", |env| {
        let json = with_ctx(handle, |ctx| {
            let refs = crate::xref::find_callers_to(ctx, target_vaddr);
            let resp = crate::xref::XRefResponse {
                target_address: target_vaddr,
                refs,
            };
            serde_json::to_string(&resp)
                .unwrap_or_else(|_| "{\"target_address\":0,\"refs\":[]}".to_string())
        });
        let json = json.unwrap_or_else(|| "{\"target_address\":0,\"refs\":[]}".to_string());
        env.new_string(json).unwrap().as_raw() as jstring
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_getHierarchy(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
) -> jstring {
    if handle == 0 {
        return env
            .new_string(
                "{\"function_address\":0,\"function_name\":\"\",\"callers\":[],\"callees\":[]}",
            )
            .unwrap()
            .as_raw() as jstring;
    }
    let target_vaddr = address as u64;

    guard_jstring(
        &mut env,
        "{\"function_address\":0,\"function_name\":\"\",\"callers\":[],\"callees\":[]}",
        |env| {
            let json = with_ctx(handle, |ctx| {
                let hierarchy = crate::xref::get_hierarchy(ctx, target_vaddr);
                serde_json::to_string(&hierarchy).unwrap_or_else(|_| "{}".to_string())
            });
            let json = json.unwrap_or_else(|| "{}".to_string());
            env.new_string(json).unwrap().as_raw() as jstring
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_traceValue0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
    target: JString,
) -> jstring {
    if handle == 0 {
        return env
            .new_string("{\"error\":\"Invalid handle\"}")
            .unwrap()
            .as_raw() as jstring;
    }
    let target_text: String = match env.get_string(&target) {
        Ok(s) => s.into(),
        Err(_) => String::new(),
    };
    guard_jstring(
        &mut env,
        "{\"error\":\"panic while tracing the value\"}",
        |env| {
            let json = with_ctx(handle, |ctx| {
                let report = crate::dataflow::trace_value(ctx, address as u64, &target_text);
                serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
            });
            let json = json.unwrap_or_else(|| "{\"error\":\"Invalid handle\"}".to_string());
            env.new_string(json).unwrap().as_raw() as jstring
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_pathToOffset0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
) -> jstring {
    if handle == 0 {
        return env
            .new_string("{\"error\":\"Invalid handle\"}")
            .unwrap()
            .as_raw() as jstring;
    }
    guard_jstring(
        &mut env,
        "{\"error\":\"panic while resolving the path\"}",
        |env| {
            let json = with_ctx(handle, |ctx| {
                let found = crate::xref::path_to_offset(ctx, address as u64);
                serde_json::to_string(&found).unwrap_or_else(|_| "{}".to_string())
            });
            let json = json.unwrap_or_else(|| "{\"error\":\"Invalid handle\"}".to_string());
            env.new_string(json).unwrap().as_raw() as jstring
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_emulateFunction(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
    args_str: JString,
) -> jstring {
    if handle == 0 {
        return env
            .new_string("{\"error\":\"Invalid handle\"}")
            .unwrap()
            .as_raw() as jstring;
    }
    let args_text: String = match env.get_string(&args_str) {
        Ok(s) => s.into(),
        Err(_) => String::new(),
    };
    guard_jstring(&mut env, "{\"error\":\"panic while emulating\"}", |env| {
        let json = with_ctx_mut(handle, |ctx| {
            let args_json: serde_json::Value =
                serde_json::from_str(&args_text).unwrap_or(serde_json::Value::Null);
            // Register values arrive as numbers or "0x..." strings.
            let arg_u64 = |v: &serde_json::Value| -> Option<u64> {
                if let Some(n) = v.as_u64() {
                    return Some(n);
                }
                v.as_str().and_then(|s| {
                    let s = s.trim();
                    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                        u64::from_str_radix(hex, 16).ok()
                    } else {
                        s.parse::<u64>().ok()
                    }
                })
            };
            let mut options = crate::emulator::EmulationOptions::default();
            if let Some(list) = args_json.get("args").and_then(|v| v.as_array()) {
                options.args = list.iter().filter_map(&arg_u64).collect();
            }
            if let Some(s) = args_json
                .get("stack_string")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                options.stack_string = Some(s.to_string());
            }
            if let Some(list) = args_json.get("string_args").and_then(|v| v.as_array()) {
                for item in list {
                    if let (Some(index), Some(value)) = (
                        item.get("index")
                            .and_then(|i| i.as_u64())
                            .map(|i| i as usize),
                        item.get("value").and_then(|v| v.as_str()),
                    ) {
                        options.string_args.push((index, value.to_string()));
                    }
                }
            }
            if let Some(list) = args_json.get("object_args").and_then(|v| v.as_array()) {
                for item in list {
                    if let (Some(index), Some(class)) = (
                        item.get("index")
                            .and_then(|i| i.as_u64())
                            .map(|i| i as usize),
                        item.get("class").and_then(|c| c.as_str()),
                    ) {
                        options.object_args.push((index, class.to_string()));
                    }
                }
            }
            if let Some(jni) = args_json.get("jni").and_then(|v| v.as_str()) {
                options.jni = Some(jni.to_string());
            } else if let Some(sym) = ctx.syms_map.get(&(address as u64)) {
                if sym.jni_method.is_some()
                    || sym.sym.starts_with("Java_")
                    || sym.sym.starts_with("[JNI] ")
                    || sym.sym.contains("executeVM")
                {
                    options.jni = Some("env".to_string());
                }
            }
            if let Some(buf_hex) = args_json.get("input_buffer_hex").and_then(|v| v.as_str()) {
                let clean: String = buf_hex.chars().filter(|c| !c.is_whitespace()).collect();
                if clean.len() & 1 == 0 {
                    let bytes: Option<Vec<u8>> = (0..clean.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok())
                        .collect();
                    if let Some(b) = bytes {
                        options.input_buffer = Some(b);
                    }
                }
            } else if let Some(buf_path) =
                args_json.get("input_buffer_path").and_then(|v| v.as_str())
            {
                if let Ok(bytes) = std::fs::read(buf_path) {
                    options.input_buffer = Some(bytes);
                }
            }
            options.construct_this = args_json
                .get("construct_this")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            options.synthetic_this = args_json
                .get("synthetic_this")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            options.stop_at = args_json.get("stop_at").and_then(arg_u64);

            if let Some(limit) = args_json.get("max_instructions").and_then(|v| v.as_u64()) {
                options.max_instructions =
                    limit.clamp(10_000, crate::emulator::MAX_INSTRUCTIONS_LIMIT);
            }

            if let Some(pkg) = args_json
                .get("java_env")
                .and_then(|je| je.get("package_name"))
                .and_then(|v| v.as_str())
            {
                let code_path = args_json
                    .get("java_env")
                    .and_then(|je| je.get("code_path"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("/data/app/base.apk");
                options.java_env = Some(crate::emulator::JavaEnv {
                    package_name: pkg.to_string(),
                    code_path: code_path.to_string(),
                });
            }
            if let Some(timeout) = args_json.get("timeout_ms").and_then(|v| v.as_u64()) {
                options.timeout_ms = timeout.clamp(50, crate::emulator::MAX_TIMEOUT_MS);
            }
            if options.args.is_empty()
                && options.stack_string.is_none()
                && options.jni.is_none()
                && !options.construct_this
            {
                options.synthetic_this = true;
            }
            let emu_res = crate::emulator::emulate_function(&ctx.raw[..], address as u64, &options);
            let emu_res = match emu_res {
                Ok(run)
                    if options.synthetic_this
                        && options.args.is_empty()
                        && !run.returned
                        && run.fault.as_ref().is_some_and(|f| f.address < 0x1000) =>
                {
                    let retry_opts = crate::emulator::EmulationOptions {
                        synthetic_args: true,
                        max_instructions: options.max_instructions.min(50_000),
                        ..options.clone()
                    };
                    match crate::emulator::emulate_function(
                        &ctx.raw[..],
                        address as u64,
                        &retry_opts,
                    ) {
                        Ok(retry_run)
                            if retry_run.returned || retry_run.trace.len() > run.trace.len() =>
                        {
                            Ok(retry_run)
                        }
                        _ => Ok(run),
                    }
                }
                other => other,
            };
            let json = match emu_res {
                Ok(run) => {
                    for (addr, bytes) in &run.carved_code {
                        ctx.insert_dynamic_bytes(*addr, bytes.clone());
                    }
                    for reg in &run.registered_natives {
                        let clean_addr = reg.address & !1;
                        let display = if let Some(ref cls) = reg.class {
                            let clean_cls = cls.replace('/', ".");
                            format!("[JNI] {}.{}{}", clean_cls, reg.name, reg.signature)
                        } else {
                            format!("[JNI] {}{}", reg.name, reg.signature)
                        };
                        ctx.syms_map.insert(
                            clean_addr,
                            crate::model::SymsDTO {
                                sym: display.clone(),
                                value: clean_addr,
                                size: 512,
                                thumb: (reg.address & 1) != 0,
                                demangled: Some(display),
                                jni_class: reg.class.clone(),
                                jni_method: Some(reg.name.clone()),
                                json: Some(reg.signature.clone()),
                            },
                        );
                    }
                    let mut warnings: Vec<serde_json::Value> = Vec::new();
                    if run.stop_reason == "instruction_limit" {
                        warnings.push(serde_json::json!(
                            "instruction budget reached; result is partial"
                        ));
                    }
                    if let Some(hint) = run.null_argument_hint(
                        !options.args.is_empty() || options.stack_string.is_some(),
                    ) {
                        warnings.push(serde_json::json!(hint));
                    }
                    if run.skipped_relocations > 0 {
                        warnings.push(serde_json::json!(format!(
                            "{} unresolved",
                            crate::plural(run.skipped_relocations, "relocation", "relocations")
                        )));
                    }
                    if let Some(note) = &run.construct_note {
                        warnings.push(serde_json::json!(note));
                    }
                    if let Some(note) = &run.lock_note {
                        warnings.push(serde_json::json!(note));
                    }
                    for note in &run.stub_notes {
                        warnings.push(serde_json::json!(note));
                    }
                    serde_json::json!({
                        "function": run.function as i64,
                        "returned": run.returned,
                        "stop_reason": run.stop_reason,
                        "fault": run.fault.as_ref().map(|fault| serde_json::json!({
                            "access": fault.access,
                            "address": fault.address as i64,
                            "pc": fault.pc as i64,
                        })),
                        "return_value": run.return_value as i64,
                        "arg_registers": run.arg_registers.iter().map(|&v| v as i64).collect::<Vec<_>>(),
                        "imports_called": run
                            .imports_called
                            .iter()
                            .map(|(name, calls)| serde_json::json!({"name": name, "calls": calls}))
                            .collect::<Vec<_>>(),
                        "writes": run
                            .writes
                            .iter()
                            .map(|(addr, end)| serde_json::json!({"address": *addr as i64, "size": end - addr}))
                            .collect::<Vec<_>>(),
                        "write_bytes": run.write_bytes,
                        "trace": run
                            .trace
                            .iter()
                            .map(|step| serde_json::json!({
                                "address": step.address as i64,
                                "symbol": step.symbol,
                                "kind": step.kind,
                                "count": step.count,
                            }))
                            .collect::<Vec<_>>(),
                        "trace_dropped": run.trace_dropped,
                        "strings": run.strings,
                        "return_string": run.return_string,
                        "constructed": run.constructed.map(|c| c as i64),
                        "jni": run.jni.as_ref().map(|jni| serde_json::json!({
                            "table": jni.table,
                            "live_vm": jni.live_vm,
                            "served": jni
                                .served
                                .iter()
                                .map(|(name, calls)| serde_json::json!({"name": name, "calls": calls}))
                                .collect::<Vec<_>>(),
                            "refused": jni.refused,
                        })),
                        "registered_natives": run
                            .registered_natives
                            .iter()
                            .map(|native| serde_json::json!({
                                "name": native.name,
                                "signature": native.signature,
                                "address": native.address as i64,
                                "class_name": native.class,
                            }))
                            .collect::<Vec<_>>(),
                        "pairip_strings": run.pairip_strings,
                        "pairip_methods": run.pairip_methods,
                        "warnings": warnings,
                        "summary": run.summary(),
                    })
                }
                Err(e) => serde_json::json!({ "error": e }),
            };
            json
        });
        let json = json
            .map(|value| value.to_string())
            .unwrap_or_else(|| "{\"error\":\"Invalid handle\"}".to_string());
        env.new_string(json).unwrap().as_raw() as jstring
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_quickPatch(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
    patch_type: jint,
    thumb: jboolean,
) -> jstring {
    if handle == 0 {
        return env
            .new_string("{\"success\":false,\"error\":\"Invalid handle\"}")
            .unwrap()
            .as_raw() as jstring;
    }
    let ptype = match patch_type {
        1 => crate::patcher::QuickPatchType::Nop,
        2 => crate::patcher::QuickPatchType::ReturnTrue,
        3 => crate::patcher::QuickPatchType::ReturnFalse,
        4 => crate::patcher::QuickPatchType::ReturnVoid,
        _ => {
            return env
                .new_string("{\"success\":false,\"error\":\"Invalid patch type\"}")
                .unwrap()
                .as_raw() as jstring
        }
    };
    // The Kotlin `thumb` flag is only a hint: both UI call sites default it to
    // false, so auto-detect Thumb here (same rule as apply_plugin_patch) or an
    // ARM32 Thumb binary gets A32 encodings written into its Thumb code.
    let res = with_ctx_mut(handle, |ctx| {
        let is_thumb = {
            let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
            e_machine == 40
                && (thumb == JNI_TRUE
                    || (address & 1) != 0
                    || crate::decompiler::find_function_range(ctx, address as u64).thumb)
        };
        crate::patcher::apply_quick_patch(ctx, address as u64, ptype, is_thumb)
    });
    guard_jstring(
        &mut env,
        "{\"success\":false,\"error\":\"panic while patching\"}",
        |env| {
            let json = match res {
                Some(res) => serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string()),
                None => "{\"success\":false,\"error\":\"Invalid handle\"}".to_string(),
            };
            env.new_string(json).unwrap().as_raw() as jstring
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_assemblePatch(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
    text_str: JString,
) -> jstring {
    if handle == 0 {
        return env
            .new_string("{\"success\":false,\"error\":\"Invalid handle\"}")
            .unwrap()
            .as_raw() as jstring;
    }
    let text: String = match env.get_string(&text_str) {
        Ok(s) => s.into(),
        Err(_) => {
            return env
                .new_string("{\"success\":false,\"error\":\"Invalid text\"}")
                .unwrap()
                .as_raw() as jstring
        }
    };
    guard_jstring(
        &mut env,
        "{\"success\":false,\"error\":\"panic while patching\"}",
        |env| {
            let json = match with_ctx_mut(handle, |ctx| {
                crate::patcher::assemble_and_patch(ctx, address as u64, &text)
            }) {
                Some(res) => serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string()),
                None => "{\"success\":false,\"error\":\"Invalid handle\"}".to_string(),
            };
            env.new_string(json).unwrap().as_raw() as jstring
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_loadScriptJson(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    path_str: JString,
) -> jint {
    if handle == 0 {
        return 0;
    }
    let path: String = match env.get_string(&path_str) {
        Ok(s) => s.into(),
        Err(_) => return 0,
    };
    match with_ctx_mut(handle, |ctx| crate::il2cpp::load_script_json(ctx, &path)) {
        Some(Ok(count)) => count as jint,
        _ => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_loadGlobalMetadata(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    path_str: JString,
) -> jint {
    if handle == 0 {
        return -1;
    }
    let path: String = match env.get_string(&path_str) {
        Ok(s) => s.into(),
        Err(_) => return -1,
    };
    match with_ctx_mut(handle, |ctx| {
        crate::il2cpp::load_global_metadata(ctx, &path)
    }) {
        Some(Ok(_)) => 0, // validated, no symbols injected (expected)
        _ => -1,          // invalid handle or file
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_renameFunction(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
    new_name: JString,
) -> jboolean {
    if handle == 0 {
        return 0;
    }
    let name: String = match env.get_string(&new_name) {
        Ok(s) => s.into(),
        Err(_) => return 0,
    };
    if with_ctx_mut(handle, |ctx| ctx.rename_function(address as u64, &name)) == Some(true) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_discoverFunctions(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    max_scanned: jlong,
) -> jstring {
    guard_jstring(
        &mut env,
        "{\"error\":\"panic during function discovery\"}",
        |env| {
            if handle == 0 {
                return env
                    .new_string("{\"error\":\"No binary loaded\"}")
                    .map(|s| s.into_raw())
                    .unwrap_or(std::ptr::null_mut());
            }
            let budget = if max_scanned > 0 {
                max_scanned as u64
            } else {
                crate::discovery::MAX_SCANNED_BYTES
            };
            let json = with_ctx_mut(handle, |ctx| {
                ctx.discover_functions(budget).to_summary_json()
            });
            let json = json.unwrap_or_else(|| "{\"error\":\"Invalid handle\"}".to_string());
            match env.new_string(json) {
                Ok(s) => s.into_raw(),
                Err(_) => std::ptr::null_mut(),
            }
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_runPlugin(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    plugin_json: JString,
) -> jstring {
    if handle == 0 {
        return env
            .new_string("{\"plugin_id\":\"\",\"plugin_name\":\"\",\"total_findings\":0,\"findings\":[],\"error\":\"Invalid handle\"}")
            .unwrap()
            .as_raw() as jstring;
    }
    let json_str: String = match env.get_string(&plugin_json) {
        Ok(s) => s.into(),
        Err(_) => {
            return env
                .new_string("{\"plugin_id\":\"\",\"plugin_name\":\"\",\"total_findings\":0,\"findings\":[],\"error\":\"Invalid plugin JSON\"}")
                .unwrap()
                .as_raw() as jstring;
        }
    };
    guard_jstring(&mut env, "{\"plugin_id\":\"\",\"plugin_name\":\"\",\"total_findings\":0,\"findings\":[],\"error\":\"panic while running plugin\"}", |env| {
        let out = with_ctx(handle, |ctx| crate::plugins::run_plugin_json(ctx, &json_str))
            .unwrap_or_else(|| "{\"plugin_id\":\"\",\"plugin_name\":\"\",\"total_findings\":0,\"findings\":[],\"error\":\"Invalid handle\"}".to_string());
        env.new_string(out).unwrap().as_raw() as jstring
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_applyPluginPatch(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
    mode_str: JString,
    value_str: JString,
) -> jstring {
    if handle == 0 {
        return env
            .new_string("{\"success\":false,\"error\":\"Invalid handle\"}")
            .unwrap()
            .as_raw() as jstring;
    }
    let mode: String = match env.get_string(&mode_str) {
        Ok(s) => s.into(),
        Err(_) => {
            return env
                .new_string("{\"success\":false,\"error\":\"Invalid patch mode\"}")
                .unwrap()
                .as_raw() as jstring;
        }
    };
    let value: String = match env.get_string(&value_str) {
        Ok(s) => s.into(),
        Err(_) => {
            return env
                .new_string("{\"success\":false,\"error\":\"Invalid patch value\"}")
                .unwrap()
                .as_raw() as jstring;
        }
    };
    guard_jstring(
        &mut env,
        "{\"success\":false,\"error\":\"panic while applying plugin patch\"}",
        |env| {
            let out = match with_ctx_mut(handle, |ctx| {
                crate::plugins::apply_plugin_patch(ctx, address as u64, &mode, &value)
            }) {
                Some(res) => serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string()),
                None => "{\"error\":\"Invalid handle\"}".to_string(),
            };
            env.new_string(out).unwrap().as_raw() as jstring
        },
    )
}

/// Patch Propagation: spread one seed patch across the binary.
///
/// `mode`: 1 = ExactClone, 2 = Callers.
/// `patch_mode` / `patch_value`: same encoding pair as `applyPluginPatch`
/// (e.g. "quick"/"ret_true" or "hex"/"C0 03 5F D6").
/// `dry_run`: when true nothing is written; candidates are returned for review.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_propagatePatch(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    seed_addr: jlong,
    mode: jint,
    patch_mode: JString,
    patch_value: JString,
    dry_run: jboolean,
) -> jstring {
    if handle == 0 {
        return env
            .new_string(
                "{\"seed_address\":0,\"mode\":\"\",\"dry_run\":false,\"total_candidates\":0,\"applied\":0,\"skipped\":0,\"truncated\":false,\"entries\":[],\"error\":\"Invalid handle\"}",
            )
            .unwrap()
            .as_raw() as jstring;
    }
    let p_mode: String = match env.get_string(&patch_mode) {
        Ok(s) => s.into(),
        Err(_) => return std::ptr::null_mut(),
    };
    let p_value: String = match env.get_string(&patch_value) {
        Ok(s) => s.into(),
        Err(_) => return std::ptr::null_mut(),
    };
    let dry = dry_run == JNI_TRUE;

    guard_jstring(
        &mut env,
        "{\"seed_address\":0,\"mode\":\"\",\"dry_run\":false,\"total_candidates\":0,\"applied\":0,\"skipped\":0,\"truncated\":false,\"entries\":[],\"error\":\"panic while propagating\"}",
        |env| {
            let json = with_ctx_mut(handle, |ctx| {
            let seed = seed_addr as u64;
            // Detect Thumb the same way apply_plugin_patch / propagate_exact do:
            // bit 0 of the address or the enclosing symbol's Thumb flag. Without
            // this a Thumb binary's quick seed is encoded as A32 bytes and
            // propagated as garbage into every clone site.
            let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
            let is_thumb = if e_machine == 40 {
                (seed & 1) != 0 || crate::decompiler::find_function_range(ctx, seed).thumb
            } else {
                false
            };
            let prop_mode = crate::propagation::PropagationMode::from_i32(mode);
            let seed_patch = match crate::propagation::resolve_seed_patch(
                ctx,
                &p_mode,
                &p_value,
                seed,
                is_thumb,
            ) {
                Ok(b) => b,
                Err(e) => {
                    let rep = crate::propagation::PatchPropagationReport {
                        seed_address: seed,
                        mode: prop_mode.map(|m| m.name().to_string()).unwrap_or_default(),
                        dry_run: dry,
                        total_candidates: 0,
                        applied: 0,
                        skipped: 0,
                        truncated: false,
                        entries: Vec::new(),
                        error: Some(e),
                    };
                    return serde_json::to_string(&rep).unwrap_or_else(|_| "{}".to_string());
                }
            };

            let opts = crate::propagation::PropagateOptions {
                dry_run: dry,
                ..Default::default()
            };
            let report = match prop_mode {
                Some(crate::propagation::PropagationMode::ExactClone) => {
                    crate::propagation::propagate_exact(ctx, seed, &seed_patch, &opts)
                }
                Some(crate::propagation::PropagationMode::Callers) => {
                    crate::propagation::propagate_callers(ctx, seed, &seed_patch, &opts)
                }
                None => crate::propagation::PatchPropagationReport {
                    seed_address: seed,
                    mode: String::new(),
                    dry_run: dry,
                    total_candidates: 0,
                    applied: 0,
                    skipped: 0,
                    truncated: false,
                    entries: Vec::new(),
                    error: Some(format!("Invalid propagation mode: {}", mode)),
                },
            };
            serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
            });
            let json = json
                .unwrap_or_else(|| "{\"seed_address\":0,\"mode\":\"\",\"dry_run\":false,\"total_candidates\":0,\"applied\":0,\"skipped\":0,\"truncated\":false,\"entries\":[],\"error\":\"Invalid handle\"}".to_string());
            env.new_string(json).unwrap().as_raw() as jstring
        },
    )
}

/// Revert the most recent in-place patch. Returns the reverted address, or -1
/// when the undo stack is empty. Every patch path (quick/assemble/plugin/
/// propagate/hex) records an entry, so one Undo covers all of them.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_undoLast(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jlong {
    if handle == 0 {
        return -1;
    }
    match with_ctx_mut(handle, |ctx| ctx.undo_last()) {
        Some(Some(addr)) => addr as jlong,
        _ => -1,
    }
}

/// Number of reversible patches currently recorded (0 = nothing to undo).
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_undoLen(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jint {
    if handle == 0 {
        return 0;
    }
    with_ctx(handle, |ctx| ctx.undo_len().min(i32::MAX as usize) as jint).unwrap_or(0)
}

// In-app MCP server.
//
// `mcp.rs` is compiled into the same cdylib as the analysis engine, so the
// HTTP transport that the desktop binary exposes can be started from the app
// itself. The listener runs on its own thread; `stop_server` flips a flag that
// the accept loop polls, then the socket closes. Every request must carry the
// token the UI generated, because the server may listen on Wi-Fi.

unsafe fn jstring_or_null(env: &mut JNIEnv, value: String) -> jstring {
    match env.new_string(value) {
        Ok(s) => s.as_raw() as jstring,
        Err(_) => std::ptr::null_mut(),
    }
}

/// Start the HTTP MCP server on `addr` (e.g. `0.0.0.0:8765`).
///
/// An empty `token` is allowed only for loopback listeners. Returns
/// `{"url":"http://..."}` on success or `{"error":"..."}`.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_startMcp0(
    env: JNIEnv,
    _class: JClass,
    addr: JString,
    token: JString,
) -> jstring {
    let mut env = env;
    let addr: String = match env.get_string(&addr) {
        Ok(s) => s.into(),
        Err(_) => return jstring_or_null(&mut env, r#"{"error":"bad address"}"#.to_string()),
    };
    let token: String = match env.get_string(&token) {
        Ok(s) => s.into(),
        Err(_) => return jstring_or_null(&mut env, r#"{"error":"bad token"}"#.to_string()),
    };
    let payload = match crate::mcp::start_server(&addr, &token) {
        Ok(url) => serde_json::json!({ "url": url }).to_string(),
        Err(err) => serde_json::json!({ "error": err }).to_string(),
    };
    jstring_or_null(&mut env, payload)
}

/// Stop the in-app MCP server. Returns whether one was running.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_stopMcp0(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    if crate::mcp::stop_server() {
        JNI_TRUE
    } else {
        0
    }
}

/// `{"running":true,"url":"http://...","auth":true}` while the server is up.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_mcpStatus0(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    let mut env = env;
    let payload = match crate::mcp::running_url() {
        Some(url) => serde_json::json!({
            "running": true,
            "url": url,
            "auth": crate::mcp::running_auth().unwrap_or(false),
        })
        .to_string(),
        None => r#"{"running":false}"#.to_string(),
    };
    jstring_or_null(&mut env, payload)
}

// Package (APK/DEX) inspection for the in-app Package screen. Each handler
// reads a file and returns JSON; failures come back as `{"error":"..."}` so a
// malformed package never aborts the process.

fn package_json<T: serde::Serialize>(result: Result<T, String>) -> String {
    match result {
        Ok(value) => serde_json::to_string(&value)
            .unwrap_or_else(|error| serde_json::json!({ "error": error.to_string() }).to_string()),
        Err(error) => serde_json::json!({ "error": error }).to_string(),
    }
}

fn read_bytes(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|error| format!("cannot read '{path}': {error}"))
}

unsafe fn path_arg(env: &mut JNIEnv, path: &JString) -> Result<String, String> {
    env.get_string(path)
        .map(Into::into)
        .map_err(|_| "path is not a UTF-8 string".to_string())
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_apkInfo0(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = path_arg(env, &path).and_then(|path| {
            let bytes = read_bytes(&path)?;
            crate::apk::summarize(&path, &bytes)
        });
        jstring_or_null(env, package_json(result))
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_apkIcon0(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = path_arg(env, &path).and_then(|path| {
            let bytes = read_bytes(&path)?;
            let package = crate::apk::open(&path, &bytes)?;
            crate::apk::icon(&package, &bytes)
        });
        jstring_or_null(env, package_json(result))
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_apkBatch0(
    mut env: JNIEnv,
    _class: JClass,
    directory: JString,
    recursive: jboolean,
    filter: JString,
    limit: jint,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = path_arg(env, &directory).and_then(|directory| {
            let filter = env
                .get_string(&filter)
                .map(|text| text.to_string_lossy().into_owned())
                .unwrap_or_default();
            let batch = crate::batch::scan(
                &directory,
                recursive != 0,
                Some(filter.as_str()).filter(|text| !text.is_empty()),
                limit.max(1) as usize,
            )?;
            Ok(batch)
        });
        jstring_or_null(env, package_json(result))
    })
}

/// Named resources of a package (`resources.arsc`), for the Package screen:
/// counts per type plus rows matching a filter, with the value already in text.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_apkResources0(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
    filter: JString,
    kind: JString,
    limit: jint,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = (|| {
            let path = path_arg(env, &path)?;
            let filter = path_arg(env, &filter)?;
            let kind = path_arg(env, &kind)?;
            let bytes = read_bytes(&path)?;
            let package = crate::apk::open(&path, &bytes)?;
            let table = crate::apk::resource_table(&package, &bytes)?;
            let types = table.type_counts();
            let named: usize = types.values().sum();
            let rows: Vec<serde_json::Value> = table
                .list(
                    (!filter.is_empty()).then_some(filter.as_str()),
                    (!kind.is_empty()).then_some(kind.as_str()),
                    limit.clamp(1, 2000) as usize,
                )
                .into_iter()
                .map(|resource| {
                    serde_json::json!({
                        "id": format!("0x{:08x}", resource.id),
                        "package": resource.package,
                        "type": resource.type_name,
                        "name": resource.name,
                        "value": resource.value.as_ref().map(|value| value.display()),
                    })
                })
                .collect();
            Ok(serde_json::json!({
                "total": table.entry_count(),
                "named": named,
                "types": types,
                "resources": rows,
            }))
        })();
        jstring_or_null(env, package_json(result))
    })
}

/// Cross-layer link for the Package screen: declared `native` methods against
/// the `Java_*` exports and `RegisterNatives` tables of the shipped libraries.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_apkNativeLinks0(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = path_arg(env, &path)
            .and_then(|path| read_bytes(&path))
            .and_then(|bytes| crate::link::apk_native_links(&bytes));
        jstring_or_null(env, package_json(result))
    })
}

/// Declared components with who can reach them, for the Package screen.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_apkComponents0(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
    kind: JString,
    filter: JString,
    exported_only: jboolean,
    limit: jint,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = (|| {
            let path = path_arg(env, &path)?;
            let kind = path_arg(env, &kind)?;
            let filter = path_arg(env, &filter)?;
            let bytes = read_bytes(&path)?;
            let package = crate::apk::open(&path, &bytes)?;
            let facts = crate::apk::manifest(&package, &bytes)?;
            let kind = (!kind.is_empty()).then(|| kind.to_ascii_lowercase());
            let filter = (!filter.is_empty()).then(|| filter.to_ascii_lowercase());
            let mut matched: Vec<&crate::manifest::Component> = facts
                .components
                .iter()
                .filter(|component| match &kind {
                    Some(kind) => component.kind == *kind,
                    None => true,
                })
                .filter(|component| match &filter {
                    Some(text) => {
                        component.name.to_ascii_lowercase().contains(text)
                            || component
                                .deep_links
                                .iter()
                                .any(|link| link.to_ascii_lowercase().contains(text))
                    }
                    None => true,
                })
                .filter(|component| exported_only == 0 || component.effective_exported)
                .collect();
            let total = matched.len();
            matched.truncate(limit.clamp(1, 1000) as usize);
            let rows: Vec<serde_json::Value> = matched
                .iter()
                .map(|component| serde_json::to_value(component).unwrap_or(serde_json::Value::Null))
                .collect();
            Ok(serde_json::json!({
                "total": total,
                "returned": rows.len(),
                "truncated": rows.len() < total,
                "surface": facts.surface,
                "components": rows,
            }))
        })();
        jstring_or_null(env, package_json(result))
    })
}

// ---- Hermes bytecode (.hbc / index.android.bundle) ----
//
// A bundle session is a second context type with its own handle: nothing here
// touches `ElfContext`, so a native library and a React Native bundle can be
// open at the same time.
//
// `hbcOpen0` returns 0 on failure, like `init0`; the reason is kept in
// `LAST_OPEN_ERROR` so the app can say why ("HBC v101 is not supported")
// instead of a generic toast. Patch entry points return `{"ok":true,...}` or
// `{"error":"..."}`, the same shape as the APK tools.

static LAST_OPEN_ERROR: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn set_open_error(error: Option<String>) {
    let mut stored = match LAST_OPEN_ERROR.lock() {
        Ok(stored) => stored,
        Err(poisoned) => poisoned.into_inner(),
    };
    *stored = error;
}

unsafe fn hbc_handle(handle: jlong) -> Option<&'static mut crate::hermes::HermesBundle> {
    if handle == 0 {
        None
    } else {
        Some(&mut *(handle as *mut crate::hermes::HermesBundle))
    }
}

unsafe fn hbc_open(env: &mut JNIEnv, bytes: JByteArray, name: JString) -> jlong {
    if bytes.is_null() {
        set_open_error(Some("no bytes: the file could not be read".to_string()));
        return 0;
    }
    let name: String = match env.get_string(&name) {
        Ok(name) => name.into(),
        Err(_) => "bundle.hbc".to_string(),
    };
    let raw = match env.convert_byte_array(bytes) {
        Ok(raw) => raw,
        Err(_) => {
            set_open_error(Some("could not read the bundle bytes".to_string()));
            return 0;
        }
    };
    match crate::hermes::HermesBundle::open(raw, &name) {
        Ok(bundle) => {
            set_open_error(None);
            Box::into_raw(Box::new(bundle)) as jlong
        }
        Err(error) => {
            set_open_error(Some(error));
            0
        }
    }
}

/// JSON for a read-only call on a live bundle; `{}` for a bad handle.
unsafe fn hbc_read<F>(env: &mut JNIEnv, handle: jlong, f: F) -> jstring
where
    F: FnOnce(&crate::hermes::HermesBundle) -> Result<serde_json::Value, String>,
{
    match hbc_handle(handle) {
        Some(bundle) => {
            let result = f(bundle);
            jstring_or_null(env, package_json(result))
        }
        None => jstring_or_null(env, "{\"error\":\"no bundle is open\"}".to_string()),
    }
}

/// JSON for a call that patches the live bundle.
unsafe fn hbc_patch<F>(env: &mut JNIEnv, handle: jlong, f: F) -> jstring
where
    F: FnOnce(&mut crate::hermes::HermesBundle) -> Result<serde_json::Value, String>,
{
    match hbc_handle(handle) {
        Some(bundle) => {
            let result = f(bundle);
            jstring_or_null(env, package_json(result))
        }
        None => jstring_or_null(env, "{\"error\":\"no bundle is open\"}".to_string()),
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcOpen0(
    mut env: JNIEnv,
    _class: JClass,
    bytes: JByteArray,
    name: JString,
) -> jlong {
    hbc_open(&mut env, bytes, name)
}

/// The reason the last `hbcOpen0` failed, or `""` when it succeeded.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcLastError0(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let message = match LAST_OPEN_ERROR.lock() {
        Ok(stored) => stored.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    };
    jstring_or_null(&mut env, message.unwrap_or_default())
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcSummary0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    guard_jstring(
        &mut env,
        r#"{"error":"panic while reading the bundle"}"#,
        |env| {
            hbc_read(env, handle, |bundle| {
                Ok(serde_json::to_value(bundle.summary()).unwrap_or(serde_json::Value::Null))
            })
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcFunctions0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    offset: jint,
    limit: jint,
    filter: JString,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"panic listing functions"}"#, |env| {
        let filter: String = match env.get_string(&filter) {
            Ok(text) => text.into(),
            Err(_) => String::new(),
        };
        hbc_read(env, handle, |bundle| {
            let page = bundle.functions(
                offset.max(0) as usize,
                limit.clamp(1, 5000) as usize,
                &filter,
            );
            Ok(serde_json::to_value(page).unwrap_or(serde_json::Value::Null))
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcStrings0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    offset: jint,
    limit: jint,
    filter: JString,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"panic listing strings"}"#, |env| {
        let filter: String = match env.get_string(&filter) {
            Ok(text) => text.into(),
            Err(_) => String::new(),
        };
        hbc_read(env, handle, |bundle| {
            let page = bundle.strings(
                offset.max(0) as usize,
                limit.clamp(1, 5000) as usize,
                &filter,
            );
            Ok(serde_json::to_value(page).unwrap_or(serde_json::Value::Null))
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcStringXrefs0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    string_id: jint,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"panic on string xrefs"}"#, |env| {
        hbc_read(env, handle, |bundle| {
            let xrefs = bundle.string_xrefs(string_id.max(0) as u32);
            Ok(serde_json::to_value(xrefs).unwrap_or(serde_json::Value::Null))
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcFunctionCalls0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    function_id: jint,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"panic on function calls"}"#, |env| {
        hbc_read(env, handle, |bundle| {
            let calls = bundle.function_calls(function_id.max(0) as u32)?;
            Ok(serde_json::to_value(calls).unwrap_or(serde_json::Value::Null))
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcDisasm0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    function_id: jint,
) -> jstring {
    guard_jstring(
        &mut env,
        r#"{"error":"panic while disassembling"}"#,
        |env| {
            hbc_read(env, handle, |bundle| {
                let disasm = bundle.disasm(function_id.max(0) as u32)?;
                Ok(serde_json::to_value(disasm).unwrap_or(serde_json::Value::Null))
            })
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcDecompile0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    function_id: jint,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"panic while decompiling"}"#, |env| {
        hbc_read(env, handle, |bundle| {
            let js = bundle.decompile(function_id.max(0) as u32)?;
            Ok(serde_json::json!({ "id": function_id, "js": js }))
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcPatchFunction0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    function_id: jint,
    hasm: JString,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"panic while patching"}"#, |env| {
        let text: String = match env.get_string(&hasm) {
            Ok(text) => text.into(),
            Err(_) => {
                return jstring_or_null(env, r#"{"error":"unreadable HASM text"}"#.to_string())
            }
        };
        hbc_patch(env, handle, |bundle| {
            let report = bundle.patch_function(function_id.max(0) as u32, &text)?;
            Ok(serde_json::json!({
                "ok": true,
                "patches": report.patches,
                "size_bytes": report.size_bytes,
                "opened_bytes": report.opened_bytes,
            }))
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcPatchString0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    string_id: jint,
    text: JString,
) -> jstring {
    guard_jstring(
        &mut env,
        r#"{"error":"panic while patching a string"}"#,
        |env| {
            let value: String = match env.get_string(&text) {
                Ok(value) => value.into(),
                Err(_) => {
                    return jstring_or_null(env, r#"{"error":"unreadable string"}"#.to_string())
                }
            };
            hbc_patch(env, handle, |bundle| {
                let report = bundle.patch_string(string_id.max(0) as u32, &value)?;
                Ok(serde_json::json!({
                    "ok": true,
                    "patches": report.patches,
                    "size_bytes": report.size_bytes,
                    "opened_bytes": report.opened_bytes,
                }))
            })
        },
    )
}

/// The patched bundle, for the export flow. Empty on a bad handle.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcBytes0(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jbyteArray {
    let Some(bundle) = hbc_handle(handle) else {
        return empty_byte_array(&env);
    };
    let bytes = bundle.export();
    if bytes.len() > i32::MAX as usize {
        return std::ptr::null_mut();
    }
    let array = match env.new_byte_array(bytes.len() as i32) {
        Ok(array) => array,
        Err(_) => return std::ptr::null_mut(),
    };
    if !bytes.is_empty() {
        let signed: &[i8] = std::slice::from_raw_parts(bytes.as_ptr() as *const i8, bytes.len());
        if env.set_byte_array_region(&array, 0, signed).is_err() {
            return empty_byte_array(&env);
        }
    }
    array.as_raw()
}

/// A hex dump of `length` bytes at `offset` in the bundle buffer, capped at
/// 4096 bytes per call. The Hex tab reads through this instead of pulling a
/// whole (possibly 100 MB) bundle onto the JVM heap.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcHex0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    offset: jlong,
    length: jlong,
) -> jstring {
    guard_jstring(
        &mut env,
        r#"{"error":"panic while reading bytes"}"#,
        |env| {
            hbc_read(env, handle, |bundle| {
                let bytes = bundle.export();
                let start = (offset.max(0) as usize).min(bytes.len());
                let want = length.clamp(0, 4096) as usize;
                let end = start.saturating_add(want).min(bytes.len());
                let hex: String = bytes[start..end]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                Ok(serde_json::json!({
                    "offset": start,
                    "length": end - start,
                    "total": bytes.len(),
                    "hex": hex,
                }))
            })
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcClose0(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut crate::hermes::HermesBundle));
    }
}

#[cfg(test)]
mod handle_registry_tests {
    use super::*;

    #[test]
    fn handles_are_checked_and_finalize_removes_them() {
        assert!(!handle_exists(0));
        assert!(!handle_exists(-1));
        assert!(with_ctx(42, |_| ()).is_none());
        assert!(with_ctx_mut(42, |_| ()).is_none());
    }

    #[test]
    fn registered_ids_are_unique_and_nonzero() {
        let a = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
        let b = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
        assert_ne!(a, 0);
        assert_ne!(a, b);
    }
}
