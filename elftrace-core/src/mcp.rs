//! MCP (Model Context Protocol) server for the elftrace analysis engine.
//!
//! Exposes the same analysis the Android app uses to an AI agent: ELF metadata,
//! symbols, disassembly, decompilation, xrefs, call hierarchy, the security
//! scanner, entropy, string extraction, function discovery and the JSON plugin
//! runtime, plus the Hermes bytecode set (`hbc_*`) for React Native bundles.
//! Transport is newline-delimited JSON-RPC 2.0 on stdio (what desktop clients
//! spawn) or Streamable HTTP (`elftrace-mcp --http`).
//!
//! Most tools only parse the target and return text. The patch set
//! (`patch`, `undo`, `save` and their `hbc_` twins) changes an in-memory copy
//! and, for `save`/`hbc_save`, writes a new file — never the input. `tools/list`
//! marks those with `readOnlyHint: false` so a client can gate them before
//! calling.

use std::io::{BufRead, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use crate::elf_parser::{arch_name, ElfContext};
use crate::emulator::{self, EmulationOptions, JavaEnv};
use crate::hermes::HermesBundle;
use crate::model::{CodeIns, SymsDTO};

/// Newest protocol revision this server implements.
pub const PROTOCOL_VERSION: &str = "2025-06-18";

const SUPPORTED_PROTOCOL_VERSIONS: [&str; 3] = ["2024-11-05", "2025-03-26", PROTOCOL_VERSION];

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;

/// Tool output cap. A decompiled function or a string dump of a large library
/// can be megabytes; pasting that into a model's context is useless and
/// expensive, so results are cut at a character boundary with a note.
const MAX_RESULT_CHARS: usize = 400_000;

/// Parsed ELFs kept open per process. Analysis tools revisit the same file
/// constantly (decompile, xrefs, callers), and re-parsing a 100 MB `.so` for
/// every call would dominate the run time. Three is enough for the usual
/// "binary plus a reference library" workflow without pinning unbounded
/// mappings on a phone.
const MAX_CACHED_FILES: usize = 3;

const MAX_HTTP_BODY: usize = 16 * 1024 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
const MAX_HTTP_CONNECTIONS: usize = 32;

/// Small bounded LRU keyed by canonical path. Entries are ordered most
/// recently used first; eviction drops the value immediately, which for an
/// `ElfContext` releases its memory mapping.
struct LruCache<K, V> {
    capacity: usize,
    entries: Vec<(K, V)>,
}

impl<K: PartialEq, V> LruCache<K, V> {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: Vec::new(),
        }
    }

    fn get(&mut self, key: &K) -> Option<&V> {
        let pos = self.entries.iter().position(|(k, _)| k == key)?;
        if pos != 0 {
            let entry = self.entries.remove(pos);
            self.entries.insert(0, entry);
        }
        self.entries.first().map(|(_, v)| v)
    }

    fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let pos = self.entries.iter().position(|(k, _)| k == key)?;
        if pos != 0 {
            let entry = self.entries.remove(pos);
            self.entries.insert(0, entry);
        }
        self.entries.first_mut().map(|(_, v)| v)
    }

    fn insert(&mut self, key: K, value: V) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| *k == key) {
            self.entries.remove(pos);
        }
        self.entries.insert(0, (key, value));
        if self.entries.len() > self.capacity {
            self.entries.truncate(self.capacity);
        }
    }

    fn front(&self) -> Option<&V> {
        self.entries.first().map(|(_, v)| v)
    }

    fn front_mut(&mut self) -> Option<&mut V> {
        self.entries.first_mut().map(|(_, v)| v)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Holds the parsed ELFs and Hermes bundles for the lifetime of the server.
pub struct Host {
    files: LruCache<String, ElfContext>,
    /// Parsed Hermes bundles. They carry their own patch session, so a second
    /// `hbc_*` call must find this value rather than re-parse the file.
    bundles: Vec<(String, HermesBundle)>,
}

impl Default for Host {
    fn default() -> Self {
        Self {
            files: LruCache::new(MAX_CACHED_FILES),
            bundles: Vec::new(),
        }
    }
}

impl Host {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse `path` once and return the cached context.
    pub fn context(&mut self, path: &str) -> Result<&ElfContext, String> {
        let canonical =
            std::fs::canonicalize(path).map_err(|e| format!("cannot open '{path}': {e}"))?;
        let key = canonical.to_string_lossy().into_owned();
        if self.files.get(&key).is_some() {
            return Ok(self.files.front().expect("cache lookup returned an entry"));
        }
        if is_hermes_bundle(&key) {
            return Err(format!(
                "'{path}' is a Hermes bytecode bundle, not an ELF: use hbc_info, then \
                 hbc_functions or hbc_strings, then hbc_decompile or hbc_disasm"
            ));
        }
        let ctx = ElfContext::open(&key)?;
        self.files.insert(key, ctx);
        Ok(self.files.front().expect("inserted entry is present"))
    }

    /// Same cache, mutable: the patch/rename/save tools change the in-memory image.
    pub fn context_mut(&mut self, path: &str) -> Result<&mut ElfContext, String> {
        let canonical =
            std::fs::canonicalize(path).map_err(|e| format!("cannot open '{path}': {e}"))?;
        let key = canonical.to_string_lossy().into_owned();
        if self.files.get_mut(&key).is_some() {
            return Ok(self
                .files
                .front_mut()
                .expect("cache lookup returned an entry"));
        }
        if is_hermes_bundle(&key) {
            return Err(format!(
                "'{path}' is a Hermes bytecode bundle, not an ELF: use hbc_info, then \
                 hbc_functions or hbc_strings, then hbc_decompile or hbc_disasm"
            ));
        }
        let ctx = ElfContext::open(&key)?;
        self.files.insert(key, ctx);
        Ok(self.files.front_mut().expect("inserted entry is present"))
    }

    /// Parse `path` as a Hermes bundle once and return the cached session.
    pub fn bundle(&mut self, path: &str) -> Result<&HermesBundle, String> {
        let canonical =
            std::fs::canonicalize(path).map_err(|e| format!("cannot open '{path}': {e}"))?;
        let key = canonical.to_string_lossy().into_owned();
        if let Some(pos) = self.bundles.iter().position(|(p, _)| *p == key) {
            let entry = self.bundles.remove(pos);
            self.bundles.insert(0, entry);
            return Ok(&self.bundles[0].1);
        }
        let bytes = std::fs::read(&key).map_err(|e| format!("cannot open '{path}': {e}"))?;
        let hermes = bytes.len() >= 8 && {
            let mut head = [0u8; 8];
            head.copy_from_slice(&bytes[..8]);
            u64::from_le_bytes(head) == HBC_MAGIC
        };
        if !hermes {
            return Err(format!(
                "'{path}' is not a Hermes bytecode bundle (no HBC magic): for an ELF use \
                 elf_info, disassemble and decompile"
            ));
        }
        let name = open_file_name(&key).unwrap_or_else(|| {
            std::path::Path::new(&key)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| key.clone())
        });
        let bundle = HermesBundle::open(bytes, &name)?;
        self.bundles.insert(0, (key, bundle));
        self.bundles.truncate(MAX_CACHED_FILES);
        Ok(&self.bundles[0].1)
    }

    /// Same cache, mutable: `hbc_patch_*` rewrite the session buffer.
    pub fn bundle_mut(&mut self, path: &str) -> Result<&mut HermesBundle, String> {
        self.bundle(path)?;
        Ok(&mut self.bundles[0].1)
    }
}

/// Hermes bytecode header magic: the first eight bytes of every `.hbc` and
/// `index.android.bundle`, little-endian.
const HBC_MAGIC: u64 = 0x1F19_03C1_03BC_1FC6;

/// Whether the file at `path` starts with the Hermes bytecode magic. The
/// extension is not enough (`index.android.bundle` has none) and a wrong guess
/// turns "this is a bundle" into a parse error.
fn is_hermes_bundle(path: &str) -> bool {
    let mut head = [0u8; 8];
    std::fs::File::open(path)
        .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut head))
        .is_ok()
        && u64::from_le_bytes(head) == HBC_MAGIC
}

struct RpcError {
    code: i64,
    message: String,
}

fn rpc_error(code: i64, message: impl Into<String>) -> RpcError {
    RpcError {
        code,
        message: message.into(),
    }
}

fn ok_response(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn err_response(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// Handle one transport message (a single JSON value on one line, or an HTTP
/// body). Returns the response text, or `None` for notifications and blank
/// input.
pub fn handle_message(host: &mut Host, raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let value: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(e) => {
            return Some(
                err_response(Value::Null, PARSE_ERROR, &format!("invalid JSON: {e}")).to_string(),
            )
        }
    };
    if let Value::Array(items) = value {
        // MCP dropped JSON-RPC batching in 2025-06-18, but an older client may
        // still send an array; answer each element instead of failing.
        let responses: Vec<Value> = items.iter().filter_map(|m| handle_one(host, m)).collect();
        return if responses.is_empty() {
            None
        } else {
            Some(Value::Array(responses).to_string())
        };
    }
    handle_one(host, &value).map(|v| v.to_string())
}

fn handle_one(host: &mut Host, msg: &Value) -> Option<Value> {
    // A message without an id is a notification (initialized, cancelled,
    // progress): JSON-RPC forbids replying to it. "id": null is still a request.
    let id = msg.get("id")?.clone();
    let method = match msg.get("method").and_then(Value::as_str) {
        Some(m) => m,
        None => {
            return Some(err_response(id, INVALID_REQUEST, "missing 'method'"));
        }
    };
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    Some(match dispatch(host, method, &params) {
        Ok(result) => ok_response(id, result),
        Err(e) => err_response(id, e.code, &e.message),
    })
}

fn dispatch(host: &mut Host, method: &str, params: &Value) -> Result<Value, RpcError> {
    match method {
        "initialize" => Ok(initialize_result(params)),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": tool_definitions()})),
        "tools/call" => call_tool_message(host, params),
        other => Err(rpc_error(
            METHOD_NOT_FOUND,
            format!("unknown method: {other}"),
        )),
    }
}

fn initialize_result(params: &Value) -> Value {
    // Echo the client's revision when we speak it; otherwise advertise ours and
    // let the client decide whether it can downgrade.
    let requested = params.get("protocolVersion").and_then(Value::as_str);
    let version = match requested {
        Some(v) if SUPPORTED_PROTOCOL_VERSIONS.contains(&v) => v,
        _ => PROTOCOL_VERSION,
    };
    json!({
        "protocolVersion": version,
        "capabilities": {"tools": {"listChanged": false}},
        "serverInfo": {"name": "elftrace-mcp", "version": env!("CARGO_PKG_VERSION")},
        "instructions": "Static analysis for Android/iOS native binaries (.so, .dylib) and \
    React Native Hermes bytecode bundles (.hbc, index.android.bundle). \
    Call current_file first: its 'kind' says which tool set applies, and its 'path' \
    lets every other tool work without one. For an ELF call elf_info, then \
    list_symbols, then decompile or disassemble a specific address. For a bundle call \
    hbc_info, then hbc_functions or hbc_strings, then hbc_decompile, hbc_disasm, \
    hbc_string_xrefs or hbc_function_calls on an id. Most tools are read-only. \
    patch, undo, save and their hbc_ twins change things: patch and hbc_patch_* edit \
    the in-memory image (an HBC patch is reassembled and re-parsed before it is \
    accepted), undo reverts the newest ELF patch, and save / hbc_save write a new \
    copy to disk. The input file is never overwritten.",
    })
}

fn call_tool_message(host: &mut Host, params: &Value) -> Result<Value, RpcError> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| rpc_error(INVALID_PARAMS, "tools/call requires a tool 'name'"))?;
    if !is_known_tool(name) {
        return Err(rpc_error(INVALID_PARAMS, format!("unknown tool: {name}")));
    }
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    // The parsers are hardened but operate on hostile input; a panic must not
    // take the server down (same reasoning as the JNI bridge's guard).
    let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| call_tool(host, name, &args)));
    Ok(match outcome {
        Ok(Ok(text)) => tool_result(&text, false),
        Ok(Err(message)) => tool_result(&message, true),
        Err(_) => tool_result(
            "internal error: the analysis panicked; the input is probably malformed",
            true,
        ),
    })
}

fn tool_result(text: &str, is_error: bool) -> Value {
    json!({
        "content": [{"type": "text", "text": truncate_result(text)}],
        "isError": is_error,
    })
}

fn truncate_result(text: &str) -> String {
    if text.len() <= MAX_RESULT_CHARS {
        return text.to_string();
    }
    let mut cut = MAX_RESULT_CHARS;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    format!(
        "{}\n\n[truncated: {} of {} bytes shown]",
        &text[..cut],
        cut,
        text.len()
    )
}

fn is_known_tool(name: &str) -> bool {
    TOOL_NAMES.contains(&name)
}

pub const TOOL_NAMES: &[&str] = &[
    "current_file",
    "list_imports",
    "elf_info",
    "list_symbols",
    "disassemble",
    "decompile",
    "xrefs",
    "call_hierarchy",
    "trace_value",
    "security_scan",
    "entropy",
    "strings",
    "discover_functions",
    "list_plugins",
    "run_plugin",
    "read_bytes",
    "binary_facts",
    "resolve_jni",
    "resolve_import",
    "function_info",
    "find_pattern",
    "list_patches",
    "rename_function",
    "assemble",
    "patch",
    "undo",
    "save",
    "generate_hook",
    "apply_hook",
    "emulate_function",
    "path_to_offset",
    "build_signatures",
    "identify_functions",
    "triage_constant",
    "apk_list",
    "apk_extract",
    "apk_info",
    "apk_native_links",
    "cross_strings",
    "apk_resources",
    "apk_components",
    "apk_icon",
    "apk_batch",
    "hbc_info",
    "hbc_functions",
    "hbc_strings",
    "hbc_disasm",
    "hbc_decompile",
    "hbc_string_xrefs",
    "hbc_function_calls",
    "hbc_patch_function",
    "hbc_patch_string",
    "hbc_save",
    "dart_info",
    "dart_embedded_scripts",
    "dart_libraries",
    "dart_class",
    "dart_function_info",
    "dart_group_by_prefix",
    "dart_rename_prefix",
    "dart_pool_lookup",
    "dart_pool_lookup_by_string",
    "dart_ffi_map",
    "unpack_trace",
    "generate_bypass",
    "il2cpp_dump_cs",
    "decrypt_strings",
    "auto_label_jni",
];

/// Tools that change the in-memory image or write files. Everything else is
/// read-only, and `tools/list` says so through `annotations`.
pub const WRITE_TOOLS: [&str; 7] = [
    "patch",
    "undo",
    "save",
    "apply_hook",
    "hbc_patch_function",
    "hbc_patch_string",
    "hbc_save",
];

fn tool_definitions() -> Value {
    let defs = json!([
        {
            "name": "current_file",
            "description": "The binary ELFTrace currently has open: {name, path, kind, open}, where 'name' is the file name the user sees (the path itself is a sandbox copy) and 'kind' is 'elf' or 'hermes'. Call this first when you do not know which file is on screen.",
            "inputSchema": object_schema(json!({}), &[])
        },
        {
            "name": "list_imports",
            "description": "The open binary as 'open' ({name, path, size}) plus the files in the MCP home folder 'dir' (the one folder the AI may read and write), listed newest first as {name, path, size, modified_unix}. Pass a returned path to any tool.",
            "inputSchema": object_schema(json!({}), &[])
        },
        {
            "name": "elf_info",
            "description": "ELF header, architecture, soname, DT_NEEDED libraries, program segments and sections. Symbol count only; use list_symbols for names.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file (.so, .dylib or executable) on this machine")
            }), &["path"])
        },
        {
            "name": "list_symbols",
            "description": "Symbol table as {name, demangled, address, size, thumb}. Filter is a case-insensitive substring match over the symbol and demangled names.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "filter": string_prop("Optional case-insensitive substring, e.g. 'JNI_OnLoad' or 'verify'"),
                "limit": int_prop("Maximum symbols to return (default 200, max 5000)"),
                "offset": int_prop("Skip this many matches, for paging through a long list")
            }), &["path"])
        },
        {
            "name": "disassemble",
            "description": "Disassemble machine code at a virtual address. The size is clamped to the enclosing function so output never runs into the next symbol.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Virtual address: 0x-prefixed hex or decimal (ARM Thumb low bit is accepted)"),
                "size": int_prop("Bytes to decode (default 128)"),
                "thumb": bool_prop("Force ARM Thumb decoding (auto-detected from the symbol otherwise)")
            }), &["path", "address"])
        },
        {
            "name": "decompile",
            "description": "Decompile the function containing an address to pseudo-C. style: structured (default, real if/while/switch), linear (non-structured; both styles use the same engine chain, so they differ only where the backend cannot serve the file), disassembly (annotated listing), flowchart (text graph).",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Virtual address inside the function"),
                "style": {
                    "type": "string",
                    "enum": ["structured", "linear", "disassembly", "flowchart"],
                    "description": "Output style (default structured)"
                }
            }), &["path", "address"])
        },
        {
            "name": "xrefs",
            "description": "Every instruction that references an address (calls, branches, literal loads), with the containing function name.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Target virtual address")
            }), &["path", "address"])
        },
        {
            "name": "call_hierarchy",
            "description": "Callers and callees of the function containing an address, with call counts.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Virtual address inside the function")
            }), &["path", "address"])
        },
        {
            "name": "trace_value",
            "description": "Definition chain and uses of a register or stack slot inside one function (AArch64, ARM32, x86-64 and x86). Reports the origin of the value and an ordered timeline of the instructions that define, change and read it.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Virtual address of the instruction that reads or writes the value"),
                "target": string_prop("Register or stack slot to trace, e.g. x0, w8, [sp, #0x10], edi, [rbp-0x8]")
            }), &["path", "address", "target"])
        },
        {
            "name": "security_scan",
            "description": "Protection and hardening scan: packers, root/emulator checks, anti-debug, integrity checks, exported JNI surface, dangerous permissions.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file")
            }), &["path"])
        },
        {
            "name": "entropy",
            "description": "Shannon entropy per section and the overall file, to spot packed or encrypted regions.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file")
            }), &["path"])
        },
        {
            "name": "strings",
            "description": "Extract printable strings with their virtual addresses. Filter is a case-insensitive substring match.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "filter": string_prop("Optional case-insensitive substring, e.g. 'http' or 'license'"),
                "min_length": int_prop("Minimum string length (default 4)"),
                "limit": int_prop("Maximum strings to return (default 200, max 5000)"),
                "section": string_prop("Optional section name filter, e.g. '.rodata'"),
                "filter_noise": { "type": "boolean", "description": "Skip long base64/identifier-like table strings (default false)" }
            }), &["path"])
        },
        {
            "name": "discover_functions",
            "description": "Recover functions the symbol table does not name (BL targets, .eh_frame FDEs, PLT imports, vtables, rodata string references). Read-only: nothing is added to the symbol table.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "max_scanned_bytes": int_prop("Cap on executable bytes decoded (default 32 MiB)"),
                "limit": int_prop("Maximum entries per list in the result (default 200)")
            }), &["path"])
        },
        {
            "name": "list_plugins",
            "description": "List the elftrace JSON plugins (rules-based detectors) available in a plugins directory, with id, name, severity coverage and whether each ships a Rhai script.",
            "inputSchema": object_schema(json!({
                "dir": string_prop("Plugins directory. Defaults to $ELFTRACE_PLUGINS_DIR, then app/src/main/assets/plugins")
            }), &[])
        },
        {
            "name": "run_plugin",
            "description": "Run one JSON plugin against an ELF and return its findings (rule name, address, severity, matched value). 'plugin' is a path to a .json manifest, the manifest JSON itself, or the id/name that list_plugins reports (resolved in the plugins directory). A manifest that fails to parse, targets another architecture or has an invalid rule is reported as a tool error.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "plugin": string_prop("Plugin manifest: file path, the id or name from list_plugins, or inline JSON starting with '{'")
            }), &["path", "plugin"])
        },
        {
            "name": "read_bytes",
            "description": "Hex dump of bytes at a virtual address (default 64, max 4096). Useful to inspect a patch site before writing an external patch.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Virtual address"),
                "length": int_prop("Bytes to read (default 64, max 4096)")
            }), &["path", "address"])
        },
        {
            "name": "binary_facts",
            "description": "Binary-level facts that the section tables do not show: DT_RUNPATH/DT_RPATH and the number of DT_INIT/INIT_ARRAY constructors.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file")
            }), &["path"])
        },
        {
            "name": "resolve_jni",
            "description": "Map a JNIEnv vtable byte offset (the displacement of an `ldr x9, [x9, #offset]` in a Java_* function) to the JNI method name, e.g. 0x2b8 -> FindClass.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "offset": address_prop("Byte offset into the JNIEnv vtable, as written in the load instruction")
            }), &["path", "offset"])
        },
        {
            "name": "resolve_import",
            "description": "Name the import behind an address: a PLT stub, a GOT slot, or a pointer slot. Answers 'what library function does this `bl`/`ldr` reach'.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Virtual address of a PLT stub or GOT slot")
            }), &["path", "address"])
        },
        {
            "name": "function_info",
            "description": "Bounds and unwind facts for the function containing an address: start, end, size, thumb, and the .eh_frame entry when the file has one.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Any virtual address inside the function")
            }), &["path", "address"])
        },
        {
            "name": "find_pattern",
            "description": "Scan a section for a byte pattern with ?? wildcards (per byte or per nibble), e.g. 'ff 03 01 d1 ?? ?? ?? ??'. Read-only; returns matching virtual addresses.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "pattern": string_prop("Hex bytes with wildcards, space-separated: 'f4 4f 03 a9 ?? ?? ?? ??'"),
                "section": string_prop("Section name to scan. Defaults to .text"),
                "max": int_prop("Maximum matches to return. Default 16, max 128")
            }), &["path", "pattern"])
        },
        {
            "name": "list_patches",
            "description": "Every patch applied this session, newest first in the order `undo` reverts them: address, original bytes, current bytes. Shows what `save` would write.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file")
            }), &["path"])
        },
        {
            "name": "rename_function",
            "description": "Give a function a readable name for the rest of this session. Changes names only in memory; no bytes are written. Later disassemble/decompile/xrefs calls use the new name.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Virtual address of the function"),
                "name": string_prop("New function name")
            }), &["path", "address", "name"])
        },
        {
            "name": "assemble",
            "description": "Assemble one instruction at an address and return its bytes without applying them. Use it to check syntax and encoding before calling patch. The mnemonic is encoded for the image's own machine (AArch64, ARM32 ARM or Thumb, x86-64, i386), so a Thumb function is assembled as Thumb; a branch target is written as an absolute address (e.g. 'b #0x1234'), and raw hex bytes are accepted on any machine.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Virtual address the instruction would be placed at"),
                "instruction": string_prop("Assembly text, e.g. 'mov w0, #0' or 'ret'")
            }), &["path", "address", "instruction"])
        },
        {
            "name": "patch",
            "description": "Write bytes into the loaded image and record an undo entry. Either 'kind' (nop, true, false, void) or 'bytes' (hex string). Nothing is written to disk until save. Rejects misaligned and non-executable targets.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Virtual address to patch"),
                "kind": string_prop("Quick patch: nop, true, false or void"),
                "bytes": string_prop("Raw replacement bytes as hex, e.g. '1f2003d5'")
            }), &["path", "address"])
        },
        {
            "name": "undo",
            "description": "Revert the most recent patches. Returns the addresses that were restored; use count to undo several at once.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "count": int_prop("How many patches to revert (default 1)")
            }), &["path"])
        },
        {
            "name": "save",
            "description": "Write the current, patched image to a new file. Never overwrites the input. Inside the app the file lands in the MCP home folder, the only folder the AI may write: a bare name picks the name there, and a full path is honoured only when it already lies inside the home folder. A desktop build with no home folder writes an absolute path as given. Omit output for '<name>_patched.so'.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "output": string_prop("Optional file name saved into the MCP home folder (e.g. 'libfoo_patched.so'); a full path is honoured only inside the home folder")
            }), &["path"])
        },
        {
            "name": "generate_hook",
            "description": "Generate an inline hook stub, return trampoline, Frida script and C Dobby hooking template to redirect execution of a function.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "target_address": address_prop("Address in the binary to hook"),
                "hook_address": address_prop("Destination address to branch to"),
                "thumb": bool_prop("For ARM32: true if the target is Thumb mode")
            }), &["path", "target_address", "hook_address"])
        },
        {
            "name": "apply_hook",
            "description": "Apply an inline hook directly to the binary's in-memory image, redirecting target_address to hook_address. Records an undo entry.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "target_address": address_prop("Address in the binary to hook"),
                "hook_address": address_prop("Destination address to branch to"),
                "thumb": bool_prop("For ARM32: true if the target is Thumb mode")
            }), &["path", "target_address", "hook_address"])
        },
        {
            "name": "emulate_function",
            "description": "Run one function in a sandboxed CPU emulator and report what it actually does: the return value, the string the return register points at, which imported functions it called, which Linux syscalls it issued, and the memory it wrote. Runs AArch64, ARM32 (ARM and Thumb), x86-64 and i386 images. Takes the file's exported symbols and imports from the same image; imported calls land on a stub that just returns, so a result that depends on real libc data will be approximate. Bounded by max_instructions (the deterministic limit; timeout_ms is a backstop); a loop that repeats register state with no writes or calls stops early as stuck_loop, and trap instructions (brk/hlt/udf) stop as aborted. Addresses are image-relative, the same values disassemble and xrefs report.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the AArch64 ELF file"),
                "address": address_prop("Function address to run (hex or decimal). Give this or 'symbol'."),
                "symbol": string_prop("Exported function name to run instead of an address, e.g. 'JNI_OnLoad'"),
                "args": {
                    "type": "array",
                    "items": {"type": ["integer", "string"]},
                    "description": "Values for x0..x7, in order, as integers or '0x' hex strings (at most 8)"
                },
                "stack_string": string_prop("Place a NUL-terminated copy of this string on the stack and pass it in x0; numeric args then start at x1"),
                "max_instructions": int_prop("Instruction budget, default 1000000, at most 20000000"),
                "timeout_ms": int_prop("Wall-clock budget in milliseconds, default 2000, at most 10000"),
                "capture_writes": bool_prop("Record the memory the function writes (default true)"),
                "construct_this": bool_prop("Build the receiver first: run the class's argument-less C++ constructor in the same emulator and pass the object it returns as this/self; when no constructor exists in the symbol table, a C++ method gets a 256-byte zeroed heap receiver instead of null (default false; ignored when args or stack_string are given)"),
                "synthetic_this": bool_prop("Pass a zeroed 4 KiB block as this/self when no arguments are given, so a method runs past its first field load; the report marks the object as synthetic and says field reads return 0 (default false)"),
                "input_bytes": string_prop("Data placed in guest memory and passed as the first argument, as hex ('41 42' or '4142') or 'text:hello'. Use it for in-place routines like decrypt(buf)"),
                "string_args": {
                    "type": "array",
                    "description": "Java strings for the call's parameters: [{\"index\": 1, \"value\": \"text\"}]. The slot holds an opaque jstring handle, so a native that reads a String parameter with GetStringUTFChars gets this text instead of a null. The index numbers slots the same way args does (a native's second parameter, after JNIEnv*, is index 1).",
                    "items": {
                        "type": "object",
                        "properties": {
                            "index": int_prop("Argument slot the string goes in"),
                            "value": string_prop("The string's text")
                        },
                        "required": ["index", "value"]
                    }
                },
                "object_args": {
                    "type": "array",
                    "description": "Java objects for the call's parameters: [{\"index\": 1, \"class\": \"android/content/Context\"}]. The slot holds a non-null handle carrying that class (slash or dotted, with or without L...;), so a native that needs a Context, Application or Object parameter gets one whose class GetObjectClass and IsInstanceOf report. Only the class is carried: no Android method is answered from it.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "index": int_prop("Argument slot the object goes in"),
                            "class": string_prop("Class name, e.g. android/content/Context or Landroid/app/Application;")
                        },
                        "required": ["index", "class"]
                    }
                },
                "java_env": {
                    "type": "object",
                    "description": "The app the native belongs to, for the Context methods a packer asks: {\"package_name\": \"com.example.app\", \"code_path\": \"/data/app/.../base.apk\"}. Read the values from the APK under analysis (its manifest and its install path); answers to getPackageName and getPackageCodePath come from here, and without it those calls are refused instead of invented.",
                    "properties": {
                        "package_name": string_prop("Package name from the manifest"),
                        "code_path": string_prop("Path the base APK would sit at on the device")
                    },
                    "required": ["package_name", "code_path"]
                },
                "output_len": int_prop("With input_bytes: how many bytes to read back from that buffer after the run (the in-place result)"),
                "output_from": {
                    "type": "object",
                    "description": "Read bytes back from any guest address after the run, not just the input buffer: {\"address\": \"0x...\", \"len\": 193268}. Where a routine decrypts into its own heap block or code page, this is how the result is read. The address may be guest-absolute (as 'writes' reports it) or image-relative (as disassembly shows it); the absolute form is tried first. Up to 16 MiB.",
                    "properties": {
                        "address": address_prop("Guest-absolute or image-relative address to read from"),
                        "len": int_prop("How many bytes to read (at least 1)")
                    },
                    "required": ["address", "len"]
                },
                "output_out": string_prop("Write the bytes read back to this file instead of returning them as hex in the reply (good for a decrypted payload of hundreds of KB); the reply then gives output_file, output_bytes and output_sha256"),
                "stop_at": address_prop("Stop cleanly when execution reaches this image-relative address; stop_reason then reads 'reached target 0x...'"),
                "jni": string_prop("Force the JNI dispatch table for this entry point: 'env' hands it a JNIEnv*, 'vm' a JavaVM*. Needed for a RegisterNatives target, which has no symbol naming it a JNI function"),
                "setup": {
                    "type": ["object", "integer", "string"],
                    "description": "Run this call first in the same image and keep what it leaves behind (carved code, heap, registered natives): {\"address\": \"0x84ed0\", \"args\": []}. Use it to run a packer's loader before a function it registers"
                }
            }), &["path"])
        },
        {
            "name": "path_to_offset",
            "description": "Static path to a target address: find the function and basic block that contain it, walk the CFG backwards from the function entry, and list every branch decision on the shortest path (branch address, condition + branch, TRUE/FALSE/case N/default, and the edge's target). Use it on a crash offset or backtrace address to see which checks select that path. Addresses are image-relative.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Target virtual address (hex or decimal), e.g. from a crash log or backtrace")
            }), &["path", "address"])
        },
        {
            "name": "apk_list",
            "description": "List the members of an APK/XAPK/zip worth analysing: native libraries (lib/<abi>/*.so, with ABI folders) and classes*.dex. Returns {path, libraries, dex_files, abis, entries:[{name,size,method,kind}]}.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk/.xapk/.zip"),
                "kind": string_prop("Only this kind: 'native', 'dex' or 'other' (default all)")
            }), &["path"])
        },
        {
            "name": "apk_extract",
            "description": "Extract one .so (or a classes.dex) out of an APK and write it where the app can open it. Choose with 'entry' (exact member name), 'abi' (arm64-v8a, armeabi-v7a, ...) or nothing for the best native library. Returns {output, entry, bytes}.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk/.xapk/.zip"),
                "entry": string_prop("Exact member name, e.g. lib/arm64-v8a/libfoo.so"),
                "abi": string_prop("ABI folder to take the first library from (arm64-v8a, armeabi-v7a, x86_64, x86)"),
                "out": string_prop("Where to write the result; inside the app a bare name lands in the MCP home folder")
            }), &["path"])
        },
        {
            "name": "apk_info",
            "description": "Read the APK as a package: manifest identity (package, versionName/Code, min/targetSdk, launcher, permissions, components, debuggable/allowBackup/extractNativeLibs), native libraries per ABI, classes*.dex with class/method/string counts, and the signing schemes with the signer certificate SHA-256. A missing or unreadable manifest is reported in 'manifest_error', not fatal.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk/.xapk/.zip"),
                "libraries": bool_prop("Include the full native library list (default true)")
            }), &["path"])
        },
        {
            "name": "apk_native_links",
            "description": "Link the Java `native` methods an APK's DEX files declare to the code that implements them: `Java_<mangled class>_<method>` exports in its .so libraries and `RegisterNatives` tables found in them. Reports per method the ABI, library, address and how it was found ('export' or 'register_natives'), the ABI folders where a method is declared but not implemented, near-miss exports with a different signature, and Java_* exports no DEX declares. Use the address with disassemble/decompile on the library.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk/.xapk/.zip"),
                "filter": string_prop("Case-insensitive substring of the class descriptor or method name"),
                "missing_only": bool_prop("Only methods not implemented in every ABI (default false)"),
                "limit": int_prop("Maximum methods to return (default 500, max 5000)")
            }), &["path"])
        },
        {
            "name": "cross_strings",
            "description": "Cross-layer string reference: the string literals an APK's DEX files carry that its native libraries also hold, with the libraries that hold them. 'via' is 'exact' when a library carries the literal verbatim and 'prefix' when the two strings only share a prefix (the longer side is in 'fragment'). This is a containment test on text, not data flow: it says the two layers hold related text, not that a value crosses between them.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk/.xapk/.zip"),
                "filter": string_prop("Case-insensitive substring of the literal"),
                "kinds": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Only these shapes: url, ipv4, class, path, key, other"
                },
                "limit": int_prop("Maximum rows to return (default 200, max 2000)")
            }), &["path"])
        },
        {
            "name": "apk_resources",
            "description": "Query an APK's compiled resource table (resources.arsc) by name instead of by id: list its named resources with the resolved default value, filtered by 'filter' (case-insensitive substring of type/entry) and 'type' (e.g. string, drawable, layout), or look one up with 'id' (0x7f010000 or decimal). Also returns how many resources of each type the table names. Tables without name pools return an empty list and the counts stay zero, while values by id still resolve.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk/.xapk/.zip"),
                "filter": string_prop("Case-insensitive substring of 'type/entry'"),
                "type": string_prop("Keep one resource type, e.g. string, drawable, layout"),
                "id": string_prop("One resource id to resolve, e.g. 0x7f010000"),
                "limit": int_prop("Maximum resources to return (default 200, max 2000)")
            }), &["path"])
        },
        {
            "name": "apk_components",
            "description": "The APK's declared components (activities, services, receivers, providers) with who can reach them: 'exported' is what the manifest declares and 'effective_exported' what Android will treat it as (a component with an intent filter and no android:exported counts as exported), plus permission, process, provider authorities, intent filters, the deep links they accept, and 'concerns' — plain-language review leads such as exported without a permission or reachable from a link. 'surface' lists app-level flags (debuggable, allowBackup, cleartext). Concerns are leads, not proof of a vulnerability.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk/.xapk/.zip"),
                "kind": string_prop("One component kind: activity, activity-alias, service, receiver, provider"),
                "filter": string_prop("Case-insensitive substring of the name, a deep link or an authority"),
                "exported_only": bool_prop("Only components reachable from outside the app (default false)"),
                "limit": int_prop("Maximum components to return (default 200, max 1000)")
            }), &["path"])
        },
        {
            "name": "apk_icon",
            "description": "Take the APK's launcher icon out of the package: the zip member chosen ('path'), its mime type, byte size, density bucket and intrinsic width/height, plus the image itself as base64 in 'data_base64' (omitted above 1 MiB). 'declared' is the manifest's own value and 'adaptive' is true when it points at an <adaptive-icon> XML, in which case the raster chosen is the bitmap layer a pre-API-26 launcher would use; 'candidates' lists every raster sharing that name, highest density first.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk/.xapk/.zip")
            }), &["path"])
        },
        {
            "name": "apk_batch",
            "description": "Triage a whole folder of APKs in one call: one compact row per package with its file, size, package name, label, version, min/target SDK, ABIs, DEX file and class counts, native library count, signing verdict and schemes, app-level reachability notes and how many components carry concerns. A file that fails to parse becomes a row with 'error' instead of failing the batch; files above 512 MiB go to 'skipped'. 'scanned' counts matching APKs, 'truncated' says 'limit' cut the rows.",
            "inputSchema": object_schema(json!({
                "directory": string_prop("Folder to scan for .apk files"),
                "recursive": bool_prop("Walk sub-folders too (default false, depth 8)"),
                "filter": string_prop("Case-insensitive substring of the relative path"),
                "limit": int_prop("Rows to report, default 50, at most 500")
            }), &["directory"])
        },
        {
            "name": "triage_constant",
            "description": "Run a function with several argument sets and say whether its result depends on them. A constant return with identical writes and strings usually marks a license/integrity gate, a stub, or a counter. Returns {attempted, returned, constant_return, same_writes, same_strings, is_constant, return_value}.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the binary"),
                "address": string_prop("Function address, e.g. 0x1a2b"),
                "symbol": string_prop("Function name instead of address"),
                "samples": int_prop("How many argument sets to try, 2..6 (default 4)"),
                "timeout_ms": int_prop("Budget per run in milliseconds, default 2000")
            }), &["path"])
        },
        {
            "name": "build_signatures",
            "description": "Fingerprint every named function of a reference binary and write a signature file (JSON). Build it once from a build that still has symbols (a stock libc.so, bionic, libssl, libc++_shared) and reuse it on stripped targets with identify_functions. Immediates that depend on the link address are masked, so two builds of the same source still match.",
            "inputSchema": object_schema(json!({
                "reference": string_prop("Path to the binary WITH symbols to learn signatures from"),
                "out": string_prop("Where to write the .json signature file (default: alongside the reference)"),
                "limit": int_prop("Most functions to fingerprint (default 20000, at most 60000)")
            }), &["reference"])
        },
        {
            "name": "identify_functions",
            "description": "Name the `sub_*` functions of a binary from a signature source and optionally rename them. Pass exactly one of 'signatures' (a JSON file written by build_signatures: a masked-prefix fingerprint of a reference build, exact for the same source) or 'flirt' (a FLIRT .sig/.pat file, or a directory of them: a cross-build byte pattern with wildcards, CRC16 and tail bytes). With neither, the bundled Android NDK database is used for the image's architecture. Returns {via, considered, matched, renamed, signatures?, returned, matches:[{address, from, to}], note?} where via is 'fingerprint' or 'flirt'. A function is renamed only when exactly one name matches its bytes; two signatures that disagree on the name leave it alone. A stripped library with no discovered functions needs discover_functions first (or all=true to re-check the functions that already have a name).",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the target binary"),
                "signatures": string_prop("Path to a JSON signature file written by build_signatures"),
                "flirt": string_prop("Path to a FLIRT .sig/.pat file, or a directory of them (default: the bundled Android NDK database)"),
                "all": bool_prop("Also match functions that already have a name (default false: only sub_* / FUN_*)"),
                "apply": bool_prop("Install the matched names in the symbol table (default false: report only)"),
                "limit": int_prop("Most matches to return (default 200, max 5000)")
            }), &["path"])
        },
        {
            "name": "hbc_info",
            "description": "Open a Hermes bytecode bundle (.hbc, or an unpacked index.android.bundle) and return its header: {file, version, function_count, string_count, size_bytes, opened_bytes, patches, source_hash}. Use it first for a React Native bundle: the ELF tools reject these files. 'path' may be omitted when the app has a bundle open (current_file reports kind 'hermes').",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .hbc / index.android.bundle")
            }), &[])
        },
        {
            "name": "hbc_functions",
            "description": "List a bundle's functions, paged: {total, items:[{id, name, param_count, registers, offset, size}]}. Unnamed functions are 'func_<id>'. 'filter' matches the name or id text case-insensitively. Pass a returned id to hbc_disasm, hbc_decompile or hbc_function_calls.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .hbc / index.android.bundle"),
                "offset": int_prop("First row to return (default 0, for paging)"),
                "limit": int_prop("Rows to return (default 200, max 5000)"),
                "filter": string_prop("Case-insensitive substring of the function name or id")
            }), &[])
        },
        {
            "name": "hbc_strings",
            "description": "List a bundle's string table, paged: {total, items:[{id, value, utf16, identifier}]}. 'identifier' marks a property name held in the hash table. 'filter' matches the value case-insensitively. Pass an id to hbc_string_xrefs to see which functions load it.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .hbc / index.android.bundle"),
                "offset": int_prop("First row to return (default 0, for paging)"),
                "limit": int_prop("Rows to return (default 200, max 5000)"),
                "filter": string_prop("Case-insensitive substring of the string value")
            }), &[])
        },
        {
            "name": "hbc_disasm",
            "description": "Disassemble one function by id: {id, name, base_offset, rows:[{offset, size, mnemonic, operands}]}. Set 'hasm' to true to also get the whole function as HASM text, which is the input hbc_patch_function expects.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .hbc / index.android.bundle"),
                "id": int_prop("Function id from hbc_functions"),
                "hasm": bool_prop("Include the whole-function HASM text (default false)")
            }), &["id"])
        },
        {
            "name": "hbc_decompile",
            "description": "Decompile one function by id to pseudo-C: {id, name, code}. The whole function is returned; use hbc_functions first to find the id.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .hbc / index.android.bundle"),
                "id": int_prop("Function id from hbc_functions")
            }), &["id"])
        },
        {
            "name": "hbc_string_xrefs",
            "description": "Which functions load one string, from one static scan of every body: {id, value, total, xrefs:[{function_id, name, offset, function_offset, opcode}]}. A string that looks like a license key, URL or API host leads straight to the code that reads it; take function_id to hbc_decompile.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .hbc / index.android.bundle"),
                "id": int_prop("String id from hbc_strings")
            }), &["id"])
        },
        {
            "name": "hbc_function_calls",
            "description": "Callers and closures of one function, read off CreateClosure/CreateAsyncClosure/CreateGeneratorClosure and the class forms: {id, name, callers:[{function_id, name, offset, function_offset, opcode}], closures:[same]}. 'callers' instantiate this function as a closure; 'closures' are the nested bodies this function creates.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .hbc / index.android.bundle"),
                "id": int_prop("Function id from hbc_functions")
            }), &["id"])
        },
        {
            "name": "hbc_patch_function",
            "description": "Replace one function body with edited HASM and keep it in the server's copy of the bundle. The full function is reassembled and the result re-parsed before the patch is accepted, so a syntax error changes nothing and returns the assembler message. Nothing reaches disk until hbc_save.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .hbc / index.android.bundle"),
                "id": int_prop("Function id to replace"),
                "hasm": string_prop("The whole function as HASM text, as returned by hbc_disasm with hasm=true")
            }), &["id", "hasm"])
        },
        {
            "name": "hbc_patch_string",
            "description": "Rewrite one string-table entry and keep it in the server's copy of the bundle. The rewritten buffer is re-parsed before the patch is accepted; the reply is {patches, size_bytes, opened_bytes}. Nothing reaches disk until hbc_save. The upstream writer packs string storage so entries can share bytes; a patch that changes shared bytes rebuilds the storage unpacked, a one-time growth (about +2% on a packed React Native bundle) that does not compound across patches.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .hbc / index.android.bundle"),
                "id": int_prop("String id from hbc_strings"),
                "text": string_prop("The replacement string")
            }), &["id", "text"])
        },
        {
            "name": "hbc_save",
            "description": "Write the current in-memory Hermes bundle (with all function and string patches applied) to a new file. Never overwrites the input. Returns {output, patches, bytes}.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the Hermes bundle"),
                "output": string_prop("Optional destination file name saved into the MCP home folder (default <input>_patched.bundle)")
            }), &["path"])
        },
        {
            "name": "dart_info",
            "description": "Analyze an ELF library for embedded Flutter/Dart AOT snapshots. Extracts snapshot magic, VM hash, feature flags, package URIs, and string literals.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file (e.g. libapp.so)")
            }), &["path"])
        },
        {
            "name": "dart_embedded_scripts",
            "description": "Detect contiguous embedded shell/Python/JS scripts and PEM certificates/keys inside .rodata/.data.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file")
            }), &["path"])
        },
        {
            "name": "dart_libraries",
            "description": "List Dart libraries, classes, and functions recovered from a Flutter libapp.so snapshot.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "include_stdlib": { "type": "boolean", "description": "Include dart:* stdlib libraries (default false)" }
            }), &["path"])
        },
        {
            "name": "dart_class",
            "description": "Inspect a Dart class by name (or substring) and list its recovered methods.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "name": string_prop("Class name or substring")
            }), &["path", "name"])
        },
        {
            "name": "dart_function_info",
            "description": "Dart-aware function info: library/class metadata for named functions, or Code-object ranges for anonymous functions, plus outgoing calls.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": string_prop("Virtual address inside the Dart function")
            }), &["path", "address"])
        },
        {
            "name": "dart_group_by_prefix",
            "description": "Group recovered Dart symbols by module/obfuscated prefix (e.g. Ikr, Sfq, Ocq) with counts and samples.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "min_count": int_prop("Minimum functions per prefix group (default 2)")
            }), &["path"])
        },
        {
            "name": "dart_rename_prefix",
            "description": "Batch-rename all recovered Dart symbols sharing a prefix (e.g. Ikr_ -> CertInstaller_) in memory.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "old_prefix": string_prop("Existing symbol prefix to match"),
                "new_prefix": string_prop("Replacement prefix")
            }), &["path", "old_prefix", "new_prefix"])
        },
        {
            "name": "dart_pool_lookup",
            "description": "Look up a Dart Object Pool (PP) offset (e.g. 0x290) or string/data virtual address and list all referencing code PCs.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": string_prop("PP pool offset (e.g. 0x290) or string/data virtual address")
            }), &["path", "address"])
        },
        {
            "name": "dart_pool_lookup_by_string",
            "description": "Search Dart Object Pool (PP) entries by substring and return matching pool offsets with all referencing code PCs.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "query": string_prop("Case-insensitive substring to match against pool values"),
                "limit": int_prop("Maximum pool entries to return (default 10, max 100)")
            }), &["path", "query"])
        },
        {
            "name": "dart_ffi_map",
            "description": "Map Dart Object Pool FFI/DynamicLibrary/.so references to the Dart functions that call them.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file")
            }), &["path"])
        },
        {
            "name": "unpack_trace",
            "description": "Emulate library initialization (.init_array constructors and JNI_OnLoad) to trace native unpackers and dump decrypted in-memory DEX/ELF payloads.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the packed ELF file")
            }), &["path"])
        },
        {
            "name": "generate_bypass",
            "description": "Synthesize tailored anti-analysis bypass scripts (Frida JS, C Dobby template, and binary quick-patches) directly from detected security audit findings.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file")
            }), &["path"])
        },
        {
            "name": "il2cpp_dump_cs",
            "description": "Generate structured C# classes and headers (dump.cs) from loaded Unity Il2Cpp symbols or global-metadata.dat.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file (e.g. libil2cpp.so)"),
                "metadata": string_prop("Optional path to global-metadata.dat or script.json")
            }), &["path"])
        },
        {
            "name": "decrypt_strings",
            "description": "Automatically emulate candidate decryption routines to recover in-memory plaintext strings from obfuscated binaries.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file")
            }), &["path"])
        },
        {
            "name": "auto_label_jni",
            "description": "Automatically discover and label dynamic JNI RegisterNatives method bindings from static tables and JNI_OnLoad runtime emulation.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file")
            }), &["path"])
        }
    ]);

    with_annotations(defs)
}

/// Attach MCP tool annotations so clients can label write tools before running
/// them instead of guessing from descriptions.
fn with_annotations(list: Value) -> Value {
    let Value::Array(tools) = list else {
        return list;
    };
    Value::Array(
        tools
            .into_iter()
            .map(|mut tool| {
                // `path` became optional once the app could report its open file.
                if let Some(required) = tool["inputSchema"]["required"].as_array_mut() {
                    required.retain(|name| name.as_str() != Some("path"));
                }
                let write = tool["name"]
                    .as_str()
                    .is_some_and(|name| WRITE_TOOLS.contains(&name));
                tool["annotations"] = if write {
                    json!({
                        "readOnlyHint": false,
                        "destructiveHint": true,
                        "idempotentHint": false,
                        "openWorldHint": false,
                    })
                } else {
                    json!({
                        "readOnlyHint": true,
                        "destructiveHint": false,
                        "idempotentHint": true,
                        "openWorldHint": false,
                    })
                };
                tool
            })
            .collect(),
    )
}

fn object_schema(properties: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
    })
}

fn string_prop(description: &str) -> Value {
    json!({"type": "string", "description": description})
}

fn int_prop(description: &str) -> Value {
    json!({"type": "integer", "description": description})
}

/// Addresses arrive as either a JSON integer or a "0x..." string, and models do
/// both, so the schema allows the union and the parser accepts either.
fn address_prop(description: &str) -> Value {
    json!({"type": ["integer", "string"], "description": description})
}

fn bool_prop(description: &str) -> Value {
    json!({"type": "boolean", "description": description})
}

fn string_arg(args: &Value, key: &str) -> Result<String, String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| format!("missing required argument '{key}' (string)"))
}

fn optional_string(args: &Value, key: &str) -> Option<String> {
    args.get(key).and_then(Value::as_str).map(str::to_string)
}

/// `path`, or the file the app has open when the call omits it. This is what
/// lets an agent work on "the binary on screen" without knowing where it lives.
fn file_arg(args: &Value) -> Result<String, String> {
    if let Some(path) = optional_string(args, "path").filter(|path| !path.trim().is_empty()) {
        return resolve_path(&path, "path");
    }
    let path = current_file().ok_or_else(|| {
        "no 'path' given and ELFTrace has no file open; open a binary in the app or pass 'path'"
            .to_string()
    })?;
    resolve_path(&path, "path")
}

/// A folder argument, confined to the home folder the same way as `file_arg`.
fn dir_arg(args: &Value, key: &str) -> Result<String, String> {
    let path = string_arg(args, key)?;
    resolve_path(&path, key)
}

/// Resolve a client-supplied path against the MCP home folder, the one
/// directory the AI may read and write. A relative path is taken below it, an
/// absolute one must already sit inside it, and anything else is denied, so a
/// model cannot reach outside the folder the user chose.
fn resolve_path(raw: &str, key: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(format!("'{key}' is empty"));
    }
    // The file the user opened is reachable by the user's own choice, even when
    // it lives outside the home folder: a SAF pick is copied into app storage,
    // which is not shared storage the AI can browse.
    if current_file().as_deref() == Some(raw) {
        return Ok(raw.to_string());
    }
    let Some(home) = home_dir() else {
        // No home folder registered (desktop binary, tests): relative paths
        // stay relative to the working directory, but parent traversal is
        // still refused so `../outside` cannot escape a caller's directory.
        if !raw.starts_with('/')
            && std::path::Path::new(raw)
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            return Err(format!(
                "'{raw}' is outside the working directory: path traversal ('..') is not allowed"
            ));
        }
        // Only the shared-storage paths Android cannot open are refused here.
        if is_shared_storage_path(raw) {
            return Err(format!(
                "Android denies this app every path under /storage ({raw}) unless it lies \
                 inside the MCP home folder. Open the file in ELFTrace (Files > Open) so it \
                 becomes the current file, pass a path inside the home folder, or set one in \
                 the MCP server settings."
            ));
        }
        return Ok(raw.to_string());
    };
    let home = home.trim_end_matches('/').to_string();
    let joined = if raw.starts_with('/') {
        raw.to_string()
    } else {
        format!("{home}/{raw}")
    };
    if !path_within(&joined, &home) || !physically_within(&joined, &home) {
        return Err(format!(
            "'{raw}' is outside the MCP home folder ({home}). The AI can only read and write \
             inside that folder; move the file into it, or ask the user to change the home \
             folder in the MCP server settings."
        ));
    }
    if let Err(error) = std::fs::metadata(&joined) {
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            return Err(permission_denied(&joined));
        }
    }
    Ok(joined)
}

/// Follow symlinks so a link inside the home folder cannot point the tools at
/// something outside it. An existing target is resolved whole; a target that
/// does not exist yet (a save) is judged by its nearest existing ancestor, so
/// a symlinked directory cannot carry the write out either. Any canonicalize
/// failure fails closed.
fn physically_within(path: &str, home: &str) -> bool {
    let Ok(home) = std::fs::canonicalize(home) else {
        return false;
    };
    if let Ok(path) = std::fs::canonicalize(path) {
        return path.starts_with(&home);
    }
    let mut parent = std::path::Path::new(path).parent();
    while let Some(ancestor) = parent {
        match std::fs::canonicalize(ancestor) {
            Ok(resolved) => return resolved.starts_with(&home),
            Err(_) => parent = ancestor.parent(),
        }
    }
    false
}

/// The message a permission failure earns: the one grant that fixes it.
fn permission_denied(path: &str) -> String {
    format!(
        "Android denies ELFTrace access to {path}: grant All files access to ELFTrace in the \
         MCP server settings, then retry."
    )
}

/// Shared-storage locations. Without a home folder Android refuses every one of
/// them; with one, only the home folder itself is reachable.
fn is_shared_storage_path(path: &str) -> bool {
    let lowered = path.to_ascii_lowercase();
    lowered.starts_with("/storage/emulated")
        || lowered.starts_with("/sdcard")
        || lowered.starts_with("/mnt/media")
        || lowered.starts_with("/mnt/sdcard")
}

fn optional_bool(args: &Value, key: &str, default: bool) -> bool {
    args.get(key).and_then(Value::as_bool).unwrap_or(default)
}

/// One register value or address: an integer, or a "0x..." string.
fn u64_value(value: &Value, label: &str) -> Result<u64, String> {
    match value {
        Value::Number(number) => number
            .as_u64()
            .ok_or_else(|| format!("'{label}' must be a non-negative integer")),
        Value::String(text) => parse_u64(text).map_err(|e| format!("'{label}': {e}")),
        _ => Err(format!("'{label}' must be a number or a string")),
    }
}

/// A list of register values: integers, or "0x..." strings.
fn u64_values(value: &Value, label: &str) -> Result<Vec<u64>, String> {
    match value {
        Value::Array(items) => items
            .iter()
            .enumerate()
            .map(|(index, item)| u64_value(item, &format!("{label}[{index}]")))
            .collect(),
        _ => Err(format!("'{label}' must be an array of values")),
    }
}

/// A list of register values: integers, or "0x..." strings, since models send
/// both shapes for the same thing.
fn u64_list(args: &Value, key: &str) -> Result<Vec<u64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(value) => u64_values(value, key),
    }
}

/// A list of strings. Absent or null is an empty list, so a caller can always
/// pass the result straight to a filter that treats "no filter" as empty.
fn string_list(args: &Value, key: &str) -> Result<Vec<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .enumerate()
            .map(|(index, item)| {
                item.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| format!("'{key}[{index}]' must be a string"))
            })
            .collect(),
        Some(_) => Err(format!("'{key}' must be an array of strings")),
    }
}

/// Accept 4096, "4096" or "0x1000".
fn optional_u64(args: &Value, key: &str, default: u64) -> Result<u64, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| format!("'{key}' must be a non-negative integer")),
        Some(Value::String(s)) => parse_u64(s).map_err(|e| format!("'{key}': {e}")),
        Some(_) => Err(format!("'{key}' must be an integer")),
    }
}

/// Bytes for an emulation buffer: a hex string ("41 42" or "4142"), or a
/// plain text string given as `{"text": "..."}`-free form via `key`+"_text".
fn optional_bytes(args: &Value, key: &str) -> Result<Option<Vec<u8>>, String> {
    let Some(raw) = args.get(key).and_then(Value::as_str) else {
        return Ok(None);
    };
    let text_key = format!("{key}_text");
    if let Some(text) = args.get(&text_key).and_then(Value::as_str) {
        return Ok(Some(text.as_bytes().to_vec()));
    }
    if let Some(text) = raw.strip_prefix("text:") {
        return Ok(Some(text.as_bytes().to_vec()));
    }
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ',')
        .collect();
    let cleaned = cleaned.trim_start_matches("0x");
    if !cleaned.len().is_multiple_of(2) {
        return Err(format!(
            "'{key}' must be an even number of hex digits (or use {text_key} for plain text)"
        ));
    }
    let mut bytes = Vec::with_capacity(cleaned.len() / 2);
    let chars: Vec<char> = cleaned.chars().collect();
    for pair in chars.chunks(2) {
        let pair: String = pair.iter().collect();
        let byte = u8::from_str_radix(&pair, 16)
            .map_err(|_| format!("'{key}' is not hex (pair '{pair}')"))?;
        bytes.push(byte);
    }
    Ok(Some(bytes))
}

fn optional_usize(args: &Value, key: &str, default: usize) -> Result<usize, String> {
    let value = optional_u64(args, key, default as u64)?;
    usize::try_from(value).map_err(|_| format!("'{key}' is too large"))
}

fn address_arg(args: &Value, key: &str) -> Result<u64, String> {
    match args.get(key) {
        None | Some(Value::Null) => Err(format!("missing required argument '{key}' (address)")),
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| format!("'{key}' must be a non-negative address")),
        Some(Value::String(s)) => parse_u64(s).map_err(|e| format!("'{key}': {e}")),
        Some(_) => Err(format!("'{key}' must be an address")),
    }
}

fn parse_u64(text: &str) -> Result<u64, String> {
    let trimmed = text.trim().replace('_', "");
    let result = match trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => trimmed.parse::<u64>(),
    };
    result.map_err(|_| format!("'{text}' is not a number (use 0x-prefixed hex or decimal)"))
}

fn hex(value: u64) -> String {
    format!("0x{value:x}")
}

fn call_tool(host: &mut Host, name: &str, args: &Value) -> Result<String, String> {
    match name {
        "current_file" => tool_current_file(host, args),
        "list_imports" => tool_list_imports(host, args),
        "elf_info" => tool_elf_info(host, args),
        "list_symbols" => tool_list_symbols(host, args),
        "disassemble" => tool_disassemble(host, args),
        "decompile" => tool_decompile(host, args),
        "xrefs" => tool_xrefs(host, args),
        "call_hierarchy" => tool_call_hierarchy(host, args),
        "trace_value" => tool_trace_value(host, args),
        "security_scan" => tool_security_scan(host, args),
        "entropy" => tool_entropy(host, args),
        "strings" => tool_strings(host, args),
        "discover_functions" => tool_discover_functions(host, args),
        "list_plugins" => tool_list_plugins(args),
        "run_plugin" => tool_run_plugin(host, args),
        "read_bytes" => tool_read_bytes(host, args),
        "binary_facts" => tool_binary_facts(host, args),
        "resolve_jni" => tool_resolve_jni(host, args),
        "resolve_import" => tool_resolve_import(host, args),
        "function_info" => tool_function_info(host, args),
        "find_pattern" => tool_find_pattern(host, args),
        "list_patches" => tool_list_patches(host, args),
        "rename_function" => tool_rename_function(host, args),
        "assemble" => tool_assemble(host, args),
        "patch" => tool_patch(host, args),
        "undo" => tool_undo(host, args),
        "save" => tool_save(host, args),
        "generate_hook" => tool_generate_hook(host, args),
        "apply_hook" => tool_apply_hook(host, args),
        "emulate_function" => tool_emulate_function(host, args),
        "path_to_offset" => tool_path_to_offset(host, args),
        "build_signatures" => tool_build_signatures(host, args),
        "identify_functions" => tool_identify_functions(host, args),
        "triage_constant" => tool_triage_constant(host, args),
        "apk_list" => tool_apk_list(host, args),
        "apk_extract" => tool_apk_extract(host, args),
        "apk_info" => tool_apk_info(host, args),
        "apk_native_links" => tool_apk_native_links(host, args),
        "cross_strings" => tool_cross_strings(host, args),
        "apk_resources" => tool_apk_resources(host, args),
        "apk_components" => tool_apk_components(host, args),
        "apk_icon" => tool_apk_icon(host, args),
        "apk_batch" => tool_apk_batch(host, args),
        "hbc_info" => tool_hbc_info(host, args),
        "hbc_functions" => tool_hbc_functions(host, args),
        "hbc_strings" => tool_hbc_strings(host, args),
        "hbc_disasm" => tool_hbc_disasm(host, args),
        "hbc_decompile" => tool_hbc_decompile(host, args),
        "hbc_string_xrefs" => tool_hbc_string_xrefs(host, args),
        "hbc_function_calls" => tool_hbc_function_calls(host, args),
        "hbc_patch_function" => tool_hbc_patch_function(host, args),
        "hbc_patch_string" => tool_hbc_patch_string(host, args),
        "hbc_save" => tool_hbc_save(host, args),
        "dart_info" => tool_dart_info(host, args),
        "dart_embedded_scripts" => tool_dart_embedded_scripts(host, args),
        "dart_libraries" => tool_dart_libraries(host, args),
        "dart_class" => tool_dart_class(host, args),
        "dart_function_info" => tool_dart_function_info(host, args),
        "dart_group_by_prefix" => tool_dart_group_by_prefix(host, args),
        "dart_rename_prefix" => tool_dart_rename_prefix(host, args),
        "dart_pool_lookup" => tool_dart_pool_lookup(host, args),
        "dart_pool_lookup_by_string" => tool_dart_pool_lookup_by_string(host, args),
        "dart_ffi_map" => tool_dart_ffi_map(host, args),
        "unpack_trace" => tool_unpack_trace(host, args),
        "generate_bypass" => tool_generate_bypass(host, args),
        "il2cpp_dump_cs" => tool_il2cpp_dump_cs(host, args),
        "decrypt_strings" => tool_decrypt_strings(host, args),
        "auto_label_jni" => tool_auto_label_jni(host, args),
        other => Err(format!("unknown tool: {other}")),
    }
}
fn tool_current_file(_host: &mut Host, _args: &Value) -> Result<String, String> {
    let path = current_file();
    let name = path.as_deref().and_then(open_file_name).or_else(|| {
        path.as_deref().and_then(|path| {
            std::path::Path::new(path)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
    });
    Ok(json!({
        "name": name,
        "path": path,
        "kind": current_file_kind(),
        "open": path.is_some(),
    })
    .to_string())
}

fn tool_list_imports(_host: &mut Host, _args: &Value) -> Result<String, String> {
    let dir = home_dir();
    let open_path = current_file();
    let mut files = Vec::new();

    // The open binary travels as its own entry, under the name the user sees:
    // the app copies every pick to the same cache path, so the path alone would
    // not say which binary is on screen.
    let open = open_path.as_deref().map(|open| {
        let meta = std::fs::metadata(open).ok();
        let name = open_file_name(open).unwrap_or_else(|| {
            std::path::Path::new(open)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| open.to_string())
        });
        json!({
            "name": name,
            "path": open,
            "size": meta.as_ref().map(|meta| meta.len()).unwrap_or(0),
        })
    });

    if let Some(dir) = dir.as_deref() {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let Ok(meta) = entry.metadata() else { continue };
                if !meta.is_file() {
                    continue;
                }
                if entry.file_name().to_string_lossy().starts_with('.') {
                    continue;
                }
                if open_path.as_deref() == Some(&*entry.path().to_string_lossy()) {
                    continue;
                }
                let modified = meta
                    .modified()
                    .ok()
                    .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|age| age.as_secs())
                    .unwrap_or(0);
                files.push(json!({
                    "name": entry.file_name().to_string_lossy(),
                    "path": entry.path().to_string_lossy(),
                    "size": meta.len(),
                    "modified_unix": modified,
                }));
            }
        }
    }
    files.sort_by_key(|file| std::cmp::Reverse(file["modified_unix"].as_u64().unwrap_or(0)));
    let hint = if files.is_empty() {
        Some(match dir.as_deref() {
            Some(dir) if std::fs::read_dir(dir).is_err() => permission_denied(dir),
            _ => IMPORT_HINT.to_string(),
        })
    } else {
        None
    };
    Ok(json!({ "open": open, "dir": dir, "files": files, "hint": hint }).to_string())
}

const IMPORT_HINT: &str =
    "Nothing available yet. Open a binary in ELFTrace (Files > Open) and it becomes the current file. \
     Files in the MCP home folder shown by `dir` are listed too; everything outside that folder is \
     denied, so set it in the MCP server settings if it is empty.";

fn tool_binary_facts(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx = host.context(&path)?;
    let facts = crate::scanner::build_binary_facts(ctx);
    serde_json::to_string(&facts).map_err(|e| e.to_string())
}

fn tool_resolve_jni(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let offset = address_arg(args, "offset")?;
    let ctx = host.context(&path)?;
    let is_64 = ctx.get_info().map(|info| info.is_64).unwrap_or(true);
    let width = if is_64 { 8 } else { 4 };
    Ok(json!({
        "offset": hex(offset),
        "index": offset / width,
        "method": crate::jni_resolver::resolve_jni_offset(offset, is_64),
    })
    .to_string())
}

/// Read `len` bytes at a virtual address from the in-memory image.
fn read_vaddr(ctx: &ElfContext, address: u64, len: usize) -> Option<Vec<u8>> {
    let offset = ctx.vaddr_to_offset(address)? as usize;
    let end = offset.checked_add(len)?;
    ctx.raw.get(offset..end).map(|bytes| bytes.to_vec())
}

fn bytes_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn tool_resolve_import(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let ctx = host.context(&path)?;
    // ARM32 callers pass the Thumb bit in the address; nothing else uses bit 0.
    let is_thumb_machine = ctx
        .get_info()
        .map(|info| info.e_machine == 40)
        .unwrap_or(false);
    let address = if is_thumb_machine {
        address & !1
    } else {
        address
    };

    // A PLT stub is the most useful answer for a `bl` target: it names the
    // library function without the caller having to follow the GOT.
    if let Some(name) = ctx.stub_import(address) {
        return Ok(json!({
            "address": hex(address),
            "kind": "plt_stub",
            "symbol": name,
        })
        .to_string());
    }
    if let Some((name, stub)) = ctx.got_import(address) {
        return Ok(json!({
            "address": hex(address),
            "kind": "got_slot",
            "symbol": name,
            "plt_stub": stub.map(hex),
        })
        .to_string());
    }

    let is_64 = ctx.get_info().map(|info| info.is_64).unwrap_or(true);
    let width = if is_64 { 8 } else { 4 };
    let pointed = read_vaddr(ctx, address, width).and_then(|bytes| {
        let mut buf = [0u8; 8];
        buf[..width].copy_from_slice(&bytes);
        let target = u64::from_le_bytes(buf);
        (target != 0).then_some((target, if is_64 { target } else { target & !1 }))
    });
    if let Some((slot_target, normalized)) = pointed {
        // A resolved GOT slot points at the import; an unresolved one points
        // back into the PLT resolver.
        if let Some(name) = ctx.stub_import(normalized) {
            return Ok(json!({
                "address": hex(address),
                "kind": "pointer_to_plt_stub",
                "symbol": name,
                "target": hex(slot_target),
            })
            .to_string());
        }
        if let Some(sym) = ctx.syms_map.get(&normalized) {
            return Ok(json!({
                "address": hex(address),
                "kind": "pointer",
                "symbol": &sym.sym,
                "target": hex(slot_target),
            })
            .to_string());
        }
        if let Some((name, _)) = ctx.got_import(normalized) {
            return Ok(json!({
                "address": hex(address),
                "kind": "pointer_to_got_slot",
                "symbol": name,
                "target": hex(slot_target),
            })
            .to_string());
        }
        return Ok(json!({
            "address": hex(address),
            "kind": "pointer",
            "symbol": Value::Null,
            "target": hex(slot_target),
            "hint": "The slot points outside every known import; it may be unresolved or rewritten at load time.",
        })
        .to_string());
    }

    if let Some(sym) = ctx.syms_map.get(&address) {
        return Ok(json!({
            "address": hex(address),
            "kind": "symbol",
            "symbol": sym.sym,
            "hint": "Not an import: this address carries its own symbol.",
        })
        .to_string());
    }

    Ok(json!({
        "address": hex(address),
        "kind": "unknown",
        "symbol": Value::Null,
        "hint": "No relocation, stub or symbol covers this address. Check it with read_bytes or xrefs.",
    })
    .to_string())
}

fn tool_function_info(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let ctx = host.context(&path)?;

    let range = crate::decompiler::find_function_range(ctx, address);
    let unwind = crate::discovery::unwind_bounds_for(ctx, address);
    let exact = ctx.syms_map.get(&range.start);

    // Say where the size came from, so a caller knows how much to trust it:
    // a declared symbol size and an unwind table entry are facts, a scan is a
    // guess.
    let source = if exact.is_some_and(|sym| sym.size > 0) {
        "symbol"
    } else if let Some((_, _, table)) = unwind.filter(|(start, _, _)| *start == range.start) {
        table
    } else {
        "scan"
    };

    Ok(json!({
        "address": hex(address),
        "name": range.name,
        "start": hex(range.start),
        "end": hex(range.start.saturating_add(range.size)),
        "size": range.size,
        "thumb": range.thumb,
        "source": source,
        "eh_frame": unwind.map(|(start, size, _)| json!({
            "start": hex(start),
            "size": size,
        })),
    })
    .to_string())
}

/// One token of a wildcard pattern: byte value, byte mask, and bits that must
/// be clear — enough to express `ff`, `f?` / `?f` nibble wildcards and `??`.
struct PatternByte {
    value: u8,
    mask: u8,
}

fn parse_pattern(pattern: &str) -> Result<Vec<PatternByte>, String> {
    let mut out = Vec::new();
    let mut tokens: Vec<String> = pattern.split_whitespace().map(str::to_string).collect();
    // A single compact token like "ff0301d1" is also accepted.
    if tokens.len() == 1 && tokens[0].len() > 2 && !tokens[0].contains('?') {
        let compact = &tokens[0];
        if !compact.len().is_multiple_of(2) || !compact.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("pattern: a compact pattern needs an even number of hex digits".into());
        }
        tokens = (0..compact.len())
            .step_by(2)
            .map(|i| compact[i..i + 2].to_string())
            .collect();
    }
    for token in tokens {
        if token.len() != 2 {
            return Err(format!(
                "pattern: '{token}' is not a byte; write two characters, e.g. ff, f?, ?f or ??"
            ));
        }
        let mut value = 0u8;
        let mut mask = 0u8;
        for (index, ch) in token.chars().enumerate() {
            let shift = if index == 0 { 4 } else { 0 };
            if let Some(digit) = ch.to_digit(16) {
                value |= (digit as u8) << shift;
                mask |= 0x0f << shift;
            } else if ch != '?' {
                return Err(format!("pattern: '{token}' has a non-hex character '{ch}'"));
            }
        }
        out.push(PatternByte { value, mask });
    }
    if out.is_empty() {
        return Err("pattern: give at least one byte".into());
    }
    Ok(out)
}

fn pattern_matches(haystack: &[u8], pattern: &[PatternByte]) -> bool {
    haystack.len() >= pattern.len()
        && pattern
            .iter()
            .zip(haystack)
            .all(|(want, byte)| byte & want.mask == want.value & want.mask)
}

fn tool_find_pattern(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let pattern = optional_string(args, "pattern").ok_or_else(|| {
        "find_pattern needs a 'pattern' argument, e.g. 'ff 03 01 d1 ?? ?? ?? ??'".to_string()
    })?;
    let parsed = parse_pattern(&pattern)?;
    let section = optional_string(args, "section").unwrap_or_else(|| ".text".to_string());
    let max = optional_usize(args, "max", 16)?.clamp(1, 128);
    let ctx = host.context(&path)?;

    let info = ctx.get_info().map_err(|e| e.to_string())?;
    let Some(sec) = info.sections.iter().find(|s| {
        s.name.eq_ignore_ascii_case(&section) || s.name == section.trim_start_matches('.')
    }) else {
        return Ok(json!({
            "pattern": pattern,
            "section": section,
            "matches": [],
            "count": 0,
            "hint": "No such section. elf_info lists the names with their sizes.",
        })
        .to_string());
    };

    // A section is bounded by the file, but cap the walk so one query cannot
    // stall the server on a huge .text.
    const MAX_SCAN_BYTES: u64 = 16 * 1024 * 1024;
    let section_size = sec.size.min(MAX_SCAN_BYTES);
    let offset = sec.offset as usize;
    let data = ctx
        .raw
        .get(offset..offset + section_size as usize)
        .unwrap_or(&[]);

    let mut matches = Vec::new();
    let mut truncated = false;
    let mut index = 0usize;
    while index + parsed.len() <= data.len() {
        if pattern_matches(&data[index..], &parsed) {
            if matches.len() == max {
                truncated = true;
                break;
            }
            matches.push(json!({
                "address": hex(sec.vaddr + index as u64),
                "section_offset": hex(index as u64),
            }));
        }
        index += 1;
    }

    Ok(json!({
        "pattern": pattern,
        "section": sec.name,
        "scanned_bytes": data.len(),
        "count": matches.len(),
        "truncated": truncated,
        "matches": matches,
    })
    .to_string())
}

fn tool_list_patches(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx = host.context(&path)?;
    let undo = ctx.undo_entries();
    let total = undo.len();

    let mut patches = Vec::new();
    // Undo is LIFO, so the most recent patch is the one `undo` reverts next.
    // `original`/`patched` come from the entry itself, so each row keeps its
    // own timeline even when a later patch overwrote the same address.
    for (index, entry) in undo.iter().rev().enumerate() {
        patches.push(json!({
            "patch": index + 1,
            "address": hex(entry.address),
            "original": bytes_hex(&entry.original),
            "patched": bytes_hex(&entry.patched),
            "length": entry.original.len(),
        }));
    }

    let hint = if total == 0 {
        Some("Nothing patched this session; save would write the file unchanged.")
    } else {
        None
    };
    Ok(json!({
        "count": total,
        "undo_depth": total,
        "patches": patches,
        "hint": hint,
    })
    .to_string())
}

fn tool_rename_function(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let name = string_arg(args, "name")?;
    let ctx = host.context_mut(&path)?;
    ctx.rename_function(address, &name);
    Ok(json!({"address": hex(address & !1), "name": name}).to_string())
}

fn tool_assemble(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let instruction = string_arg(args, "instruction")?;
    let ctx = host.context(&path)?;
    let e_machine = ctx.get_info().map(|info| info.e_machine).unwrap_or(183);
    // ARM32 callers pass the Thumb bit in the address, and a bare address does
    // not say which encoding the function uses; the function range decides the
    // same way the patch path does, so the two cannot disagree.
    let is_thumb = e_machine == 40
        && ((address & 1) != 0 || crate::decompiler::find_function_range(ctx, address & !1).thumb);
    let address = if is_thumb { address & !1 } else { address };
    let bytes =
        crate::patcher::assemble_instruction_for(&instruction, address, e_machine, is_thumb)?;
    let rendered: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(json!({
        "address": hex(address),
        "length": bytes.len(),
        "bytes": rendered.join(" "),
    })
    .to_string())
}

fn tool_patch(host: &mut Host, args: &Value) -> Result<String, String> {
    use crate::patcher::QuickPatchType;

    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let kind = optional_string(args, "kind");
    let bytes = optional_string(args, "bytes");
    let ctx = host.context_mut(&path)?;

    let result = match (kind, bytes) {
        (Some(kind), None) => {
            let patch_type = match kind.to_ascii_lowercase().as_str() {
                "nop" => QuickPatchType::Nop,
                "true" => QuickPatchType::ReturnTrue,
                "false" => QuickPatchType::ReturnFalse,
                "void" => QuickPatchType::ReturnVoid,
                other => return Err(format!("unknown patch kind: {other}")),
            };
            let e_machine = ctx.get_info().map(|info| info.e_machine).unwrap_or(183);
            // ARM32 callers pass the Thumb bit in the address, and a bare address
            // does not say which encoding the function uses; the app's own patch
            // path resolves this the same way, so the two cannot disagree.
            let is_thumb = e_machine == 40
                && ((address & 1) != 0
                    || crate::decompiler::find_function_range(ctx, address & !1).thumb);
            let address = if is_thumb { address & !1 } else { address };
            crate::patcher::apply_quick_patch(ctx, address, patch_type, is_thumb)
        }
        (None, Some(bytes)) => {
            let e_machine = ctx.get_info().map(|info| info.e_machine).unwrap_or(183);
            let patch = crate::patcher::assemble_instruction(&bytes, address, e_machine)?;
            let offset = ctx
                .vaddr_to_offset(address)
                .ok_or_else(|| format!("{} is not mapped in any program segment", hex(address)))?;
            let offset = usize::try_from(offset).map_err(|_| "file offset is too large")?;
            // The same rule the quick-patch path and the app apply: a patch may
            // not straddle an instruction boundary or land outside executable
            // code. This branch used to skip it, so bytes could be written into
            // .rodata or a misaligned address.
            crate::patcher::validate_patch_target_public(ctx, address, offset, &patch)?;
            let end = offset
                .checked_add(patch.len())
                .filter(|end| *end <= ctx.raw.len())
                .ok_or_else(|| "patch runs past the end of the file".to_string())?;
            let original = ctx.raw[offset..end].to_vec();
            // `patch_bytes` records the undo entry itself.
            ctx.patch_bytes(address, &patch)?;
            crate::patcher::PatchResult {
                address,
                original_bytes: original,
                patched_bytes: patch,
                patch_type: "bytes".to_string(),
                success: true,
                error: None,
            }
        }
        _ => return Err("give exactly one of kind or bytes".to_string()),
    };

    if !result.success {
        return Err(result.error.unwrap_or_else(|| "patch failed".to_string()));
    }
    let original: Vec<String> = result
        .original_bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let patched: Vec<String> = result
        .patched_bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(json!({
        "address": hex(result.address),
        "kind": result.patch_type,
        "original": original.join(" "),
        "patched": patched.join(" "),
        "undo_entries": ctx.undo_len(),
    })
    .to_string())
}

fn tool_undo(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let count = optional_usize(args, "count", 1)?.clamp(1, 256);
    let ctx = host.context_mut(&path)?;
    let mut restored = Vec::new();
    for _ in 0..count {
        match ctx.undo_last() {
            Some(address) => restored.push(hex(address)),
            None => break,
        }
    }
    Ok(json!({
        "restored": restored,
        "remaining": ctx.undo_len(),
    })
    .to_string())
}

fn tool_save(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx = host.context(&path)?;
    let output = optional_string(args, "output").unwrap_or_default();
    save_output(&path, &ctx.raw, &output)
}

fn tool_generate_hook(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx = host.context(&path)?;
    let target = address_arg(args, "target_address")?;
    let hook = address_arg(args, "hook_address")?;
    let is_thumb = optional_bool(args, "thumb", false);
    let plan = crate::patcher::build_inline_hook(ctx, target, hook, is_thumb)?;
    let hook_stub_hex: String = plan.hook_stub.iter().map(|b| format!("{b:02X}")).collect();
    let trampoline_hex: String = plan.trampoline.iter().map(|b| format!("{b:02X}")).collect();
    Ok(json!({
        "target_address": format!("0x{:08X}", plan.target_address),
        "hook_address": format!("0x{:08X}", plan.hook_address),
        "overwritten_bytes": plan.overwritten_bytes,
        "hook_stub_hex": hook_stub_hex,
        "trampoline_hex": trampoline_hex,
        "frida_snippet": plan.frida_snippet,
        "c_snippet": plan.c_snippet,
    })
    .to_string())
}

fn tool_apply_hook(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let target = address_arg(args, "target_address")?;
    let hook = address_arg(args, "hook_address")?;
    let is_thumb = optional_bool(args, "thumb", false);
    let ctx = host.context_mut(&path)?;
    let result = crate::patcher::apply_inline_hook(ctx, target, hook, is_thumb);
    serde_json::to_string(&result).map_err(|e| e.to_string())
}

/// Write `bytes` (the patched image of the file at `path`) to a new file. Shared
/// by `save` and `hbc_save` so both follow the same rule: inside the app the
/// file lands in the MCP home folder and a full path is honoured only there; a
/// desktop build with no home folder writes the path as given. Neither can
/// overwrite the input.
fn save_output(path: &str, bytes: &[u8], output: &str) -> Result<String, String> {
    let output = output.trim();
    let input_name = std::path::Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned());

    if is_absolute_output(output) {
        let target = resolve_path(output, "output")?;
        let same = match (std::fs::canonicalize(path), std::fs::canonicalize(&target)) {
            (Ok(a), Ok(b)) => a == b,
            _ => path == target,
        };
        if same {
            return Err(
                "refusing to overwrite the input file; choose another output path".to_string(),
            );
        }
        std::fs::write(&target, bytes)
            .map_err(|e| write_failure(std::path::Path::new(&target), &e))?;
        return Ok(json!({"output": target, "bytes": bytes.len()}).to_string());
    }

    let name = if output.is_empty() {
        default_output_name(&open_file_name(path).unwrap_or_else(|| path.to_string()))
    } else {
        export_name(output)?
    };
    if input_name.as_deref() == Some(name.as_str()) {
        return Err(format!(
            "refusing to overwrite the input file; pass a different name than '{name}'"
        ));
    }
    let saved = write_output(&name, &name, bytes)?;
    let where_saved = std::path::Path::new(&saved)
        .parent()
        .map(|dir| dir.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(json!({
        "output": saved,
        "name": name,
        "bytes": bytes.len(),
        "where": where_saved,
    })
    .to_string())
}

/// The function or string id a Hermes tool works on: an integer, or the same
/// number as a string (agents tend to copy ids out of JSON either way).
fn hbc_id_arg(args: &Value) -> Result<u32, String> {
    let value = args
        .get("id")
        .ok_or_else(|| "missing required argument 'id' (integer)".to_string())?;
    let id = match value {
        Value::Number(number) => number.as_u64(),
        Value::String(text) => text.trim().parse::<u64>().ok(),
        _ => None,
    }
    .ok_or_else(|| format!("'id' must be a non-negative integer, got {value}"))?;
    u32::try_from(id).map_err(|_| format!("'id' {id} does not fit in 32 bits"))
}

/// Display name of one function, read before a patch takes the mutable borrow.
fn hbc_function_name(bundle: &HermesBundle, id: u32) -> String {
    bundle
        .functions(id as usize, 1, "")
        .items
        .first()
        .map(|function| function.name.clone())
        .unwrap_or_else(|| format!("func_{id}"))
}

fn tool_hbc_info(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let summary = host.bundle(&path)?.summary();
    Ok(json!({
        "path": summary.file,
        "kind": "hermes",
        "name": summary.file,
        "version": summary.version,
        "function_count": summary.function_count,
        "string_count": summary.string_count,
        "size_bytes": summary.size_bytes,
        "opened_bytes": summary.opened_bytes,
        "patches": summary.patches,
        "source_hash": summary.source_hash,
    })
    .to_string())
}

fn hbc_page_args(args: &Value) -> Result<(usize, usize, String), String> {
    let offset = optional_usize(args, "offset", 0)?;
    let limit = optional_usize(args, "limit", 200)?.clamp(1, 5000);
    let filter = optional_string(args, "filter").unwrap_or_default();
    Ok((offset, limit, filter))
}

fn tool_hbc_functions(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let (offset, limit, filter) = hbc_page_args(args)?;
    let page = host.bundle(&path)?.functions(offset, limit, &filter);
    Ok(json!({
        "total": page.total,
        "offset": offset,
        "returned": page.items.len(),
        "functions": page.items,
    })
    .to_string())
}

fn tool_hbc_strings(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let (offset, limit, filter) = hbc_page_args(args)?;
    let page = host.bundle(&path)?.strings(offset, limit, &filter);
    Ok(json!({
        "total": page.total,
        "offset": offset,
        "returned": page.items.len(),
        "strings": page.items,
    })
    .to_string())
}

fn tool_hbc_disasm(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let id = hbc_id_arg(args)?;
    let with_hasm = optional_bool(args, "hasm", false);
    let disassembly = host.bundle(&path)?.disasm(id)?;
    let mut out = json!({
        "id": disassembly.id,
        "name": disassembly.name,
        "base_offset": disassembly.base_offset,
        "rows": disassembly.rows,
    });
    if with_hasm {
        out["hasm"] = json!(disassembly.hasm);
    }
    Ok(out.to_string())
}

fn tool_hbc_decompile(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let id = hbc_id_arg(args)?;
    let bundle = host.bundle(&path)?;
    let name = hbc_function_name(bundle, id);
    let code = bundle.decompile(id)?;
    Ok(json!({"id": id, "name": name, "code": code}).to_string())
}

fn tool_hbc_string_xrefs(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let id = hbc_id_arg(args)?;
    let bundle = host.bundle(&path)?;
    let page = bundle.strings(id as usize, 1, "");
    let value = page
        .items
        .first()
        .map(|string| string.value.clone())
        .ok_or_else(|| format!("no string {id} in this bundle"))?;
    let xrefs = bundle.string_xrefs(id);
    Ok(json!({
        "id": id,
        "value": value,
        "total": xrefs.len(),
        "xrefs": xrefs,
    })
    .to_string())
}

fn tool_hbc_function_calls(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let id = hbc_id_arg(args)?;
    let calls = host.bundle(&path)?.function_calls(id)?;
    Ok(json!(calls).to_string())
}

fn tool_hbc_patch_function(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let id = hbc_id_arg(args)?;
    let hasm = string_arg(args, "hasm")?;
    let name = hbc_function_name(host.bundle(&path)?, id);
    let report = host.bundle_mut(&path)?.patch_function(id, &hasm)?;
    Ok(json!({
        "id": id,
        "name": name,
        "patches": report.patches,
        "size_bytes": report.size_bytes,
        "opened_bytes": report.opened_bytes,
    })
    .to_string())
}

fn tool_hbc_patch_string(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let id = hbc_id_arg(args)?;
    let text = string_arg(args, "text")?;
    let from = host
        .bundle(&path)?
        .strings(id as usize, 1, "")
        .items
        .first()
        .map(|string| string.value.clone())
        .ok_or_else(|| format!("no string {id} in this bundle"))?;
    let report = host.bundle_mut(&path)?.patch_string(id, &text)?;
    Ok(json!({
        "id": id,
        "from": from,
        "to": text,
        "patches": report.patches,
        "size_bytes": report.size_bytes,
        "opened_bytes": report.opened_bytes,
    })
    .to_string())
}

fn tool_hbc_save(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let output = optional_string(args, "output").unwrap_or_default();
    let bytes = host.bundle(&path)?.export().to_vec();
    let patches = host.bundle(&path)?.summary().patches;
    let mut saved: Value = serde_json::from_str(&save_output(&path, &bytes, &output)?)
        .map_err(|e| format!("internal: save result is not JSON: {e}"))?;
    saved["patches"] = json!(patches);
    Ok(saved.to_string())
}

fn tool_dart_info(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx = host.context(&path)?;
    serde_json::to_string(&crate::dart::analyze_dart(ctx))
        .map_err(|e| format!("could not serialize dart info: {e}"))
}

fn tool_dart_embedded_scripts(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx = host.context(&path)?;
    serde_json::to_string(&crate::scanner::detect_embedded_scripts(ctx))
        .map_err(|e| format!("could not serialize embedded scripts: {e}"))
}

fn tool_dart_libraries(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let include_stdlib = args
        .get("include_stdlib")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let ctx = host.context(&path)?;
    serde_json::to_string(&crate::dart::list_dart_libraries(ctx, include_stdlib))
        .map_err(|e| format!("could not serialize dart libraries: {e}"))
}

fn tool_dart_class(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let name = args
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing 'name'".to_string())?;
    let ctx = host.context(&path)?;
    match crate::dart::inspect_dart_class(ctx, name) {
        Some(detail) => serde_json::to_string(&detail)
            .map_err(|e| format!("could not serialize dart class: {e}")),
        None => Err(format!("no Dart class matching '{name}'")),
    }
}

fn tool_dart_function_info(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let ctx = host.context(&path)?;
    match crate::dart::inspect_dart_function(ctx, address) {
        Some(detail) => serde_json::to_string(&detail)
            .map_err(|e| format!("could not serialize dart function info: {e}")),
        None => Err(format!("no Dart function at 0x{address:x}")),
    }
}

fn tool_dart_group_by_prefix(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let min_count = optional_usize(args, "min_count", 2)?;
    let ctx = host.context(&path)?;
    serde_json::to_string(&crate::dart::group_dart_by_prefix(ctx, min_count))
        .map_err(|e| format!("could not serialize dart prefix groups: {e}"))
}

fn tool_dart_rename_prefix(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let old_prefix = args
        .get("old_prefix")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing 'old_prefix'".to_string())?;
    let new_prefix = args
        .get("new_prefix")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing 'new_prefix'".to_string())?;
    let ctx = host.context_mut(&path)?;
    serde_json::to_string(&crate::dart::rename_dart_prefix(
        ctx, old_prefix, new_prefix,
    ))
    .map_err(|e| format!("could not serialize dart rename result: {e}"))
}

fn tool_dart_pool_lookup(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let ctx = host.context(&path)?;
    serde_json::to_string(&crate::dart::lookup_dart_pool(ctx, address))
        .map_err(|e| format!("could not serialize dart pool lookup: {e}"))
}

fn tool_dart_pool_lookup_by_string(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let query = args
        .get("query")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing 'query'".to_string())?;
    let limit = optional_usize(args, "limit", 10)?;
    let ctx = host.context(&path)?;
    serde_json::to_string(&crate::dart::lookup_dart_pool_by_string(ctx, query, limit))
        .map_err(|e| format!("could not serialize dart pool string lookup: {e}"))
}

fn tool_dart_ffi_map(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx = host.context(&path)?;
    serde_json::to_string(&crate::dart::map_dart_ffi(ctx))
        .map_err(|e| format!("could not serialize dart ffi map: {e}"))
}

fn tool_unpack_trace(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx = host.context(&path)?;
    let home = home_dir();
    let home_path = home.as_deref().map(std::path::Path::new);
    let report = crate::emulator::unpack_trace(&ctx.raw, home_path)?;
    serde_json::to_string(&report).map_err(|e| e.to_string())
}

fn tool_generate_bypass(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx = host.context(&path)?;
    let report = crate::bypass::synthesize_bypass(ctx);
    serde_json::to_string(&report).map_err(|e| e.to_string())
}

fn tool_il2cpp_dump_cs(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx = host.context(&path)?;
    let metadata = optional_string(args, "metadata");
    let report = crate::il2cpp::generate_cs_dump(ctx, metadata.as_deref())?;
    serde_json::to_string(&report).map_err(|e| e.to_string())
}

fn tool_decrypt_strings(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx = host.context(&path)?;
    let report = crate::emulator::decrypt_strings(&ctx.raw)?;
    serde_json::to_string(&report).map_err(|e| e.to_string())
}

fn tool_auto_label_jni(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx = host.context_mut(&path)?;
    let count = ctx.auto_label_jni();
    Ok(json!({
        "status": "success",
        "labeled_methods": count,
        "message": format!("Successfully discovered and auto-labeled {count} dynamic JNI method(s)")
    })
    .to_string())
}

/// Run one function in the emulator. This is the only tool that executes the
/// image, so the parsed bytes are handed over read-only and every limit comes
/// from the caller (or the emulator's own caps).
fn tool_emulate_function(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let symbol = optional_string(args, "symbol").filter(|s| !s.trim().is_empty());
    let address = match args.get("address") {
        None | Some(Value::Null) => None,
        _ => Some(address_arg(args, "address")?),
    };
    if address.is_none() && symbol.is_none() {
        return Err(
            "give 'address' (e.g. 0x1a2b) or 'symbol' (a function name); use list_symbols to find one"
                .to_string(),
        );
    }
    let register_args = u64_list(args, "args")?;
    let output_from = match args.get("output_from") {
        None | Some(Value::Null) => None,
        Some(Value::Object(map)) => {
            let address = match map.get("address") {
                Some(value) => u64_value(value, "output_from.address")?,
                None => return Err("output_from needs an 'address'".to_string()),
            };
            let len = match map.get("len") {
                Some(value) => u64_value(value, "output_from.len")? as usize,
                None => return Err("output_from needs a 'len'".to_string()),
            };
            if len == 0 {
                return Err("output_from.len must be at least 1".to_string());
            }
            Some((address, len))
        }
        Some(_) => {
            return Err(
                "output_from is {\"address\": \"0x1234\", \"len\": 64}, not a bare value"
                    .to_string(),
            )
        }
    };
    let output_len = match optional_usize(args, "output_len", 0)? {
        0 => None,
        len => Some(len),
    };
    if output_from.is_some() && output_len.is_some() {
        return Err(
            "give 'output_len' (reads the input buffer) or 'output_from' (reads any address), not both"
                .to_string(),
        );
    }
    let output_out = optional_string(args, "output_out").filter(|s| !s.trim().is_empty());
    if output_out.is_some() && output_from.is_none() && output_len.is_none() {
        return Err(
            "output_out writes what a run reads back, so give 'output_from' or 'output_len' too"
                .to_string(),
        );
    }
    let string_args = match args.get("string_args") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            let mut list = Vec::with_capacity(items.len());
            for item in items {
                let index = match item.get("index") {
                    Some(value) => u64_value(value, "string_args.index")? as usize,
                    None => return Err("each string_args entry needs an 'index'".to_string()),
                };
                let value = match item.get("value").and_then(Value::as_str) {
                    Some(value) => value.to_string(),
                    None => return Err("each string_args entry needs a 'value' string".to_string()),
                };
                list.push((index, value));
            }
            list
        }
        Some(_) => return Err("string_args is [{\"index\": 1, \"value\": \"text\"}]".to_string()),
    };
    let object_args = match args.get("object_args") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            let mut list = Vec::with_capacity(items.len());
            for item in items {
                let index = match item.get("index") {
                    Some(value) => u64_value(value, "object_args.index")? as usize,
                    None => return Err("each object_args entry needs an 'index'".to_string()),
                };
                let class = match item.get("class").and_then(Value::as_str) {
                    Some(value) if !value.trim().is_empty() => value.to_string(),
                    _ => return Err("each object_args entry needs a 'class' name".to_string()),
                };
                list.push((index, class));
            }
            list
        }
        Some(_) => {
            return Err(
                "object_args is [{\"index\": 1, \"class\": \"android/content/Context\"}]"
                    .to_string(),
            )
        }
    };
    let java_env = match args.get("java_env") {
        None | Some(Value::Null) => None,
        Some(Value::Object(object)) => {
            let package_name = object
                .get("package_name")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .ok_or("java_env needs a 'package_name' read from the APK's manifest")?;
            let code_path = object
                .get("code_path")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .ok_or("java_env needs a 'code_path' (where the base APK sits on the device)")?;
            Some(JavaEnv {
                package_name: package_name.to_string(),
                code_path: code_path.to_string(),
            })
        }
        Some(_) => {
            return Err(
                "java_env is {\"package_name\": \"com.example.app\", \"code_path\": \"/data/app/.../base.apk\"}"
                    .to_string(),
            )
        }
    };
    let options = EmulationOptions {
        args: register_args,
        string_args,
        object_args,
        java_env,
        stack_string: optional_string(args, "stack_string"),
        input_buffer: optional_bytes(args, "input_bytes")?,
        output_len,
        output_from,
        max_instructions: optional_u64(
            args,
            "max_instructions",
            emulator::DEFAULT_MAX_INSTRUCTIONS,
        )?,
        timeout_ms: optional_u64(args, "timeout_ms", emulator::DEFAULT_TIMEOUT_MS)?,
        capture_writes: optional_bool(args, "capture_writes", true),
        construct_this: optional_bool(args, "construct_this", false),
        synthetic_this: optional_bool(args, "synthetic_this", false),
        synthetic_args: false,
        stop_at: match args.get("stop_at") {
            None | Some(Value::Null) => None,
            _ => Some(address_arg(args, "stop_at")?),
        },
        jni: optional_string(args, "jni").filter(|s| !s.trim().is_empty()),
        setup: match args.get("setup") {
            None | Some(Value::Null) => None,
            Some(Value::Object(map)) => Some(emulator::SetupCall {
                address: match map.get("address") {
                    Some(value) => u64_value(value, "setup.address")?,
                    None => return Err("setup needs an 'address'".to_string()),
                },
                args: match map.get("args") {
                    None | Some(Value::Null) => Vec::new(),
                    Some(value) => u64_values(value, "setup.args")?,
                },
            }),
            Some(value) => Some(emulator::SetupCall {
                address: u64_value(value, "setup")?,
                args: Vec::new(),
            }),
        },
    };

    let ctx = host.context(&path)?;
    let address = match (address, &symbol) {
        (Some(address), _) => address,
        (None, Some(name)) => ctx
            .syms_map
            .values()
            .find(|sym| sym.sym == *name)
            .map(|sym| sym.value)
            .ok_or_else(|| {
                format!("no symbol named '{name}' in {path}; use list_symbols or an address")
            })?,
        (None, None) => unreachable!("checked above"),
    };
    reject_undefined_import(ctx, address)?;

    let run = emulator::emulate_function(&ctx.raw[..], address, &options)?;
    let mut warnings: Vec<String> = Vec::new();
    if run.stop_reason == "instruction_limit" {
        warnings.push(format!(
            "stopped at the instruction budget ({}); the result is partial, raise max_instructions if the function is longer",
            options.max_instructions
        ));
    }
    if let Some(fault) = &run.fault {
        warnings.push(format!(
            "the function {} unmapped memory at {:#x}; the image would need a mapped buffer there to continue",
            fault.access, fault.address
        ));
    }
    if let Some(hint) =
        run.null_argument_hint(!options.args.is_empty() || options.stack_string.is_some())
    {
        warnings.push(hint);
    }
    if run.skipped_relocations > 0 {
        warnings.push(format!(
            "{} left unresolved (unsupported type or outside the image); calls through them may fault",
            crate::plural(
                run.skipped_relocations,
                "dynamic relocation",
                "dynamic relocations"
            )
        ));
    }
    if let Some(note) = &run.construct_note {
        warnings.push(note.clone());
    }
    if let Some(note) = &run.setup_note {
        warnings.push(note.clone());
    }
    if let Some(note) = &run.lock_note {
        warnings.push(note.clone());
    }
    for note in &run.stub_notes {
        warnings.push(note.clone());
    }
    if run.imports_called.is_empty() && run.stub_imports > 0 {
        warnings.push(format!(
            "{} prepared but none were called",
            crate::plural(run.stub_imports as u64, "import stub", "import stubs")
        ));
    }

    let mut output_hex = run
        .output
        .as_ref()
        .map(|bytes| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
    let mut output_text = run.output.as_ref().map(|bytes| {
        String::from_utf8_lossy(bytes)
            .trim_end_matches('\0')
            .to_string()
    });
    let mut file_note = json!({});
    if let Some(target) = &output_out {
        let bytes = run.output.as_deref().ok_or_else(|| {
            format!(
                "nothing was read back from {}, so {target} was not written; that address is not mapped after the run — use an address 'writes' reports, or a mapped image offset",
                run.output_address.map(hex).unwrap_or_else(|| "the requested address".to_string())
            )
        })?;
        let written = write_output(target, "output.bin", bytes)?;
        let sha256 = {
            use sha2::{Digest, Sha256};
            format!("{:x}", Sha256::digest(bytes))
        };
        file_note = json!({
            "output_file": written,
            "output_bytes": bytes.len(),
            "output_sha256": sha256,
        });
        output_hex = None;
        output_text = None;
    }

    let mut reply = json!({
        "path": ctx.path,
        "function": hex(run.function),
        "symbol": symbol,
        "returned": run.returned,
        "stop_reason": run.stop_reason,
        "return_value": run.return_value,
        "return_value_hex": hex(run.return_value),
        "return_string": run.return_string,
        "return_jstring": run.return_jstring,
        "arg_registers": run.arg_registers.iter().map(|v| hex(*v)).collect::<Vec<_>>(),
        "stack_pointer": hex(run.stack_pointer),
        "imports_called": run
            .imports_called
            .iter()
            .map(|(name, calls)| json!({"name": name, "calls": calls}))
            .collect::<Vec<_>>(),
        "syscalls": run
            .syscalls
            .iter()
            .map(|(name, calls)| json!({"name": name, "calls": calls}))
            .collect::<Vec<_>>(),
        "writes": run
            .writes
            .iter()
            .map(|(addr, end)| json!({"address": hex(*addr), "size": end - addr}))
            .collect::<Vec<_>>(),
        "write_bytes": run.write_bytes,
        "trace": run
            .trace
            .iter()
            .map(|step| json!({
                "address": hex(step.address),
                "symbol": step.symbol,
                "kind": step.kind,
                "count": step.count,
            }))
            .collect::<Vec<_>>(),
        "trace_dropped": run.trace_dropped,
        "strings": run.strings,
        "buffer_address": run.buffer_address.map(hex),
        "output_address": run.output_address.map(hex),
        "output": output_hex,
        "output_text": output_text,
        "output_len": run.output.as_ref().map(Vec::len),
        "fault": run.fault.as_ref().map(|f| json!({"access": f.access, "address": hex(f.address)})),
        "skipped_relocations": run.skipped_relocations,
        "stub_imports": run.stub_imports,
        "constructed": run.constructed.map(hex),
        "setup_note": run.setup_note,
        "jni": run.jni.as_ref().map(|jni| {
            json!({
                "table": jni.table,
                "live_vm": jni.live_vm,
                "served": jni
                    .served
                    .iter()
                    .map(|(name, calls)| json!({"name": name, "calls": calls}))
                    .collect::<Vec<_>>(),
                "refused": jni.refused,
            })
        }),
        "registered_natives": run
            .registered_natives
            .iter()
            .map(|native| json!({
                "name": native.name,
                "signature": native.signature,
                "address": hex(native.address),
            }))
            .collect::<Vec<_>>(),
        "warnings": warnings,
        "summary": run.summary(),
    });
    if let (Some(map), Some(extra)) = (reply.as_object_mut(), file_note.as_object()) {
        for (key, value) in extra {
            map.insert(key.clone(), value.clone());
        }
    }
    Ok(reply.to_string())
}

/// Static path to a crash offset: function, block and the branch decisions on
/// the shortest entry-to-target path.
fn tool_path_to_offset(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let ctx = host.context(&path)?;
    let found = crate::xref::path_to_offset(ctx, address);
    if let Some(error) = &found.error {
        return Err(error.clone());
    }
    serde_json::to_string(&found).map_err(|e| format!("Failed to encode path: {}", e))
}

fn tool_elf_info(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx = host.context(&path)?;
    let info = ctx.get_info()?;
    let segments: Vec<Value> = info
        .segments
        .iter()
        .map(|s| {
            json!({
                "type": s.p_type,
                "flags": s.flags,
                "vaddr": hex(s.vaddr),
                "offset": hex(s.offset),
                "filesz": s.filesz,
                "memsz": s.memsz,
            })
        })
        .collect();
    let sections: Vec<Value> = info
        .sections
        .iter()
        .map(|s| {
            json!({
                "name": s.name,
                "type": s.sh_type,
                "flags": s.flags,
                "vaddr": hex(s.vaddr),
                "offset": hex(s.offset),
                "size": s.size,
            })
        })
        .collect();
    Ok(json!({
        "path": ctx.path,
        "e_machine": info.e_machine,
        "arch": arch_name(info.e_machine),
        "is_64": info.is_64,
        "entry": hex(info.entry),
        "soname": info.soname,
        "interpreter": info.interpreter,
        "libraries": info.libraries,
        "symbol_count": info.syms.len(),
        "segment_count": segments.len(),
        "segments": segments,
        "sections": sections,
    })
    .to_string())
}

fn tool_list_symbols(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let filter = optional_string(args, "filter").map(|f| f.to_lowercase());
    let limit = optional_usize(args, "limit", 200)?.min(5000);
    let offset = optional_usize(args, "offset", 0)?;
    let ctx = host.context(&path)?;
    let info = ctx.get_info()?;

    let mut matched = 0usize;
    let mut symbols = Vec::new();
    for sym in &info.syms {
        if let Some(needle) = &filter {
            if !symbol_matches(sym, needle) {
                continue;
            }
        }
        matched += 1;
        if matched <= offset || symbols.len() >= limit {
            continue;
        }
        symbols.push(json!({
            "name": sym.sym,
            "demangled": sym.demangled,
            "address": hex(sym.value),
            "size": sym.size,
            "thumb": sym.thumb,
            "jni_class": sym.jni_class,
            "jni_method": sym.jni_method,
            // Undefined import: its address is filled in by the dynamic
            // linker at load time, so 0x0 is a placeholder, not code.
            "defined": sym.value != 0,
        }));
    }
    Ok(json!({
        "total_matched": matched,
        "offset": offset,
        "returned": symbols.len(),
        "symbols": symbols,
    })
    .to_string())
}

fn symbol_matches(sym: &SymsDTO, needle: &str) -> bool {
    sym.sym.to_lowercase().contains(needle)
        || sym
            .demangled
            .as_ref()
            .is_some_and(|d| d.to_lowercase().contains(needle))
}

/// Mirrors the JNI disassembly path (jni_bridge.rs `handle_disasm`): the same
/// address normalization, function clamping and symbol/string resolution, so an
/// agent sees byte-identical output to the app.
fn disassemble_at(
    ctx: &ElfContext,
    address: u64,
    size: u64,
    thumb: bool,
) -> Result<CodeIns, String> {
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    let vaddr = if e_machine == 40 {
        address & !1
    } else {
        address
    };
    let offset = ctx
        .vaddr_to_offset(vaddr)
        .ok_or_else(|| format!("{} is not mapped in any program segment", hex(vaddr)))?;
    let offset = usize::try_from(offset).map_err(|_| "file offset is too large")?;
    if offset >= ctx.raw.len() {
        return Err(format!("{} points past the end of the file", hex(vaddr)));
    }
    let code_slice = &ctx.raw[offset..];
    let fn_range = crate::decompiler::find_function_range(ctx, vaddr);
    let is_thumb = if e_machine == 40 {
        thumb || (address & 1) != 0 || fn_range.thumb
    } else {
        false
    };
    let max_available = (ctx.raw.len() - offset) as u64;
    let requested = if size > 0 { size } else { 256 };
    let fn_remaining = if fn_range.size > 0 {
        fn_range
            .start
            .saturating_add(fn_range.size)
            .saturating_sub(vaddr)
            .max(4)
    } else {
        requested
    };
    let clamped = requested.min(fn_remaining).min(max_available);
    let is_jni = ctx.syms_map.get(&vaddr).is_some_and(|s| {
        s.sym.starts_with("Java_") || s.sym == "JNI_OnLoad" || s.jni_method.is_some()
    });
    let resolver = |v: u64| {
        if (v & 0x8000_0000_0000_0000) != 0 {
            return crate::dart::resolve_dart_thread_offset(ctx, v & 0x7fff_ffff_ffff_ffff);
        }
        if let Some(sym) = ctx.syms_map.get(&v) {
            return Some(sym.demangled.clone().unwrap_or_else(|| sym.sym.clone()));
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
    crate::disasm::disassemble_with_resolver_and_dart(
        code_slice,
        vaddr,
        clamped,
        e_machine,
        is_thumb,
        Some(&resolver),
        is_jni,
        is_dart,
    )
}

/// A symbol at address 0 is an undefined import: the dynamic linker resolves
/// its address at load time, so the binary holds no code at 0x0 to disassemble
/// or emulate. 0x0 without a symbol points at the ELF headers, which is just
/// as wrong; both refuse with the same explanation.
fn reject_undefined_import(ctx: &ElfContext, address: u64) -> Result<(), String> {
    if address != 0 {
        return Ok(());
    }
    match ctx.syms_map.get(&0) {
        Some(sym) => Err(format!(
            "'{}' is an undefined import at 0x0; the dynamic linker fills its address at load time, so this binary has no code of its own to disassemble or emulate (call the PLT stub instead, see list_imports/resolve_plt)",
            sym.sym
        )),
        None => Err(
            "0x0 is not code (the ELF headers live there); undefined imports report 0x0 because their address is filled in by the dynamic linker at load time"
                .to_string(),
        ),
    }
}

fn tool_disassemble(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let size = optional_u64(args, "size", 128)?;
    let thumb = optional_bool(args, "thumb", false);
    let ctx = host.context(&path)?;
    reject_undefined_import(ctx, address)?;
    let code = disassemble_at(ctx, address, size, thumb)?;
    let instructions: Vec<Value> = code
        .data
        .iter()
        .map(|i| {
            json!({
                "address": hex(i.address),
                "bytes": i.bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                "mnemonic": i.mnemonic,
                "op_str": i.op_str,
                "comment": i.comment,
            })
        })
        .collect();
    Ok(json!({
        "address": hex(address),
        "count": instructions.len(),
        "instructions": instructions,
    })
    .to_string())
}

fn tool_decompile(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let style = optional_string(args, "style").unwrap_or_else(|| "structured".to_string());
    let ctx = host.context(&path)?;
    reject_undefined_import(ctx, address)?;
    let text = match style.as_str() {
        "structured" | "c" => crate::decompiler::decompile_to_c_structured(ctx, address),
        "linear" => crate::decompiler::decompile_to_c(ctx, address),
        "disassembly" | "asm" => crate::decompiler::generate_disassembly_text(ctx, address),
        "flowchart" => crate::decompiler::generate_flowchart_text(ctx, address),
        other => {
            return Err(format!(
                "unknown style '{other}': use structured, linear, disassembly or flowchart"
            ))
        }
    };
    if let Some(message) = decompile_failure(&text) {
        return Err(message);
    }
    let range = crate::decompiler::find_function_range(ctx, address);
    Ok(format!(
        "{}\n{}",
        crate::decompiler::codegen::c_comment(&format!(
            "{} @ {} (size {})",
            range.name,
            hex(range.start),
            range.size
        )),
        text
    ))
}

fn decompile_failure(text: &str) -> Option<String> {
    let first = text.lines().next()?.trim();
    for prefix in ["/* Decompilation error: ", "/* Error: "] {
        if let Some(rest) = first.strip_prefix(prefix) {
            if let Some(message) = rest.strip_suffix(" */") {
                return Some(message.to_string());
            }
        }
    }
    first.strip_prefix("; Error: ").map(str::to_string)
}

fn tool_xrefs(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let ctx = host.context(&path)?;
    let refs: Vec<Value> = crate::xref::find_callers_to(ctx, address)
        .iter()
        .map(xref_json)
        .collect();
    Ok(json!({
        "target_address": hex(address),
        "count": refs.len(),
        "refs": refs,
    })
    .to_string())
}

fn xref_json(item: &crate::xref::XRefItem) -> Value {
    json!({
        "from": hex(item.from_address),
        "to": hex(item.to_address),
        "kind": item.kind,
        "instruction": item.instruction,
        "caller_function": item.caller_func,
    })
}

fn tool_call_hierarchy(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let ctx = host.context(&path)?;
    let hierarchy = crate::xref::get_hierarchy(ctx, address);
    let callers: Vec<Value> = hierarchy.callers.iter().map(xref_json).collect();
    let callees: Vec<Value> = hierarchy
        .callees
        .iter()
        .map(|c| {
            json!({
                "name": c.target_name,
                "address": hex(c.target_address),
                "instruction": c.instruction,
                "call_count": c.call_count,
            })
        })
        .collect();
    Ok(json!({
        "function_name": hierarchy.function_name,
        "function_address": hex(hierarchy.function_address),
        "callers": callers,
        "callees": callees,
    })
    .to_string())
}

fn tool_trace_value(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let target = args
        .get("target")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing string argument 'target'".to_string())?;
    let ctx = host.context(&path)?;
    reject_undefined_import(ctx, address)?;
    let report = crate::dataflow::trace_value(ctx, address, target);
    if let Some(error) = report.error.as_ref() {
        return Err(error.clone());
    }
    let steps: Vec<Value> = report
        .steps
        .iter()
        .map(|s| {
            json!({
                "address": hex(s.address),
                "role": s.role,
                "instruction": s.instruction,
                "note": s.note,
            })
        })
        .collect();
    Ok(json!({
        "function_name": report.function_name,
        "function_address": hex(report.function_address),
        "target": report.target,
        "origin": report.origin,
        "registers": report.registers,
        "steps": steps,
    })
    .to_string())
}

fn tool_security_scan(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx = host.context(&path)?;
    serde_json::to_string(&crate::scanner::scan_security(ctx))
        .map_err(|e| format!("could not serialize the scan report: {e}"))
}

fn tool_entropy(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx = host.context(&path)?;
    serde_json::to_string(&crate::scanner::calculate_entropy_report(ctx))
        .map_err(|e| format!("could not serialize the entropy report: {e}"))
}

fn tool_strings(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let filter = optional_string(args, "filter").map(|f| f.to_lowercase());
    let section_filter = optional_string(args, "section");
    let filter_noise = args
        .get("filter_noise")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let min_length = optional_usize(args, "min_length", 4)?;
    let limit = optional_usize(args, "limit", 200)?.min(5000);
    let ctx = host.context(&path)?;
    let section_range: Option<(u64, u64)> = section_filter.as_deref().and_then(|sec_name| {
        use object::{Object, ObjectSection};
        let obj = object::File::parse(&*ctx.raw).ok()?;
        obj.sections()
            .find(|s| s.name().ok() == Some(sec_name))
            .map(|s| (s.address(), s.address().saturating_add(s.size())))
    });
    let data = ctx.extract_strings()?;

    let mut matched = 0usize;
    let mut strings = Vec::new();
    for item in &data.data {
        if item.string.chars().count() < min_length {
            continue;
        }
        if section_range.is_some_and(|(start, end)| item.vaddr < start || item.vaddr >= end) {
            continue;
        }
        if filter_noise
            && item.string.len() >= 20
            && !item.string.contains(' ')
            && item.string.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'.' | b'_' | b'-')
            })
        {
            continue;
        }
        if let Some(needle) = &filter {
            if !item.string.to_lowercase().contains(needle) {
                continue;
            }
        }
        matched += 1;
        if strings.len() >= limit {
            continue;
        }
        strings.push(json!({
            "address": hex(item.vaddr),
            "offset": hex(item.paddr),
            "size": item.size,
            "string": item.string,
        }));
    }
    Ok(json!({
        "total_matched": matched,
        "returned": strings.len(),
        "strings": strings,
    })
    .to_string())
}

fn tool_discover_functions(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let max_scanned = optional_u64(
        args,
        "max_scanned_bytes",
        crate::discovery::MAX_SCANNED_BYTES,
    )?;
    let limit = optional_usize(args, "limit", 200)?.min(5000);
    let ctx = host.context(&path)?;
    let report = crate::discovery::discover(ctx, max_scanned);
    let functions: Vec<Value> = report
        .functions
        .iter()
        .take(limit)
        .map(|f| {
            json!({
                "name": f.name,
                "address": hex(f.address),
                "size": f.size,
                "thumb": f.thumb,
            })
        })
        .collect();
    let imports: Vec<Value> = report
        .plt_imports
        .iter()
        .take(limit)
        .map(|(address, name)| json!({"stub": hex(*address), "name": name}))
        .collect();
    let vtables: Vec<Value> = report
        .vtables
        .iter()
        .take(limit)
        .map(|(address, name)| json!({"address": hex(*address), "class": name}))
        .collect();
    Ok(json!({
        "added": report.added,
        "known": report.known,
        "scanned_bytes": report.scanned_bytes,
        "truncated": report.truncated,
        "function_count": report.functions.len(),
        "fde_count": report.fde_sizes.len(),
        "string_ref_count": report.string_refs.len(),
        "functions": functions,
        "plt_imports": imports,
        "vtables": vtables,
    })
    .to_string())
}

fn tool_list_plugins(args: &Value) -> Result<String, String> {
    let dir = match optional_string(args, "dir") {
        Some(_) => std::path::PathBuf::from(dir_arg(args, "dir")?),
        None => default_plugins_dir()?,
    };
    let mut entries: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
        .map_err(|e| format!("cannot read plugins directory {}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    entries.sort();

    let mut plugins = Vec::new();
    for path in &entries {
        match std::fs::read_to_string(path) {
            Ok(text) => match serde_json::from_str::<crate::plugins::PluginManifest>(&text) {
                Ok(manifest) => plugins.push(json!({
                    "id": manifest.id,
                    "name": manifest.name,
                    "version": manifest.version,
                    "description": manifest.description,
                    "rule_count": manifest.rules.len(),
                    "has_script": manifest.script.is_some(),
                    "file": path.display().to_string(),
                })),
                Err(e) => plugins.push(json!({
                    "file": path.display().to_string(),
                    "error": e.to_string(),
                })),
            },
            Err(e) => plugins.push(json!({
                "file": path.display().to_string(),
                "error": e.to_string(),
            })),
        }
    }
    Ok(json!({
        "dir": dir.display().to_string(),
        "count": entries.len(),
        "plugins": plugins,
    })
    .to_string())
}

/// The manifests ship as Android assets, so the server looks for the app tree
/// when no explicit directory is given.
fn default_plugins_dir() -> Result<std::path::PathBuf, String> {
    if let Ok(dir) = std::env::var("ELFTRACE_PLUGINS_DIR") {
        return Ok(absolute(std::path::PathBuf::from(dir)));
    }
    const CANDIDATES: [&str; 4] = [
        "app/src/main/assets/plugins",
        "../app/src/main/assets/plugins",
        "assets/plugins",
        "plugins",
    ];
    if let Some(path) = CANDIDATES
        .iter()
        .map(std::path::PathBuf::from)
        .find(|path| path.is_dir())
    {
        return Ok(absolute(path));
    }
    // The standalone binary runs from target/<profile>, where none of the
    // relative candidates exist; walk up to the repository root.
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors().skip(1).take(5) {
            let path = ancestor.join("app/src/main/assets/plugins");
            if path.is_dir() {
                return Ok(absolute(path));
            }
        }
    }
    Err("no plugins directory found; pass 'dir' or set ELFTRACE_PLUGINS_DIR".to_string())
}

fn absolute(path: std::path::PathBuf) -> std::path::PathBuf {
    std::fs::canonicalize(&path).unwrap_or(path)
}

/// Resolve a manifest by the id or name `list_plugins` reports.
fn plugin_manifest_by_id(key: &str) -> Result<String, String> {
    let dir = default_plugins_dir()?;
    let mut paths: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
        .map_err(|e| format!("cannot read plugins directory {}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    paths.sort();
    let mut known = Vec::new();
    for path in paths {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_str::<crate::plugins::PluginManifest>(&text) else {
            continue;
        };
        if manifest.id == key || manifest.name == key {
            return Ok(text);
        }
        known.push(manifest.id);
    }
    Err(format!(
        "no plugin with id or name '{key}'; known ids: {}",
        known.join(", ")
    ))
}

/// An APK image backed by an `mmap` (or an owned empty buffer for a zero-byte
/// file, which `mmap` refuses). The mapping stays alive as long as the value.
enum PackageBytes {
    Mapped(memmap2::Mmap),
    Owned(Vec<u8>),
}

impl std::ops::Deref for PackageBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            PackageBytes::Mapped(map) => map,
            PackageBytes::Owned(bytes) => bytes,
        }
    }
}

/// Map the APK read-only instead of copying it into the Rust heap. Large
/// packages are only paged in as tools scan them, and the mapping is released
/// when the tool returns.
fn read_package_bytes(path: &str, args: &Value) -> Result<PackageBytes, String> {
    let path = file_arg(args).map(|_| path.to_string())?;
    let file = std::fs::File::open(&path).map_err(|e| format!("cannot read '{path}': {e}"))?;
    let len = file
        .metadata()
        .map_err(|e| format!("cannot read '{path}': {e}"))?
        .len();
    if len == 0 {
        return Ok(PackageBytes::Owned(Vec::new()));
    }
    // Safety: the file is opened read-only and only read from the mapping.
    let map = unsafe { memmap2::MmapOptions::new().map(&file) }
        .map_err(|e| format!("cannot map '{path}': {e}"))?;
    Ok(PackageBytes::Mapped(map))
}

fn read_package(path: &str, args: &Value) -> Result<(crate::apk::Package, PackageBytes), String> {
    let path = file_arg(args).map(|_| path.to_string())?;
    let bytes = read_package_bytes(&path, args)?;
    let package = crate::apk::open(&path, &bytes)?;
    Ok((package, bytes))
}

fn tool_apk_list(_host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let (package, _) = read_package(&path, args)?;
    let kind = optional_string(args, "kind").filter(|k| !k.is_empty());
    let entries: Vec<&crate::apk::Entry> = package
        .entries
        .iter()
        .filter(|entry| kind.as_deref().map(|k| entry.kind == k).unwrap_or(true))
        .collect();
    let shown: Vec<&crate::apk::Entry> = entries.iter().take(500).copied().collect();
    Ok(json!({
        "path": package.path,
        "libraries": package.libraries,
        "dex_files": package.dex_files,
        "abis": package.abis,
        "returned": shown.len(),
        "entries": shown,
    })
    .to_string())
}

fn tool_apk_extract(_host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let (package, bytes) = read_package(&path, args)?;
    let name = optional_string(args, "entry").filter(|n| !n.is_empty());
    let abi = optional_string(args, "abi").filter(|a| !a.is_empty());
    let entry = crate::apk::pick_library(&package, abi.as_deref(), name.as_deref())
        .ok_or_else(|| {
            if let Some(name) = name {
                format!("no member named '{name}' in {path}")
            } else {
                "no native library in this package; pass 'entry' to take a classes.dex".to_string()
            }
        })?
        .clone();
    let data = crate::apk::extract(&bytes, &entry)?;
    let base = entry
        .name
        .rsplit('/')
        .next()
        .unwrap_or("extracted.so")
        .to_string();
    let out_name = optional_string(args, "out")
        .map(|out| out.trim().to_string())
        .filter(|out| !out.is_empty())
        .unwrap_or_else(|| base.clone());
    let written = write_output(&out_name, &base, &data)?;
    Ok(json!({
        "output": written,
        "entry": entry.name,
        "kind": entry.kind,
        "bytes": data.len(),
    })
    .to_string())
}

fn tool_apk_info(_host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let bytes = read_package_bytes(&path, args)?;
    let mut summary = crate::apk::summarize(&path, &bytes)?;
    if !optional_bool(args, "libraries", true) {
        summary.libraries.clear();
    }
    serde_json::to_string(&summary).map_err(|e| e.to_string())
}

fn tool_apk_native_links(_host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let bytes = read_package_bytes(&path, args)?;
    let filter = optional_string(args, "filter");
    let missing_only = optional_bool(args, "missing_only", false);
    let limit = optional_usize(args, "limit", 500)?.min(5000);
    let value = crate::link::report_json(&bytes, filter.as_deref(), missing_only, limit)?;
    serde_json::to_string(&value).map_err(|e| e.to_string())
}

/// Cross-layer string reference: the string literals an APK's DEX files carry
/// that its native libraries also hold, with the libraries that hold them.
///
/// A `native` entry is one library, named by its file name; `via` says whether
/// the library carries the literal verbatim (`exact`) or only shares a prefix
/// with it (`prefix`). That is a containment test on text, not data flow.
fn tool_cross_strings(_host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let (package, bytes) = read_package(&path, args)?;
    let search = optional_string(args, "filter");
    let kinds = string_list(args, "kinds")?;
    let limit = optional_usize(args, "limit", 200)?.min(2000);

    let dex = crate::cross::dex_strings(&package, &bytes);
    let mut native: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        std::collections::BTreeMap::new();
    for entry in package.entries.iter().filter(|e| e.kind == "native") {
        let Ok(data) = crate::apk::extract(&bytes, entry) else {
            continue;
        };
        let strings = crate::cross::native_strings(&data);
        if strings.is_empty() {
            continue;
        }
        let short = entry
            .name
            .rsplit('/')
            .next()
            .unwrap_or(&entry.name)
            .to_string();
        native.insert(short, strings);
    }

    // An empty shape list is "no filter", not "match nothing".
    let kinds = (!kinds.is_empty()).then_some(kinds.as_slice());
    let report = crate::cross::compare(&dex, &native, search.as_deref(), kinds, limit);
    serde_json::to_string(&report).map_err(|e| e.to_string())
}

fn tool_apk_resources(_host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let (package, bytes) = read_package(&path, args)?;
    let table = crate::apk::resource_table(&package, &bytes)?;
    let search = optional_string(args, "filter");
    let type_filter = optional_string(args, "type");
    let limit = optional_usize(args, "limit", 200)?.min(2000);
    let counts = table.type_counts();

    let mut error = None;
    let rows: Vec<serde_json::Value> = match optional_string(args, "id") {
        Some(text) => {
            let id = parse_resource_id(&text)?;
            match table.name_of(id) {
                Some(name) => vec![serde_json::json!({
                    "id": format!("0x{id:08x}"),
                    "package": name.package,
                    "type": name.type_name,
                    "name": name.name,
                    "value": table.get(id),
                })],
                None => {
                    error = Some(format!(
                        "no resource with id 0x{id:08x} is named in this table"
                    ));
                    Vec::new()
                }
            }
        }
        None => table
            .list(search.as_deref(), type_filter.as_deref(), limit)
            .into_iter()
            .map(|resource| {
                serde_json::json!({
                    "id": format!("0x{:08x}", resource.id),
                    "package": resource.package,
                    "type": resource.type_name,
                    "name": resource.name,
                    "value": resource.value,
                })
            })
            .collect(),
    };

    let value = serde_json::json!({
        "path": path,
        "total": table.entry_count(),
        "named": counts.values().sum::<usize>(),
        "types": counts,
        "returned": rows.len(),
        "resources": rows,
        "error": error,
    });
    serde_json::to_string(&value).map_err(|e| e.to_string())
}

/// One triage row per APK in a folder.
fn tool_apk_batch(_host: &mut Host, args: &Value) -> Result<String, String> {
    let directory = dir_arg(args, "directory")?;
    let recursive = optional_bool(args, "recursive", false);
    let filter = optional_string(args, "filter").filter(|text| !text.is_empty());
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .map(|value| value as usize)
        .unwrap_or(50);
    let batch = crate::batch::scan(&directory, recursive, filter.as_deref(), limit)?;
    serde_json::to_string(&batch).map_err(|error| error.to_string())
}

/// The launcher icon's bytes plus where they came from.
fn tool_apk_icon(_host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let (package, bytes) = read_package(&path, args)?;
    let icon = crate::apk::icon(&package, &bytes)?;
    serde_json::to_string(&icon).map_err(|error| error.to_string())
}

/// Declared components with the attributes that decide who can reach them.
/// `concerns` only lists review leads, never a proven vulnerability.
fn tool_apk_components(_host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let (package, bytes) = read_package(&path, args)?;
    let facts = crate::apk::manifest(&package, &bytes)?;
    let kind = optional_string(args, "kind").map(|k| k.trim().to_ascii_lowercase());
    let search = optional_string(args, "filter").map(|f| f.to_ascii_lowercase());
    let exported_only = optional_bool(args, "exported_only", false);
    let limit = optional_usize(args, "limit", 200)?.min(1000);

    let mut matched: Vec<&crate::manifest::Component> = facts
        .components
        .iter()
        .filter(|component| match &kind {
            Some(kind) => component.kind == *kind,
            None => true,
        })
        .filter(|component| match &search {
            Some(text) => {
                component.name.to_ascii_lowercase().contains(text)
                    || component
                        .deep_links
                        .iter()
                        .any(|link| link.to_ascii_lowercase().contains(text))
                    || component
                        .authorities
                        .iter()
                        .any(|a| a.to_ascii_lowercase().contains(text))
            }
            None => true,
        })
        .filter(|component| !exported_only || component.effective_exported)
        .collect();

    let total = matched.len();
    matched.truncate(limit);
    let rows: Vec<serde_json::Value> = matched
        .iter()
        .map(|component| serde_json::to_value(component).unwrap_or(serde_json::Value::Null))
        .collect();

    let value = serde_json::json!({
        "path": path,
        "package": facts.package,
        "total": total,
        "returned": rows.len(),
        "truncated": rows.len() < total,
        "surface": facts.surface,
        "components": rows,
    });
    serde_json::to_string(&value).map_err(|e| e.to_string())
}

/// A resource id as `0x7f010000` (hex) or `2130903040` (decimal).
fn parse_resource_id(text: &str) -> Result<u32, String> {
    let trimmed = text.trim();
    let parsed = match trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        Some(hex) => u32::from_str_radix(hex, 16),
        None => trimmed.parse::<u32>(),
    };
    parsed.map_err(|_| format!("'{text}' is not a resource id: use 0x7f010000 or a decimal id"))
}

fn tool_triage_constant(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let symbol = optional_string(args, "symbol").filter(|s| !s.trim().is_empty());
    let address = match args.get("address") {
        None | Some(Value::Null) => None,
        _ => Some(address_arg(args, "address")?),
    };
    if address.is_none() && symbol.is_none() {
        return Err("give 'address' (e.g. 0x1a2b) or 'symbol' (a function name)".to_string());
    }
    let samples = optional_usize(args, "samples", 4)?;
    let base = EmulationOptions {
        max_instructions: emulator::DEFAULT_MAX_INSTRUCTIONS,
        timeout_ms: optional_u64(args, "timeout_ms", emulator::DEFAULT_TIMEOUT_MS)?,
        capture_writes: true,
        ..Default::default()
    };
    let ctx = host.context(&path)?;
    let address = match (address, &symbol) {
        (Some(address), _) => address,
        (None, Some(name)) => ctx
            .syms_map
            .values()
            .find(|sym| sym.sym == *name)
            .map(|sym| sym.value)
            .ok_or_else(|| format!("no symbol named '{name}' in {path}"))?,
        (None, None) => unreachable!("checked above"),
    };
    let triage = crate::triage::probe(&ctx.raw[..], address, samples, &base);
    Ok(json!({
        "path": ctx.path,
        "function": hex(address),
        "symbol": symbol,
        "attempted": triage.attempted,
        "returned": triage.returned,
        "constant_return": triage.constant_return,
        "same_writes": triage.same_writes,
        "same_strings": triage.same_strings,
        "is_constant": triage.is_constant(),
        "return_value": triage.return_value.map(hex),
        "notes": triage.notes,
    })
    .to_string())
}

fn tool_build_signatures(host: &mut Host, args: &Value) -> Result<String, String> {
    let reference = string_arg(args, "reference")?;
    let reference = resolve_path(&reference, "reference")?;
    let limit = optional_usize(args, "limit", 20_000)?.min(crate::signatures::MAX_SIGNATURES);
    let file = {
        let ctx = host.context(&reference)?;
        crate::signatures::build(ctx, limit)?
    };
    let json = crate::signatures::to_json(&file)?;
    let stem = std::path::Path::new(&reference)
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| "signatures".to_string());
    // The same write rule as every other tool: inside the home folder on the
    // app, the path as given on a desktop build with no home folder.
    let out_name = optional_string(args, "out")
        .map(|out| out.trim().to_string())
        .unwrap_or_default();
    let written = write_output(&out_name, &format!("{stem}.sig.json"), json.as_bytes())?;
    Ok(json!({
        "output": written,
        "source": file.source,
        "arch": file.arch,
        "functions": file.functions.len(),
    })
    .to_string())
}

/// Run a FLIRT database over the context and shape the report the tool returns.
fn flirt_report(
    ctx: &mut ElfContext,
    db: &crate::flirt::FlirtDatabase,
    apply: bool,
    all: bool,
    limit: usize,
) -> String {
    let report = crate::flirt::identify_with(ctx, db, apply, all);
    let matches: Vec<Value> = report
        .matches
        .iter()
        .take(limit)
        .map(|m| json!({"address": hex(m.address), "from": m.from, "to": m.to}))
        .collect();
    let mut out = json!({
        "via": "flirt",
        "considered": report.considered,
        "matched": report.matches.len(),
        "renamed": report.renamed,
        "signatures": report.signatures,
        "returned": matches.len(),
        "matches": matches,
    });
    if let Some(note) = &report.note {
        out["note"] = json!(note);
    }
    out.to_string()
}

fn tool_identify_functions(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let apply = args.get("apply").and_then(Value::as_bool).unwrap_or(false);
    let all = args.get("all").and_then(Value::as_bool).unwrap_or(false);
    let limit = optional_usize(args, "limit", 200)?.min(5000);
    let signature_arg = optional_string(args, "signatures")
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let flirt_arg = optional_string(args, "flirt")
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    if signature_arg.is_some() && flirt_arg.is_some() {
        return Err("pass either 'signatures' or 'flirt', not both".to_string());
    }

    // A FLIRT database is tried on its own: it carries its own match rules, so
    // the two sources never mix into one report.
    if let Some(flirt_arg) = flirt_arg {
        let db_path = resolve_path(&flirt_arg, "flirt")?;
        let db = crate::flirt::FlirtDatabase::load_path(&db_path)?;
        let ctx = host.context_mut(&path)?;
        return Ok(flirt_report(ctx, &db, apply, all, limit));
    }

    // No database named: use the shipped one. The app hands the core its
    // directory at startup, so the caller does not have to know the path.
    let Some(signature_arg) = signature_arg else {
        let ctx = host.context_mut(&path)?;
        let e_machine = ctx.get_info().map(|info| info.e_machine).unwrap_or(183);
        return match crate::flirt::load_default(e_machine) {
            Ok(db) => Ok(flirt_report(ctx, &db, apply, all, limit)),
            Err(message) => Err(format!(
                "{message}: pass 'signatures' (a file built by build_signatures) or 'flirt' (a FLIRT .sig/.pat file or a directory of them)"
            )),
        };
    };
    let text = if signature_arg.trim_start().starts_with('{') {
        signature_arg
    } else {
        let path = resolve_path(&signature_arg, "signatures")?;
        std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read signatures '{path}': {e}"))?
    };
    let file = crate::signatures::from_json(&text)?;
    let ctx = host.context_mut(&path)?;
    let report = crate::signatures::identify(ctx, &file, apply);
    let matches: Vec<Value> = report
        .matches
        .iter()
        .take(limit)
        .map(|m| json!({"address": hex(m.address), "from": m.from, "to": m.to}))
        .collect();
    Ok(json!({
        "via": "fingerprint",
        "considered": report.considered,
        "matched": report.matches.len(),
        "renamed": report.renamed,
        "returned": matches.len(),
        "matches": matches,
    })
    .to_string())
}

fn tool_run_plugin(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let plugin = string_arg(args, "plugin")?;
    let manifest = if plugin.trim_start().starts_with('{') {
        plugin
    } else {
        let plugin_path = resolve_path(&plugin, "plugin")?;
        match std::fs::read_to_string(&plugin_path) {
            Ok(text) => text,
            Err(read_error) => {
                let text = plugin_manifest_by_id(&plugin).map_err(|lookup_error| {
                    format!("cannot read plugin '{plugin}': {read_error}; {lookup_error}")
                })?;
                text
            }
        }
    };
    let ctx = host.context(&path)?;
    let report = crate::plugins::run_plugin_json(ctx, &manifest);
    if let Some(error) = serde_json::from_str::<Value>(&report)
        .ok()
        .and_then(|value| {
            value
                .get("error")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
    {
        return Err(error);
    }
    Ok(report)
}

fn tool_read_bytes(host: &mut Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let length = optional_usize(args, "length", 64)?.min(4096);
    let ctx = host.context(&path)?;
    let mapped = ctx
        .vaddr_to_offset(address)
        .ok_or_else(|| format!("{} is not mapped in any program segment", hex(address)))?;
    let offset = usize::try_from(mapped).map_err(|_| "file offset is too large")?;
    // A section header may claim a file range larger than the file holds, so the
    // mapped offset can land past EOF. Slicing then panics; the JNI twin guards
    // this the same way.
    if offset >= ctx.raw.len() {
        return Err(format!("{} points past the end of the file", hex(address)));
    }
    let end = offset.saturating_add(length).min(ctx.raw.len());
    let bytes = &ctx.raw[offset..end];
    let hex_bytes: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let ascii: String = bytes
        .iter()
        .map(|b| {
            if b.is_ascii_graphic() || *b == b' ' {
                *b as char
            } else {
                '.'
            }
        })
        .collect();
    Ok(json!({
        "address": hex(address),
        "file_offset": hex(offset as u64),
        "length": bytes.len(),
        "hex": hex_bytes.join(" "),
        "ascii": ascii,
    })
    .to_string())
}

/// Serve MCP on stdin/stdout: one JSON-RPC message per line, one response line
/// per request. This is the transport desktop clients launch the binary with.
pub fn serve_stdio() -> std::io::Result<()> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    // One buffered reader for the whole session: a reader rebuilt per line would
    // read ahead and then discard the following requests that shared the read.
    let mut reader = std::io::BufReader::new(stdin.lock());
    let mut host = Host::new();
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            return Ok(());
        }
        if let Some(response) = handle_message(&mut host, &line) {
            let mut out = stdout.lock();
            out.write_all(response.as_bytes())?;
            out.write_all(b"\n")?;
            out.flush()?;
        }
    }
}

/// Serve MCP over Streamable HTTP at `http://<addr>/mcp`.
///
/// Stateless: no `Mcp-Session-Id` is issued or required, and each POST is
/// handled on its own. Without a token this must stay bound to loopback; the
/// in-app server passes one unless the user turns auth off, and then may listen
/// on the LAN.
pub fn serve_http(addr: &str) -> std::io::Result<()> {
    serve_http_with_options(addr, None)
}

/// Serve MCP over Streamable HTTP with an optional bearer auth token.
pub fn serve_http_with_options(addr: &str, token: Option<&str>) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    let bound = listener.local_addr()?;
    eprintln!("elftrace-mcp: listening on http://{bound}/mcp");
    serve_http_listener_with_token(listener, token)
}

/// Accept loop split out from [`serve_http`] so tests can bind port 0 and keep
/// the listener that was actually bound.
pub fn serve_http_listener(listener: TcpListener) -> std::io::Result<()> {
    serve_listener(listener, None, None)
}

/// Accept loop with an optional bearer auth token.
pub fn serve_http_listener_with_token(
    listener: TcpListener,
    token: Option<&str>,
) -> std::io::Result<()> {
    let token = token.map(|t| Arc::new(t.to_string()));
    serve_listener(listener, token, None)
}

/// Shared accept loop. `token` turns on bearer auth; `stop` switches the
/// listener to non-blocking and makes the loop exit once the flag is set, which
/// is how the in-app toggle shuts the server down.
fn serve_listener(
    listener: TcpListener,
    token: Option<Arc<String>>,
    stop: Option<Arc<AtomicBool>>,
) -> std::io::Result<()> {
    let bind_addr = listener.local_addr()?;
    let has_token = token
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty());
    if !has_token && !bind_addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to serve an unauthenticated MCP listener outside loopback",
        ));
    }
    if stop.is_some() {
        listener.set_nonblocking(true)?;
    }
    let host = Arc::new(Mutex::new(Host::new()));
    let active_connections = Arc::new(AtomicUsize::new(0));
    loop {
        if let Some(stop) = &stop {
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
        }
        let mut stream = match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                stream
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(_) => continue,
        };
        let host = Arc::clone(&host);
        let token = token.clone();
        let stop = stop.clone();
        if active_connections
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |active| {
                (active < MAX_HTTP_CONNECTIONS).then_some(active + 1)
            })
            .is_err()
        {
            let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
            let _ = write_response(&mut stream, 503, "too many active connections", None);
            continue;
        }
        let active_connections = Arc::clone(&active_connections);
        std::thread::spawn(move || {
            let _connection = ActiveConnection(active_connections);
            if let Err(e) = handle_connection(
                stream,
                &host,
                token.as_ref().map(|t| t.as_str()),
                stop.as_deref(),
            ) {
                eprintln!("elftrace-mcp: connection error: {e}");
            }
        });
    }
}

struct ActiveConnection(Arc<AtomicUsize>);

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct RunningServer {
    url: String,
    stop: Arc<AtomicBool>,
    /// Whether auth is on for this instance.
    auth: bool,
}

static RUNNING: Mutex<Option<RunningServer>> = Mutex::new(None);

/// The file the app currently has open. Tools then work without a `path`, which
/// is how an agent asks about "the binary on screen" instead of guessing where
/// the app put it.
static CURRENT_FILE: Mutex<Option<String>> = Mutex::new(None);

/// The name the user sees for the open file. The cache copy is named by its
/// content hash, which tells a person or an agent nothing about which binary
/// it is.
static CURRENT_NAME: Mutex<Option<String>> = Mutex::new(None);

/// Whether the open file is an ELF or a Hermes bundle, decided once when it
/// opens. `current_file` reports it so an agent picks the right tool set, and so
/// an HBC tool called with no `path` can say why the open ELF is not one.
static CURRENT_KIND: Mutex<Option<&'static str>> = Mutex::new(None);

fn io_error_message(error: &std::io::Error) -> String {
    error
        .to_string()
        .split(" (os error ")
        .next()
        .unwrap_or_default()
        .to_string()
}

/// Record (or clear, with `None`) the file the app has open.
pub fn set_current_file(path: Option<String>) {
    let mut current = match CURRENT_FILE.lock() {
        Ok(current) => current,
        Err(poisoned) => poisoned.into_inner(),
    };
    let path = path.filter(|path| !path.trim().is_empty());
    let kind = path.as_deref().map(|path| {
        if is_hermes_bundle(path) {
            "hermes"
        } else {
            "elf"
        }
    });
    *current = path;
    if current.is_none() {
        set_current_name(None);
    }
    drop(current);
    let mut current_kind = match CURRENT_KIND.lock() {
        Ok(kind) => kind,
        Err(poisoned) => poisoned.into_inner(),
    };
    *current_kind = kind;
}

/// `"elf"` or `"hermes"` for the open file, `None` when nothing is open.
pub fn current_file_kind() -> Option<&'static str> {
    match CURRENT_KIND.lock() {
        Ok(kind) => *kind,
        Err(poisoned) => *poisoned.into_inner(),
    }
}

/// Record (or clear, with `None`) the display name of the open file.
pub fn set_current_name(name: Option<String>) {
    let mut current = match CURRENT_NAME.lock() {
        Ok(current) => current,
        Err(poisoned) => poisoned.into_inner(),
    };
    *current = name.filter(|name| !name.trim().is_empty());
}

/// Record the open file and the name the user sees for it in one call.
pub fn set_current_file_named(path: Option<String>, name: Option<String>) {
    set_current_file(path);
    set_current_name(name);
}

/// Path of the file the app has open, if any.
pub fn current_file() -> Option<String> {
    match CURRENT_FILE.lock() {
        Ok(current) => current.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

/// Display name of `path` when it is the open file. `None` for any other path,
/// so a caller that names a different file keeps getting a name derived from it.
fn open_file_name(path: &str) -> Option<String> {
    let open = current_file();
    let name = match CURRENT_NAME.lock() {
        Ok(current) => current.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    };
    name_for_open(path, open.as_deref(), name.as_deref())
}

/// The name the user sees for `path`, and only when `path` is the open file.
fn name_for_open(path: &str, open: Option<&str>, name: Option<&str>) -> Option<String> {
    if open != Some(path) {
        return None;
    }
    name.filter(|name| !name.trim().is_empty())
        .map(str::to_string)
}

/// The one folder the AI may read and write: the home folder the user picks in
/// the MCP server settings. Everything outside it is denied.
static HOME_DIR: Mutex<Option<String>> = Mutex::new(None);

/// Whether `path` is `dir` or lies below it, compared lexically so `..` cannot
/// climb out and no filesystem access is needed.
fn path_within(path: &str, dir: &str) -> bool {
    fn parts(p: &str) -> Vec<&str> {
        let mut out = Vec::new();
        for part in p.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    out.pop();
                }
                other => out.push(other),
            }
        }
        out
    }
    let dir = parts(dir);
    let path = parts(path);
    !dir.is_empty() && path.len() >= dir.len() && path.starts_with(&dir)
}

/// Record (or clear, with `None`) the home folder.
pub fn set_home_dir(dir: Option<String>) {
    let mut current = match HOME_DIR.lock() {
        Ok(current) => current,
        Err(poisoned) => poisoned.into_inner(),
    };
    *current = dir.filter(|dir| !dir.trim().is_empty());
}

/// The home folder, if the app registered one.
pub fn home_dir() -> Option<String> {
    match HOME_DIR.lock() {
        Ok(current) => current.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

/// Write a tool's output file and return the path. Inside the app every write
/// lands in the MCP home folder, the only tree the AI may write: a bare name
/// goes to its root and a full path must already lie inside it. A desktop build
/// with no home folder writes the path as given.
fn write_output(raw: &str, default_name: &str, bytes: &[u8]) -> Result<String, String> {
    let raw = raw.trim();
    let name = if raw.is_empty() { default_name } else { raw };
    let target = if home_dir().is_some() {
        let path = resolve_path(name, "output")?;
        if let Some(parent) = std::path::Path::new(&path).parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        std::path::PathBuf::from(path)
    } else {
        std::path::PathBuf::from(resolve_path(name, "output")?)
    };
    std::fs::write(&target, bytes).map_err(|e| write_failure(&target, &e))?;
    Ok(target.to_string_lossy().into_owned())
}

/// A failed write: a permission denial names the one grant that fixes it.
fn write_failure(target: &std::path::Path, error: &std::io::Error) -> String {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        return permission_denied(&target.to_string_lossy());
    }
    format!("cannot write {}: {error}", target.display())
}

/// The file name inside `output`. Saves land in the home folder, so only a bare
/// name is accepted here; a full path is resolved and checked against the home
/// folder by the caller.
fn export_name(output: &str) -> Result<String, String> {
    let name = output.trim().replace('\\', "/");
    let valid = !name.is_empty()
        && !name.contains('/')
        && !name.contains('\0')
        && !name.contains("..")
        && name != ".";
    if !valid {
        return Err(format!(
            "'{output}' is not a file name. Pass a name such as 'libfoo_patched.so' \
             (it is saved into the MCP home folder), or an absolute path inside the home folder."
        ));
    }
    Ok(name)
}

/// `<stem>_patched.<ext>` for the file being saved, used when the client does
/// not pick a name.
fn default_output_name(path: &str) -> String {
    let file = std::path::Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "image".to_string());
    match file.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem}_patched.{ext}"),
        _ => format!("{file}_patched"),
    }
}

/// A path the caller wrote out in full. It is honoured only inside the home
/// folder, which is the one tree the AI may write.
fn is_absolute_output(output: &str) -> bool {
    output.starts_with('/')
        || output.starts_with("~/")
        || (output.len() > 2 && output.as_bytes()[1] == b':' && output.as_bytes()[2] == b'\\')
}

/// Start the in-app HTTP server on `addr` and return the client URL
/// (`http://<bound>/mcp`).
///
/// A non-empty `token` requires non-loopback peers to present it as
/// `Authorization: Bearer <token>`, as the bare token in `Authorization`, or as
/// `X-MCP-Token`. Loopback peers are exempt. Empty tokens are accepted only on
/// loopback listeners; `running_auth` reports whether a token is configured.
/// Starting while already running stops the previous instance first.
pub fn start_server(addr: &str, token: &str) -> Result<String, String> {
    // Stop first, then bind. Binding first made a restart on the same port fail
    // with "address in use" while the old accept loop still held the socket,
    // leaving the caller with an error even though the old server was alive.
    // The accept loop notices the stop flag within 50 ms, so retry briefly.
    stop_server();
    let mut listener = None;
    let mut last_err = String::new();
    for _ in 0..10 {
        match TcpListener::bind(addr) {
            Ok(l) => {
                listener = Some(l);
                break;
            }
            Err(e) => {
                last_err = io_error_message(&e);
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        }
    }
    let listener = match listener {
        Some(l) => l,
        None => return Err(format!("cannot bind {addr}: {last_err}")),
    };
    let bound = listener.local_addr().map_err(|e| e.to_string())?;
    if token.trim().is_empty() && !bound.ip().is_loopback() {
        return Err(
            "refusing to start an unauthenticated MCP listener outside loopback".to_string(),
        );
    }
    let url = format!("http://{bound}/mcp");

    let stop = Arc::new(AtomicBool::new(false));
    let token = token.trim();
    let auth = !token.is_empty();
    let token = auth.then(|| Arc::new(token.to_string()));
    let thread_stop = Arc::clone(&stop);
    std::thread::spawn(move || {
        if let Err(e) = serve_listener(listener, token, Some(thread_stop)) {
            eprintln!("elftrace-mcp: server stopped: {e}");
        }
    });

    let mut running = RUNNING.lock().unwrap_or_else(|p| p.into_inner());
    *running = Some(RunningServer {
        url: url.clone(),
        stop,
        auth,
    });
    Ok(url)
}

/// Stop the in-app server if it is running. Returns whether one was running.
pub fn stop_server() -> bool {
    let mut running = RUNNING.lock().unwrap_or_else(|p| p.into_inner());
    match running.take() {
        Some(server) => {
            server.stop.store(true, Ordering::Relaxed);
            true
        }
        None => false,
    }
}

/// URL of the running in-app server, or `None`.
pub fn running_url() -> Option<String> {
    RUNNING
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
        .map(|server| server.url.clone())
}

/// Whether the running server demands a token, or `None` when it is stopped.
pub fn running_auth() -> Option<bool> {
    RUNNING
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
        .map(|server| server.auth)
}

struct HttpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

fn handle_connection(
    mut stream: TcpStream,
    host: &Arc<Mutex<Host>>,
    token: Option<&str>,
    stop: Option<&AtomicBool>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(15)))?;
    let request = match read_http_request(&mut stream)? {
        Some(request) => request,
        None => return Ok(()),
    };

    // DNS-rebinding guard from the MCP spec: a browser-originated request from a
    // foreign origin, or one whose Host names a foreign DNS name, must not
    // reach this server. Loopback clients are token-exempt; non-loopback peers
    // must present the configured token.
    let host_allowed = request.header("host").is_some_and(local_authority);
    let origin = request.header("origin");
    let origin_allowed = host_allowed && origin.is_none_or(origin_is_local);
    let allowed_origin = origin.filter(|_| origin_allowed);

    let peer_ip = stream.peer_addr().ok().map(|addr| addr.ip());
    if requires_token_for_peer(peer_ip, token) {
        let token_spec = token.expect("configured token required for non-loopback peer");
        if !request_has_token(&request, token_spec) {
            return write_response(
                &mut stream,
                401,
                "missing or invalid access token",
                allowed_origin,
            );
        }
    }
    if !origin_allowed {
        return write_response(&mut stream, 403, "origin not allowed", None);
    }

    match (request.method.as_str(), request.path.as_str()) {
        ("POST", "/mcp") | ("POST", "/") => {
            let response = {
                let mut host = host.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                handle_message(&mut host, &request.body)
            };
            match response {
                Some(text) => write_response(&mut stream, 200, &text, allowed_origin),
                None => write_response(&mut stream, 202, "", allowed_origin),
            }
        }
        // The spec's other GET branch: hold the connection open as a server-sent
        // event stream. Clients probe GET before POST and treat 405 as "no
        // connection", so an idle stream is what keeps them talking to us.
        ("GET", "/mcp") | ("GET", "/") => serve_sse_stream(&mut stream, stop, allowed_origin),
        ("DELETE", "/mcp") => write_response(&mut stream, 204, "", allowed_origin),
        ("OPTIONS", _) => write_response(&mut stream, 204, "", allowed_origin),
        _ => write_response(&mut stream, 404, "not found", allowed_origin),
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback(),
        IpAddr::V6(ip) => {
            ip.is_loopback() || ip.to_ipv4().is_some_and(|mapped| mapped.is_loopback())
        }
    }
}

fn requires_token_for_peer(peer_ip: Option<IpAddr>, token: Option<&str>) -> bool {
    token.is_some_and(|value| !value.trim().is_empty()) && !peer_ip.is_some_and(is_loopback_ip)
}

/// Accepts `Authorization: Bearer <token>`, the bare token in `Authorization`
/// (clients whose header field is filled in by hand), and `X-MCP-Token`.
/// Credentials in URLs are deliberately not accepted.
fn request_has_token(request: &HttpRequest, expected: &str) -> bool {
    let presented = request
        .header("authorization")
        .map(|value| {
            let value = value.trim();
            // `get(..7)` instead of `value[..7]`: a client can send a header
            // whose 7th byte splits a multi-byte character, and slicing by a
            // non-boundary index panics the connection thread.
            match value.get(..7) {
                Some(prefix) if prefix.eq_ignore_ascii_case("bearer ") => value[7..].trim(),
                _ => value,
            }
        })
        .or_else(|| request.header("x-mcp-token"))
        .unwrap_or_default()
        .trim();
    // Length-independent comparison so a wrong token leaks no timing signal.
    let (a, b) = (presented.as_bytes(), expected.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn origin_is_local(origin: &str) -> bool {
    let Some((scheme, authority)) = origin.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    local_authority(authority)
}

/// Whether a `Host` header or origin authority names this machine or its
/// private LAN. Parsing is strict: malformed IPv4 such as
/// `192.168.1.5.evil.com` must not be accepted by dropping the non-numeric
/// tail.
fn local_authority(authority: &str) -> bool {
    if authority.is_empty()
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        || authority.contains(['@', '/', '?', '#', '\\'])
    {
        return false;
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return false;
        };
        let port = if tail.is_empty() {
            None
        } else if let Some(port) = tail.strip_prefix(':') {
            Some(port)
        } else {
            return false;
        };
        (host, port)
    } else if let Some((host, port)) = authority.split_once(':') {
        if port.contains(':') {
            return false;
        }
        (host, Some(port))
    } else {
        (authority, None)
    };
    if let Some(port) = port {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    let host = host.to_ascii_lowercase();
    if matches!(host.as_str(), "localhost" | "::1" | "127.0.0.1" | "0.0.0.0") {
        return true;
    }
    // Private LAN ranges: the phone's own Wi-Fi clients (a browser on the same
    // network) send their address as the origin.
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() != 4
        || parts.iter().any(|part| {
            part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit())
        })
    {
        return false;
    }
    let mut octets = [0u8; 4];
    for (slot, part) in octets.iter_mut().zip(parts) {
        match part.parse::<u8>() {
            Ok(value) => *slot = value,
            Err(_) => return false,
        }
    }
    matches!(octets, [10, ..] | [192, 168, ..] | [172, 16..=31, ..])
}

fn read_http_request(stream: &mut TcpStream) -> std::io::Result<Option<HttpRequest>> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buffer) {
            break pos;
        }
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Ok(None);
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > MAX_HTTP_HEADER_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request headers too large",
            ));
        }
    };

    let head = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or("/");
    let path = target
        .split_once('?')
        .map_or(target, |(path, _)| path)
        .to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            Some((key.trim().to_string(), value.trim().to_string()))
        })
        .collect();

    let content_length = headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > MAX_HTTP_BODY {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "request body too large",
        ));
    }

    let mut body = buffer[header_end + 4..].to_vec();
    while body.len() < content_length {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);

    Ok(Some(HttpRequest {
        method,
        path,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    }))
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Holds the connection open as a `text/event-stream`, which is what the MCP
/// spec expects for server-initiated messages. Nothing is queued on it yet, so
/// it carries keep-alive comments only; the point is that a client probing GET
/// sees a live stream instead of a 405.
fn serve_sse_stream(
    stream: &mut TcpStream,
    stop: Option<&AtomicBool>,
    origin: Option<&str>,
) -> std::io::Result<()> {
    let cors = origin
        .map(|origin| format!("Access-Control-Allow-Origin: {origin}\r\nVary: Origin\r\n"))
        .unwrap_or_default();
    let header = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/event-stream\r\n\
         Cache-Control: no-cache\r\n\
         {cors}Connection: close\r\n\r\n"
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(b": stream open\n\n")?;
    stream.flush()?;
    loop {
        if let Some(stop) = stop {
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_secs(2));
        if stream
            .write_all(b": keep-alive\n\n")
            .and_then(|_| stream.flush())
            .is_err()
        {
            return Ok(());
        }
    }
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    body: &str,
    origin: Option<&str>,
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        503 => "Service Unavailable",
        _ => "OK",
    };
    let cors = origin
        .map(|origin| format!("Access-Control-Allow-Origin: {origin}\r\nVary: Origin\r\n"))
        .unwrap_or_default();
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         {cors}Access-Control-Allow-Methods: POST, GET, DELETE, OPTIONS\r\n\
         Access-Control-Allow-Headers: content-type, authorization, x-mcp-token, mcp-session-id, mcp-protocol-version\r\n\
         Access-Control-Expose-Headers: mcp-session-id\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_addresses_in_every_shape_a_model_sends() {
        assert_eq!(parse_u64("0x1000").unwrap(), 0x1000);
        assert_eq!(parse_u64("4096").unwrap(), 4096);
        assert_eq!(parse_u64("0x1_000").unwrap(), 0x1000);
        assert!(parse_u64("not-a-number").is_err());
    }

    #[test]
    fn address_argument_accepts_integer_and_string() {
        let args = json!({"address": 4096});
        assert_eq!(address_arg(&args, "address").unwrap(), 4096);
        let args = json!({"address": "0x1000"});
        assert_eq!(address_arg(&args, "address").unwrap(), 0x1000);
        assert!(address_arg(&json!({}), "address").is_err());
    }

    #[test]
    fn accepts_the_token_with_and_without_the_bearer_prefix() {
        let request = |authorization: &str| HttpRequest {
            method: "POST".into(),
            path: "/mcp".into(),
            headers: vec![("Authorization".into(), authorization.into())],
            body: String::new(),
        };
        assert!(request_has_token(&request("Bearer s3cret"), "s3cret"));
        assert!(request_has_token(&request("bearer s3cret"), "s3cret"));
        // Clients with a hand-typed header field send the bare token.
        assert!(request_has_token(&request("s3cret"), "s3cret"));
        assert!(!request_has_token(&request("Bearer wrong"), "s3cret"));
        assert!(!request_has_token(&request(""), "s3cret"));
        let in_url = HttpRequest {
            method: "POST".into(),
            path: "/mcp".into(),
            headers: Vec::new(),
            body: String::new(),
        };
        assert!(!request_has_token(&in_url, "s3cret"));
    }

    #[test]
    fn token_is_required_only_for_non_loopback_peers() {
        let ip = |value: &str| value.parse::<IpAddr>().unwrap();
        assert!(!requires_token_for_peer(
            Some(ip("127.0.0.1")),
            Some("secret")
        ));
        assert!(!requires_token_for_peer(Some(ip("::1")), Some("secret")));
        assert!(!requires_token_for_peer(
            Some(ip("::ffff:127.0.0.1")),
            Some("secret")
        ));
        assert!(requires_token_for_peer(
            Some(ip("192.168.1.42")),
            Some("secret")
        ));
        assert!(!requires_token_for_peer(Some(ip("192.168.1.42")), None));
        assert!(requires_token_for_peer(None, Some("secret")));
    }

    #[test]
    fn bind_error_message_omits_platform_error_code() {
        let error = std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            "Address already in use (os error 98)",
        );
        let message = io_error_message(&error);
        assert_eq!(message, "Address already in use");
    }

    #[test]
    fn auth_header_with_multibyte_value_does_not_panic() {
        let with_header = |value: &str| HttpRequest {
            method: "POST".into(),
            path: "/mcp".into(),
            headers: vec![("Authorization".into(), value.into())],
            body: String::new(),
        };
        // Byte index 7 splits the fourth 'é' (each is two bytes). Slicing the
        // header at a non-char boundary used to panic the connection thread.
        assert!(!request_has_token(&with_header("ééééé"), "s3cret"));
        assert!(!request_has_token(&with_header("Béarer s3cret"), "s3cret"));
    }

    #[test]
    fn refuses_unauthenticated_non_loopback_listener() {
        let listener = TcpListener::bind("0.0.0.0:0").unwrap();
        let error = serve_http_listener(listener).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn start_server_can_restart_on_the_same_port() {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap().to_string();
        drop(probe);
        assert!(start_server(&addr, "tok").is_ok(), "first start");
        assert!(
            start_server(&addr, "tok").is_ok(),
            "restart on the same port must stop the previous listener first"
        );
        stop_server();
    }

    #[test]
    fn truncates_at_a_char_boundary() {
        let text = "a".repeat(MAX_RESULT_CHARS + 10);
        let cut = truncate_result(&text);
        assert!(cut.len() > MAX_RESULT_CHARS);
        assert!(cut.contains("[truncated:"));
    }

    #[test]
    fn local_and_lan_origins() {
        assert!(origin_is_local("http://localhost:3000"));
        assert!(origin_is_local("http://127.0.0.1"));
        assert!(origin_is_local("http://[::1]:8989"));
        assert!(origin_is_local("http://192.168.1.42:8765"));
        assert!(origin_is_local("http://10.0.0.7"));
        assert!(origin_is_local("http://172.16.5.4:3000"));
        assert!(!origin_is_local("http://172.32.5.4"));
        assert!(!origin_is_local("https://evil.example"));
    }

    #[test]
    fn save_output_names_are_bare_file_names() {
        assert_eq!(export_name("libx.so").unwrap(), "libx.so");
        assert!(export_name("").is_err());
        assert!(export_name("   ").is_err());
        assert!(export_name("../libx.so").is_err());
        assert!(export_name("Download/libx.so").is_err());
        assert!(export_name(".").is_err());
    }

    #[test]
    fn patterns_accept_bytes_nibble_wildcards_and_compact_hex() {
        let pat = parse_pattern("ff 03 ?? f?").expect("valid pattern");
        assert_eq!(pat.len(), 4);
        assert_eq!((pat[0].value, pat[0].mask), (0xff, 0xff));
        assert_eq!((pat[1].value, pat[1].mask), (0x03, 0xff));
        assert_eq!(pat[2].mask, 0x00, "?? must match anything");
        assert_eq!((pat[3].value, pat[3].mask), (0xf0, 0xf0));
        assert!(pattern_matches(&[0xff, 0x03, 0x00, 0xf9], &pat));
        assert!(!pattern_matches(&[0xff, 0x03, 0x00, 0x08], &pat));

        let compact = parse_pattern("ff0301d1").expect("compact hex");
        assert_eq!(compact.len(), 4);
        assert_eq!(compact[3].value, 0xd1);

        assert!(
            parse_pattern("ff 03 zz").is_err(),
            "non-hex must be refused"
        );
        assert!(
            parse_pattern("ff 0").is_err(),
            "a short token must be refused"
        );
        assert!(
            parse_pattern("   ").is_err(),
            "an empty pattern must be refused"
        );
    }

    #[test]
    fn save_defaults_to_a_patched_copy_of_the_input_name() {
        assert_eq!(
            default_output_name("/data/app/libpowerampcore.so"),
            "libpowerampcore_patched.so"
        );
        assert_eq!(default_output_name("libfoo"), "libfoo_patched");
        assert_eq!(default_output_name(".hidden"), ".hidden_patched");
    }

    #[test]
    fn only_desktop_style_outputs_are_written_verbatim() {
        assert!(is_absolute_output("/tmp/out.so"));
        assert!(is_absolute_output("~/out.so"));
        assert!(is_absolute_output(r"C:\out\app.so"));
        assert!(!is_absolute_output("out.so"));
        assert!(!is_absolute_output("Download/out.so"));
    }

    #[test]
    fn the_open_file_is_known_by_the_name_the_user_sees() {
        let open = "/data/user/0/io.elftrace.app/cache/input_target.so";
        assert_eq!(
            name_for_open(open, Some(open), Some("libpowerampcore.so")).as_deref(),
            Some("libpowerampcore.so")
        );
        // Naming another file must not borrow the open file's name, or a saved
        // copy would be mislabelled after whichever binary happens to be open.
        assert_eq!(
            name_for_open("/cache/other.so", Some(open), Some("libpowerampcore.so")),
            None
        );
        assert_eq!(name_for_open(open, Some(open), None), None);
        assert_eq!(name_for_open(open, Some(open), Some("   ")), None);
        assert_eq!(name_for_open(open, None, Some("libx.so")), None);
    }

    #[test]
    fn the_home_folder_confines_paths_and_relative_names_resolve_inside_it() {
        let home = std::env::temp_dir().join("elftrace-home-unit");
        std::fs::create_dir_all(&home).expect("home");
        let home = home.to_string_lossy().into_owned();
        set_home_dir(Some(home.clone()));

        assert_eq!(
            resolve_path("libx.so", "path").unwrap(),
            format!("{home}/libx.so")
        );
        assert_eq!(
            resolve_path(&format!("{home}/sub/libx.so"), "path").unwrap(),
            format!("{home}/sub/libx.so")
        );
        for outside in [
            "/storage/emulated/0/Download/libx.so",
            "/data/local/tmp/libx.so",
            "../libx.so",
            "sub/../../libx.so",
        ] {
            let error = resolve_path(outside, "path").expect_err(outside);
            assert!(
                error.contains("outside the MCP home folder"),
                "{outside}: {error}"
            );
        }
        assert!(resolve_path("  ", "path").is_err());

        set_home_dir(None);
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_bare_output_name_is_the_only_shape_export_name_accepts() {
        assert_eq!(export_name("libx.so").unwrap(), "libx.so");
        assert!(export_name("").is_err());
        assert!(export_name("   ").is_err());
        assert!(export_name("../libx.so").is_err());
        assert!(export_name("Download/libx.so").is_err());
        assert!(export_name("/sdcard/Download/libx.so").is_err());
        assert!(export_name(".").is_err());
    }

    #[test]
    fn the_default_output_name_uses_the_real_binary_name() {
        assert_eq!(
            default_output_name("libpowerampcore.so"),
            "libpowerampcore_patched.so"
        );
    }

    #[test]
    fn binary_cache_keeps_three_and_evicts_the_least_recently_used() {
        let mut cache: LruCache<String, u32> = LruCache::new(MAX_CACHED_FILES);
        for (key, value) in [("a", 1), ("b", 2), ("c", 3)] {
            cache.insert(key.to_string(), value);
        }
        assert_eq!(cache.get(&"a".to_string()), Some(&1));
        cache.insert("d".to_string(), 4);
        assert_eq!(cache.len(), 3);
        assert_eq!(cache.get(&"b".to_string()), None);
        assert_eq!(cache.get(&"a".to_string()), Some(&1));
        assert_eq!(cache.get(&"c".to_string()), Some(&3));
        assert_eq!(cache.get(&"d".to_string()), Some(&4));
    }
}
