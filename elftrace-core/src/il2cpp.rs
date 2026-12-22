use crate::elf_parser::ElfContext;
use crate::model::SymsDTO;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

const IL2CPP_METADATA_MAGIC: u32 = 0xFAB11BAF;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Il2CppMethodScript {
    #[serde(alias = "Address", alias = "address")]
    pub address: u64,
    #[serde(alias = "Name", alias = "name")]
    pub name: String,
    #[serde(alias = "Signature", alias = "signature", default)]
    pub signature: String,
}

#[derive(Debug, Clone, Deserialize)]
struct Il2CppScriptWrapper {
    #[serde(alias = "ScriptMethod", alias = "scriptMethod", default)]
    script_method: Vec<Il2CppMethodScript>,
}

/// Parses Il2CppDumper's `script.json` (both top-level array and `{ "ScriptMethod": [...] }` object)
/// and injects all C# methods directly into the ELF symbol table.
pub fn load_script_json(ctx: &mut ElfContext, json_path: &str) -> Result<usize, String> {
    let content = fs::read_to_string(Path::new(json_path))
        .map_err(|e| format!("Failed to read script.json: {}", e))?;

    let methods: Vec<Il2CppMethodScript> = if let Ok(arr) = serde_json::from_str(&content) {
        arr
    } else {
        let wrapper: Il2CppScriptWrapper = serde_json::from_str(&content)
            .map_err(|e| format!("Failed to parse script.json: {}", e))?;
        wrapper.script_method
    };

    let count = methods.len();
    for m in methods {
        if m.address != 0 && !m.name.is_empty() {
            let clean_addr = m.address & !1;
            let (cls, meth) = parse_cs_method(&m.name);
            // Merge rather than overwrite: a real .dynsym / PLT entry may already
            // live at this address (e.g. a JNI export). We only enrich an entry
            // that is missing a demangled name; never clobber the original symbol.
            use std::collections::hash_map::Entry;
            match ctx.syms_map.entry(clean_addr) {
                Entry::Occupied(mut e) => {
                    let existing = e.get_mut();
                    if existing.demangled.is_none() {
                        existing.demangled = Some(m.name.clone());
                    }
                    if existing.jni_method.is_none() {
                        existing.jni_method = meth;
                        existing.jni_class = cls;
                    }
                    if existing.json.is_none() && !m.signature.is_empty() {
                        existing.json = Some(m.signature);
                    }
                }
                Entry::Vacant(v) => {
                    v.insert(SymsDTO {
                        sym: m.name.clone(),
                        value: clean_addr,
                        size: 0,
                        thumb: (m.address & 1) != 0,
                        demangled: Some(m.name.clone()),
                        jni_class: cls,
                        jni_method: meth,
                        json: if !m.signature.is_empty() {
                            Some(m.signature)
                        } else {
                            None
                        },
                    });
                }
            }
        }
    }

    // Symbols were injected into syms_map; drop the memoized ElfInfo and the
    // enclosing-symbol index so the refreshed UI sees the new C# method names.
    if count > 0 {
        ctx.invalidate_symbol_caches();
    }

    Ok(count)
}

/// Validates a Unity `global-metadata.dat` file.
///
/// The full metadata format requires the paired `script.json` from Il2CppDumper to map
/// C# method names to ELF addresses. Without the script, this function can only confirm
/// the file is a well-formed metadata blob — it cannot inject symbols into the ELF.
///
/// Returns:
///   Ok(0)  — file is valid but no symbols were injected (expected)
///   Err(_) — file is malformed or has wrong magic
pub fn load_global_metadata(_ctx: &mut ElfContext, dat_path: &str) -> Result<usize, String> {
    let data = fs::read(Path::new(dat_path))
        .map_err(|e| format!("Failed to read global-metadata.dat: {}", e))?;

    if data.len() < 32 {
        return Err("global-metadata.dat is too small".to_string());
    }

    let magic = u32::from_le_bytes(data[0..4].try_into().unwrap());
    if magic != IL2CPP_METADATA_MAGIC {
        return Err(format!(
            "Invalid metadata magic: 0x{:08X} (expected 0xFAB11BAF)",
            magic
        ));
    }

    // File is a valid metadata blob, but we cannot recover C# method names from it alone.
    // The symbol injection path is load_script_json(). Return 0 to signal "validated, no
    // symbols added" so the UI does not show a misleading success count.
    Ok(0)
}

fn parse_cs_method(full_name: &str) -> (Option<String>, Option<String>) {
    if let Some((cls, meth)) = full_name.split_once("::") {
        (Some(cls.to_string()), Some(meth.to_string()))
    } else if let Some((cls, meth)) = full_name.split_once('.') {
        (Some(cls.to_string()), Some(meth.to_string()))
    } else {
        (None, Some(full_name.to_string()))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Il2CppClassDump {
    pub namespace: String,
    pub name: String,
    pub methods: Vec<String>,
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Il2CppDumpReport {
    pub total_classes: usize,
    pub total_methods: usize,
    pub assemblies: Vec<String>,
    pub sample_classes: Vec<Il2CppClassDump>,
    pub cs_source: String,
    pub summary: String,
}

/// Generate a structured C# dump (`dump.cs`) from the open ELF's symbol table
/// or from an optional `global-metadata.dat` / `script.json` file.
pub fn generate_cs_dump(
    ctx: &ElfContext,
    metadata_path: Option<&str>,
) -> Result<Il2CppDumpReport, String> {
    use std::collections::BTreeMap;

    let mut assemblies = Vec::new();
    let mut class_map: BTreeMap<String, Vec<(String, u64, Option<String>)>> = BTreeMap::new();
    let mut metadata_fields: BTreeMap<String, Vec<String>> = BTreeMap::new();

    // 1. If global-metadata.dat is provided, parse assemblies and type definitions
    if let Some(dat_path) = metadata_path {
        if let Ok(data) = fs::read(Path::new(dat_path)) {
            if data.len() >= 0x100 {
                let magic = u32::from_le_bytes(data[0..4].try_into().unwrap_or([0; 4]));
                if magic == IL2CPP_METADATA_MAGIC {
                    let version = i32::from_le_bytes(data[4..8].try_into().unwrap_or([0; 4]));
                    let string_offset =
                        i32::from_le_bytes(data[0x18..0x1c].try_into().unwrap_or([0; 4])) as usize;

                    let get_str = |idx: usize| -> Option<String> {
                        if string_offset + idx < data.len() {
                            let slice = &data[string_offset + idx..];
                            let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
                            std::str::from_utf8(&slice[..end])
                                .ok()
                                .map(|s| s.to_string())
                        } else {
                            None
                        }
                    };

                    // Extract assemblies from image table (offset 0xA8, size at 0xAC)
                    let images_offset =
                        i32::from_le_bytes(data[0xa8..0xac].try_into().unwrap_or([0; 4])) as usize;
                    let images_size =
                        i32::from_le_bytes(data[0xac..0xb0].try_into().unwrap_or([0; 4])) as usize;

                    let img_stride = if version >= 27 { 32 } else { 24 };
                    let n_images = if images_size > 0 && img_stride > 0 {
                        images_size / img_stride
                    } else {
                        0
                    };

                    for i in 0..n_images.min(100) {
                        let pos = images_offset + i * img_stride;
                        if pos + 4 <= data.len() {
                            let name_idx =
                                u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap_or([0; 4]))
                                    as usize;
                            if let Some(name) = get_str(name_idx) {
                                if !name.is_empty() && !assemblies.contains(&name) {
                                    assemblies.push(name);
                                }
                            }
                        }
                    }

                    // Extract type definitions (offset 0xA0, size at 0xA4)
                    let types_offset =
                        i32::from_le_bytes(data[0xa0..0xa4].try_into().unwrap_or([0; 4])) as usize;
                    let types_size =
                        i32::from_le_bytes(data[0xa4..0xa8].try_into().unwrap_or([0; 4])) as usize;
                    let type_stride = if version >= 27 { 88 } else { 72 };
                    let n_types = if types_size > 0 && type_stride > 0 {
                        types_size / type_stride
                    } else {
                        0
                    };

                    for i in 0..n_types {
                        let pos = types_offset + i * type_stride;
                        if pos + 8 <= data.len() {
                            let name_idx =
                                u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap_or([0; 4]))
                                    as usize;
                            let ns_idx = u32::from_le_bytes(
                                data[pos + 4..pos + 8].try_into().unwrap_or([0; 4]),
                            ) as usize;
                            let name = get_str(name_idx).unwrap_or_default();
                            let ns = get_str(ns_idx).unwrap_or_default();
                            if !name.is_empty() {
                                let full_cls = if ns.is_empty() {
                                    name
                                } else {
                                    format!("{ns}.{name}")
                                };
                                class_map.entry(full_cls).or_default();
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Populate methods from syms_map (including any loaded script.json)
    for (&addr, sym) in &ctx.syms_map {
        let full_name = sym.demangled.as_deref().unwrap_or(sym.sym.as_str());
        let (cls_opt, meth_opt) = parse_cs_method(full_name);
        if let (Some(cls), Some(meth)) = (cls_opt, meth_opt) {
            let entry = (meth, addr, sym.json.clone());
            class_map.entry(cls).or_default().push(entry);
        } else if let Some(ref cls) = sym.jni_class {
            let meth = sym.jni_method.clone().unwrap_or_else(|| sym.sym.clone());
            let entry = (meth, addr, sym.json.clone());
            class_map.entry(cls.clone()).or_default().push(entry);
        }
    }

    let total_classes = class_map.len();
    let mut total_methods = 0;
    let mut sample_classes = Vec::new();
    let mut cs_source = String::with_capacity(32 * 1024);

    cs_source.push_str("// ========================================================\n");
    cs_source.push_str("// Generated by ELFTrace Il2Cpp C# Header Generator\n");
    cs_source.push_str(&format!("// Binary: {}\n", ctx.path));
    if !assemblies.is_empty() {
        cs_source.push_str(&format!("// Assemblies: {}\n", assemblies.join(", ")));
    }
    cs_source.push_str("// ========================================================\n\n");

    for (class_name, mut methods) in class_map {
        methods.sort_by_key(|m| m.1);
        total_methods += methods.len();

        let (ns, cls) = if let Some((n, c)) = class_name.rsplit_once('.') {
            (n, c)
        } else {
            ("", class_name.as_str())
        };

        if !ns.is_empty() {
            cs_source.push_str(&format!("// Namespace: {ns}\n"));
            cs_source.push_str(&format!("namespace {ns} {{\n"));
        }

        cs_source.push_str(&format!("    public class {cls} {{\n"));

        if let Some(fields) = metadata_fields.get(&class_name) {
            cs_source.push_str("        // Fields\n");
            for f in fields {
                cs_source.push_str(&format!("        public object {f};\n"));
            }
            cs_source.push('\n');
        }

        if !methods.is_empty() {
            cs_source.push_str("        // Methods\n");
            for (meth, addr, sig) in &methods {
                if let Some(s) = sig {
                    cs_source.push_str(&format!("        // RVA: {addr:#010X}\n"));
                    cs_source.push_str(&format!("        {s};\n"));
                } else {
                    cs_source.push_str(&format!("        // RVA: {addr:#010X}\n"));
                    cs_source.push_str(&format!("        public void {meth}();\n"));
                }
            }
        }

        cs_source.push_str("    }\n");
        if !ns.is_empty() {
            cs_source.push_str("}\n");
        }
        cs_source.push('\n');

        if sample_classes.len() < 100 {
            sample_classes.push(Il2CppClassDump {
                namespace: ns.to_string(),
                name: cls.to_string(),
                methods: methods
                    .into_iter()
                    .map(|(m, a, _)| format!("{m} (0x{a:x})"))
                    .collect(),
                fields: metadata_fields.remove(&class_name).unwrap_or_default(),
            });
        }
    }

    let summary = format!(
        "Dumped {total_classes} C# class(es) with {total_methods} method(s) across {} assembly/assemblies.",
        assemblies.len()
    );

    Ok(Il2CppDumpReport {
        total_classes,
        total_methods,
        assemblies,
        sample_classes,
        cs_source,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_elf_generates_empty_dump() {
        let ctx = ElfContext::stub();
        let report = generate_cs_dump(&ctx, None).unwrap();
        assert_eq!(report.total_classes, 0);
        assert!(report.cs_source.contains("Generated by ELFTrace"));
    }
}
