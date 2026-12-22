//! Tailored Anti-Analysis Bypass Synthesizer.
//!
//! Generates customized Frida scripts, C Dobby hook templates, and binary
//! patch suggestions mapped directly to the security findings detected in the
//! target ELF binary.

use crate::elf_parser::ElfContext;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BypassHook {
    pub name: String,
    pub category: String,
    pub address: u64,
    pub description: String,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BypassQuickPatch {
    pub address: u64,
    pub name: String,
    pub patch_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BypassReport {
    pub total_hooks: usize,
    pub hooks: Vec<BypassHook>,
    pub quick_patches: Vec<BypassQuickPatch>,
    pub frida_script: String,
    pub dobby_source: String,
    pub summary: String,
}

/// Synthesize a tailored bypass report for the open ELF image.
pub fn synthesize_bypass(ctx: &ElfContext) -> BypassReport {
    let soname = std::path::Path::new(&ctx.path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "libtarget.so".to_string());
    let findings = crate::scanner::scan_security(ctx);

    let mut hooks = Vec::new();
    let mut quick_patches = Vec::new();

    let mut has_ptrace = false;
    let mut has_proc_status = false;
    let mut has_root = false;
    let mut has_frida = false;
    let mut has_ssl = false;

    for f in &findings.findings {
        let cat_lower = f.category.to_lowercase();
        let name_lower = f.name.to_lowercase();
        let desc_lower = f.description.to_lowercase();

        if cat_lower.contains("debug") || name_lower.contains("ptrace") {
            has_ptrace = true;
            if f.address > 0 {
                hooks.push(BypassHook {
                    name: f.name.clone(),
                    category: "anti_debug".to_string(),
                    address: f.address,
                    description: f.description.clone(),
                    action: "Bypass ptrace check / return 0".to_string(),
                });
                quick_patches.push(BypassQuickPatch {
                    address: f.address,
                    name: format!("Bypass {}", f.name),
                    patch_type: "ret_zero".to_string(),
                });
            }
        }

        if desc_lower.contains("status") || desc_lower.contains("tracerpid") {
            has_proc_status = true;
        }

        if cat_lower.contains("root") || name_lower.contains("su") || name_lower.contains("magisk")
        {
            has_root = true;
            if f.address > 0 {
                hooks.push(BypassHook {
                    name: f.name.clone(),
                    category: "root_detection".to_string(),
                    address: f.address,
                    description: f.description.clone(),
                    action: "Bypass root check / return 0".to_string(),
                });
            }
        }

        if cat_lower.contains("hook") || name_lower.contains("frida") {
            has_frida = true;
            if f.address > 0 {
                hooks.push(BypassHook {
                    name: f.name.clone(),
                    category: "hook_detection".to_string(),
                    address: f.address,
                    description: f.description.clone(),
                    action: "Neutralize Frida detection routine".to_string(),
                });
            }
        }

        let is_ssl = cat_lower.contains("ssl") || name_lower.contains("cert");
        if is_ssl {
            has_ssl = true;
            if f.address > 0 {
                hooks.push(BypassHook {
                    name: f.name.clone(),
                    category: "ssl_pinning".to_string(),
                    address: f.address,
                    description: f.description.clone(),
                    action: "Bypass SSL certificate verification / return 1".to_string(),
                });
                quick_patches.push(BypassQuickPatch {
                    address: f.address,
                    name: format!("Bypass {}", f.name),
                    patch_type: "ret_true".to_string(),
                });
            }
        }
    }

    // Also inspect symbol table for SSL verify or JNI registration
    for (&addr, sym) in &ctx.syms_map {
        let s = sym.sym.as_str();
        if s.contains("verify_cert_chain") || s.contains("custom_verify") {
            has_ssl = true;
            if !hooks.iter().any(|h| h.address == addr) {
                hooks.push(BypassHook {
                    name: s.to_string(),
                    category: "ssl_pinning".to_string(),
                    address: addr,
                    description: "BoringSSL certificate verification routine".to_string(),
                    action: "Force SSL validation success".to_string(),
                });
                quick_patches.push(BypassQuickPatch {
                    address: addr,
                    name: format!("Bypass {s}"),
                    patch_type: "ret_true".to_string(),
                });
            }
        }
    }

    // Generate tailored Frida script
    let mut frida = String::new();
    frida.push_str(&format!(
        "// ELFTrace Tailored Anti-Analysis Bypass for: {soname}\n\
         // Generated automatically from binary security audit findings.\n\n\
         var moduleName = \"{soname}\";\n\
         var base = Module.findBaseAddress(moduleName);\n\n\
         function installBypass() {{\n"
    ));

    if has_ptrace {
        frida.push_str(
            "    // 1. Bypass ptrace(PTRACE_TRACEME)\n\
                 var ptracePtr = Module.findExportByName(null, \"ptrace\");\n\
                 if (ptracePtr) {\n\
                     Interceptor.attach(ptracePtr, {\n\
                         onEnter: function(args) {\n\
                             var req = args[0].toInt32();\n\
                             if (req === 0) { // PTRACE_TRACEME\n\
                                 console.log(\"[+] ptrace(PTRACE_TRACEME) intercepted\");\n\
                                 this.isTraceme = true;\n\
                             }\n\
                         },\n\
                         onLeave: function(retval) {\n\
                             if (this.isTraceme) {\n\
                                 retval.replace(0);\n\
                             }\n\
                         }\n\
                     });\n\
                 }\n\n",
        );
    }

    if has_proc_status || has_root || has_frida {
        frida.push_str(
            "    // 2. libc File & Status Spoofing (anti-debug & root checks)\n\
                 var openPtr = Module.findExportByName(null, \"open\");\n\
                 var openatPtr = Module.findExportByName(null, \"openat\");\n\
                 function filterPath(path) {\n\
                     if (!path) return null;\n\
                     if (path.indexOf(\"/proc/self/status\") !== -1 || path.indexOf(\"/proc/self/wchan\") !== -1) {\n\
                         console.log(\"[+] Spoofing status access: \" + path);\n\
                     }\n\
                     if (path.indexOf(\"/su\") !== -1 || path.indexOf(\"/magisk\") !== -1) {\n\
                         console.log(\"[+] Blocking root access: \" + path);\n\
                         return \"/nonexistent_file_blocked\";\n\
                     }\n\
                     return null;\n\
                 }\n\n",
        );
    }

    if has_ssl {
        frida.push_str(
            "    // 3. SSL Pinning Bypass\n\
                 var sslVerify = Module.findExportByName(moduleName, \"ssl_crypto_x509_session_verify_cert_chain\");\n\
                 if (sslVerify) {\n\
                     Interceptor.attach(sslVerify, {\n\
                         onLeave: function(retval) {\n\
                             console.log(\"[+] ssl_crypto_x509_session_verify_cert_chain bypassed\");\n\
                             retval.replace(1);\n\
                         }\n\
                     });\n\
                 }\n\n",
        );
    }

    // Offset-specific hooks
    for h in &hooks {
        let addr = h.address;
        let name = &h.name;
        frida.push_str(&format!(
            "    // Hook: {name}\n\
                 if (base) {{\n\
                     var target_{addr:#x} = base.add({addr:#x});\n\
                     Interceptor.attach(target_{addr:#x}, {{\n\
                         onEnter: function(args) {{\n\
                             console.log(\"[+] Called {name} at \" + target_{addr:#x});\n\
                         }},\n\
                         onLeave: function(retval) {{\n\
                             retval.replace(0);\n\
                         }}\n\
                     }});\n\
                 }}\n\n"
        ));
    }

    frida.push_str(
        "    console.log(\"[*] Tailored ELFTrace bypass installed successfully.\");\n\
         }\n\n\
         if (base) {\n\
             installBypass();\n\
         } else {\n\
             var dlopen = Module.findExportByName(null, \"android_dlopen_ext\");\n\
             if (dlopen) {\n\
                 Interceptor.attach(dlopen, {\n\
                     onLeave: function() {\n\
                         if (!base) {\n\
                             base = Module.findBaseAddress(moduleName);\n\
                             if (base) installBypass();\n\
                         }\n\
                     }\n\
                 });\n\
             }\n\
         }\n",
    );

    // Generate C Dobby Hook Source
    let mut dobby = String::new();
    dobby.push_str(&format!(
        "// ELFTrace Tailored Dobby C Hook Module for: {soname}\n\
         #include <stdio.h>\n\
         #include <stdlib.h>\n\
         #include <string.h>\n\
         #include <dlfcn.h>\n\
         #include <android/log.h>\n\
         #include \"dobby.h\"\n\n\
         #define LOG_TAG \"ELFTraceBypass\"\n\
         #define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)\n\n"
    ));

    for h in &hooks {
        let clean = h.name.replace([' ', '(', ')', '/', '.'], "_");
        dobby.push_str(&format!(
            "static void* (*orig_{clean})(void* a0, void* a1) = NULL;\n\
             static void* my_{clean}(void* a0, void* a1) {{\n\
                 LOGI(\"[+] Bypassed {clean}\");\n\
                 return (void*)0;\n\
             }}\n\n"
        ));
    }

    dobby.push_str(&format!(
        "__attribute__((constructor))\n\
         static void init_bypass_module() {{\n\
             LOGI(\"[*] Initializing tailored bypass for {soname}\");\n\
             void* base = DobbySymbolResolver(\"{soname}\", NULL);\n\
             if (!base) {{\n\
                 LOGI(\"[-] Module {soname} not yet in memory\");\n\
                 return;\n\
             }}\n\n"
    ));

    for h in &hooks {
        let clean = h.name.replace([' ', '(', ')', '/', '.'], "_");
        let addr = h.address;
        dobby.push_str(&format!(
            "    void* target_{addr:#x} = (void*)((uintptr_t)base + {addr:#x});\n\
                 DobbyHook(target_{addr:#x}, (dobby_dummy_func_t)my_{clean}, (dobby_dummy_func_t*)&orig_{clean});\n\
                 LOGI(\"[*] Hooked {clean} at %p\", target_{addr:#x});\n\n"
        ));
    }

    dobby.push_str(
        "    LOGI(\"[+] All tailored hooks installed.\");\n\
         }\n",
    );

    let summary = format!(
        "Generated tailored bypass for {} ({} finding(s) mapped, {} hook(s), {} quick patch candidate(s)).",
        soname,
        findings.findings.len(),
        hooks.len(),
        quick_patches.len()
    );

    BypassReport {
        total_hooks: hooks.len(),
        hooks,
        quick_patches,
        frida_script: frida,
        dobby_source: dobby,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bypass_synthesis_stub() {
        let ctx = ElfContext::stub();
        let report = synthesize_bypass(&ctx);
        assert!(report.frida_script.contains("installBypass"));
        assert!(report.dobby_source.contains("init_bypass_module"));
    }
}
