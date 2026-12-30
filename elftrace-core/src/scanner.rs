use crate::elf_parser::ElfContext;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub category: String,
    pub name: String,
    pub address: u64,
    pub offset: u64,
    pub matched_value: String,
    pub severity: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub total_findings: usize,
    pub findings: Vec<SecurityFinding>,
}

// Signatures are stored XOR-masked with 0x5A so the scanner does NOT match its own .rodata table
const XOR_KEY: u8 = 0x5A;

const AES_SBOX_MASKED: [u8; 16] = [
    57, 38, 45, 33, 168, 49, 53, 159, 106, 91, 61, 113, 164, 141, 241, 44,
];
const AES_INVSBOX_MASKED: [u8; 16] = [
    8, 83, 48, 143, 106, 108, 255, 98, 229, 26, 249, 196, 219, 169, 141, 161,
];
const SHA256_K_MASKED: [u8; 16] = [
    194, 117, 208, 24, 203, 30, 109, 43, 149, 161, 154, 239, 255, 129, 239, 179,
];
const MD5_INIT_MASKED: [u8; 16] = [
    91, 121, 31, 61, 211, 241, 151, 181, 164, 134, 224, 194, 44, 14, 104, 74,
];
const CHACHA20_K_MASKED: [u8; 16] = [
    63, 34, 42, 59, 52, 62, 122, 105, 104, 119, 56, 35, 46, 63, 122, 49,
];

fn unmask(masked: &[u8]) -> Vec<u8> {
    masked.iter().map(|b| b ^ XOR_KEY).collect()
}

pub fn scan_security(ctx: &ElfContext) -> ScanReport {
    let mut findings = Vec::new();
    let raw = &ctx.raw;

    // Binary signatures (crypto), dynamically unmasked in RAM.
    let aes_sbox = unmask(&AES_SBOX_MASKED);
    let aes_inv = unmask(&AES_INVSBOX_MASKED);
    let sha256_k = unmask(&SHA256_K_MASKED);
    let md5_init = unmask(&MD5_INIT_MASKED);
    let chacha20_k = unmask(&CHACHA20_K_MASKED);

    let patterns = [
        (
            &aes_sbox[..],
            "Cryptography",
            "AES S-Box Substitution Table",
            "Medium",
            "Standard AES-128 / 256 encryption or decryption table found",
        ),
        (
            &aes_inv[..],
            "Cryptography",
            "AES Inverse S-Box Table",
            "Medium",
            "Standard AES decryption table found",
        ),
        (
            &sha256_k[..],
            "Cryptography",
            "SHA-256 Round Constants",
            "Low",
            "Standard SHA-256 hashing algorithm constants found",
        ),
        (
            &md5_init[..],
            "Cryptography",
            "MD5 Initialization Constants",
            "Low",
            "Standard MD5 hashing algorithm initialization vector found",
        ),
        (
            &chacha20_k[..],
            "Cryptography",
            "ChaCha20 Constant ('expand 32-byte k')",
            "Medium",
            "Standard ChaCha20 stream cipher key expansion constant found",
        ),
    ];

    // Single pass over the file: every signature here is the same fixed length
    // (16 bytes). The old code did one full `windows()` scan per pattern (4
    // passes over the whole binary); this does one pass and checks all patterns
    // at each offset. For a large .so that cuts the work ~4x.
    if !patterns.is_empty() {
        let sig_len = patterns[0].0.len();
        if sig_len > 0 && raw.len() >= sig_len {
            for off in 0..=(raw.len() - sig_len) {
                let window = &raw[off..off + sig_len];
                for (pat, cat, name, sev, desc) in patterns.iter() {
                    if window == *pat {
                        let off_u64 = off as u64;
                        let vaddr = offset_to_vaddr(ctx, off_u64).unwrap_or(0);
                        findings.push(SecurityFinding {
                            category: cat.to_string(),
                            name: name.to_string(),
                            address: vaddr,
                            offset: off_u64,
                            matched_value: format!("{:02X?}", &pat[..8]),
                            severity: sev.to_string(),
                            description: desc.to_string(),
                        });
                    }
                }
            }
        }
    }

    // String signatures (anti-debug, root, tamper, packers), XOR masked.
    let string_rules: &[(&[u8], &str, &str, &str, &str)] = &[
        (
            &[14, 40, 59, 57, 63, 40, 10, 51, 62],
            "Anti-Debug",
            "TracerPid Check",
            "High",
            "Process status check used to detect attach of debuggers (GDB/LLDB)",
        ),
        (
            &[
                117, 42, 40, 53, 57, 117, 41, 63, 54, 60, 117, 41, 46, 59, 46, 47, 41,
            ],
            "Anti-Debug",
            "/proc/self/status Check",
            "Medium",
            "Inspection of own Linux process status for debug/sandbox flags",
        ),
        (
            &[
                117, 42, 40, 53, 57, 117, 41, 63, 54, 60, 117, 55, 59, 42, 41,
            ],
            "Anti-Debug",
            "/proc/self/maps Inspection",
            "High",
            "Memory layout scan used to detect injected modules (Frida, Xposed, Substrate)",
        ),
        (
            &[117, 42, 40, 53, 57, 117, 41, 63, 54, 60, 117, 55, 63, 55],
            "Anti-Tamper",
            "/proc/self/mem Access",
            "High",
            "Direct process memory access often used for self-integrity checks or anti-hooking",
        ),
        (
            &[
                117, 42, 40, 53, 57, 117, 41, 63, 54, 60, 117, 57, 55, 62, 54, 51, 52, 63,
            ],
            "Anti-Debug",
            "/proc/self/cmdline Check",
            "Medium",
            "Verifies own command line to detect repackaging or debugging wrappers",
        ),
        (
            &[42, 46, 40, 59, 57, 63],
            "Anti-Debug",
            "ptrace() API Call",
            "High",
            "Direct call or string referencing ptrace (often used with PTRACE_TRACEME)",
        ),
        (
            &[117, 41, 35, 41, 46, 63, 55, 117, 56, 51, 52, 117, 41, 47],
            "Root Detection",
            "SuperUser Binary Check",
            "Medium",
            "Standard Android root verification path",
        ),
        (
            &[
                117, 41, 35, 41, 46, 63, 55, 117, 34, 56, 51, 52, 117, 41, 47,
            ],
            "Root Detection",
            "SuperUser Binary Check",
            "Medium",
            "Standard Android root verification path",
        ),
        (
            &[55, 59, 61, 51, 41, 49],
            "Root Detection",
            "Magisk Root Detection",
            "High",
            "Searches for Magisk root manager files or sockets",
        ),
        (
            &[60, 40, 51, 62, 59, 119, 41, 63, 40, 44, 63, 40],
            "Hook Detection",
            "Frida Instrumentation Check",
            "High",
            "Detection of Frida dynamic instrumentation toolkit",
        ),
        (
            &[60, 40, 51, 62, 59, 119, 61, 59, 62, 61, 63, 46],
            "Hook Detection",
            "Frida Gadget Library",
            "High",
            "Embedded or referenced Frida gadget runtime",
        ),
        (
            &[41, 50, 59, 62, 53, 45, 50, 53, 53, 49],
            "Hook Detection",
            "Shadowhook Framework",
            "High",
            "ByteDance Shadowhook inline hooking engine detected",
        ),
        (
            &[62, 53, 56, 56, 35, 5, 50, 53, 53, 49],
            "Hook Detection",
            "Dobby Hook Framework",
            "High",
            "Dobby multi-architecture inline hooking engine detected",
        ),
        (
            &[34, 42, 53, 41, 63, 62],
            "Hook Detection",
            "Xposed Framework Check",
            "Medium",
            "Detection of Xposed hooking bridge",
        ),
        (
            &[117, 62, 63, 44, 117, 43, 63, 55, 47, 5, 42, 51, 42, 63],
            "Emulator Detection",
            "QEMU Pipe Driver",
            "High",
            "Accesses QEMU pipe used by Android emulators",
        ),
        (
            &[61, 53, 54, 62, 60, 51, 41, 50],
            "Emulator Detection",
            "Goldfish Virtual Driver",
            "Medium",
            "References Android emulator goldfish platform hardware",
        ),
        (
            &[44, 56, 53, 34, 61, 47, 63, 41, 46],
            "Emulator Detection",
            "VirtualBox Driver",
            "High",
            "References VirtualBox guest drivers (Genymotion, emulator)",
        ),
        (
            &[52, 53, 34, 119, 42, 40, 53, 42],
            "Emulator Detection",
            "Nox Player Properties",
            "High",
            "Checks for Nox App Player emulator files or system properties",
        ),
        (
            &[54, 51, 56, 48, 51, 59, 61, 47],
            "Packer Detection",
            "Qihoo 360 Jiagu Protection",
            "High",
            "ELF is protected with Qihoo 360 Jiagu packer",
        ),
        (
            &[54, 51, 56, 41, 63, 57, 55, 59, 51, 52],
            "Packer Detection",
            "Bangcle Protection",
            "High",
            "ELF is protected with Bangcle packer/protector",
        ),
        (
            &[54, 51, 56, 41, 50, 63, 34],
            "Packer Detection",
            "Tencent Legu Protection",
            "High",
            "ELF is protected with Tencent Legu packer",
        ),
        (
            &[54, 51, 56, 30, 63, 34, 18, 63, 54, 42, 63, 40],
            "Packer Detection",
            "SecNeo Protection",
            "High",
            "ELF is protected with SecNeo packer/encryption",
        ),
        (
            &[54, 51, 56, 56, 59, 51, 62, 47, 42, 40, 53, 46, 63, 57, 46],
            "Packer Detection",
            "Baidu Protect",
            "High",
            "ELF is protected with Baidu enterprise protector",
        ),
        (
            &[62, 63, 34, 42, 40, 53, 46, 63, 57, 46, 53, 40],
            "Packer Detection",
            "DexProtector Protection",
            "High",
            "ELF contains DexProtector native runtime or wrapper",
        ),
        (
            &[54, 51, 56, 54, 51, 59, 42, 42],
            "Packer Detection",
            "LIAPP Anti-Tamper",
            "High",
            "ELF is protected with Lockin Company LIAPP security solution",
        ),
        (
            &[53, 54, 54, 44, 55],
            "Obfuscation",
            "Obfuscator-LLVM (OLLVM)",
            "Medium",
            "Contains Obfuscator-LLVM string encryption or flattening markers",
        ),
    ];

    if let Ok(sdata) = ctx.extract_strings() {
        for item in sdata.data {
            let s_lower = item.string.to_lowercase();
            for (masked_kw, cat, name, sev, desc) in string_rules {
                let kw_vec = unmask(masked_kw);
                if let Ok(kw_str) = std::str::from_utf8(&kw_vec) {
                    if s_lower.contains(&kw_str.to_lowercase()) {
                        let has_xref = !crate::xref::find_callers_to(ctx, item.vaddr).is_empty();
                        let (final_sev, final_desc) = if has_xref {
                            ((*sev).to_string(), (*desc).to_string())
                        } else {
                            (
                                "Info".to_string(),
                                format!("{desc} [data-only: no executable XREF]"),
                            )
                        };
                        findings.push(SecurityFinding {
                            category: cat.to_string(),
                            name: name.to_string(),
                            address: item.vaddr,
                            offset: item.paddr,
                            matched_value: item.string.clone(),
                            severity: final_sev,
                            description: final_desc,
                        });
                        break;
                    }
                }
            }
        }
    }

    // Embedded script / PEM blob detection in .rodata
    for script in detect_embedded_scripts(ctx) {
        let sev = if script.script_type == "pem_private_key"
            || script
                .triggers
                .iter()
                .any(|t| t == "nsenter" || t == "mount")
        {
            "High"
        } else {
            "Medium"
        };
        findings.push(SecurityFinding {
            category: "Embedded Script".to_string(),
            name: format!("Embedded {} ({} B)", script.script_type, script.size),
            address: script.start,
            offset: script.offset,
            matched_value: script.preview.clone(),
            severity: sev.to_string(),
            description: if script.triggers.is_empty() {
                format!("Contiguous {} blob in .rodata", script.script_type)
            } else {
                format!(
                    "Contiguous {} blob in .rodata (triggers: {})",
                    script.script_type,
                    script.triggers.join(", ")
                )
            },
        });
    }

    // Section Shannon entropy analysis.
    if let Ok(obj_file) = object::File::parse(&*ctx.raw) {
        use object::{Object, ObjectSection};
        for section in obj_file.sections() {
            let name = section.name().unwrap_or("").to_string();
            if let Ok(data) = section.data() {
                if data.len() >= 1024 {
                    let ent = calculate_entropy(data);
                    if ent > 7.45 {
                        findings.push(SecurityFinding {
                            category: "Entropy".to_string(),
                            name: format!("High Entropy: {}", name),
                            address: section.address(),
                            offset: section.file_range().map(|(o, _)| o).unwrap_or(0),
                            matched_value: format!("{:.2} / 8.0", ent),
                            severity: "Medium".to_string(),
                            description: format!("Section {} has high Shannon entropy ({:.2}/8.0), suggesting encryption or compressed payload.", name, ent),
                        });
                    }
                }
            }
        }
    }

    // Direct system call instruction scan in executable sections.
    // Malware and anti-tamper engines execute direct syscalls to bypass libc / hook monitoring.
    if let Ok(obj_file) = object::File::parse(&*ctx.raw) {
        use object::{Object, ObjectSection};
        let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
        for section in obj_file.sections() {
            let sec_name = section.name().unwrap_or("");
            if sec_name == ".text" {
                if let Ok(data) = section.data() {
                    let sec_vaddr = section.address();
                    let sec_offset = section.file_range().map(|(o, _)| o).unwrap_or(0);
                    let mut syscall_count = 0usize;
                    if e_machine == 183 {
                        // ARM64: `svc #0` is 0x01, 0x00, 0x00, 0xd4 (little endian: 0xd4000001)
                        for (idx, chunk) in data.as_chunks::<4>().0.iter().enumerate() {
                            if *chunk == [0x01, 0x00, 0x00, 0xd4] {
                                let offset = sec_offset + (idx * 4) as u64;
                                let vaddr = sec_vaddr + (idx * 4) as u64;
                                findings.push(SecurityFinding {
                                    category: "Evasion".to_string(),
                                    name: "Direct System Call (SVC #0)".to_string(),
                                    address: vaddr,
                                    offset,
                                    matched_value: "d4000001 (svc #0)".to_string(),
                                    severity: "High".to_string(),
                                    description: "Direct kernel system call (svc #0) in user code; bypasses libc hooks and sandbox monitoring.".to_string(),
                                });
                                syscall_count += 1;
                                if syscall_count >= 16 {
                                    break;
                                }
                            }
                        }
                    } else if e_machine == 62 {
                        // x86_64: `syscall` is 0x0f, 0x05
                        for (idx, win) in data.windows(2).enumerate() {
                            if win == [0x0f, 0x05] {
                                let offset = sec_offset + idx as u64;
                                let vaddr = sec_vaddr + idx as u64;
                                findings.push(SecurityFinding {
                                    category: "Evasion".to_string(),
                                    name: "Direct System Call (syscall)".to_string(),
                                    address: vaddr,
                                    offset,
                                    matched_value: "0f 05 (syscall)".to_string(),
                                    severity: "High".to_string(),
                                    description: "Direct kernel system call (syscall) in user code; bypasses libc hooks.".to_string(),
                                });
                                syscall_count += 1;
                                if syscall_count >= 16 {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    ScanReport {
        total_findings: findings.len(),
        findings,
    }
}

fn calculate_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let total = data.len() as f64;
    let mut ent = 0.0;
    for &count in &freq {
        if count > 0 {
            let p = count as f64 / total;
            ent -= p * p.log2();
        }
    }
    ent
}

fn offset_to_vaddr(ctx: &ElfContext, offset: u64) -> Option<u64> {
    ctx.offset_to_vaddr(offset)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectionEntropy {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub entropy: f64,
    pub is_executable: bool,
    pub is_high_entropy: bool,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntropyReport {
    pub overall_entropy: f64,
    pub overall_verdict: String,
    pub is_likely_packed: bool,
    pub sections: Vec<SectionEntropy>,
}

pub fn calculate_entropy_report(ctx: &ElfContext) -> EntropyReport {
    let overall_ent = calculate_entropy(&ctx.raw);
    let mut sections = Vec::new();

    if let Ok(obj_file) = object::File::parse(&*ctx.raw) {
        use object::{Object, ObjectSection};
        for sec in obj_file.sections() {
            let name = sec.name().unwrap_or("").to_string();
            if name.is_empty() || sec.size() == 0 {
                continue;
            }
            if let Ok(data) = sec.data() {
                let ent = calculate_entropy(data);
                let is_exec = sec.kind() == object::SectionKind::Text
                    || name == ".text"
                    || name.starts_with(".text.");
                let is_high = ent > 7.1;
                let status = if is_high {
                    if is_exec {
                        "Encrypted Code / Packed"
                    } else {
                        "Compressed / Encrypted Data"
                    }
                } else if is_exec {
                    "Standard Executable Code"
                } else {
                    "Plain Data / Constants"
                };

                sections.push(SectionEntropy {
                    name,
                    address: sec.address(),
                    size: sec.size(),
                    entropy: (ent * 100.0).round() / 100.0,
                    is_executable: is_exec,
                    is_high_entropy: is_high,
                    status: status.to_string(),
                });
            }
        }

        // Fallback to PT_LOAD segments when section headers are stripped/corrupted (e.g. LIAPP)
        if sections.is_empty() || sections.iter().all(|s| s.size <= 16) {
            sections.clear();
            use object::ObjectSegment;
            for (idx, seg) in obj_file.segments().enumerate() {
                if let Ok(data) = seg.data() {
                    if data.is_empty() {
                        continue;
                    }
                    let ent = calculate_entropy(data);
                    let is_exec = matches!(
                        seg.flags(),
                        object::SegmentFlags::Elf { p_flags, .. } if (p_flags.0 & 1) != 0
                    );
                    let is_high = ent > 7.1;
                    let status = if is_high {
                        if is_exec {
                            "Encrypted Code / Packed"
                        } else {
                            "Compressed / Encrypted Data"
                        }
                    } else if is_exec {
                        "Standard Executable Code"
                    } else {
                        "Plain Data / Constants"
                    };
                    sections.push(SectionEntropy {
                        name: format!("PT_LOAD[{}]", idx),
                        address: seg.address(),
                        size: data.len() as u64,
                        entropy: (ent * 100.0).round() / 100.0,
                        is_executable: is_exec,
                        is_high_entropy: is_high,
                        status: status.to_string(),
                    });
                }
            }
        }
    }

    let is_likely_packed = overall_ent > 7.1
        || sections
            .iter()
            .any(|s| s.is_executable && s.is_high_entropy);
    let overall_verdict = if is_likely_packed {
        "High Entropy • Likely Packed".to_string()
    } else if overall_ent > 6.4 {
        "Moderate Entropy • Standard".to_string()
    } else {
        "Low Entropy • Normal".to_string()
    };

    EntropyReport {
        overall_entropy: (overall_ent * 100.0).round() / 100.0,
        overall_verdict,
        is_likely_packed,
        sections,
    }
}

// Binary facts shown in the Files tab.
const DT_RUNPATH: u64 = 29;
const DT_RPATH: u64 = 15;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryFacts {
    /// Value of DT_RUNPATH / DT_RPATH, if present.
    pub rpath: Option<String>,
    /// Number of entries in .init_array.
    pub init_constructors: usize,
}

pub fn build_binary_facts(ctx: &ElfContext) -> BinaryFacts {
    let mut rpath: Option<String> = None;
    let mut init_constructors = 0usize;

    if let Ok(obj_file) = object::File::parse(&*ctx.raw) {
        let is64 = obj_file.is_64();
        use object::{Object, ObjectSection};
        for sec in obj_file.sections() {
            if let Ok(data) = sec.data() {
                let name = sec.name().unwrap_or("");
                if name == ".dynamic" && data.len() >= 8 {
                    let esz = if is64 { 16 } else { 8 };
                    for i in 0..(data.len() / esz) {
                        let c = &data[i * esz..(i + 1) * esz];
                        let (tag, val): (u64, u64) = if is64 {
                            (
                                u64::from_le_bytes(c[0..8].try_into().unwrap()),
                                u64::from_le_bytes(c[8..16].try_into().unwrap()),
                            )
                        } else {
                            (
                                u32::from_le_bytes(c[0..4].try_into().unwrap()) as u64,
                                u32::from_le_bytes(c[4..8].try_into().unwrap()) as u64,
                            )
                        };
                        if (tag == DT_RUNPATH || tag == DT_RPATH) && rpath.is_none() {
                            rpath = dynstr_at(ctx, val);
                        }
                    }
                }
                if name == ".init_array" && data.len() >= 8 {
                    let esz = if is64 { 8 } else { 4 };
                    init_constructors = data.len() / esz;
                }
            }
        }
    }

    BinaryFacts {
        rpath,
        init_constructors,
    }
}

/// Resolve an offset into .dynstr.
fn dynstr_at(ctx: &ElfContext, off: u64) -> Option<String> {
    let obj_file = object::File::parse(&*ctx.raw).ok()?;
    use object::{Object, ObjectSection};
    for sec in obj_file.sections() {
        if sec.name().unwrap_or("") == ".dynstr" {
            let data = sec.data().ok()?;
            let start = off as usize;
            if start >= data.len() {
                return None;
            }
            let end = data[start..].iter().position(|&b| b == 0)? + start;
            return Some(String::from_utf8_lossy(&data[start..end]).into_owned());
        }
    }
    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddedScript {
    pub script_type: String,
    pub start: u64,
    pub offset: u64,
    pub end: u64,
    pub size: usize,
    pub preview: String,
    pub triggers: Vec<String>,
}

/// Detect contiguous embedded shell/Python/JS scripts and PEM certificates/keys
/// inside `.rodata` (or `.data` if `.rodata` is absent).
pub fn detect_embedded_scripts(ctx: &ElfContext) -> Vec<EmbeddedScript> {
    let mut out = Vec::new();
    let Ok(obj_file) = object::File::parse(&*ctx.raw) else {
        return out;
    };
    use object::{Object, ObjectSection};

    let shell_triggers = [
        "mkdir ", "mount ", "chmod ", "chcon ", "nsenter ", "pidof ", "xargs ", "rm -rf",
        "export ", "set -e", "umount ", "ln -s",
    ];

    for section in obj_file.sections() {
        let sec_name = section.name().unwrap_or("");
        if sec_name != ".rodata" && sec_name != ".data" {
            continue;
        }
        let Ok(data) = section.data() else {
            continue;
        };
        let sec_vaddr = section.address();
        let sec_offset = section.file_range().map(|(o, _)| o).unwrap_or(0);

        let mut i = 0usize;
        while i < data.len() {
            let is_printable =
                |b: u8| (0x20..=0x7e).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t');
            if !is_printable(data[i]) {
                i += 1;
                continue;
            }
            let start_idx = i;
            while i < data.len() && is_printable(data[i]) {
                i += 1;
            }
            let len = i - start_idx;
            if len < 128 {
                continue;
            }
            let Ok(text) = std::str::from_utf8(&data[start_idx..i]) else {
                continue;
            };
            let trimmed = text.trim_start();
            let leading_ws = text.len() - trimmed.len();
            let mut script_type: Option<&'static str> = None;
            let mut triggers = Vec::new();
            let mut match_start_rel = leading_ws;
            let mut match_end_rel = text.len();

            if let Some(begin_rel) = text.find("-----BEGIN ") {
                if let Some(end_rel) = text[begin_rel..].find("-----END ") {
                    let after_end = begin_rel + end_rel;
                    let end_line_len = text[after_end..]
                        .find('\n')
                        .map(|n| n + 1)
                        .unwrap_or(text.len() - after_end);
                    match_start_rel = begin_rel;
                    match_end_rel = after_end + end_line_len;
                    if text[begin_rel..match_end_rel].contains("PRIVATE KEY") {
                        script_type = Some("pem_private_key");
                    } else {
                        script_type = Some("pem_certificate");
                    }
                }
            } else if let Some(pos) = text
                .find("#!/bin/sh")
                .or_else(|| text.find("#!/bin/bash"))
                .or_else(|| text.find("#!/system/bin/sh"))
                .or_else(|| text.find("set -e"))
            {
                match_start_rel = pos;
                script_type = Some("shell_script");
            } else if let Some(pos) = text
                .find("#!/usr/bin/env python")
                .or_else(|| text.find("#!/usr/bin/python"))
            {
                match_start_rel = pos;
                script_type = Some("python_script");
            } else if let Some(pos) = text.find("#!/usr/bin/env node") {
                match_start_rel = pos;
                script_type = Some("js_script");
            }

            let matched_text = &text[match_start_rel..match_end_rel];
            for trig in shell_triggers {
                if matched_text.contains(trig) {
                    triggers.push(trig.trim().to_string());
                }
            }
            if script_type.is_none() && triggers.len() >= 3 && matched_text.contains('\n') {
                script_type = Some("shell_script");
            }

            if let Some(kind) = script_type {
                let preview: String = matched_text
                    .trim_start()
                    .lines()
                    .take(3)
                    .collect::<Vec<_>>()
                    .join(" | ");
                let preview = if preview.len() > 160 {
                    format!("{}...", &preview[..160])
                } else {
                    preview
                };
                let actual_start = start_idx + match_start_rel;
                let actual_end = start_idx + match_end_rel;
                out.push(EmbeddedScript {
                    script_type: kind.to_string(),
                    start: sec_vaddr + actual_start as u64,
                    offset: sec_offset + actual_start as u64,
                    end: sec_vaddr + actual_end as u64,
                    size: actual_end - actual_start,
                    preview,
                    triggers,
                });
                if out.len() >= 64 {
                    return out;
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unmask_crypto_constants() {
        let sbox = unmask(&AES_SBOX_MASKED);
        assert_eq!(sbox[0], 0x63);
        assert_eq!(sbox[1], 0x7c);

        let chacha = unmask(&CHACHA20_K_MASKED);
        assert_eq!(std::str::from_utf8(&chacha).unwrap(), "expand 32-byte k");
    }

    #[test]
    fn test_anti_analysis_rules_valid_utf8() {
        let sample_rules: &[&[u8]] = &[
            &[
                117, 42, 40, 53, 57, 117, 41, 63, 54, 60, 117, 55, 59, 42, 41,
            ], // /proc/self/maps
            &[60, 40, 51, 62, 59, 119, 61, 59, 62, 61, 63, 46], // frida-gadget
            &[41, 50, 59, 62, 53, 45, 50, 53, 53, 49],          // shadowhook
            &[62, 53, 56, 56, 35, 5, 50, 53, 53, 49],           // dobby_hook
            &[117, 62, 63, 44, 117, 43, 63, 55, 47, 5, 42, 51, 42, 63], // /dev/qemu_pipe
        ];
        for masked in sample_rules {
            let unmasked = unmask(masked);
            assert!(std::str::from_utf8(&unmasked).is_ok());
        }
    }
}
