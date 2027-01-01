use crate::elf_parser::ElfContext;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchResult {
    pub address: u64,
    pub original_bytes: Vec<u8>,
    pub patched_bytes: Vec<u8>,
    pub patch_type: String,
    pub success: bool,
    pub error: Option<String>,
}

pub enum QuickPatchType {
    Nop,
    ReturnTrue,
    ReturnFalse,
    ReturnVoid,
}

/// Return the raw byte encoding for a quick-patch type on the given machine,
/// WITHOUT writing anything. Shared by `apply_quick_patch` and the propagation
/// engine (`propagation::resolve_seed_patch`) so both use one byte table.
pub fn quick_patch_bytes(
    e_machine: u32,
    patch_type: QuickPatchType,
    is_thumb: bool,
) -> Option<Vec<u8>> {
    match patch_type {
        QuickPatchType::Nop => match e_machine {
            183 => Some(vec![0x1f, 0x20, 0x03, 0xd5]), // ARM64: nop
            40 if is_thumb => Some(vec![0x00, 0xbf]),  // Thumb: nop
            40 => Some(vec![0x00, 0xf0, 0x20, 0xe3]),  // ARM32: nop
            62 | 3 => Some(vec![0x90]),                // x86/x64: nop
            _ => None,
        },
        QuickPatchType::ReturnTrue => match e_machine {
            183 => Some(vec![0x20, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6]),
            40 if is_thumb => Some(vec![0x01, 0x20, 0x70, 0x47]),
            40 => Some(vec![0x01, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1]),
            62 | 3 => Some(vec![0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]),
            _ => None,
        },
        QuickPatchType::ReturnFalse => match e_machine {
            183 => Some(vec![0x00, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6]),
            40 if is_thumb => Some(vec![0x00, 0x20, 0x70, 0x47]),
            40 => Some(vec![0x00, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1]),
            62 | 3 => Some(vec![0x31, 0xc0, 0xc3]),
            _ => None,
        },
        QuickPatchType::ReturnVoid => match e_machine {
            183 => Some(vec![0xc0, 0x03, 0x5f, 0xd6]),
            40 if is_thumb => Some(vec![0x70, 0x47]),
            40 => Some(vec![0x1e, 0xff, 0x2f, 0xe1]),
            62 | 3 => Some(vec![0xc3]),
            _ => None,
        },
    }
}

/// Public wrapper around the private `validate_patch_target` so the propagation
/// engine can pre-validate candidate addresses (for an accurate review dialog)
/// using the exact same rules as a direct patch.
pub fn validate_patch_target_public(
    ctx: &ElfContext,
    vaddr: u64,
    file_offset: usize,
    patch_bytes: &[u8],
) -> Result<(), String> {
    validate_patch_target(ctx, vaddr, file_offset, patch_bytes)
}

pub fn apply_quick_patch(
    ctx: &mut ElfContext,
    address: u64,
    patch_type: QuickPatchType,
    is_thumb: bool,
) -> PatchResult {
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);

    let type_name = match patch_type {
        QuickPatchType::Nop => "NOP",
        QuickPatchType::ReturnTrue => "Force Return True",
        QuickPatchType::ReturnFalse => "Force Return False",
        QuickPatchType::ReturnVoid => "Return Void (Skip)",
    };

    let patch_bytes = match quick_patch_bytes(e_machine, patch_type, is_thumb) {
        Some(b) => b,
        None => {
            return PatchResult {
                address,
                original_bytes: vec![],
                patched_bytes: vec![],
                patch_type: type_name.to_string(),
                success: false,
                error: Some(format!("Unsupported e_machine: {}", e_machine)),
            };
        }
    };

    let offset = match ctx.vaddr_to_offset(address) {
        Some(off) => off as usize,
        None => {
            return PatchResult {
                address,
                original_bytes: vec![],
                patched_bytes: patch_bytes,
                patch_type: type_name.to_string(),
                success: false,
                error: Some(format!("Address 0x{:08x} not mapped in ELF", address)),
            }
        }
    };

    // Reject misaligned / non-executable targets before writing a single byte.
    if let Err(msg) = validate_patch_target(ctx, address, offset, &patch_bytes) {
        return PatchResult {
            address,
            original_bytes: vec![],
            patched_bytes: patch_bytes,
            patch_type: type_name.to_string(),
            success: false,
            error: Some(msg),
        };
    }

    let patch_len = patch_bytes.len();
    if offset + patch_len > ctx.raw.len() {
        return PatchResult {
            address,
            original_bytes: vec![],
            patched_bytes: patch_bytes,
            patch_type: type_name.to_string(),
            success: false,
            error: Some("Patch exceeds file size".to_string()),
        };
    }

    let original = ctx.raw[offset..offset + patch_len].to_vec();
    ctx.push_undo(address, original.clone(), patch_bytes.to_vec());
    ctx.raw[offset..offset + patch_len].copy_from_slice(&patch_bytes);

    PatchResult {
        address,
        original_bytes: original,
        patched_bytes: patch_bytes,
        patch_type: type_name.to_string(),
        success: true,
        error: None,
    }
}

pub fn assemble_and_patch(ctx: &mut ElfContext, address: u64, text: &str) -> PatchResult {
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    let patch_bytes = match assemble_instruction(text, address, e_machine) {
        Ok(b) => b,
        Err(e) => {
            return PatchResult {
                address,
                original_bytes: vec![],
                patched_bytes: vec![],
                patch_type: "Assemble".to_string(),
                success: false,
                error: Some(e),
            }
        }
    };

    let offset = match ctx.vaddr_to_offset(address) {
        Some(off) => off as usize,
        None => {
            return PatchResult {
                address,
                original_bytes: vec![],
                patched_bytes: patch_bytes,
                patch_type: "Assemble".to_string(),
                success: false,
                error: Some(format!("Address 0x{:08x} not mapped in ELF", address)),
            }
        }
    };

    if let Err(msg) = validate_patch_target(ctx, address, offset, &patch_bytes) {
        return PatchResult {
            address,
            original_bytes: vec![],
            patched_bytes: patch_bytes,
            patch_type: "Assemble".to_string(),
            success: false,
            error: Some(msg),
        };
    }

    let patch_len = patch_bytes.len();
    if offset + patch_len > ctx.raw.len() {
        return PatchResult {
            address,
            original_bytes: vec![],
            patched_bytes: patch_bytes,
            patch_type: "Assemble".to_string(),
            success: false,
            error: Some("Patch exceeds file size".to_string()),
        };
    }

    let original = ctx.raw[offset..offset + patch_len].to_vec();
    ctx.push_undo(address, original.clone(), patch_bytes.to_vec());
    ctx.raw[offset..offset + patch_len].copy_from_slice(&patch_bytes);

    PatchResult {
        address,
        original_bytes: original,
        patched_bytes: patch_bytes,
        patch_type: format!("Assemble: {}", text.trim()),
        success: true,
        error: None,
    }
}

/// Reject writes that would misalign ARM instructions or land outside an
/// executable segment. A misaligned 4-byte write silently corrupts the
/// instruction stream, so we fail fast with a clear error instead.
fn validate_patch_target(
    ctx: &ElfContext,
    vaddr: u64,
    file_offset: usize,
    patch_bytes: &[u8],
) -> Result<(), String> {
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    let align = match e_machine {
        183 => 4usize, // AArch64: fixed 32-bit instructions
        40 => 2,       // ARM/Thumb: 2-byte minimum
        62 | 3 => 1,   // x86/x64: byte-addressable
        _ => 1,
    };
    if align > 1 && !file_offset.is_multiple_of(align) {
        return Err(format!(
            "Misaligned patch: address 0x{:08x} (file offset 0x{:x}) is not {}-byte aligned",
            vaddr, file_offset, align
        ));
    }
    if !ctx.is_executable_address(vaddr) {
        return Err(format!(
            "Target 0x{:08x} is not in an executable segment",
            vaddr
        ));
    }
    if align > 1 && !patch_bytes.len().is_multiple_of(align) {
        return Err(format!(
            "Patch length {} is not a multiple of {} (would split an instruction)",
            patch_bytes.len(),
            align
        ));
    }
    Ok(())
}

pub fn assemble_instruction(text: &str, address: u64, e_machine: u32) -> Result<Vec<u8>, String> {
    let t = text.trim();

    // Raw hex bytes are architecture-free, so they are accepted for every
    // machine: the caller may well be pasting bytes it already knows.
    // `C4 26 00 14` or `C4260014`.
    let clean_hex: String = t
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ',')
        .collect();
    let clean_hex = clean_hex.trim_start_matches("0x").trim_start_matches("0X");
    if clean_hex.len() >= 4
        && clean_hex.len().is_multiple_of(2)
        && clean_hex.chars().all(|c| c.is_ascii_hexdigit())
    {
        let mut bytes = Vec::new();
        for i in (0..clean_hex.len()).step_by(2) {
            if let Ok(b) = u8::from_str_radix(&clean_hex[i..i + 2], 16) {
                bytes.push(b);
            }
        }
        if !bytes.is_empty() {
            return Ok(bytes);
        }
    }

    // Every mnemonic below encodes AArch64. Writing one into an x86 or ARM32
    // image would put a well-formed instruction of another architecture in its
    // place, so the mismatch is refused rather than guessed at.
    if e_machine != 183 {
        return Err(format!(
            "Assembling mnemonics is AArch64-only: this binary is {} (e_machine {}); \
             enter raw hex bytes instead",
            crate::elf_parser::arch_name(e_machine),
            e_machine
        ));
    }

    // Parse the mnemonic and operands.
    let mut parts = t.splitn(2, char::is_whitespace);
    let mnem = parts.next().unwrap_or("").to_lowercase();
    let ops = parts.next().unwrap_or("").trim();

    match mnem.as_str() {
        "nop" => Ok(vec![0x1f, 0x20, 0x03, 0xd5]),
        "ret" => Ok(vec![0xc0, 0x03, 0x5f, 0xd6]),

        "b" | "bl" => {
            let target = parse_imm(ops)?;
            let diff = (target as i64 - address as i64) / 4;
            if !(-(1 << 25)..=(1 << 25) - 1).contains(&diff) {
                return Err(format!(
                    "Branch target 0x{:x} is out of range (+/- 128 MB max for ARM64 b/bl)",
                    target
                ));
            }
            let imm26 = (diff as u32) & 0x03FF_FFFF;
            let op_base = if mnem == "bl" {
                0x9400_0000
            } else {
                0x1400_0000
            };
            let code = op_base | imm26;
            Ok(code.to_le_bytes().to_vec())
        }

        "b.eq" | "b.ne" | "b.cs" | "b.cc" | "b.mi" | "b.pl" | "b.vs" | "b.vc" | "b.hi" | "b.ls"
        | "b.ge" | "b.lt" | "b.gt" | "b.le" => {
            let cond_code: u32 = match mnem.as_str() {
                "b.eq" => 0,
                "b.ne" => 1,
                "b.cs" => 2,
                "b.cc" => 3,
                "b.mi" => 4,
                "b.pl" => 5,
                "b.vs" => 6,
                "b.vc" => 7,
                "b.hi" => 8,
                "b.ls" => 9,
                "b.ge" => 10,
                "b.lt" => 11,
                "b.gt" => 12,
                "b.le" => 13,
                _ => 0,
            };
            let target = parse_imm(ops)?;
            let diff = (target as i64 - address as i64) / 4;
            if !(-(1 << 18)..=(1 << 18) - 1).contains(&diff) {
                return Err(format!(
                    "Conditional branch target 0x{:x} is out of range (+/- 1 MB max for b.cond)",
                    target
                ));
            }
            let imm19 = ((diff as u32) & 0x0007_FFFF) << 5;
            let code = 0x5400_0000 | imm19 | cond_code;
            Ok(code.to_le_bytes().to_vec())
        }

        "cbz" | "cbnz" => {
            let op_parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
            if op_parts.len() != 2 {
                return Err("Format: cbz <reg>, <target>".to_string());
            }
            let (reg_num, is_64) = parse_reg(op_parts[0])?;
            let target = parse_imm(op_parts[1])?;
            let diff = (target as i64 - address as i64) / 4;
            let imm19 = ((diff as u32) & 0x0007_FFFF) << 5;
            let op_base = match (is_64, mnem.as_str()) {
                (true, "cbz") => 0xB400_0000,
                (true, "cbnz") => 0xB500_0000,
                (false, "cbz") => 0x3400_0000,
                (false, "cbnz") => 0x3500_0000,
                _ => 0x3400_0000,
            };
            let code = op_base | imm19 | reg_num;
            Ok(code.to_le_bytes().to_vec())
        }

        "mov" | "movz" => {
            let op_parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
            if op_parts.len() != 2 {
                return Err("Format: mov <reg>, #<imm>".to_string());
            }
            let (reg_num, is_64) = parse_reg(op_parts[0])?;
            let imm = parse_imm(op_parts[1])?;
            let imm16 = ((imm & 0xFFFF) as u32) << 5;
            let op_base = if is_64 { 0xD280_0000 } else { 0x5280_0000 };
            let code = op_base | imm16 | reg_num;
            Ok(code.to_le_bytes().to_vec())
        }

        _ => Err(format!(
            "Instruction '{}' not directly assembleable. You can enter 4 raw hex bytes instead.",
            mnem
        )),
    }
}

fn parse_imm(s: &str) -> Result<u64, String> {
    let t = s.trim().trim_start_matches('#');
    if t.starts_with("0x") || t.starts_with("0X") {
        u64::from_str_radix(&t[2..], 16).map_err(|_| format!("Invalid hex: {}", s))
    } else {
        t.parse::<u64>()
            .map_err(|_| format!("Invalid number: {}", s))
    }
}

fn parse_reg(s: &str) -> Result<(u32, bool), String> {
    let t = s.trim().to_lowercase();
    if let Some(num_str) = t.strip_prefix('x') {
        let num: u32 = num_str
            .parse()
            .map_err(|_| format!("Invalid register: {}", s))?;
        if num < 31 {
            Ok((num, true))
        } else {
            Err("Register X must be 0-30".to_string())
        }
    } else if let Some(num_str) = t.strip_prefix('w') {
        let num: u32 = num_str
            .parse()
            .map_err(|_| format!("Invalid register: {}", s))?;
        if num < 31 {
            Ok((num, false))
        } else {
            Err("Register W must be 0-30".to_string())
        }
    } else {
        Err(format!("Expected register X0-X30 or W0-W30, got: {}", s))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrampolineHook {
    pub target_address: u64,
    pub hook_address: u64,
    pub hook_stub: Vec<u8>,
    pub trampoline: Vec<u8>,
    pub overwritten_bytes: usize,
    pub frida_snippet: String,
    pub c_snippet: String,
}

/// Generate an absolute jump / branch stub that redirects execution to `target`.
/// Does not depend on PC-relative branch limits (+/- 128 MB on ARM64).
pub fn absolute_jump_stub(e_machine: u32, target: u64, is_thumb: bool) -> Result<Vec<u8>, String> {
    match e_machine {
        183 => {
            // AArch64:
            //   ldr x16, #8
            //   br  x16
            //   .quad target
            let mut stub = vec![
                0x50, 0x00, 0x00, 0x58, // ldr x16, #8
                0x00, 0x02, 0x1f, 0xd6, // br x16
            ];
            stub.extend_from_slice(&target.to_le_bytes());
            Ok(stub)
        }
        40 if is_thumb => {
            // ARM32 Thumb-2:
            //   ldr.w pc, [pc]
            //   .word target
            let mut stub = vec![
                0xdf, 0xf8, 0x00, 0xf0, // ldr.w pc, [pc]
            ];
            stub.extend_from_slice(&(target as u32).to_le_bytes());
            Ok(stub)
        }
        40 => {
            // ARM32 ARM mode:
            //   ldr pc, [pc, #-4]
            //   .word target
            let mut stub = vec![
                0x04, 0xf0, 0x1f, 0xe5, // ldr pc, [pc, #-4]
            ];
            stub.extend_from_slice(&(target as u32).to_le_bytes());
            Ok(stub)
        }
        62 => {
            // x86_64:
            //   movabs rax, target
            //   jmp rax
            let mut stub = vec![0x48, 0xb8]; // movabs rax, imm64
            stub.extend_from_slice(&target.to_le_bytes());
            stub.extend_from_slice(&[0xff, 0xe0]); // jmp rax
            Ok(stub)
        }
        3 => {
            // x86 (32-bit):
            //   push target; ret
            let mut stub = vec![0x68]; // push imm32
            stub.extend_from_slice(&(target as u32).to_le_bytes());
            stub.push(0xc3); // ret
            Ok(stub)
        }
        _ => Err(format!("Unsupported e_machine: {e_machine}")),
    }
}

/// Construct an inline hook and bridge trampoline.
pub fn build_inline_hook(
    ctx: &ElfContext,
    target_address: u64,
    hook_address: u64,
    is_thumb: bool,
) -> Result<TrampolineHook, String> {
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    let hook_stub = absolute_jump_stub(e_machine, hook_address, is_thumb)?;
    let stub_len = hook_stub.len();

    let offset = ctx
        .vaddr_to_offset(target_address)
        .ok_or_else(|| format!("Target address 0x{target_address:08x} not mapped in ELF"))?
        as usize;

    validate_patch_target(ctx, target_address, offset, &hook_stub)?;

    if offset + stub_len > ctx.raw.len() {
        return Err("Hook stub exceeds binary file size".to_string());
    }

    let original_bytes = ctx.raw[offset..offset + stub_len].to_vec();

    // The trampoline executes the displaced original instructions, then
    // branches back to resume execution at `target_address + stub_len`.
    let resume_address = target_address + stub_len as u64;
    let resume_stub = absolute_jump_stub(e_machine, resume_address, is_thumb)?;

    let mut trampoline = original_bytes;
    trampoline.extend_from_slice(&resume_stub);

    let frida_snippet = format!(
        "// ELFTrace Frida Hook for 0x{target_address:08X}\n\
var base = Module.findBaseAddress(\"libtarget.so\");\n\
if (base) {{\n    \
    var target = base.add(0x{target_address:X});\n    \
    Interceptor.attach(target, {{\n        \
        onEnter: function(args) {{\n            \
            console.log(\"[+] Called function at \" + target);\n        \
        }},\n        \
        onLeave: function(retval) {{\n            \
            console.log(\"[*] Returned: \" + retval);\n        \
        }}\n    \
    }});\n\
}}"
    );

    let c_snippet = format!(
        "// Inline hook for 0x{target_address:08X}\n\
typedef int64_t (*fn_target_0x{target_address:x}_t)(int64_t, int64_t, int64_t, int64_t);\n\
static fn_target_0x{target_address:x}_t orig_0x{target_address:x} = (fn_target_0x{target_address:x}_t)0x{target_address:x};\n\n\
static int64_t hook_0x{target_address:x}(int64_t a0, int64_t a1, int64_t a2, int64_t a3) {{\n    \
    // Pre-call hook logic\n    \
    int64_t result = orig_0x{target_address:x}(a0, a1, a2, a3);\n    \
    // Post-call hook logic\n    \
    return result;\n\
}}\n\n\
void install_hook_0x{target_address:x}(void* base) {{\n    \
    void* target = (void*)((uintptr_t)base + 0x{target_address:x});\n    \
    DobbyHook(target, (void*)hook_0x{target_address:x}, (void**)&orig_0x{target_address:x});\n\
}}"
    );

    Ok(TrampolineHook {
        target_address,
        hook_address,
        hook_stub,
        trampoline,
        overwritten_bytes: stub_len,
        frida_snippet,
        c_snippet,
    })
}

/// Apply an inline hook directly to the binary's memory image, redirecting
/// `target_address` to `hook_address` and saving an undo record.
pub fn apply_inline_hook(
    ctx: &mut ElfContext,
    target_address: u64,
    hook_address: u64,
    is_thumb: bool,
) -> PatchResult {
    let plan = match build_inline_hook(ctx, target_address, hook_address, is_thumb) {
        Ok(p) => p,
        Err(e) => {
            return PatchResult {
                address: target_address,
                original_bytes: vec![],
                patched_bytes: vec![],
                patch_type: "InlineHook".to_string(),
                success: false,
                error: Some(e),
            };
        }
    };

    let offset = match ctx.vaddr_to_offset(target_address) {
        Some(off) => off as usize,
        None => {
            return PatchResult {
                address: target_address,
                original_bytes: vec![],
                patched_bytes: vec![],
                patch_type: "InlineHook".to_string(),
                success: false,
                error: Some(format!("Target 0x{target_address:08X} not mapped in ELF")),
            };
        }
    };
    let stub_len = plan.hook_stub.len();
    let original = ctx.raw[offset..offset + stub_len].to_vec();

    ctx.push_undo(target_address, original.clone(), plan.hook_stub.clone());
    ctx.raw[offset..offset + stub_len].copy_from_slice(&plan.hook_stub);

    PatchResult {
        address: target_address,
        original_bytes: original,
        patched_bytes: plan.hook_stub,
        patch_type: format!("InlineHook -> 0x{:08X}", hook_address),
        success: true,
        error: None,
    }
}
