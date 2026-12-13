//! Per-function data-flow / value tracking ("Trace Value").
//!
//! Given a register or stack slot and the instruction that reads it, the tracker
//! walks the definition chain backwards to the value's origin and forwards to
//! every use inside the function, and reports both as an ordered timeline.
//! Capstone operand detail supplies the register reads/writes and the memory
//! operands; the slicing itself is pure so it can be tested on decoded words.
//!
//! Scope: AArch64 and ARM32/Thumb, the two targets the Android app analyses.
//! Any other machine reports a single clean "unsupported" message instead of a
//! half-resolved timeline.

use crate::elf_parser::ElfContext;
use capstone::arch::arm::ArmOperandType;
use capstone::arch::arm64::Arm64OperandType;
use capstone::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const AARCH64: u32 = 183;
const ARM32: u32 = 40;

/// One point in a value's lifetime.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceStep {
    pub address: u64,
    /// `origin`, `modify`, `use`, `call_arg` or `return`.
    pub role: String,
    pub instruction: String,
    pub note: String,
}

/// The whole answer for one traced value.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceValueReport {
    pub function_address: u64,
    pub function_name: String,
    pub target: String,
    pub origin: String,
    /// General-purpose registers the function touches, for the UI's chips.
    pub registers: Vec<String>,
    pub steps: Vec<TraceStep>,
    pub error: Option<String>,
}

impl TraceValueReport {
    fn failed(function_address: u64, target: &str, message: impl Into<String>) -> Self {
        TraceValueReport {
            function_address,
            function_name: String::new(),
            target: target.to_string(),
            origin: String::new(),
            registers: Vec::new(),
            steps: Vec::new(),
            error: Some(message.into()),
        }
    }
}

/// A decoded instruction with its data-flow summary. Register and slot names
/// are canonical (see `canonical_reg`), so `w0` and `x0` are one value.
#[derive(Debug, Clone)]
pub struct Decoded {
    pub address: u64,
    pub mnem: String,
    pub text: String,
    pub reads: BTreeSet<String>,
    pub writes: BTreeSet<String>,
    pub mem_reads: BTreeSet<String>,
    pub mem_writes: BTreeSet<String>,
    pub imm: Option<u64>,
    pub branch_target: Option<u64>,
}

impl Decoded {
    fn is_call(&self) -> bool {
        matches!(
            self.mnem.as_str(),
            "bl" | "blr" | "blx" | "blraa" | "blraaz"
        )
    }

    fn is_ret(&self) -> bool {
        matches!(self.mnem.as_str(), "ret" | "retaa" | "retab" | "bx" | "pop")
    }

    fn is_conditional_branch(&self) -> bool {
        let m = self.mnem.as_str();
        m.starts_with("b.")
            || m == "cbz"
            || m == "cbnz"
            || m == "tbz"
            || m == "tbnz"
            || m == "cbz.w"
            || m == "cbnz.w"
    }

    fn is_load(&self) -> bool {
        let m = self.mnem.as_str();
        m.starts_with("ldr")
            || m.starts_with("ldur")
            || m.starts_with("ldp")
            || m.starts_with("ldnp")
            || m.starts_with("ldar")
            || m.starts_with("ldxr")
            || m.starts_with("ldaxr")
            || m.starts_with("ld1")
            || m.starts_with("ld2")
            || m.starts_with("ld3")
            || m.starts_with("ld4")
    }

    fn is_store(&self) -> bool {
        let m = self.mnem.as_str();
        m.starts_with("str")
            || m.starts_with("stur")
            || m.starts_with("stp")
            || m.starts_with("stnp")
            || m.starts_with("stlr")
            || m.starts_with("stxr")
            || m.starts_with("st1")
            || m.starts_with("st2")
            || m.starts_with("st3")
            || m.starts_with("st4")
            || m.starts_with("stm")
            || m == "push"
    }

    fn is_copy(&self) -> bool {
        matches!(
            self.mnem.as_str(),
            "mov" | "movz" | "movn" | "orr" | "orr.w"
        ) && self.reads.len() <= 1
            && self.writes.len() == 1
    }

    fn is_immediate_only(&self) -> bool {
        self.imm.is_some() && self.reads.is_empty() && self.mem_reads.is_empty()
    }
}

/// Canonical register name for the value model: AArch64 half registers fold
/// into their parent (`w3` -> `x3`) and `sp`/`x29`/`x30` keep their own names,
/// so a `str w0` and a later `ldr x2` hit the same value.
pub fn canonical_reg(name: &str, e_machine: u32) -> Option<String> {
    let n = name.trim().to_ascii_lowercase();
    if n.is_empty() {
        return None;
    }
    match e_machine {
        AARCH64 => aarch64_reg(&n),
        ARM32 => arm_reg(&n),
        _ => None,
    }
}

fn aarch64_reg(n: &str) -> Option<String> {
    match n {
        "sp" | "wsp" => return Some("sp".to_string()),
        "fp" => return Some("x29".to_string()),
        "lr" => return Some("x30".to_string()),
        "xzr" | "wzr" => return None,
        _ => {}
    }
    let (prefix, digits) = n.split_at(1);
    if !(prefix == "x" || prefix == "w") || digits.is_empty() || digits.len() > 2 {
        return None;
    }
    let index: u32 = digits.parse().ok()?;
    if index > 30 {
        return None;
    }
    Some(format!("x{index}"))
}

fn arm_reg(n: &str) -> Option<String> {
    match n {
        "sp" | "r13" => return Some("sp".to_string()),
        "lr" | "r14" => return Some("lr".to_string()),
        "pc" | "r15" => return Some("pc".to_string()),
        "fp" => return Some("r11".to_string()),
        "ip" => return Some("r12".to_string()),
        "sl" => return Some("r10".to_string()),
        "sb" => return Some("r9".to_string()),
        _ => {}
    }
    let digits = n.strip_prefix('r')?;
    let index: u32 = digits.parse().ok()?;
    if index > 15 {
        return None;
    }
    Some(format!("r{index}"))
}

/// Stable key for a stack or global slot, e.g. `[sp+0x10]`, `[x29-0x8]`.
pub fn slot_key(base: &str, disp: i64) -> String {
    if disp > 0 {
        format!("[{base}+0x{disp:x}]")
    } else if disp < 0 {
        format!("[{base}-0x{:x}]", -disp)
    } else {
        format!("[{base}]")
    }
}

/// Parse what the user typed (`x0`, `w0`, `[sp, #0x10]`) into a canonical
/// register name or slot key.
pub fn canonical_target(target: &str, e_machine: u32) -> Option<String> {
    let t = target.trim().to_ascii_lowercase().replace(' ', "");
    if t.is_empty() {
        return None;
    }
    if let Some(inner) = t.strip_prefix('[') {
        let inner = inner.strip_suffix(']')?;
        let mut parts = inner.split(',');
        let base = parts.next()?;
        let disp = match parts.next() {
            Some(raw) => {
                let raw = raw.trim_start_matches('#');
                let (negative, digits) = match raw.strip_prefix('-') {
                    Some(d) => (true, d),
                    None => (false, raw.strip_prefix('+').unwrap_or(raw)),
                };
                let value = if let Some(hex) = digits.strip_prefix("0x") {
                    i64::from_str_radix(hex, 16).ok()?
                } else {
                    digits.parse::<i64>().ok()?
                };
                if negative {
                    -value
                } else {
                    value
                }
            }
            None => 0,
        };
        let base = canonical_reg(base, e_machine)?;
        return Some(slot_key(&base, disp));
    }
    canonical_reg(&t, e_machine)
}

fn arg_registers(e_machine: u32) -> &'static [&'static str] {
    match e_machine {
        AARCH64 => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        ARM32 => &["r0", "r1", "r2", "r3"],
        _ => &[],
    }
}

fn return_register(e_machine: u32) -> &'static str {
    match e_machine {
        ARM32 => "r0",
        _ => "x0",
    }
}

fn arg_index(reg: &str, e_machine: u32) -> Option<usize> {
    arg_registers(e_machine).iter().position(|r| *r == reg)
}

fn base_of(slot: &str) -> Option<&str> {
    let inner = slot.strip_prefix('[')?.strip_suffix(']')?;
    let cut = inner.find(['+', '-']).unwrap_or(inner.len());
    Some(&inner[..cut])
}

fn slot_disp(slot: &str) -> i64 {
    let Some(inner) = slot.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return 0;
    };
    let rest = inner.trim_start_matches(|c: char| c != '+' && c != '-');
    let (negative, digits) = match rest.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, rest.strip_prefix('+').unwrap_or(rest)),
    };
    if digits.is_empty() {
        return 0;
    }
    let value = i64::from_str_radix(digits.trim_start_matches("0x"), 16).unwrap_or(0);
    if negative {
        -value
    } else {
        value
    }
}

fn role_rank(role: &str) -> u8 {
    match role {
        "origin" => 0,
        "modify" => 1,
        "use" => 2,
        "call_arg" => 3,
        _ => 4,
    }
}

/// Walk the definition chain backwards from `at` to the value's origin.
///
/// Registers and stack slots are followed the same way: a register is defined
/// by the instruction that writes it, a slot by the store that last wrote it.
/// The note of the deepest definition becomes the origin.
fn trace_backward(
    insns: &[Decoded],
    at: usize,
    target: &str,
    e_machine: u32,
) -> (String, Vec<TraceStep>) {
    const MAX_STEPS: usize = 80;
    let mut steps: Vec<TraceStep> = Vec::new();
    let mut want: BTreeSet<String> = BTreeSet::new();
    want.insert(target.to_string());

    let mut index = at.min(insns.len());
    // Selecting the instruction that writes the value makes that instruction
    // its definition, so the walk has to start just past it.
    if index < insns.len()
        && insns[index].writes.contains(target)
        && !insns[index].reads.contains(target)
    {
        index += 1;
    }
    while index > 0 && steps.len() < MAX_STEPS && !want.is_empty() {
        index -= 1;
        let ins = &insns[index];

        let reg_defs: Vec<String> = ins
            .writes
            .iter()
            .filter(|w| want.contains(*w))
            .cloned()
            .collect();
        let slot_defs: Vec<String> = ins
            .mem_writes
            .iter()
            .filter(|s| want.contains(*s))
            .cloned()
            .collect();

        for written in reg_defs {
            want.remove(&written);
            let (note, follow) = classify_def(insns, index, ins, &written, e_machine);
            steps.push(TraceStep {
                address: ins.address,
                role: "modify".to_string(),
                instruction: ins.text.clone(),
                note,
            });
            want.extend(follow);
        }

        for slot in slot_defs {
            want.remove(&slot);
            // A store defines the slot from the value it stores.
            steps.push(TraceStep {
                address: ins.address,
                role: "modify".to_string(),
                instruction: ins.text.clone(),
                note: format!("stored into {slot}"),
            });
            want.extend(ins.reads.iter().cloned());
        }
    }

    let mut origin = String::new();
    if let Some(last) = steps.last_mut() {
        last.role = "origin".to_string();
        origin = last.note.clone();
    }

    // The chain can end on an argument register that nothing in the function
    // wrote; that register is the function's incoming argument.
    let from_args: Option<(String, usize)> = want
        .iter()
        .find_map(|reg| arg_index(reg, e_machine).map(|i| (reg.clone(), i)));
    if let Some((reg, i)) = from_args {
        origin = format!("function argument arg{i} ({reg})");
    } else if origin.is_empty() {
        origin = if target.starts_with('[') {
            format!("no store to {target} before this point")
        } else {
            format!("{target} read before it is written")
        };
    }

    (origin, steps)
}

/// What kind of value a definition produces, and which registers to keep
/// following when it merely reshapes an earlier value.
fn classify_def(
    insns: &[Decoded],
    index: usize,
    ins: &Decoded,
    written: &str,
    e_machine: u32,
) -> (String, BTreeSet<String>) {
    let mut follow: BTreeSet<String> = BTreeSet::new();

    // A call writes its return value into x0/r0; the arguments it read are not
    // the value's origin, so nothing is followed there.
    if ins.is_call() && written == return_register(e_machine) {
        let callee = ins
            .branch_target
            .map(|a| format!("call to 0x{a:x}"))
            .unwrap_or_else(|| "indirect call".to_string());
        return (format!("return value of {callee}"), follow);
    }

    if ins.mnem == "adrp" {
        if let Some(page) = ins.imm {
            return (format!("page address 0x{page:x}"), follow);
        }
    }

    // `adrp x8, page` + `add x8, x8, #off`, or `add x8, x20, #off` where x20
    // already holds a page: the value is a real address, not a page.
    if ins.mnem == "add" || ins.mnem == "sub" {
        if let (Some(base), Some(offset)) = (ins.reads.iter().next(), ins.imm) {
            if let Some(page) = resolve_address(insns, index, base, 0) {
                let address = if ins.mnem == "add" {
                    page.wrapping_add(offset)
                } else {
                    page.wrapping_sub(offset)
                };
                return (format!("address 0x{address:x} ({written})"), follow);
            }
        }
    }

    if ins.is_load() {
        if let Some(slot) = ins.mem_reads.iter().next() {
            if let Some(base) = base_of(slot) {
                if let Some(address) = resolve_address(insns, index, base, 0) {
                    let address = address.wrapping_add_signed(slot_disp(slot));
                    return (
                        format!("memory load from 0x{address:x} into {written}"),
                        follow,
                    );
                }
                // A stack slot: keep walking to the store that filled it.
                if matches!(base, "sp" | "x29" | "r11" | "r7") {
                    follow.insert(slot.clone());
                }
            }
            return (format!("memory load from {slot} into {written}"), follow);
        }
    }

    if ins.is_immediate_only() {
        return (
            format!("immediate 0x{:x} into {written}", ins.imm.unwrap_or(0)),
            follow,
        );
    }

    if ins.is_copy() {
        if let Some(source) = ins.reads.iter().next() {
            follow.insert(source.clone());
            return (format!("copy of {source}"), follow);
        }
    }

    if ins.reads.len() == 1 {
        if let Some(source) = ins.reads.iter().next() {
            let op = if ins.imm.is_some() {
                format!("{} {}+imm", ins.mnem, source)
            } else {
                format!("{} of {source}", ins.mnem)
            };
            follow.insert(source.clone());
            return (format!("{op} into {written}"), follow);
        }
    }

    (format!("{} into {written}", ins.mnem), follow)
}

/// Resolve a register that holds an address: `adrp`, `adrp`+`add`/`sub`, or a
/// `mov`/`orr` of such a register. The look-back is short on purpose; a value
/// carried further than a few instructions is not this definition's origin.
fn resolve_address(insns: &[Decoded], index: usize, reg: &str, depth: usize) -> Option<u64> {
    if depth > 4 {
        return None;
    }
    for i in (0..index).rev().take(4) {
        let ins = &insns[i];
        if !ins.writes.contains(reg) {
            continue;
        }
        match ins.mnem.as_str() {
            "adrp" => return ins.imm,
            "add" | "sub" => {
                let base = ins.reads.iter().next()?;
                let page = resolve_address(insns, i, base, depth + 1)?;
                let offset = ins.imm.unwrap_or(0);
                return Some(if ins.mnem == "add" {
                    page.wrapping_add(offset)
                } else {
                    page.wrapping_sub(offset)
                });
            }
            "mov" | "orr" if ins.reads.len() == 1 => {
                let base = ins.reads.iter().next()?;
                return resolve_address(insns, i, base, depth + 1);
            }
            _ => return None,
        }
    }
    None
}

/// Walk forward from `at` to every use of the value, stopping where it is
/// overwritten.
fn trace_forward(insns: &[Decoded], at: usize, target: &str, e_machine: u32) -> Vec<TraceStep> {
    let mut steps: Vec<TraceStep> = Vec::new();
    if at >= insns.len() {
        return steps;
    }
    let mut live: BTreeSet<String> = BTreeSet::new();
    live.insert(target.to_string());

    for (index, ins) in insns.iter().enumerate().skip(at) {
        if ins.is_ret() {
            let carried: Vec<String> = live.iter().cloned().collect();
            if !carried.is_empty() {
                let ret_reg = return_register(e_machine);
                let note = if carried.iter().any(|r| r == ret_reg) {
                    format!("returned in {ret_reg}")
                } else if carried.iter().all(|r| r.starts_with('[')) {
                    "still in memory at return".to_string()
                } else {
                    format!("live in {} at return", carried.join(", "))
                };
                steps.push(TraceStep {
                    address: ins.address,
                    role: "return".to_string(),
                    instruction: ins.text.clone(),
                    note,
                });
            }
            break;
        }

        if ins.is_call() {
            // The argument read is the use; the return value is a new value.
            let arg_uses = live
                .iter()
                .filter(|v| !v.starts_with('[') && ins.reads.contains(*v))
                .count();
            for _ in 0..arg_uses {
                let callee = ins
                    .branch_target
                    .map(|a| format!("call to 0x{a:x}"))
                    .unwrap_or_else(|| "indirect call".to_string());
                steps.push(TraceStep {
                    address: ins.address,
                    role: "call_arg".to_string(),
                    instruction: ins.text.clone(),
                    note: format!("argument to {callee}"),
                });
            }
            if index > at {
                for reg in arg_registers(e_machine) {
                    live.remove(*reg);
                }
                live.remove(return_register(e_machine));
                if live.is_empty() {
                    break;
                }
            }
            continue;
        }

        let used_as_read = live.iter().any(|v| ins.reads.contains(v));
        let used_as_base = live.iter().any(|v| ins.mem_reads.contains(v));
        if used_as_read || used_as_base {
            let note = if ins.is_conditional_branch() {
                "branch condition".to_string()
            } else if used_as_base && !used_as_read {
                "base address of a memory access".to_string()
            } else if ins.is_store() {
                ins.mem_writes
                    .iter()
                    .next()
                    .map(|s| format!("stored to {s}"))
                    .unwrap_or_else(|| format!("used by {}", ins.mnem))
            } else {
                format!("used by {}", ins.mnem)
            };
            steps.push(TraceStep {
                address: ins.address,
                role: "use".to_string(),
                instruction: ins.text.clone(),
                note,
            });
        }

        // A copy moves the value on: stop watching the destination and follow
        // the source instead.
        if ins.is_copy() && index > at {
            if let Some(dest) = ins.writes.iter().next().filter(|d| live.contains(*d)) {
                if let Some(source) = ins.reads.iter().next().filter(|s| s != &dest) {
                    live.remove(dest);
                    live.insert(source.clone());
                    continue;
                }
            }
        }

        // The instruction at `at` produces the value; it does not end it.
        if index > at {
            for written in ins.writes.iter() {
                live.remove(written);
            }
            if live.is_empty() {
                break;
            }
        }
    }

    steps
}

/// Decode one function's bytes into the data-flow model.
pub fn decode(
    bytes: &[u8],
    address: u64,
    e_machine: u32,
    thumb: bool,
) -> Result<Vec<Decoded>, String> {
    let mut cs = match e_machine {
        AARCH64 => Capstone::new()
            .arm64()
            .mode(arch::arm64::ArchMode::Arm)
            .build()
            .map_err(|e| format!("Failed to create ARM64 Capstone: {e}"))?,
        ARM32 => {
            let mode = if thumb {
                arch::arm::ArchMode::Thumb
            } else {
                arch::arm::ArchMode::Arm
            };
            Capstone::new()
                .arm()
                .mode(mode)
                .extra_mode([arch::arm::ArchExtraMode::V8].iter().copied())
                .build()
                .map_err(|e| format!("Failed to create ARM Capstone: {e}"))?
        }
        other => {
            return Err(format!(
                "Trace Value supports AArch64 and ARM32 only; this file is {} (e_machine {other})",
                crate::elf_parser::arch_name(other)
            ))
        }
    };
    cs.set_detail(true)
        .map_err(|e| format!("Failed to enable Capstone detail: {e}"))?;

    let insns = cs
        .disasm_all(bytes, address)
        .map_err(|e| format!("Disassembly error: {e}"))?;

    let mut out = Vec::with_capacity(insns.len());
    for insn in insns.iter() {
        let mnem = insn.mnemonic().unwrap_or("").to_ascii_lowercase();
        let text = format!(
            "{} {}",
            insn.mnemonic().unwrap_or(""),
            insn.op_str().unwrap_or("")
        )
        .trim()
        .to_string();
        let mut decoded = Decoded {
            address: insn.address(),
            mnem,
            text,
            reads: BTreeSet::new(),
            writes: BTreeSet::new(),
            mem_reads: BTreeSet::new(),
            mem_writes: BTreeSet::new(),
            imm: None,
            branch_target: crate::disasm::detail_branch_target(&cs, insn),
        };

        if let Ok(detail) = cs.insn_detail(insn) {
            for reg in detail.regs_read() {
                if let Some(name) = cs.reg_name(*reg) {
                    if let Some(canon) = canonical_reg(&name, e_machine) {
                        decoded.reads.insert(canon);
                    }
                }
            }
            for reg in detail.regs_write() {
                if let Some(name) = cs.reg_name(*reg) {
                    if let Some(canon) = canonical_reg(&name, e_machine) {
                        decoded.writes.insert(canon);
                    }
                }
            }
            decode_operands(&cs, &detail, e_machine, &mut decoded);
        }

        out.push(decoded);
    }
    Ok(out)
}

fn decode_operands(cs: &Capstone, detail: &InsnDetail, e_machine: u32, decoded: &mut Decoded) {
    // A store writes memory, a load reads it. Capstone lists the operands in
    // assembly order, which differs between the store and load forms.
    let memory_is_write = decoded.is_store() && !decoded.is_load();

    match e_machine {
        AARCH64 => {
            if let Some(arch) = detail.arch_detail().arm64() {
                for (index, op) in arch.operands().enumerate() {
                    match op.op_type {
                        Arm64OperandType::Imm(value) => decoded.imm = Some(value as u64),
                        Arm64OperandType::Mem(mem) => {
                            let base = cs
                                .reg_name(mem.base())
                                .and_then(|n| canonical_reg(&n, e_machine));
                            if let Some(base) = base {
                                let key = slot_key(&base, mem.disp() as i64);
                                if memory_is_write || index == 0 {
                                    decoded.mem_writes.insert(key);
                                } else {
                                    decoded.mem_reads.insert(key);
                                }
                            }
                        }
                        Arm64OperandType::Reg(reg) => {
                            if index == 0
                                && decoded.writes.is_empty()
                                && !decoded.is_load()
                                && !decoded.is_store()
                            {
                                if let Some(name) = cs.reg_name(reg) {
                                    if let Some(canon) = canonical_reg(&name, e_machine) {
                                        decoded.writes.insert(canon);
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        ARM32 => {
            if let Some(arch) = detail.arch_detail().arm() {
                for (index, op) in arch.operands().enumerate() {
                    match op.op_type {
                        ArmOperandType::Imm(value) => decoded.imm = Some(value as u64),
                        ArmOperandType::Mem(mem) => {
                            let base = cs
                                .reg_name(mem.base())
                                .and_then(|n| canonical_reg(&n, e_machine));
                            if let Some(base) = base {
                                let key = slot_key(&base, mem.disp() as i64);
                                if memory_is_write || index == 0 {
                                    decoded.mem_writes.insert(key);
                                } else {
                                    decoded.mem_reads.insert(key);
                                }
                            }
                        }
                        ArmOperandType::Reg(reg) => {
                            if index == 0
                                && decoded.writes.is_empty()
                                && !decoded.is_load()
                                && !decoded.is_store()
                            {
                                if let Some(name) = cs.reg_name(reg) {
                                    if let Some(canon) = canonical_reg(&name, e_machine) {
                                        decoded.writes.insert(canon);
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        _ => {}
    }
}

/// Trace one register or stack slot inside the function that contains
/// `address`.
pub fn trace_value(ctx: &ElfContext, address: u64, target: &str) -> TraceValueReport {
    let info = match ctx.get_info() {
        Ok(info) => info,
        Err(err) => return TraceValueReport::failed(0, target, format!("Invalid ELF: {err}")),
    };
    let e_machine = info.e_machine;
    if e_machine != AARCH64 && e_machine != ARM32 {
        return TraceValueReport::failed(
            0,
            target,
            format!(
                "Trace Value supports AArch64 and ARM32 only; this file is {} (e_machine {e_machine})",
                crate::elf_parser::arch_name(e_machine)
            ),
        );
    }

    let canonical = match canonical_target(target, e_machine) {
        Some(c) => c,
        None => {
            return TraceValueReport::failed(
                0,
                target,
                format!(
                    "'{target}' is not a register or stack slot on {}",
                    crate::elf_parser::arch_name(e_machine)
                ),
            )
        }
    };

    let range = crate::decompiler::find_function_range(ctx, address);
    if range.size == 0 {
        let what = if range.name.is_empty() {
            "the function".to_string()
        } else {
            range.name.clone()
        };
        return TraceValueReport::failed(
            range.start,
            &canonical,
            format!("No body found for {what} at 0x{address:x}"),
        );
    }

    let offset = match ctx.vaddr_to_offset(range.start) {
        Some(offset) => offset as usize,
        None => {
            return TraceValueReport::failed(
                range.start,
                &canonical,
                format!("0x{:x} is not inside a mapped segment", range.start),
            )
        }
    };
    let max_bytes = (range.size as usize).min(ctx.raw.len().saturating_sub(offset));
    let slice = &ctx.raw[offset..offset + max_bytes];

    let insns = match decode(slice, range.start, e_machine, range.thumb) {
        Ok(insns) if !insns.is_empty() => insns,
        Ok(_) => {
            return TraceValueReport::failed(
                range.start,
                &canonical,
                "No instructions decoded for the function".to_string(),
            )
        }
        Err(err) => return TraceValueReport::failed(range.start, &canonical, err),
    };

    let mut registers: Vec<String> = insns
        .iter()
        .flat_map(|i| i.writes.iter().chain(i.reads.iter()).cloned())
        .filter(|r| !r.starts_with('[') && r != "pc" && r != "lr" && r != "sp")
        .collect::<BTreeSet<String>>()
        .into_iter()
        .collect();
    registers.sort_by_key(|r| reg_sort_key(r));
    registers.truncate(24);

    // The instruction the user selected: the one at `address`, or the nearest
    // one below it.
    let at = match insns.iter().position(|i| i.address >= address) {
        Some(i) if insns[i].address == address => i,
        Some(i) => i.saturating_sub(1),
        None => insns.len() - 1,
    };

    let (origin, mut steps) = trace_backward(&insns, at, &canonical, e_machine);
    steps.extend(trace_forward(&insns, at, &canonical, e_machine));
    steps.sort_by_key(|s| (s.address, role_rank(&s.role)));
    steps.dedup_by(|a, b| a.address == b.address && a.role == b.role);

    TraceValueReport {
        function_address: range.start,
        function_name: range.name,
        target: canonical,
        origin,
        registers,
        steps,
        error: None,
    }
}

fn reg_sort_key(reg: &str) -> (u8, u32) {
    let (kind, digits) = match reg.strip_prefix('x') {
        Some(d) => (0u8, d),
        None => match reg.strip_prefix('r') {
            Some(d) => (1u8, d),
            None => (2u8, reg),
        },
    };
    (kind, digits.parse::<u32>().unwrap_or(99))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(words: &[u32]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(words.len() * 4);
        for word in words {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    fn decode_aarch64(base: u64, words: &[u32]) -> Vec<Decoded> {
        decode(&encode(words), base, AARCH64, false).expect("decode")
    }

    #[test]
    fn jni_call_chain_origin_is_the_first_argument() {
        // mov x20, x0 ; ldr x8, [x20] ; blr x8 ; ret
        let insns = decode_aarch64(
            0x1000,
            &[0xAA00_03F4, 0xF940_0288, 0xD63F_0100, 0xD65F_03C0],
        );
        assert_eq!(insns.len(), 4);

        // x20 is a copy of x0, so its origin is arg0.
        let (origin, steps) = trace_backward(&insns, 1, "x20", AARCH64);
        assert_eq!(origin, "function argument arg0 (x0)");
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].address, 0x1000);
        assert_eq!(steps[0].role, "origin");

        // Selecting the writing instruction itself still yields the same chain.
        let (origin, steps) = trace_backward(&insns, 0, "x20", AARCH64);
        assert_eq!(origin, "function argument arg0 (x0)");
        assert_eq!(steps[0].address, 0x1000);

        // x8 is loaded from the object x20 points at.
        let (origin, steps) = trace_backward(&insns, 2, "x8", AARCH64);
        assert!(origin.starts_with("memory load from [x20]"), "{origin}");
        assert_eq!(steps[0].address, 0x1004);

        // Forward, x8 is the target of the indirect JNI call.
        let steps = trace_forward(&insns, 2, "x8", AARCH64);
        assert_eq!(steps[0].address, 0x1008);
        assert_eq!(steps[0].role, "call_arg");
        assert!(steps[0].note.contains("indirect call"), "{}", steps[0].note);
    }

    #[test]
    fn adrp_and_add_resolve_to_the_real_address() {
        // adrp x20, #0xb000 (Capstone's adrp immediate is already the absolute
        // page, not the PC-relative delta) ; add x8, x20, #0x2a ; ldr x0, [x8]
        let insns = decode_aarch64(0x2000, &[0xB000_0054, 0x9100_AA88, 0xF940_0100]);
        let (origin, steps) = trace_backward(&insns, 2, "x8", AARCH64);
        assert_eq!(origin, "address 0xb02a (x8)");
        assert_eq!(steps[0].address, 0x2004);
        assert_eq!(steps[0].role, "origin");

        // The loaded value keeps the resolved address in its note.
        let (origin, _) = trace_backward(&insns, 3, "x0", AARCH64);
        assert_eq!(origin, "memory load from 0xb02a into x0");
    }

    #[test]
    fn half_register_writes_feed_their_full_register_and_stack_slots() {
        // mov w0, #1 ; str w0, [sp, #8] ; ldr x2, [sp, #8]
        let insns = decode_aarch64(0x3000, &[0x5280_0020, 0xB900_0BE0, 0xF940_07E2]);
        assert!(insns[0].writes.contains("x0"));
        assert!(insns[1].mem_writes.contains("[sp+0x8]"));
        assert!(insns[2].mem_reads.contains("[sp+0x8]"));

        let (origin, _) = trace_backward(&insns, 3, "x2", AARCH64);
        assert_eq!(origin, "immediate 0x1 into x0");

        let (origin, _) = trace_backward(&insns, 2, "[sp+0x8]", AARCH64);
        assert_eq!(origin, "immediate 0x1 into x0");
    }

    #[test]
    fn forward_walk_marks_branch_conditions_and_return() {
        // ldr x0, [x8] ; cbz x0, #8 ; mov x0, #1 ; ret
        let insns = decode_aarch64(
            0x4000,
            &[0xF940_0100, 0xB400_0040, 0xD280_0020, 0xD65F_03C0],
        );
        let steps = trace_forward(&insns, 0, "x0", AARCH64);
        assert_eq!(steps[0].address, 0x4004);
        assert_eq!(steps[0].note, "branch condition");
        // mov x0, #1 kills the loaded value, so the walk stops before `ret`.
        assert!(!steps.iter().any(|s| s.role == "return"));
    }

    #[test]
    fn arm32_follows_registers_and_stack_slots() {
        // mov r0, r1 ; str r0, [sp, #4] ; ldr r2, [sp, #4]
        let insns = decode(
            &encode(&[0xE1A0_0001, 0xE58D_0004, 0xE59D_2004]),
            0x5000,
            ARM32,
            false,
        )
        .expect("decode");
        assert_eq!(insns.len(), 3);
        assert!(insns[1].mem_writes.contains("[sp+0x4]"));

        let (origin, _) = trace_backward(&insns, 3, "r2", ARM32);
        assert_eq!(origin, "function argument arg1 (r1)");
    }

    #[test]
    fn x86_reports_unsupported_instead_of_a_partial_timeline() {
        let err = decode(&encode(&[0x9090_9090]), 0x1000, 62, false).unwrap_err();
        assert!(
            err.contains("supports AArch64 and ARM32 only"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn targets_are_canonicalised_from_what_the_user_types() {
        assert_eq!(canonical_target("W0", AARCH64).as_deref(), Some("x0"));
        assert_eq!(canonical_target("x29", AARCH64).as_deref(), Some("x29"));
        assert_eq!(
            canonical_target("[sp, #-0x8]", AARCH64).as_deref(),
            Some("[sp-0x8]")
        );
        assert_eq!(canonical_target("q0", AARCH64), None);
        assert_eq!(canonical_target("r0", ARM32).as_deref(), Some("r0"));
        assert_eq!(canonical_target("r13", ARM32).as_deref(), Some("sp"));
        // x86 is out of scope for now, so its registers are not canonicalised.
        assert_eq!(canonical_target("eax", 62), None);
        assert_eq!(canonical_target("r8d", 62), None);
    }
}
