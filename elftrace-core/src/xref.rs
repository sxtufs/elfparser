use crate::disasm::disassemble;
use crate::elf_parser::ElfContext;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, VecDeque};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XRefItem {
    pub from_address: u64,
    pub to_address: u64,
    pub kind: String,
    pub instruction: String,
    pub caller_func: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XRefResponse {
    pub target_address: u64,
    pub refs: Vec<XRefItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalleeItem {
    pub target_address: u64,
    pub target_name: String,
    pub instruction: String,
    pub call_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallHierarchy {
    pub function_address: u64,
    pub function_name: String,
    pub callers: Vec<XRefItem>,
    pub callees: Vec<CalleeItem>,
}

/// Decode one ARM64 branch instruction word into (target, kind, mnemonic).
/// `kind` is "Call" for BL, "Jump" for everything else.
/// Returns None if the word is not a recognized branch.
pub fn decode_arm64_branch_insn(
    word: u32,
    from_addr: u64,
) -> Option<(u64, &'static str, &'static str)> {
    // 1. BL
    if (word & 0xFC00_0000) == 0x9400_0000 {
        let imm26 = word & 0x03FF_FFFF;
        let offset = if (imm26 & 0x0200_0000) != 0 {
            ((imm26 as i64) | !0x03FF_FFFF) << 2
        } else {
            (imm26 as i64) << 2
        };
        let to_addr = (from_addr as i64).wrapping_add(offset) as u64;
        return Some((to_addr, "Call", "bl"));
    }
    // 2. B
    if (word & 0xFC00_0000) == 0x1400_0000 {
        let imm26 = word & 0x03FF_FFFF;
        let offset = if (imm26 & 0x0200_0000) != 0 {
            ((imm26 as i64) | !0x03FF_FFFF) << 2
        } else {
            (imm26 as i64) << 2
        };
        let to_addr = (from_addr as i64).wrapping_add(offset) as u64;
        return Some((to_addr, "Jump", "b"));
    }
    // 3. B.cond
    if (word & 0xFF00_0010) == 0x5400_0000 {
        let imm19 = (word >> 5) & 0x0007_FFFF;
        let offset = if (imm19 & 0x0004_0000) != 0 {
            ((imm19 as i64) | !0x0007_FFFF) << 2
        } else {
            (imm19 as i64) << 2
        };
        let to_addr = (from_addr as i64).wrapping_add(offset) as u64;
        return Some((to_addr, "Jump", "b.cond"));
    }
    // 4. CBZ / CBNZ
    if (word & 0x7E00_0000) == 0x3400_0000 {
        let imm19 = (word >> 5) & 0x0007_FFFF;
        let offset = if (imm19 & 0x0004_0000) != 0 {
            ((imm19 as i64) | !0x0007_FFFF) << 2
        } else {
            (imm19 as i64) << 2
        };
        let to_addr = (from_addr as i64).wrapping_add(offset) as u64;
        let mnem = if (word & 0x0100_0000) != 0 {
            "cbnz"
        } else {
            "cbz"
        };
        return Some((to_addr, "Jump", mnem));
    }
    // 5. TBZ / TBNZ
    if (word & 0x7E00_0000) == 0x3600_0000 {
        let imm14 = (word >> 5) & 0x0000_3FFF;
        let offset = if (imm14 & 0x0000_2000) != 0 {
            ((imm14 as i64) | !0x3FFF) << 2
        } else {
            (imm14 as i64) << 2
        };
        let to_addr = (from_addr as i64).wrapping_add(offset) as u64;
        let mnem = if (word & 0x0100_0000) != 0 {
            "tbnz"
        } else {
            "tbz"
        };
        return Some((to_addr, "Jump", mnem));
    }
    None
}

/// On-demand targeted XREF scanner:
/// Only finds callers to `target_vaddr`.
/// Allocates ZERO memory for unrelated instructions in massive binaries like Chrome.
pub fn find_callers_to(ctx: &ElfContext, target_vaddr: u64) -> Vec<XRefItem> {
    let mut refs = Vec::new();
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);

    let obj_file = match object::File::parse(&*ctx.raw) {
        Ok(f) => f,
        Err(_) => return refs,
    };

    use object::{Object, ObjectSection, ObjectSegment, ObjectSymbol};

    // Symbol bounds for naming callers (binary search)
    let mut sym_table: Vec<(u64, u64, String)> = Vec::new();
    for sym in obj_file.symbols() {
        if let Ok(name) = sym.name() {
            if !name.is_empty() && sym.size() > 0 {
                sym_table.push((sym.address(), sym.address() + sym.size(), name.to_string()));
            }
        }
    }
    for sym in obj_file.dynamic_symbols() {
        if let Ok(name) = sym.name() {
            if !name.is_empty() && sym.size() > 0 {
                sym_table.push((sym.address(), sym.address() + sym.size(), name.to_string()));
            }
        }
    }
    sym_table.sort_by_key(|s| s.0);

    let find_caller = |addr: u64| -> Option<String> {
        match sym_table.binary_search_by(|(start, end, _)| {
            if addr < *start {
                std::cmp::Ordering::Greater
            } else if addr >= *end {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        }) {
            Ok(idx) => Some(sym_table[idx].2.clone()),
            Err(_) => None,
        }
    };

    // Collect executable code regions from PT_LOAD segments first (works even when
    // protectors like LIAPP strip/corrupt section headers), falling back to .text/.plt sections.
    let mut exec_regions: Vec<(u64, &[u8])> = Vec::new();
    for segment in obj_file.segments() {
        if let object::SegmentFlags::Elf { p_flags, .. } = segment.flags() {
            if (p_flags.0 & 1) != 0 {
                if let Ok(data) = segment.data() {
                    if !data.is_empty() {
                        exec_regions.push((segment.address(), data));
                    }
                }
            }
        }
    }
    if exec_regions.is_empty() {
        for section in obj_file.sections() {
            let name = section.name().unwrap_or("");
            if name == ".text" || name == ".plt" {
                if let Ok(data) = section.data() {
                    if !data.is_empty() {
                        exec_regions.push((section.address(), data));
                    }
                }
            }
        }
    }

    // False-positive filtering: the branch scanners below decode EVERY aligned
    // word of every executable segment, including literal pools and padding
    // embedded in .text. A data
    // word that happens to look like `bl <target>` is not a real caller.
    //
    // The ONLY safe filter here is: the target must actually live in an
    // executable region. XREFing into .rodata/.data has no real branch callers,
    // and this never drops a real caller. (An earlier attempt also required the
    // caller to fall inside a *sized* symbol, but that silently dropped real
    // call sites in stripped/packed libraries where most functions have size 0
    // or no local symbol — turning 40+ matches into 0. Reverted.)
    let target_in_exec = exec_regions.iter().any(|(base, d)| {
        target_vaddr >= *base && target_vaddr < base.saturating_add(d.len() as u64)
    });
    if !target_in_exec {
        return refs;
    }

    for (sec_vaddr, data) in exec_regions {
        {
            {
                if e_machine == 183 {
                    // Fast direct 4-byte ARM64 hardware decoding
                    let mut i = 0;
                    while i + 4 <= data.len() {
                        let word = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
                        let from_addr = sec_vaddr + i as u64;

                        // Skip obvious padding/zero words — never valid branches.
                        if word != 0 {
                            if let Some((to_addr, kind, mnem)) =
                                decode_arm64_branch_insn(word, from_addr)
                            {
                                if to_addr == target_vaddr {
                                    refs.push(XRefItem {
                                        from_address: from_addr,
                                        to_address: to_addr,
                                        kind: kind.to_string(),
                                        instruction: format!("{:<7} #0x{:x}", mnem, to_addr),
                                        caller_func: find_caller(from_addr),
                                    });
                                }
                            }
                        }

                        i += 4;
                    }
                } else if e_machine == 40 {
                    // Direct ARM32 + Thumb-2 hardware decoding (never stops on literal pools)
                    let target_clean = target_vaddr & !1;
                    let mut seen_from = std::collections::HashSet::new();

                    // 1. Thumb-2 32-bit BL / BLX scan (2-byte aligned)
                    let mut i = 0usize;
                    while i + 4 <= data.len() {
                        let hw1 = u16::from_le_bytes(data[i..i + 2].try_into().unwrap());
                        let hw2 = u16::from_le_bytes(data[i + 2..i + 4].try_into().unwrap());
                        if (hw1 & 0xF800) == 0xF000 && (hw2 & 0xC000) == 0xC000 {
                            let from_addr = sec_vaddr + i as u64;
                            let s = ((hw1 >> 10) & 1) as i64;
                            let imm10 = (hw1 & 0x03FF) as i64;
                            let j1 = ((hw2 >> 13) & 1) as i64;
                            let j2 = ((hw2 >> 11) & 1) as i64;
                            let i1 = (!(j1 ^ s)) & 1;
                            let i2 = (!(j2 ^ s)) & 1;
                            let imm11 = (hw2 & 0x07FF) as i64;
                            let is_bl = (hw2 & 0x1000) != 0;
                            let mut imm =
                                (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1);
                            if s != 0 {
                                imm |= !0x01FF_FFFF;
                            }
                            let to_addr = if is_bl {
                                (from_addr + 4).wrapping_add(imm as u64)
                            } else {
                                ((from_addr + 4) & !3).wrapping_add((imm & !3) as u64)
                            };
                            if (to_addr & !1) == target_clean && seen_from.insert(from_addr) {
                                let mnem = if is_bl { "bl" } else { "blx" };
                                refs.push(XRefItem {
                                    from_address: from_addr,
                                    to_address: to_addr,
                                    kind: "Call".to_string(),
                                    instruction: format!("{:<7} #0x{:x}", mnem, to_addr),
                                    caller_func: find_caller(from_addr),
                                });
                            }
                        }
                        i += 2;
                    }

                    // 2. ARM32 32-bit BL / BLX scan (4-byte aligned)
                    let mut j = 0usize;
                    while j + 4 <= data.len() {
                        let word = u32::from_le_bytes(data[j..j + 4].try_into().unwrap());
                        let from_addr = sec_vaddr + j as u64;
                        let is_arm_bl = (word & 0x0F00_0000) == 0x0B00_0000
                            && (word & 0xF000_0000) != 0xF000_0000;
                        let is_arm_blx = (word & 0xFE00_0000) == 0xFA00_0000;
                        if is_arm_bl || is_arm_blx {
                            let mut imm24 = (word & 0x00FF_FFFF) as i64;
                            if (imm24 & 0x0080_0000) != 0 {
                                imm24 |= !0x00FF_FFFF;
                            }
                            let h = if is_arm_blx {
                                (((word >> 24) & 1) as i64) << 1
                            } else {
                                0
                            };
                            let to_addr = (from_addr + 8).wrapping_add(((imm24 << 2) | h) as u64);
                            if (to_addr & !1) == target_clean && seen_from.insert(from_addr) {
                                let mnem = if is_arm_bl { "bl" } else { "blx" };
                                refs.push(XRefItem {
                                    from_address: from_addr,
                                    to_address: to_addr,
                                    kind: "Call".to_string(),
                                    instruction: format!("{:<7} #0x{:x}", mnem, to_addr),
                                    caller_func: find_caller(from_addr),
                                });
                            }
                        }
                        j += 4;
                    }
                } else {
                    // Fallback Capstone scan for x86 / x86_64
                    let insns =
                        match disassemble(data, sec_vaddr, data.len() as u64, e_machine, false) {
                            Ok(c) => c.data,
                            Err(_) => continue,
                        };
                    for ins in insns {
                        let mnem = ins.mnemonic.as_str();
                        let ops = ins.op_str.as_str();
                        let from_addr = ins.address;
                        if mnem == "call" {
                            if let Some(to_addr) = parse_imm_addr(ops) {
                                if to_addr == target_vaddr {
                                    refs.push(XRefItem {
                                        from_address: from_addr,
                                        to_address: to_addr,
                                        kind: "Call".to_string(),
                                        instruction: format!("{:<7} {}", mnem, ops),
                                        caller_func: find_caller(from_addr),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    refs
}

/// Extracts the Call Hierarchy (Callers & Callees) for a specific function on demand
pub fn get_hierarchy(ctx: &ElfContext, address: u64) -> CallHierarchy {
    let fn_range = crate::decompiler::find_function_range(ctx, address);
    let callers = find_callers_to(ctx, address);

    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    let mut callees_map: HashMap<u64, (String, String, usize)> = HashMap::new();

    if let Some(offset) = ctx.vaddr_to_offset(fn_range.start) {
        let max_bytes = (fn_range.size as usize).min(ctx.raw.len().saturating_sub(offset as usize));
        let slice = &ctx.raw[offset as usize..offset as usize + max_bytes];
        if let Ok(insns) = disassemble(
            slice,
            fn_range.start,
            max_bytes as u64,
            e_machine,
            fn_range.thumb,
        ) {
            let mut jni_regs: HashMap<String, &'static str> = HashMap::new();
            for ins in insns.data {
                let mnem = ins.mnemonic.as_str();
                let ops = ins.op_str.as_str();

                if mnem == "ldr" {
                    if let Some(start_b) = ops.find('[') {
                        if let Some(end_b) = ops.find(']') {
                            let inside = &ops[start_b + 1..end_b];
                            let parts: Vec<&str> = inside.split(',').map(|s| s.trim()).collect();
                            if parts.len() == 2 {
                                let base_reg = parts[0].to_lowercase();
                                if base_reg != "sp" && base_reg != "x29" {
                                    let imm_str = parts[1].trim_start_matches('#');
                                    let off_opt =
                                        if imm_str.starts_with("0x") || imm_str.starts_with("0X") {
                                            u64::from_str_radix(&imm_str[2..], 16).ok()
                                        } else {
                                            imm_str.parse::<u64>().ok()
                                        };
                                    if let Some(off) = off_opt {
                                        if let Some(jni_fn) =
                                            crate::jni_resolver::resolve_jni_offset(
                                                off,
                                                e_machine == 183,
                                            )
                                        {
                                            let dst_reg = ops
                                                .split(',')
                                                .next()
                                                .unwrap_or("")
                                                .trim()
                                                .to_lowercase();
                                            jni_regs.insert(dst_reg, jni_fn);
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else if mnem == "bl" || mnem == "blx" || mnem == "call" {
                    if let Some(target) = parse_imm_addr(ops) {
                        let name = ctx
                            .syms_map
                            .get(&target)
                            .map(|s| s.sym.clone())
                            .unwrap_or_else(|| format!("sub_{:08X}", target));
                        let entry = callees_map.entry(target).or_insert((
                            name,
                            format!("{} {}", mnem, ops),
                            0,
                        ));
                        entry.2 += 1;
                    }
                } else if mnem == "blr" || mnem == "br" {
                    let reg = ops.trim().to_lowercase();
                    if let Some(&jni_fn) = jni_regs.get(&reg) {
                        let fake_addr = 0;
                        let entry = callees_map.entry(fake_addr).or_insert((
                            format!("JNI: {}", jni_fn),
                            format!("{} {}", mnem, ops),
                            0,
                        ));
                        entry.2 += 1;
                    }
                }
            }
        }
    }

    let mut callees: Vec<CalleeItem> = callees_map
        .into_iter()
        .map(|(addr, (name, insn, count))| CalleeItem {
            target_address: addr,
            target_name: name,
            instruction: insn,
            call_count: count,
        })
        .collect();
    callees.sort_by_key(|c| c.target_address);

    CallHierarchy {
        function_address: address,
        function_name: fn_range.name,
        callers,
        callees,
    }
}

fn parse_imm_addr(s: &str) -> Option<u64> {
    for part in s.split(',') {
        let trimmed = part.trim().trim_start_matches('#');
        if trimmed.starts_with("0x") || trimmed.starts_with("0X") {
            if let Ok(addr) = u64::from_str_radix(&trimmed[2..], 16) {
                return Some(addr);
            }
        } else if let Ok(addr) = u64::from_str_radix(trimmed, 16) {
            if addr > 0x1000 {
                return Some(addr);
            }
        }
    }
    None
}

/// One branch on the static path from a function entry to a target offset.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionPoint {
    /// Address of the branch instruction that makes the decision.
    pub address: u64,
    /// Condition plus branch, e.g. `cmp w8, #1; b.ne #0x6bc98`.
    pub instruction: String,
    /// `TRUE`, `FALSE`, `case N` or `default`.
    pub edge: String,
    /// The block this edge leads to.
    pub target_address: u64,
}

/// Static decision-point path to a virtual address inside one function.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathToOffset {
    pub target_address: u64,
    pub function_address: u64,
    pub function_name: String,
    /// Start of the basic block that contains `target_address`.
    pub block_address: u64,
    /// `target_address - function_address`.
    pub function_offset: u64,
    pub decision_points: Vec<DecisionPoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathEdge {
    True,
    False,
    Case(usize),
    Default,
    Fallthrough,
    Unconditional,
}

impl PathEdge {
    fn label(self) -> String {
        match self {
            PathEdge::True => "TRUE".to_string(),
            PathEdge::False => "FALSE".to_string(),
            PathEdge::Case(n) => format!("case {}", n),
            PathEdge::Default => "default".to_string(),
            PathEdge::Fallthrough => "fallthrough".to_string(),
            PathEdge::Unconditional => "unconditional".to_string(),
        }
    }

    fn is_decision(self) -> bool {
        matches!(
            self,
            PathEdge::True | PathEdge::False | PathEdge::Case(_) | PathEdge::Default
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathTerm {
    Return,
    Indirect,
    Call,
    Unconditional,
    Conditional,
    Other,
}

/// Classify a block terminator across AArch64, ARM32 and x86-64.
fn path_term(mnemonic: &str, op_str: &str) -> PathTerm {
    let m = mnemonic.trim().to_ascii_lowercase();
    let base = m.split('.').next().unwrap_or(m.as_str());
    match base {
        "ret" | "eret" | "retaa" | "retab" | "eretaa" | "eretab" => PathTerm::Return,
        "br" | "braa" | "braaz" | "brab" | "brabz" | "brx" => PathTerm::Indirect,
        "bx" => {
            if op_str.trim().eq_ignore_ascii_case("lr") {
                PathTerm::Return
            } else {
                PathTerm::Indirect
            }
        }
        "bl" | "blx" | "blr" | "blraa" | "call" | "callq" => PathTerm::Call,
        "cbz" | "cbnz" | "tbz" | "tbnz" => PathTerm::Conditional,
        "b" => {
            if m == "b" || m == "b.w" || m == "b.n" {
                PathTerm::Unconditional
            } else {
                // `b.eq`, `b.ne`, ...
                PathTerm::Conditional
            }
        }
        "jmp" => PathTerm::Unconditional,
        _ => {
            const ARM_CONDS: [&str; 17] = [
                "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt",
                "gt", "le", "al",
            ];
            if m.starts_with('j') {
                // x86-64 `je`, `jne`, `jae`, ... (jmp handled above).
                PathTerm::Conditional
            } else if let Some(cond) = m.strip_prefix('b') {
                if ARM_CONDS.contains(&cond) {
                    PathTerm::Conditional
                } else {
                    PathTerm::Other
                }
            } else {
                PathTerm::Other
            }
        }
    }
}

struct PathBlock {
    start: u64,
    end: u64,
    first: usize,
    last: usize,
    succs: Vec<(u64, PathEdge)>,
}

fn is_condition_setter(mnemonic: &str) -> bool {
    let m = mnemonic.trim().to_ascii_lowercase();
    matches!(
        m.as_str(),
        "cmp" | "cmn" | "tst" | "ccmp" | "ccmn" | "subs" | "ands"
    )
}

fn decision_instruction(insns: &[crate::model::CodeInsItem], block: &PathBlock) -> String {
    let last = &insns[block.last];
    let branch = format!("{} {}", last.mnemonic, last.op_str)
        .trim()
        .to_string();
    if block.last > block.first {
        let prev = &insns[block.last - 1];
        if is_condition_setter(&prev.mnemonic) {
            return format!("{} {}; {}", prev.mnemonic, prev.op_str.trim(), branch);
        }
    }
    branch
}

fn path_block_of(blocks: &[PathBlock], address: u64) -> Option<usize> {
    blocks
        .iter()
        .position(|b| address >= b.start && address < b.end)
}

/// Find the function that contains `target`, rebuild its basic-block CFG from
/// the disassembly, and walk it backwards from the entry block to report every
/// branch decision that selects the path to `target`.
pub fn path_to_offset(ctx: &ElfContext, target: u64) -> PathToOffset {
    let range = crate::decompiler::find_function_range(ctx, target);
    let func_start = range.start;
    let func_end = range.start.saturating_add(range.size);
    let mut out = PathToOffset {
        target_address: target,
        function_address: func_start,
        function_name: range.name.clone(),
        block_address: 0,
        function_offset: target.saturating_sub(func_start),
        decision_points: Vec::new(),
        error: None,
    };
    if range.size == 0 || target < func_start || target >= func_end {
        out.error = Some(format!(
            "0x{:x} is outside the function at 0x{:x} ({:#x} bytes)",
            target, func_start, range.size
        ));
        return out;
    }
    let Some(off) = ctx.vaddr_to_offset(func_start) else {
        out.error = Some(format!("0x{:x} does not map to a file offset", func_start));
        return out;
    };
    let off = off as usize;
    if off >= ctx.raw.len() {
        out.error = Some("function starts past the end of the file".to_string());
        return out;
    }
    let size = range.size.min((ctx.raw.len() - off) as u64);
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    let code = match disassemble(&ctx.raw[off..], func_start, size, e_machine, range.thumb) {
        Ok(code) => code,
        Err(e) => {
            out.error = Some(format!("Disassembly error: {}", e));
            return out;
        }
    };
    let insns = code.data;
    if insns.is_empty() {
        out.error = Some("the function has no decodable instructions".to_string());
        return out;
    }
    let addr_to_idx: HashMap<u64, usize> = insns
        .iter()
        .enumerate()
        .map(|(i, ins)| (ins.address, i))
        .collect();

    // Leaders: the entry, every branch target, and the instruction after every
    // control-flow terminator (calls fall through, so they do not split).
    let mut leaders: BTreeSet<u64> = BTreeSet::new();
    leaders.insert(insns[0].address);
    for (i, ins) in insns.iter().enumerate() {
        let kind = path_term(&ins.mnemonic, &ins.op_str);
        if kind != PathTerm::Other && kind != PathTerm::Call {
            if let Some(next) = insns.get(i + 1) {
                leaders.insert(next.address);
            }
        }
        if matches!(kind, PathTerm::Conditional | PathTerm::Unconditional) {
            if let Some(t) = parse_imm_addr(&ins.op_str) {
                if t >= func_start && t < func_end {
                    leaders.insert(t);
                }
            }
        }
    }
    let mut starts: Vec<usize> = leaders
        .iter()
        .filter_map(|a| addr_to_idx.get(a).copied())
        .collect();
    starts.sort_unstable();
    starts.dedup();

    let mut blocks: Vec<PathBlock> = Vec::with_capacity(starts.len());
    for (n, &first) in starts.iter().enumerate() {
        let last = starts
            .get(n + 1)
            .map(|&next| next.saturating_sub(1))
            .unwrap_or(insns.len() - 1);
        if last < first {
            continue;
        }
        let block_start = insns[first].address;
        let block_end = starts
            .get(n + 1)
            .map(|&next| insns[next].address)
            .unwrap_or(func_end)
            .min(func_end);
        let last_ins = &insns[last];
        let kind = path_term(&last_ins.mnemonic, &last_ins.op_str);
        let fallthrough = insns
            .get(last + 1)
            .map(|i| i.address)
            .filter(|a| *a < func_end);
        let mut succs: Vec<(u64, PathEdge)> = Vec::new();
        match kind {
            PathTerm::Conditional => {
                if let Some(t) = parse_imm_addr(&last_ins.op_str) {
                    if t >= func_start && t < func_end {
                        succs.push((t, PathEdge::True));
                    }
                }
                if let Some(f) = fallthrough {
                    succs.push((f, PathEdge::False));
                }
            }
            PathTerm::Unconditional => {
                if let Some(t) = parse_imm_addr(&last_ins.op_str) {
                    if t >= func_start && t < func_end {
                        succs.push((t, PathEdge::Unconditional));
                    }
                }
            }
            PathTerm::Indirect => {
                if let Some(table) = crate::decompiler::structuring::jumptable::recover(
                    ctx,
                    block_start,
                    block_end,
                    func_start,
                    func_end,
                ) {
                    for (n, (_, target)) in table.cases.iter().enumerate() {
                        if *target >= func_start && *target < func_end {
                            succs.push((*target, PathEdge::Case(n)));
                        }
                    }
                    if let Some(d) = table.default_target {
                        if d >= func_start && d < func_end {
                            succs.push((d, PathEdge::Default));
                        }
                    }
                }
            }
            PathTerm::Call | PathTerm::Other => {
                if let Some(f) = fallthrough {
                    succs.push((f, PathEdge::Fallthrough));
                }
            }
            PathTerm::Return => {}
        }
        blocks.push(PathBlock {
            start: block_start,
            end: block_end.max(block_start + 4),
            first,
            last,
            succs,
        });
    }
    if blocks.is_empty() {
        out.error = Some("the CFG has no blocks".to_string());
        return out;
    }

    let target_block = match path_block_of(&blocks, target) {
        Some(b) => b,
        None => {
            out.error = Some(format!(
                "no basic block contains 0x{:x} (the target may be in data)",
                target
            ));
            return out;
        }
    };
    out.block_address = blocks[target_block].start;
    if target_block == 0 {
        return out;
    }

    // Shortest path (BFS) from the entry block to the target block.
    let mut prev: Vec<Option<(usize, PathEdge, u64)>> = vec![None; blocks.len()];
    let mut visited = vec![false; blocks.len()];
    let mut queue: VecDeque<usize> = VecDeque::new();
    visited[0] = true;
    queue.push_back(0);
    while let Some(from) = queue.pop_front() {
        if from == target_block {
            break;
        }
        for (raw, edge) in &blocks[from].succs {
            let Some(to) = path_block_of(&blocks, *raw) else {
                continue;
            };
            if !visited[to] {
                visited[to] = true;
                prev[to] = Some((from, *edge, *raw));
                queue.push_back(to);
            }
        }
    }
    if !visited[target_block] {
        out.error = Some(format!(
            "no path from the entry of {} to 0x{:x}",
            range.name, target
        ));
        return out;
    }

    let mut path: Vec<usize> = Vec::new();
    let mut cur = target_block;
    loop {
        path.push(cur);
        match prev[cur] {
            Some((from, _, _)) => cur = from,
            None => break,
        }
    }
    path.reverse();

    for pair in path.windows(2) {
        let from = pair[0];
        let to = pair[1];
        let Some((_, edge, raw_target)) = prev[to] else {
            continue;
        };
        if !edge.is_decision() {
            continue;
        }
        let block = &blocks[from];
        out.decision_points.push(DecisionPoint {
            address: insns[block.last].address,
            instruction: decision_instruction(&insns, block),
            edge: edge.label(),
            target_address: raw_target,
        });
    }
    out
}
