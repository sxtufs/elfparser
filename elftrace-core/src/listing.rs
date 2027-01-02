//! Text renderings of one function: a disassembly listing and a flowchart.
//!
//! Both are what the listing view and the `disassemble` / `flowchart` styles
//! return. They lived inside the in-house decompiler; the engine is gone, the
//! text stays.

use crate::disasm::{disassemble, disassemble_with_resolver};
use crate::elf_parser::ElfContext;
use crate::function_range::find_function_range;
use crate::model::CodeInsItem;
use crate::text::c_comment;
use std::collections::{HashMap, HashSet};

pub fn generate_disassembly_text(ctx: &ElfContext, address: u64) -> String {
    let fn_range = find_function_range(ctx, address);
    let offset = match ctx.vaddr_to_offset(fn_range.start) {
        Some(off) => off as usize,
        None => {
            return format!(
                "; Error: failed to resolve address 0x{:08x} to file offset\n",
                address
            )
        }
    };

    if offset >= ctx.raw.len() {
        return "; Error: offset out of file bounds\n".to_string();
    }

    let code_slice = &ctx.raw[offset..];
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);

    let is_jni = ctx
        .syms_map
        .get(&fn_range.start)
        .map(|s| s.sym.starts_with("Java_") || s.sym == "JNI_OnLoad" || s.jni_method.is_some())
        .unwrap_or(false);

    let insns = match disassemble_with_resolver(
        code_slice,
        fn_range.start,
        fn_range.size,
        e_machine,
        fn_range.thumb,
        None,
        is_jni,
    ) {
        Ok(c) => c.data,
        Err(e) => return format!("; Disassembly error: {}\n", e),
    };

    let mut targets = HashSet::new();
    for ins in &insns {
        let op = &ins.mnemonic;
        if op.starts_with('b')
            || op.starts_with('j')
            || op.starts_with("cb")
            || op.starts_with("tb")
        {
            if let Some(target) = parse_target_addr(&ins.op_str) {
                targets.insert(target);
            }
        }
    }

    let mut out = String::new();
    out.push_str(&format!("; Function: {}\n", fn_range.name));
    out.push_str(&format!(
        "; Address:  0x{:08x} - 0x{:08x} ({})\n\n",
        fn_range.start,
        fn_range.start + fn_range.size,
        crate::plural(fn_range.size, "byte", "bytes")
    ));
    out.push_str(&format!("{}:\n", fn_range.name));

    for ins in &insns {
        if targets.contains(&ins.address) {
            out.push_str(&format!("\nloc_{:08x}:\n", ins.address));
        }

        let bytes_hex = ins
            .bytes
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(" ");

        let comment_str = ins
            .comment
            .as_deref()
            .map(|c| format!("    {}", c))
            .unwrap_or_default();

        out.push_str(&format!(
            "  0x{:08x}:  {:<12}  {:<8} {}{}\n",
            ins.address, bytes_hex, ins.mnemonic, ins.op_str, comment_str
        ));
    }

    out
}

pub fn generate_flowchart_text(ctx: &ElfContext, address: u64) -> String {
    let fn_range = find_function_range(ctx, address);
    let offset = match ctx.vaddr_to_offset(fn_range.start) {
        Some(off) => off as usize,
        None => {
            return format!(
                "Error: failed to resolve address 0x{:08x} to file offset\n",
                address
            )
        }
    };

    if offset >= ctx.raw.len() {
        return "Error: offset out of file bounds\n".to_string();
    }

    if !ctx.is_executable_address(fn_range.start) {
        let section = ctx
            .get_section_name_for_vaddr(fn_range.start)
            .unwrap_or_else(|| "data".to_string());
        return format!(
            "Control Flow Graph unavailable: '{}' is data, not code ({}).\n",
            fn_range.name, section
        );
    }

    let code_slice = &ctx.raw[offset..];
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);

    let insns = match disassemble(
        code_slice,
        fn_range.start,
        fn_range.size,
        e_machine,
        fn_range.thumb,
    ) {
        Ok(c) => c.data,
        Err(e) => return format!("{}\n", c_comment(&format!("Disassembly error: {}", e))),
    };

    if insns.is_empty() {
        return format!("{}\n", c_comment("Error: no instructions found"));
    }

    // Partition instructions into basic blocks
    let mut block_starts = HashSet::new();
    block_starts.insert(insns[0].address);

    for (i, ins) in insns.iter().enumerate() {
        let op = &ins.mnemonic;
        let is_branch = op.starts_with('b')
            || op.starts_with('j')
            || op.starts_with("cb")
            || op.starts_with("tb");
        let is_ret = op == "ret" || op == "leave" || (op == "bx" && ins.op_str == "lr");

        if is_branch {
            if let Some(target) = parse_target_addr(&ins.op_str) {
                block_starts.insert(target);
            }
            if i + 1 < insns.len() {
                block_starts.insert(insns[i + 1].address);
            }
        } else if is_ret && i + 1 < insns.len() {
            block_starts.insert(insns[i + 1].address);
        }
    }

    // Recover jump tables before partitioning so case bodies become block
    // starts and a `br xN` block gets its real outgoing edges, not just a
    // fall-through line.
    let mut switch_edges: HashMap<u64, crate::jumptable::JumpTable> = HashMap::new();
    if e_machine == 183 && !fn_range.thumb {
        for ins in &insns {
            if ins.mnemonic != "br" || ins.op_str.trim().is_empty() {
                continue;
            }
            let block_start = block_starts
                .iter()
                .copied()
                .filter(|a| *a <= ins.address)
                .max()
                .unwrap_or(fn_range.start);
            if let Some(jt) = crate::jumptable::recover(
                ctx,
                block_start,
                ins.address + 4,
                fn_range.start,
                fn_range.start.saturating_add(fn_range.size),
            ) {
                for target in jt.targets() {
                    block_starts.insert(target);
                }
                switch_edges.insert(ins.address, jt);
            }
        }
    }

    let mut blocks = Vec::new();
    let mut current_block = Vec::new();

    for ins in &insns {
        if block_starts.contains(&ins.address) && !current_block.is_empty() {
            blocks.push(current_block);
            current_block = Vec::new();
        }
        current_block.push(ins);
    }
    if !current_block.is_empty() {
        blocks.push(current_block);
    }

    // Map block start address to block index for clean graph labels (Block 0, Block 1...)
    let mut block_map = HashMap::new();
    for (idx, block) in blocks.iter().enumerate() {
        if let Some(first) = block.first() {
            block_map.insert(first.address, idx);
        }
    }

    let mut out = String::new();
    out.push_str(&format!(
        "{}\n",
        c_comment(&format!("CONTROL FLOW GRAPH: {}", fn_range.name))
    ));
    out.push_str(&format!(
        "{}\n\n",
        c_comment(&format!(
            "{} · {} B · 0x{:08x} - 0x{:08x}",
            crate::plural(blocks.len() as u64, "block", "blocks"),
            fn_range.size,
            fn_range.start,
            fn_range.start + fn_range.size
        ))
    ));

    for (idx, block) in blocks.iter().enumerate() {
        let b_start = block.first().unwrap().address;
        let b_end = block.last().unwrap().address;

        if b_start == b_end {
            out.push_str(&format!("Block {} (0x{:08x})\n\n", idx, b_start));
        } else {
            out.push_str(&format!(
                "Block {} (0x{:08x} - 0x{:08x})\n\n",
                idx, b_start, b_end
            ));
        }
        for ins in block {
            out.push_str(&format!(
                "  0x{:08x}:  {:<7} {}\n",
                ins.address, ins.mnemonic, ins.op_str
            ));
        }
        out.push('\n');

        let last_ins = block.last().unwrap();
        let op = &last_ins.mnemonic;
        let next_idx = idx + 1;

        let is_ret = op == "ret" || op == "leave" || (op == "bx" && last_ins.op_str == "lr");
        let is_uncond_jump = op == "b" || op == "jmp" || (op == "bx" && last_ins.op_str != "lr");
        let is_cond_branch = !is_uncond_jump
            && !is_ret
            && (
                op.starts_with("b.")
                    || op.starts_with("beq")
                    || op.starts_with("bne")
                    || op.starts_with("blt")
                    || op.starts_with("ble")
                    || op.starts_with("bgt")
                    || op.starts_with("bge")
                    || op.starts_with("bhi")
                    || op.starts_with("bls")
                    || op.starts_with("cb")
                    || op.starts_with("tb")
                    || op.starts_with('j')
                // x86/x64: je, jne, jl, jle, jg, jge, ja, jb, jz, jnz
            );

        if is_ret {
            out.push_str("       ▼ [EXIT / RETURN]\n");
            if let Some(hint) = return_value_hint(block) {
                out.push_str(&format!("       ; returns {}\n", hint));
            }
            out.push('\n');
        } else if let Some(jt) = switch_edges.get(&last_ins.address) {
            out.push_str(&format!(
                "       ├─► [SWITCH] {} cases on {}\n",
                jt.cases.len(),
                jt.selector_reg
            ));
            for (val, target) in &jt.cases {
                let label = block_map
                    .get(target)
                    .map(|i| format!("Block {} (0x{:08x})", i, target))
                    .unwrap_or_else(|| format!("0x{:08x}", target));
                out.push_str(&format!("       │   case {} -> {}\n", val, label));
            }
            if let Some(target) = jt.default_target {
                let label = block_map
                    .get(&target)
                    .map(|i| format!("Block {} (0x{:08x})", i, target))
                    .unwrap_or_else(|| format!("0x{:08x}", target));
                out.push_str(&format!("       └─► [DEFAULT] -> {}\n", label));
            }
            out.push('\n');
        } else if is_uncond_jump {
            if let Some(target) = parse_target_addr(&last_ins.op_str) {
                let target_label = block_map
                    .get(&target)
                    .map(|i| format!("Block {} (0x{:08x})", i, target))
                    .unwrap_or_else(|| format!("0x{:08x}", target));
                out.push_str(&format!(
                    "       │ (jump -> {})\n       ▼\n\n",
                    target_label
                ));
            } else {
                out.push_str("       │ (jump)\n       ▼\n\n");
            }
        } else if is_cond_branch {
            if let Some(target) = parse_target_addr(&last_ins.op_str) {
                let target_label = block_map
                    .get(&target)
                    .map(|i| format!("Block {} (0x{:08x})", i, target))
                    .unwrap_or_else(|| format!("0x{:08x}", target));
                out.push_str(&format!("       ├─► [TRUE]  branch -> {}\n", target_label));
                if next_idx < blocks.len() {
                    out.push_str(&format!(
                        "       ▼   [FALSE] fallthrough to Block {}\n\n",
                        next_idx
                    ));
                } else {
                    out.push_str("       ▼   [FALSE] fallthrough\n\n");
                }
            } else {
                out.push_str("       ├─► [TRUE]  branch\n");
                if next_idx < blocks.len() {
                    out.push_str(&format!(
                        "       ▼   [FALSE] fallthrough to Block {}\n\n",
                        next_idx
                    ));
                } else {
                    out.push_str("       ▼   [FALSE] fallthrough\n\n");
                }
            }
        } else if next_idx < blocks.len() {
            out.push_str(&format!(
                "       │\n       ▼ (fallthrough to Block {})\n\n",
                next_idx
            ));
        } else {
            out.push_str("       │\n       ▼ (fallthrough)\n\n");
        }
    }

    out
}

/// What an exit block hands back, read from the last instruction that wrote the
/// return register (w0/x0, or r0 in 32-bit ARM). IDA prints the same hint beside
/// a `ret`; here it becomes `; returns 0 (false / NULL)` under `[EXIT / RETURN]`.
///
/// Returns `None` whenever the value cannot be named with certainty: a call
/// after the last write means w0 is the callee's return, and a computed value
/// (`add w0, w0, #1`, a load, `pop {pc}` after a restore) is not guessed.
fn return_value_hint(block: &[&CodeInsItem]) -> Option<String> {
    let (_, body) = block.split_last()?;
    // Four instructions is the window IDA uses to look back for the value; a
    // longer gap usually means the register was set in a path this block does
    // not show.
    for ins in body.iter().rev().take(4) {
        let mnemonic = ins.mnemonic.to_ascii_lowercase();
        if matches!(mnemonic.as_str(), "bl" | "blx" | "blr" | "call" | "callq") {
            return None;
        }
        let mut operands = ins.op_str.split(',').map(str::trim);
        let dest = operands.next().unwrap_or("").to_ascii_lowercase();
        if !matches!(dest.as_str(), "w0" | "x0" | "r0") {
            continue;
        }
        let src = operands.next().unwrap_or("").to_ascii_lowercase();

        match mnemonic.as_str() {
            "mov" | "movz" | "movs" => {
                if src == dest {
                    // `mov r0, r0` copies nothing this block produced.
                    return None;
                }
                if src == "wzr" || src == "xzr" {
                    return Some(RETURN_ZERO.to_string());
                }
                if let Some(value) = parse_immediate(&src) {
                    return Some(match value {
                        0 => RETURN_ZERO.to_string(),
                        1 => RETURN_ONE.to_string(),
                        other => other.to_string(),
                    });
                }
                if is_gpr(&src) {
                    return Some(format!("x{}", &src[1..]));
                }
                return None;
            }
            _ => return None,
        }
    }
    None
}

const RETURN_ZERO: &str = "0 (false / NULL)";
const RETURN_ONE: &str = "1 (true)";

fn is_gpr(op: &str) -> bool {
    let mut chars = op.chars();
    matches!(chars.next(), Some('w') | Some('x') | Some('r'))
        && chars.clone().count() > 0
        && chars.all(|c| c.is_ascii_digit())
}

/// A constant operand: `#0`, `#1`, `#0x2a`, `0`, `0x2a`.
fn parse_immediate(op: &str) -> Option<u64> {
    let text = op.trim().trim_start_matches('#');
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok();
    }
    text.parse::<u64>().ok()
}

fn parse_target_addr(op_str: &str) -> Option<u64> {
    for part in op_str.split(',') {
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

#[cfg(test)]
mod return_hint_tests {
    use super::{return_value_hint, CodeInsItem};

    fn ins(mnemonic: &str, op_str: &str) -> CodeInsItem {
        CodeInsItem {
            address: 0x1000,
            bytes: Vec::new(),
            mnemonic: mnemonic.to_string(),
            op_str: op_str.to_string(),
            comment: None,
            json: None,
        }
    }

    fn hint(body: Vec<CodeInsItem>) -> Option<String> {
        let mut block: Vec<CodeInsItem> = body;
        block.push(ins("ret", ""));
        let refs: Vec<&CodeInsItem> = block.iter().collect();
        return_value_hint(&refs)
    }

    #[test]
    fn zero_constant_is_named_false_and_null() {
        assert_eq!(
            hint(vec![ins("mov", "w0, #0")]).as_deref(),
            Some("0 (false / NULL)")
        );
        assert_eq!(
            hint(vec![ins("mov", "w0, wzr")]).as_deref(),
            Some("0 (false / NULL)")
        );
        assert_eq!(
            hint(vec![ins("movz", "w0, #0")]).as_deref(),
            Some("0 (false / NULL)")
        );
    }

    #[test]
    fn one_constant_is_named_true() {
        assert_eq!(
            hint(vec![ins("mov", "w0, #1")]).as_deref(),
            Some("1 (true)")
        );
        assert_eq!(
            hint(vec![ins("mov", "w0, #0x1")]).as_deref(),
            Some("1 (true)")
        );
    }

    #[test]
    fn other_constants_print_their_value() {
        assert_eq!(hint(vec![ins("mov", "w0, #42")]).as_deref(), Some("42"));
    }

    #[test]
    fn register_copy_names_the_source() {
        assert_eq!(hint(vec![ins("mov", "x0, x19")]).as_deref(), Some("x19"));
        // A 32-bit copy is still the 64-bit register named by x.
        assert_eq!(hint(vec![ins("mov", "w0, w1")]).as_deref(), Some("x1"));
    }

    #[test]
    fn the_write_may_follow_other_instructions() {
        let body = vec![
            ins("stp", "x29, x30, [sp, #-16]!"),
            ins("mov", "w0, #1"),
            ins("ldp", "x29, x30, [sp], #16"),
        ];
        assert_eq!(hint(body).as_deref(), Some("1 (true)"));
    }

    #[test]
    fn a_call_after_the_write_makes_the_value_unknown() {
        let body = [ins("mov", "w0, #0"), ins("bl", "0x2000"), ins("ret", "")];
        let refs: Vec<&CodeInsItem> = body.iter().collect();
        assert_eq!(return_value_hint(&refs), None);
    }

    #[test]
    fn computed_values_are_not_guessed() {
        assert_eq!(hint(vec![ins("add", "w0, w0, #1")]), None);
        assert_eq!(hint(vec![ins("ldr", "w0, [x0]")]), None);
        assert_eq!(hint(vec![ins("mov", "r0, r0")]), None);
        assert_eq!(hint(vec![ins("ret", "")]), None);
    }

    #[test]
    fn a_write_further_back_than_the_lookback_is_ignored() {
        let body = vec![
            ins("mov", "w0, #0"),
            ins("nop", ""),
            ins("nop", ""),
            ins("nop", ""),
            ins("nop", ""),
        ];
        assert_eq!(hint(body), None);
    }
}
