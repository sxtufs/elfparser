//! Which function an address belongs to, and how far it extends.
//!
//! Everything that reports or rewrites a function needs this: the decompiler,
//! the flowchart, the xref walker, the propagation pass, the plugin host and
//! the patcher (which reads `thumb` to know the instruction mode). It lived
//! inside the in-house decompiler until that engine was removed; the lookup is
//! analysis, not decompilation, so it has its own module now.

use crate::disasm::disassemble;
use crate::elf_parser::ElfContext;

#[derive(Debug, Clone)]
pub struct FunctionRange {
    pub name: String,
    pub start: u64,
    pub size: u64,
    pub thumb: bool,
}

pub fn find_function_range(ctx: &ElfContext, address: u64) -> FunctionRange {
    // ARM32 function pointers carry the Thumb bit; it names the mode, not a
    // byte inside the function, so every lookup works on the aligned address.
    let is_arm = matches!(ctx.get_info(), Ok(info) if info.e_machine == 40);
    let address = if is_arm { address & !1 } else { address };
    // Exact match first.
    if let Some(sym) = ctx.syms_map.get(&address) {
        if !sym.sym.starts_with('$') {
            let size = if sym.size > 0 {
                sym.size
            } else {
                // Size-0 symbol: scan forward for the first terminator so we
                // don't decode past the end into the next function.
                scan_function_extent(ctx, address, sym.thumb, 256)
            };
            return FunctionRange {
                name: sym.sym.clone(),
                start: address,
                size,
                thumb: sym.thumb,
            };
        }
    }

    // Enclosing range (only real symbols with size > 0).
    for sym in ctx.syms_map.values() {
        if sym.sym.starts_with('$') || sym.size == 0 {
            continue;
        }
        let start = sym.value;
        if address >= start && address < start + sym.size {
            return FunctionRange {
                name: sym.sym.clone(),
                start,
                size: sym.size,
                thumb: sym.thumb,
            };
        }
    }

    // Unknown symbol: bounded scan for a terminator instead of a blind 256B.
    let size = scan_function_extent(ctx, address, false, 256);
    FunctionRange {
        name: format!("sub_{:08x}", address),
        start: address,
        size,
        thumb: false,
    }
}

/// Best-effort bounded linear scan for a function terminator (ret / bx lr /
/// pop {pc}). Returns `fallback` bytes if no terminator is found or the
/// address is not resolvable. Keeps size-0 / unknown symbols from decoding
/// into the next function.
fn scan_function_extent(ctx: &ElfContext, address: u64, thumb: bool, fallback: u64) -> u64 {
    const MAX_SCAN: u64 = 4096;
    let start_off = match ctx.vaddr_to_offset(address) {
        Some(o) => o as usize,
        None => return fallback.min(MAX_SCAN),
    };
    if start_off >= ctx.raw.len() {
        return fallback.min(MAX_SCAN);
    }

    // Upper bound for the scan: the next symbol's start address. A size-0 or
    // unknown symbol frequently ends WITHOUT a conventional terminator (tail
    // call, thunk, fallthrough into a shared epilogue). Without this clamp the
    // scan would decode into the following function and either (a) report a
    // bogus size, or (b) stop at the NEIGHBOUR's `ret`, mis-attributing it here.
    // We still keep MAX_SCAN as a hard ceiling so a lone huge function can't
    // make this unbounded.
    let next_bound = ctx
        .next_symbol_start(address)
        .map(|n| n.saturating_sub(address))
        .filter(|d| *d > 0)
        .unwrap_or(u64::MAX);
    let cap = MAX_SCAN.min(next_bound);

    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    let slice = &ctx.raw[start_off..];
    let limit = (cap as usize).min(slice.len());
    match disassemble(slice, address, limit as u64, e_machine, thumb) {
        Ok(code) => {
            for ins in code.data {
                let op = ins.mnemonic.as_str();
                let ops = ins.op_str.as_str();
                let is_ret = op == "ret"
                    || op == "leave"
                    || (op == "bx" && ops == "lr")
                    || (op == "pop" && ops.contains("pc"))
                    || (op == "ldr" && ops.contains("pc"))
                    || (op == "jmp" && !ops.starts_with('r'));
                if is_ret {
                    let end = ins.address + ins.bytes.len() as u64;
                    if end > address {
                        return (end - address).max(4).min(cap.max(4));
                    }
                }
            }
            fallback.min(cap)
        }
        Err(_) => fallback.min(cap),
    }
}

#[cfg(test)]
mod arm32_pointer_tests {
    use super::find_function_range;
    use crate::elf_parser::ElfContext;

    #[test]
    fn thumb_pointer_resolves_to_the_aligned_function() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/arm32_sample.so"
        );
        let ctx = ElfContext::open(path).expect("open fixture");
        let bytes = std::fs::read(path).expect("read fixture");
        let obj = object::File::parse(&*bytes).expect("parse fixture");
        use object::{Object, ObjectSymbol};
        let raw = obj
            .dynamic_symbols()
            .find(|s| s.name() == Ok("thumb_entry"))
            .map(|s| s.address())
            .expect("thumb_entry export");
        assert_ne!(raw & 1, 0, "a Thumb export sets st_value bit 0");
        let range = find_function_range(&ctx, raw);
        assert_eq!(range.start, raw & !1);
        assert_eq!(range.name, "thumb_entry");
        assert!(range.thumb);
    }
}
