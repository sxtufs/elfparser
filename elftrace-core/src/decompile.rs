//! Decompile a function to pseudo-C.
//!
//! Dart functions are answered by the Dart backend; everything else by the
//! native Ghidra backend, which is the only native decompiler. When the
//! backend cannot answer — an architecture it does not take, a host without its
//! shared object, an address it refuses to decode — the caller gets an error
//! comment. There is no second engine behind it: the in-house decompiler was
//! removed because its output was not good enough to show.

use crate::elf_parser::ElfContext;
use crate::function_range::find_function_range;
use crate::text::c_comment;

/// The listing a caller gets when the native backend could not answer.
///
/// Shaped as a decompilation error comment so the MCP tool reports it as an
/// error instead of returning it as source.
pub fn failed() -> String {
    format!(
        "{}\n",
        c_comment("Decompilation error: the native backend did not answer")
    )
}

/// Decompile the function containing `address` to pseudo-C.
///
/// The address is passed as the caller gave it: an odd one is a Thumb pointer,
/// and the backend reads the bit as the mode before normalising.
pub fn decompile_to_c(ctx: &ElfContext, address: u64) -> String {
    if let Some(dart_code) = crate::dart::decompile_dart_function(ctx, address) {
        return dart_code;
    }
    let range = find_function_range(ctx, address);
    crate::ghidra::decompile(ctx, address, &range.name).unwrap_or_else(failed)
}
