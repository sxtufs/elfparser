//! Write the `<binaryimage>` XML the Ghidra backend is handed for one ELF.
//!
//! Used by the decompiler parity job: both the C++ decompiler and the pure-Rust
//! port read the same image, so a difference in the listing is a difference in
//! the decompiler, not in what it was given.
//!
//!     dump_image <file.so> [out.xml]

use elftrace::elf_parser::ElfContext;
use elftrace::ghidra;

fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("usage: dump_image <file.so> [out.xml]");
    let ctx = ElfContext::open(&path).expect("open");
    let xml = ghidra::image_xml(&ctx).expect("no image for this architecture");
    match std::env::args().nth(2) {
        Some(out) => std::fs::write(out, xml).expect("write"),
        None => print!("{xml}"),
    }
}
