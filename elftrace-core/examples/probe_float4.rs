use elftrace::elf_parser::ElfContext;
use elftrace::emulator::{emulate_function, EmulationOptions};
fn main() {
    let ctx = ElfContext::open("tests/fixtures/print_sample_arm32.so").unwrap();
    for name in ["emu_printf_line", "emu_snprintf_hash", "emu_printf_float", "emu_snprintf_float"] {
        let addr = ctx.syms_map.values().find(|s| s.sym == name).unwrap().value;
        let run = emulate_function(&ctx.raw[..], addr, &EmulationOptions::default()).unwrap();
        println!("{name}@0x{addr:x}: returned={} stop={} calls={:?} notes={:?} retv={}",
            run.returned, run.stop_reason, run.imports_called, run.stub_notes, run.return_value);
    }
}
