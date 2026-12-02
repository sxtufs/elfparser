use elftrace::elf_parser::ElfContext;
use elftrace::emulator::{emulate_function, EmulationOptions};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let ctx = ElfContext::open(&args[1]).expect("open");
    let sample: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(400);
    let mut syms: Vec<_> = ctx.syms_map.values().filter(|s| s.value != 0).cloned().collect();
    syms.sort_by_key(|s| s.value);
    syms.dedup_by(|a, b| a.value == b.value);
    let step = (syms.len() / sample.max(1)).max(1);
    let syms: Vec<_> = syms.into_iter().step_by(step).take(sample).collect();
    let mut hits = 0;
    for s in &syms {
        let o = EmulationOptions { construct_this: true, ..Default::default() };
        if let Ok(run) = emulate_function(&ctx.raw[..], s.value, &o) {
            if run.stop_reason == "bad_branch" {
                hits += 1;
                println!("bad_branch sym={} @ {:#x}", s.sym, s.value);
                for n in &run.stub_notes {
                    if n.contains("import stub slot") {
                        println!("   note: {}", n);
                    }
                }
                if let Some(f) = &run.fault {
                    println!("   fault {:#x} {}", f.address, f.access);
                }
                let got_hit: Vec<_> = run
                    .writes
                    .iter()
                    .filter(|(a, s)| *a < 0x10600508 && a + s > 0x10600504)
                    .collect();
                println!("   got writes: {:?} (total writes {} / {} bytes, capped={})",
                    got_hit, run.writes.len(), run.write_bytes, run.write_bytes > 1024 * 1024);
                println!("   skipped_relocations={} stub_imports={}", run.skipped_relocations, run.stub_imports);
            }
        }
    }
    println!("bad_branch: {}", hits);
}
