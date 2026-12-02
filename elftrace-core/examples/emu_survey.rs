//! Emulation coverage survey: run every defined exported function of an image
//! with and without construct-then-call, and tally how each run stopped.
use elftrace::elf_parser::ElfContext;
use elftrace::emulator::{emulate_function, EmulationOptions};
use std::collections::BTreeMap;

#[derive(Default)]
struct Tally {
    returned: usize,
    null_fault: usize,
    read: usize,
    write: usize,
    fetch: usize,
    limit: usize,
    timeout: usize,
    error: usize,
    total: usize,
}

impl Tally {
    fn add(&mut self, run: &elftrace::emulator::Emulation) {
        self.total += 1;
        if run.returned {
            self.returned += 1;
            return;
        }
        let reason = run.stop_reason.as_str();
        if reason.contains("UNMAPPED")
            || reason.contains("FETCH_PROT")
            || reason == "unmapped_access"
        {
            let fault = run.fault.as_ref();
            let null = fault.map(|f| f.address == 0).unwrap_or(false)
                || run.null_argument_hint(false).is_some();
            if null {
                self.null_fault += 1;
            } else if reason.contains("WRITE") {
                self.write += 1;
            } else if reason.contains("FETCH") {
                self.fetch += 1;
            } else {
                self.read += 1;
            }
        } else if reason == "instruction_limit" {
            self.limit += 1;
        } else if reason == "timeout" {
            self.timeout += 1;
        } else {
            self.error += 1;
        }
    }

    fn show(&self) -> String {
        format!(
            "{:>3}/{} returned  null_fault={} read={} write={} fetch={} limit={} timeout={} other={}",
            self.returned,
            self.total,
            self.null_fault,
            self.read,
            self.write,
            self.fetch,
            self.limit,
            self.timeout,
            self.error
        )
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: emu_survey <file.so> [sample]");
        std::process::exit(2);
    }
    let sample: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(60);
    let ctx = ElfContext::open(&args[1]).expect("open");
    let funcs = ctx.function_addresses();
    let mut syms: Vec<_> = ctx
        .syms_map
        .values()
        .filter(|s| s.value != 0 && funcs.contains(&s.value))
        .cloned()
        .collect();
    syms.sort_by_key(|s| s.value);
    syms.dedup_by(|a, b| a.value == b.value);
    // Even spread across the image, like the earlier survey.
    let step = (syms.len() / sample.max(1)).max(1);
    syms = syms.into_iter().step_by(step).collect();
    syms.truncate(sample);

    let mut off = Tally::default();
    let mut on = Tally::default();
    let mut syn = Tally::default();
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    for s in &syms {
        let plain = EmulationOptions::default();
        if let Ok(run) = emulate_function(&ctx.raw[..], s.value, &plain) {
            off.add(&run);
        } else {
            off.error += 1;
        }
        let ctor = EmulationOptions {
            construct_this: true,
            ..EmulationOptions::default()
        };
        match emulate_function(&ctx.raw[..], s.value, &ctor) {
            Ok(run) => {
                on.add(&run);
                *reasons.entry(run.stop_reason.clone()).or_default() += 1;
                if let Some(r) = &run.jni { if let Some(f) = &r.refused { println!("    refused: {} -> {}", s.sym, f); } }
                if run.stop_reason.contains("INSN_INVALID") || run.stop_reason.contains("EXCEPTION") { println!("    {}: {} at {:#x}", run.stop_reason, s.sym, s.value); }
                if run.stop_reason.contains("FETCH") {
                    println!(
                        "    fetch: {} at {:#x} -> fault {:?}",
                        s.sym,
                        s.value,
                        run.fault
                            .as_ref()
                            .map(|f| (f.address, f.access.clone()))
                    );
                }
            }
            Err(_) => on.error += 1,
        }
    }
    println!("file={} exports={}", args[1], syms.len());
    println!("  off: {}", off.show());
    println!("  on : {}", on.show());
    for s in &syms {
        let o = EmulationOptions {
            synthetic_this: true,
            ..EmulationOptions::default()
        };
        match emulate_function(&ctx.raw[..], s.value, &o) {
            Ok(run) => syn.add(&run),
            Err(_) => syn.error += 1,
        }
    }
    println!("  syn: {}", syn.show());
    let mut rs: Vec<_> = reasons.into_iter().collect();
    rs.sort_by(|a, b| b.1.cmp(&a.1));
    println!("  reasons(on): {:?}", rs);
}
