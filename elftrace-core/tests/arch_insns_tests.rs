//! Emulation of `tests/fixtures/arch_insns.so` (rebuilt by
//! `tests/fixtures_src/build-arch-insns.sh`): pointer-authentication and MTE
//! instructions, deliberate traps, a spin loop and a register-only loop.

use elftrace::elf_parser::ElfContext;
use elftrace::emulator::{emulate_function, EmulationOptions, MAX_INSTRUCTIONS_LIMIT};

fn arch_path() -> String {
    format!(
        "{}/tests/fixtures/arch_insns.so",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn arch_address(name: &str) -> u64 {
    let ctx = ElfContext::open(&arch_path()).expect("arch fixture parses as ELF");
    ctx.syms_map
        .values()
        .find(|sym| sym.sym == name)
        .map(|sym| sym.value)
        .unwrap_or_else(|| panic!("arch fixture exports {name}"))
}

fn run_arch(name: &str, opts: EmulationOptions) -> elftrace::emulator::Emulation {
    let ctx = ElfContext::open(&arch_path()).expect("arch fixture parses as ELF");
    let address = arch_address(name);
    emulate_function(&ctx.raw[..], address, &opts).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn args(values: &[u64]) -> EmulationOptions {
    EmulationOptions {
        args: values.to_vec(),
        ..EmulationOptions::default()
    }
}

#[test]
fn pointer_authentication_and_mte_instructions_run_as_no_ops() {
    let pac = run_arch("emu_arch_pac", args(&[41]));
    assert!(pac.returned, "stop: {} ({:?})", pac.stop_reason, pac.fault);
    assert_eq!(pac.return_value, 42);

    let addg = run_arch("emu_arch_mte_addg", args(&[0x1000]));
    assert!(
        addg.returned,
        "stop: {} ({:?})",
        addg.stop_reason, addg.fault
    );
    assert_eq!(addg.return_value, 0x1020);

    let irg = run_arch("emu_arch_mte_irg", args(&[0x123450, 7]));
    assert!(irg.returned, "stop: {} ({:?})", irg.stop_reason, irg.fault);
    assert_eq!(irg.return_value, 9);

    let stzg = run_arch("emu_arch_mte_stzg", EmulationOptions::default());
    assert!(
        stzg.returned,
        "stop: {} ({:?})",
        stzg.stop_reason, stzg.fault
    );
    assert_eq!(stzg.return_value, 0);
}

#[test]
fn trap_instructions_stop_as_aborted_with_the_instruction_and_pc() {
    let brk = run_arch("emu_arch_trap_brk", EmulationOptions::default());
    assert_eq!(brk.stop_reason, "aborted", "notes: {:?}", brk.stub_notes);
    let brk_address = arch_address("emu_arch_trap_brk");
    assert!(
        brk.stub_notes.iter().any(|note| note.contains("brk #0")
            && note.contains("process terminates on device")
            && note.contains(&format!("0x{brk_address:x}"))),
        "notes: {:?}",
        brk.stub_notes
    );

    let hlt = run_arch("emu_arch_trap_hlt", EmulationOptions::default());
    assert_eq!(hlt.stop_reason, "aborted", "notes: {:?}", hlt.stub_notes);
    assert!(
        hlt.stub_notes.iter().any(|note| note.contains("hlt #7")),
        "notes: {:?}",
        hlt.stub_notes
    );
}

#[test]
fn spin_loop_stops_early_without_burning_the_instruction_budget() {
    let run = run_arch("emu_arch_spin", EmulationOptions::default());
    assert_eq!(run.stop_reason, "stuck_loop", "notes: {:?}", run.stub_notes);
    let spin_address = arch_address("emu_arch_spin");
    let note = run
        .stub_notes
        .iter()
        .find(|note| note.contains("stuck loop at 0x"))
        .unwrap_or_else(|| panic!("notes: {:?}", run.stub_notes));
    let hex = note
        .split("stuck loop at 0x")
        .nth(1)
        .and_then(|rest| rest.split(':').next())
        .expect("loop address in note");
    let at = u64::from_str_radix(hex, 16).expect("hex loop address");
    assert!(
        at >= spin_address && at < spin_address + 0x100,
        "loop address {at:#x} is outside emu_arch_spin at {spin_address:#x}"
    );
}

#[test]
fn progress_in_a_register_only_loop_is_not_mistaken_for_a_spin() {
    let run = run_arch("emu_arch_loop_progress", args(&[2000]));
    assert!(run.returned, "stop: {} ({:?})", run.stop_reason, run.fault);
    assert_eq!(run.return_value, 2000 * 2001 / 2);
}

#[test]
fn timeout_is_a_backstop_for_a_loop_that_keeps_writing() {
    let options = EmulationOptions {
        timeout_ms: 1,
        max_instructions: MAX_INSTRUCTIONS_LIMIT,
        ..EmulationOptions::default()
    };
    let run = run_arch("emu_arch_spin_writes", options);
    assert_eq!(run.stop_reason, "timeout", "notes: {:?}", run.stub_notes);
}
