use unicorn_engine::unicorn_const::{Arch, Mode, Prot};
use unicorn_engine::{ArmCpuModel, RegisterARM, Unicorn};
fn main() {
    let cases: [(&str, u32); 3] = [
        ("vmov.f64 d16,#2", 0xeef00b02),
        ("vadd.f64 d0,d1,d2", 0xee310b02),
        ("mov r0,#1", 0xe3a00001),
    ];
    for model in [None, Some(ArmCpuModel::CORTEX_A15 as i32), Some(ArmCpuModel::CORTEX_A7 as i32)] {
        let mut uc = Unicorn::new(Arch::ARM, Mode::LITTLE_ENDIAN).unwrap();
        if let Some(m) = model { uc.ctl_set_cpu_model(m).unwrap(); }
        println!("model={model:?} actual={:?}", uc.ctl_get_cpu_model());
        uc.mem_map(0x1000, 0x1000, Prot::ALL).unwrap();
        for (name, insn) in cases {
            uc.mem_write(0x1000, &insn.to_le_bytes()).unwrap();
            let r = uc.emu_start(0x1000, 0x1004, 0, 1);
            println!("  {name}: {r:?}");
        }
    }
}
