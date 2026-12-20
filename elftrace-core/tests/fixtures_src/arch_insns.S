/* Fixture for tests/emulator_tests.rs: AArch64 pointer-authentication and MTE
 * instructions Unicorn's ARM64 model rejects, plus deliberate traps and a
 * spin loop. Keep the exported names and results in step with the assertions
 * in tests/emulator_tests.rs. */
.text

.global emu_arch_pac
.type emu_arch_pac, %function
emu_arch_pac:
    pacia x0, x0
    autia x0, x0
    xpaci x0
    paciasp
    autiasp
    bti c
    add x0, x0, #1
    ret

.global emu_arch_mte_addg
.type emu_arch_mte_addg, %function
emu_arch_mte_addg:
    addg x0, x0, #0x30, #0x2
    subg x0, x0, #0x10, #0x3
    ret

.global emu_arch_mte_irg
.type emu_arch_mte_irg, %function
emu_arch_mte_irg:
    irg x2, x0, x1
    gmi x3, x0, x1
    stg x1, [x2]
    ldg x4, [x2]
    sub x2, x2, x0
    sub x3, x3, x0
    add x2, x2, x3
    add x2, x2, x4
    add x0, x2, #9
    ret

.global emu_arch_mte_stzg
.type emu_arch_mte_stzg, %function
emu_arch_mte_stzg:
    sub sp, sp, #128
    mov x9, #0x5a
    movk x9, #0x5a5a, lsl #16
    movk x9, #0x5a5a, lsl #32
    movk x9, #0x5a5a, lsl #48
    stp x9, x9, [sp]
    stp x9, x9, [sp, #16]
    stp x9, x9, [sp, #32]
    stp x9, x9, [sp, #48]
    stp x9, x9, [sp, #64]
    stp x9, x9, [sp, #80]
    stp x9, x9, [sp, #96]
    stp x9, x9, [sp, #112]
    stzg x9, [sp]
    ldr x0, [sp]
    ldr x1, [sp, #48]
    add x0, x0, x1
    add sp, sp, #128
    ret

.global emu_arch_trap_brk
.type emu_arch_trap_brk, %function
emu_arch_trap_brk:
    brk #0
    ret

.global emu_arch_trap_hlt
.type emu_arch_trap_hlt, %function
emu_arch_trap_hlt:
    hlt #7
    ret

.global emu_arch_spin
.type emu_arch_spin, %function
emu_arch_spin:
    sub sp, sp, #16
    str wzr, [sp]
1:
    ldr w1, [sp]
    cbz w1, 1b
    add sp, sp, #16
    ret

.global emu_arch_spin_writes
.type emu_arch_spin_writes, %function
emu_arch_spin_writes:
    sub sp, sp, #16
    str wzr, [sp]
1:
    ldr w1, [sp]
    add w1, w1, #1
    str w1, [sp]
    b 1b

.global emu_arch_loop_progress
.type emu_arch_loop_progress, %function
emu_arch_loop_progress:
    mov x1, #0
1:
    cbz x0, 2f
    add x1, x1, x0
    sub x0, x0, #1
    b 1b
2:
    mov x0, x1
    ret
