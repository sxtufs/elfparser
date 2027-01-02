/* ARM32 half of the syscall fixture: three functions that issue a Linux
   syscall directly, so the emulator's `svc` path is exercised without an
   import in between.

   `arm_getpid` and `arm_uname` run in ARM mode (even st_value), `thumb_getpid`
   in Thumb (odd st_value, set by `.thumb_func`). The numbers are the ARM EABI
   ones: getpid = 20, uname = 122. */
    .syntax unified
    .text

    .arm
    .global arm_getpid
    .type arm_getpid, %function
arm_getpid:
    mov r7, #20
    svc #0
    bx lr
    .size arm_getpid, .-arm_getpid

    .thumb
    .global thumb_getpid
    .type thumb_getpid, %function
    .thumb_func
thumb_getpid:
    movs r7, #20
    svc #0
    bx lr
    .size thumb_getpid, .-thumb_getpid

    .arm
    .global arm_uname
    .type arm_uname, %function
arm_uname:
    mov r7, #122
    svc #0
    bx lr
    .size arm_uname, .-arm_uname
