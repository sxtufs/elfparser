/* i386 half of the syscall fixture: the same two calls through `int 0x80`,
   which is the i386 trap the emulator handles. getpid = 20, uname = 122. */
    .text

    .global i386_getpid
    .type i386_getpid, @function
i386_getpid:
    movl $20, %eax
    int $0x80
    ret
    .size i386_getpid, .-i386_getpid

    .global i386_uname
    .type i386_uname, @function
i386_uname:
    movl 4(%esp), %ebx
    movl $122, %eax
    int $0x80
    ret
    .size i386_uname, .-i386_uname
