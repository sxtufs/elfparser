/* x86-64 half of the syscall fixture: the same two calls through the
   `syscall` instruction. getpid = 39, uname = 63, the argument in rdi. */
    .text

    .global x64_getpid
    .type x64_getpid, @function
x64_getpid:
    movl $39, %eax
    syscall
    ret
    .size x64_getpid, .-x64_getpid

    .global x64_uname
    .type x64_uname, @function
x64_uname:
    movl $63, %eax
    syscall
    ret
    .size x64_uname, .-x64_uname
