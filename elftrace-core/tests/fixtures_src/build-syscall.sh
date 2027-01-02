#!/bin/sh
# Rebuild tests/fixtures/{arm32,i386,x86_64}_syscall.so: the fixtures whose
# functions issue a Linux syscall directly (`svc` / `int 0x80` / `syscall`).
#
# Needs a clang that can target the two ABIs; the NDK ships one, and a plain
# clang with the ARM and x86 backends does as well because nothing is linked
# against a libc (`-nostdlib`). The objects are committed so the test suite
# never needs a cross toolchain.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
ndk=${ANDROID_NDK_HOME:-/opt/android-ndk-r30}
bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
flags="-O1 -shared -nostdlib -fPIC"

cc_arm32=${CC_ARM32:-}
if [ -z "$cc_arm32" ] && [ -x "$bin/armv7a-linux-androideabi24-clang" ]; then
    cc_arm32="$bin/armv7a-linux-androideabi24-clang"
fi
cc_i686=${CC_I686:-}
if [ -z "$cc_i686" ] && [ -x "$bin/i686-linux-android24-clang" ]; then
    cc_i686="$bin/i686-linux-android24-clang"
fi

if [ -n "$cc_arm32" ]; then
    "$cc_arm32" $flags -o "$here/../fixtures/arm32_syscall.so" "$here/arm32_syscall.S"
else
    clang --target=armv7a-linux-androideabi24 $flags \
        -o "$here/../fixtures/arm32_syscall.so" "$here/arm32_syscall.S"
fi

if [ -n "$cc_i686" ]; then
    "$cc_i686" $flags -o "$here/../fixtures/i386_syscall.so" "$here/i386_syscall.S"
else
    clang --target=i686-linux-android24 $flags \
        -o "$here/../fixtures/i386_syscall.so" "$here/i386_syscall.S"
fi

# x86-64: a host gcc on an x86-64 machine, otherwise clang with lld (the
# system ld on an aarch64 host has no elf_x86_64 emulation).
cc_x64=${CC_X64:-}
if [ -z "$cc_x64" ]; then
    if gcc -dumpmachine 2>/dev/null | grep -q x86_64; then
        cc_x64=gcc
    else
        cc_x64="clang --target=x86_64-linux-gnu -fuse-ld=lld"
    fi
fi
$cc_x64 $flags -o "$here/../fixtures/x86_64_syscall.so" "$here/x86_64_syscall.S"
