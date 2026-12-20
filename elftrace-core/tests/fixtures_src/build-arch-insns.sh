#!/bin/sh
# Rebuild tests/fixtures/arch_insns.so (arm64) from arch_insns.S. Needs an
# aarch64 assembler/linker; pass CC_ARCH to override. The object is committed
# so the test suite never needs a cross toolchain.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
${CC_ARCH:-zig cc -target aarch64-linux-gnu} \
    -shared -nostdlib -fPIC \
    -o "$here/../fixtures/arch_insns.so" "$here/arch_insns.S"
