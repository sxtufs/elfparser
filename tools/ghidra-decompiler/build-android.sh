#!/usr/bin/env bash
# Cross-build libghidra_decomp.so for Android arm64.
#   NDK=/path/to/android-ndk SLEIGH_BUILD=/path/to/sleigh/build-arm64 ./build-android.sh
set -euo pipefail
cd "$(dirname "$0")"
: "${NDK:?set NDK to an NDK root (API 24+, r30 tested)}"
SLEIGH_BUILD=${SLEIGH_BUILD:-/tmp/ghidra-spike/sleigh/build-arm64}
D="$SLEIGH_BUILD/_deps/ghidrasource-src/Ghidra/Features/Decompiler/src/decompile/cpp"
CXX="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang++"

# The archive must have been configured with CMAKE_POSITION_INDEPENDENT_CODE=ON.
"$CXX" -std=c++11 -O2 -fPIC -I"$D" -I"$SLEIGH_BUILD/include" -c adapter.cc -o adapter_arm64.o
"$CXX" -shared -O2 -fPIC adapter_arm64.o \
  -Wl,--whole-archive "$SLEIGH_BUILD/libdecomp.a" -Wl,--no-whole-archive \
  -Wl,-z,max-page-size=16384 -lz -o libghidra_decomp_arm64.so
echo "built $PWD/libghidra_decomp_arm64.so"
