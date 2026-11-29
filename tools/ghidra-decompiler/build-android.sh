#!/usr/bin/env bash
# Cross-build libnative_rt.so for Android arm64.
#   NDK=/path/to/android-ndk SLEIGH_BUILD=/path/to/sleigh/build-arm64 ./build-android.sh
set -euo pipefail
cd "$(dirname "$0")"
: "${NDK:?set NDK to an NDK root (API 24+, r30 tested)}"
SLEIGH_BUILD=${SLEIGH_BUILD:-/tmp/ghidra-spike/sleigh/build-arm64}
D="$SLEIGH_BUILD/_deps/ghidrasource-src/Ghidra/Features/Decompiler/src/decompile/cpp"
CXX="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang++"

# The archive must have been configured with CMAKE_POSITION_INDEPENDENT_CODE=ON.
"$CXX" -std=c++11 -O2 -fPIC -I"$D" -I"$SLEIGH_BUILD/include" -c adapter.cc -o adapter_arm64.o
# Static libc++: the app ships only libelftrace.so and this library, so a
# libc++_shared.so dependency would be satisfied by nothing at dlopen time.
"$CXX" -shared -O2 -fPIC adapter_arm64.o \
  -Wl,--whole-archive "$SLEIGH_BUILD/libdecomp.a" -Wl,--no-whole-archive \
  -Wl,-z,max-page-size=16384 -static-libstdc++ -lz -o libnative_rt.so
# The archive carries its debug info; un-stripped this is 11.5 MB.
"$(dirname "$CXX")/llvm-strip" --strip-unneeded libnative_rt.so
echo "built $PWD/libnative_rt.so"
