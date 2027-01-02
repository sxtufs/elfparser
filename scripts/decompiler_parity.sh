#!/usr/bin/env bash
# Compare the C++ Ghidra decompiler with the pure-Rust port on our fixtures.
#
# Both consoles are given the same `<binaryimage>` XML (what the app's backend
# is handed) and the same transcript, so a difference in the listing is a
# difference in the decompiler, not in the image it was given.
#
#   decompiler_parity.sh <ghidra-decompiler checkout> <fixtures dir> <dump_image>
#
# The checkout must have been through `tools/build_reference.sh` (C++ reference
# and sleigh specs) and `cargo build --release --example decomp` (Rust console).
set -euo pipefail

GHIDRA_RS=${1:?usage: decompiler_parity.sh <ghidra-decompiler checkout> <fixtures dir> <dump_image>}
FIXTURES=${2:?}
DUMP_IMAGE=${3:?}

GHIDRA="$GHIDRA_RS/reference/ghidra"
CPP_CONSOLE="$GHIDRA/Ghidra/Features/Decompiler/src/decompile/cpp/decomp_dbg"
RS_CONSOLE="$GHIDRA_RS/target/release/examples/decomp"
OUT=${OUT:-/tmp/decompiler-parity}
mkdir -p "$OUT"

# fixture:function pairs. AArch64, ARM32 (ARM + Thumb), x86-64, a stripped
# image, a JNI export (vtable slots) and a printf family (variadic calls).
CASES=${CASES:-"$(cat <<'EOF'
emu_sample.so:emu_add
emu_sample.so:emu_call_import
emu_sample.so:emu_hello
emu_sample.so:emu_fill
arm32_sample.so:arm_entry
arm32_sample.so:thumb_entry
x86_sample.so:helper
x86_sample.so:compute
arm32_stripped.so:arm_entry
jni_sample.so:Java_elftrace_probe_arg_string
jni_sample.so:Java_elftrace_probe_findClass
print_sample.so:emu_snprintf_hash
EOF
)"}

same=0
differing=0
skipped=0

for case in $CASES; do
    fixture=${case%%:*}
    function=${case##*:}
    xml="$OUT/$fixture-$function.xml"
    script="$OUT/$fixture-$function.script"
    if ! "$DUMP_IMAGE" "$FIXTURES/$fixture" "$xml" 2>/dev/null; then
        echo "skip    $case (no image for this architecture)"
        skipped=$((skipped + 1))
        continue
    fi
    printf 'load file default %s\nread symbols\nload function %s\ndecompile\nprint C\nquit\n' \
        "$xml" "$function" >"$script"

    SLEIGHHOME="$GHIDRA" "$CPP_CONSOLE" <"$script" >"$OUT/$fixture-$function.cpp" 2>&1 || true
    SLEIGHHOME="$GHIDRA" "$RS_CONSOLE" <"$script" >"$OUT/$fixture-$function.rs" 2>&1 || true

    if diff -q "$OUT/$fixture-$function.cpp" "$OUT/$fixture-$function.rs" >/dev/null; then
        echo "same    $case"
        same=$((same + 1))
    else
        echo "DIFFERS $case"
        diff -u "$OUT/$fixture-$function.cpp" "$OUT/$fixture-$function.rs" | head -40 || true
        differing=$((differing + 1))
    fi
done

echo "identical: $same  differing: $differing  skipped: $skipped  (transcripts in $OUT)"
[ "$differing" -eq 0 ]
