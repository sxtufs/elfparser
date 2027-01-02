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

# Every defined function symbol of these fixtures: AArch64, ARM32 (ARM and
# Thumb), x86-64, a stripped image, JNI exports (vtable slots), the printf
# family (variadic calls), heap and NEON samples. `CASES=fixture:fn ...`
# overrides the list.
FIXTURES_LIST=${FIXTURES_LIST:-"emu_sample.so arm32_sample.so x86_sample.so arm32_stripped.so jni_sample.so print_sample.so jni_probe_sample.so heap_sample.so neon_sample_arm32.so string_return.so data_imports.so"}

function_symbols() {
    readelf -sW "$1" 2>/dev/null |
        awk '$4 == "FUNC" && $5 != "UND" { print $8 }' |
        sed 's/@.*//' | sort -u
}

CASES=${CASES:-}
if [ -z "$CASES" ]; then
    for fixture in $FIXTURES_LIST; do
        [ -f "$FIXTURES/$fixture" ] || continue
        while read -r function; do
            [ -n "$function" ] && CASES="$CASES $fixture:$function"
        done <<<"$(function_symbols "$FIXTURES/$fixture")"
    done
fi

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
