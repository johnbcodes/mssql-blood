#!/usr/bin/env bash
# Builds the fuzz targets with coverage tracking and runs them with libFuzzer.
#
#   fuzz/run.sh list                    names the targets
#   fuzz/run.sh TARGET [SECONDS]        fuzzes one target, for 60 seconds unless told otherwise
#   fuzz/run.sh all [SECONDS]           fuzzes every target, several at a time
#   fuzz/run.sh TARGET FILE...          runs inputs again, such as one from fuzz/artifacts
#   fuzz/run.sh shrink                  drops inputs from every corpus that reach nothing new
#
# What follows `--` goes to libFuzzer, for example `-- -max_len=1000` or `-- -help=1`.
# Set JOBS to choose how many targets `all` runs at once.
set -euo pipefail

ENTRY=fuzz.main
os=$(uname -s)
cores=$(getconf _NPROCESSORS_ONLN)

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
build=$here/build
program=$build/fuzz
export FUZZ_PROGRAM=$program

die() { echo "error: $*" >&2; exit 2; }

compile() {
    local ir=$build/ir obj=$build/obj cc major flags native lib awslc
    mkdir -p "$build"
    rm -rf "$build/ir" "$build/obj" "$program"
    mkdir "$obj"
    (cd "$here/.." && blood build "$ENTRY" --release --emit ir -o "$ir" >"$build/blood.log" 2>&1) || { cat "$build/blood.log" >&2; die "Blood could not build the targets"; }

    # The compiler and flags that Blood itself would use.
    cc=${CC:-$(sed -n 's/^cc-path: //p' "$ir/MANIFEST.txt")}
    "$cc" --version | grep -q clang || die "$cc is not clang"
    if [ "$os" = Darwin ]; then
        lib=$("$cc" -print-runtime-dir)/libclang_rt.fuzzer_no_main_osx.a
        [ -e "$lib" ] || die "$cc has no libFuzzer; Apple's never does. Run: brew install llvm, and set CC=\$(brew --prefix llvm)/bin/clang"
    else
        lib=$("$cc" -print-file-name="libclang_rt.fuzzer_no_main-$(uname -m).a")
        [ -e "$lib" ] || lib=$("$cc" --rtlib=compiler-rt -print-file-name=libclang_rt.fuzzer_no_main.a)
    fi
    if [ ! -e "$lib" ]; then
        major=$("$cc" -dumpversion | cut -d. -f1)
        die "$cc has no libFuzzer. On Debian and Ubuntu, install libclang-rt-$major-dev, or set CC to another clang."
    fi
    flags=$(sed -n 's/^cflags: //p' "$ir/MANIFEST.txt" | sed 's/-Werror=[^ ]*//g')
    native=$(sed -n 's/^native-cflags: //p' "$ir/MANIFEST.txt" | head -1)
    # A failed check in Blood calls _exit. See driver.c.
    awslc=$("$here/../dev/awslc.sh") || die "AWS-LC is missing"
    local libs=(-L"$awslc/lib" -lanomaly_awslc_ssl -lanomaly_awslc_crypto)
    local link=(-Wl,--wrap=_exit "${libs[@]}" -lstdc++ -lpthread -ldl -lm)
    if [ "$os" = Darwin ]; then
        link=("${libs[@]}" -lc++)
        native="$native -DWITH_LIBFUZZER"
        find "$ir" -name '*.ll' -exec sed -i '' 's/@_exit(/@__wrap__exit(/g' {} +
    fi
    native="$native -I$awslc/include"
    export cc flags native obj

    # Everything but Blood's runtime says which code an input reached.
    find "$ir" -name '*.ll' -print0 | xargs -0 -P "$cores" -I{} bash -c '
        track=-fsanitize=fuzzer-no-link
        case "$1" in *-rt.ll) track= ;; esac
        exec "$cc" $flags $track -c "$1" -o "$obj/$(basename "$1").o"' _ {}
    find "$ir" -name '*.c' -print0 | xargs -0 -I{} bash -c 'exec "$cc" $native -c "$1" -o "$obj/$(basename "$1").o"' _ {}
    "$cc" "$obj"/*.o "$lib" "${link[@]}" -o "$program"
}

# Fills a target's corpus with Microsoft's seeds and our own. What a run finds is added to it.
prepare() {
    local corpus=$here/corpus/fuzz_$1 seeds=$here/corpus-fuzz_$1.tar.gz
    mkdir -p "$corpus" "$here/artifacts/fuzz_$1"
    if [ -e "$seeds" ]; then tar -xzf "$seeds" -C "$here" --no-same-owner; fi
    FUZZ_TARGET=$1 "$program" write-seeds "$corpus"
}

fuzz() {
    local target=$1 seconds=$2
    shift 2
    FUZZ_TARGET=$target "$program" -max_total_time="$seconds" -timeout=10 -rss_limit_mb=1024 \
        -artifact_prefix="$here/artifacts/fuzz_$target/" "$@" "$here/corpus/fuzz_$target"
}

[ $# -gt 0 ] || { sed -n '2,/^set /{/^#/s/^# \{0,1\}//p}' "$0"; exit 2; }
words=() extra=()
while [ $# -gt 0 ]; do
    if [ "$1" = -- ]; then shift; extra=("$@"); break; fi
    words+=("$1"); shift
done
what=${words[0]:-} rest=("${words[@]:1}")

compile
targets=$(FUZZ_TARGET=list "$program")
if [ "$what" = list ]; then echo "$targets"; exit; fi
if [ "$what" = shrink ]; then
    for t in $targets; do
        corpus=$here/corpus/fuzz_$t small=$build/small/fuzz_$t
        [ -d "$corpus" ] || continue
        rm -rf "$small"
        mkdir -p "$small"
        FUZZ_TARGET=$t "$program" -merge=1 -timeout=10 -rss_limit_mb=1024 -artifact_prefix="$here/artifacts/fuzz_$t/" \
            "$small" "$corpus" >"$build/$t.shrink.log" 2>&1 || die "could not shrink $corpus; see $build/$t.shrink.log"
        before=$(find "$corpus" -type f | wc -l | tr -d ' ') after=$(find "$small" -type f | wc -l | tr -d ' ')
        [ "$after" -gt 0 ] || [ "$before" = 0 ] || die "nothing would be left of $corpus; see $build/$t.shrink.log"
        echo "$t: $before inputs, now $after"
        rm -rf "$corpus"
        mv "$small" "$corpus"
    done
    exit
fi
[ "$what" = all ] || grep -qxF -- "$what" <<<"$targets" || die "\"$what\" is not a target. There are: $(echo $targets)"

if [ "$what" != all ] && [ ${#rest[@]} -gt 0 ] && ! [[ ${rest[0]} =~ ^[0-9]+$ ]]; then
    FUZZ_TARGET=$what exec "$program" ${extra[@]+"${extra[@]}"} "${rest[@]}"
fi
seconds=${rest[0]:-60}
[[ $seconds =~ ^[0-9]+$ ]] && [ "$seconds" -gt 0 ] || die "\"$seconds\" is not a number of seconds"

if [ "$what" != all ]; then
    prepare "$what"
    fuzz "$what" "$seconds" ${extra[@]+"${extra[@]}"}
    exit
fi

jobs=${JOBS:-$(( cores / 2 > 0 ? cores / 2 : 1 ))}
echo "Fuzzing $(wc -l <<<"$targets" | tr -d ' ') targets for $seconds seconds each, up to $jobs at a time."
failed=0
for t in $targets; do
    prepare "$t"
    # Not `wait -n`, which the bash of macOS does not have.
    while [ "$(jobs -rp | wc -l)" -ge "$jobs" ]; do sleep 0.2; done
    { if fuzz "$t" "$seconds" ${extra[@]+"${extra[@]}"} >"$build/$t.log" 2>&1; then echo ok; else echo FAILED; fi >"$build/$t.end"; } &
done
wait
for t in $targets; do
    end=$(cat "$build/$t.end")
    printf '%-28s %-7s %s\n' "$t" "$end" "$(grep -E '^#[0-9]+.*DONE|^SUMMARY' "$build/$t.log" | tail -1 | tr -s '\t ' ' ')"
    if [ "$end" != ok ]; then failed=1; echo "    see $build/$t.log and $here/artifacts/fuzz_$t"; fi
done
exit $failed
