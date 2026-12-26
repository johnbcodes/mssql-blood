#!/usr/bin/env bash
# Looks for memory errors, leaks and undefined behaviour, above all in pkg/ossl/ossl_shim.c, the only C
# code here. Allow a minute or two.
#
# Leaks are found only on Linux. LeakSanitizer does not see what threads hold on macOS, and so reports
# memory that OpenSSL and Blood still use.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Tests with random input run only in Blood's interpreter, where sanitizers see nothing, so files that
# have some are left out: tds, and the mock's sessions.
tests=(pkg/ossl pkg/mssql pkg/mssql_mock/{network,script,server}_tests.blood)

errors="Memory errors and leaks" openssl=()
if [ "$(uname -s)" = Darwin ]; then
    errors="Memory errors, but not leaks"
    openssl=(-I/opt/homebrew/include -L/opt/homebrew/lib)
fi

work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT

# check NAME OPTION: the last line of a good run, or all of a bad one.
check() {
    if blood test "$2" --timeout 180 "${tests[@]}" >"$work/log$2" 2>&1; then echo "$1: $(tail -n 1 "$work/log$2")"; return; fi
    cat "$work/log$2"
    echo "$1: FAILED, see above"
    return 1
}
failed=0
check "$errors (AddressSanitizer)" --asan & asan=$!
check "Undefined behaviour in C (UBSan)" --ubsan & ubsan=$!
wait "$asan" || failed=1
wait "$ubsan" || failed=1

constant() { cat pkg/ossl/*_tests.blood | sed -n "s/^priv const $1: str = \"\(.*\)\"\$/\1/p"; }
{ constant LEAF; constant MIDDLE; } | sed 's/\\n/\n/g' >"$work/chain.pem"
constant LEAF_KEY | sed 's/\\n/\n/g' >"$work/key.pem"
constant ROOT | sed 's/\\n/\n/g' >"$work/root.pem"
constant RSA | sed 's/\\n/\n/g' >"$work/rsa.pem"
constant PFX | base64 -d >"$work/leaf.pfx"
"${CC:-cc}" -g -O1 -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=undefined dev/ossl-memory.c -o "$work/ossl-memory" ${openssl[@]+"${openssl[@]}"} -lssl -lcrypto

cores=$(getconf _NPROCESSORS_ONLN)
jobs=${JOBS:-$(( cores / 2 > 0 ? cores / 2 : 1 ))} pids=()
for ((i = 0; i < jobs; i++)); do
    { "$work/ossl-memory" "$work" pem "$jobs" "$i" && "$work/ossl-memory" "$work" pfx "$jobs" "$i" && "$work/ossl-memory" "$work" rsa "$jobs" "$i"; } >"$work/count-$i" &
    pids+=($!)
done
for p in "${pids[@]}"; do wait "$p" || failed=1; done
echo "Running out of memory at every allocation: $(cat "$work"/count-* | awk '{ n += $1 } END { print n + 0 }') tried"
[ "$failed" = 0 ] || { echo "FAILED, see above"; exit 1; }
